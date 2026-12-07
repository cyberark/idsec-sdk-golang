package identity

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	survey "github.com/Iilun/survey/v2"
	"github.com/toqueteos/webbrowser"
	authcommon "github.com/cyberark/idsec-sdk-golang/pkg/auth/common"
	"github.com/cyberark/idsec-sdk-golang/pkg/common"
	"github.com/cyberark/idsec-sdk-golang/pkg/common/keyring"
	"github.com/cyberark/idsec-sdk-golang/pkg/config"
	"github.com/cyberark/idsec-sdk-golang/pkg/models"
	"github.com/cyberark/idsec-sdk-golang/pkg/models/auth"
	commonmodels "github.com/cyberark/idsec-sdk-golang/pkg/models/common"
	"github.com/cyberark/idsec-sdk-golang/pkg/models/common/identity"
)

const (
	recvRoutineInterval           = 3 * time.Second
	msPollInterval                = 500 * time.Millisecond
	secondsPollTime               = 360 * time.Second
	secondsLastStartAuthRespDelta = 30 * time.Second
	mechanismRetryCount           = 20
)

// DefaultTokenLifetimeSeconds is the default token lifetime in seconds.
// Deprecated: Use authcommon.DefaultTokenLifetimeSeconds instead.
const DefaultTokenLifetimeSeconds = authcommon.DefaultTokenLifetimeSeconds

var factors = map[string]string{
	"otp":   "📲 Push / Code",
	"oath":  "🔐 OATH Code",
	"sms":   "📟 SMS",
	"email": "📧 Email",
	"pf":    "📞 Phone call",
	"up":    "🔑 User Password",
}

type lastStartAuthResponse struct {
	lastResponse *identity.StartAuthResponse
	timestamp    time.Time
	cookies      map[string]string
}

var lastStartAuthResponses = make(map[string]*lastStartAuthResponse)

var supportedIdentityMechanisms = []string{"pf", "sms", "email", "otp", "oath", "up"}

// IdsecIdentity is a struct that represents an identity authentication session.
type IdsecIdentity struct {
	username            string
	password            string
	mfaType             string
	logger              *common.IdsecLogger
	cacheAuthentication bool
	session             *common.IdsecClient
	sessionDetails      *identity.AdvanceAuthResult
	sessionExp          commonmodels.IdsecRFC3339Time
	keyring             keyring.IdsecKeyringInterface
	isPolling           bool
	loadedFromCache     bool
	interactionRoutine  chan string
	cacheManager        *authcommon.CacheManager
}

// HasCacheRecord Checks if a cache record exists for the specified profile and username
func HasCacheRecord(profile *models.IdsecProfile, username string, refreshAuthAllowed bool) (bool, error) {
	keyring := keyring.NewIdsecKeyring(strings.ToLower("IdsecIdentity"))
	token, err := keyring.LoadToken(profile, username+"_identity", false)
	if err != nil {
		return false, err
	}
	session, err := keyring.LoadToken(profile, username+"_identity_session", false)
	if err != nil {
		return false, err
	}
	if token != nil && session != nil {
		if !time.Time(token.ExpiresIn).IsZero() && time.Time(token.ExpiresIn).Before(time.Now()) {
			if token.RefreshToken != "" && refreshAuthAllowed {
				return true, nil
			}
			return false, nil
		}
		return true, nil
	}
	return false, nil
}

// IsIdpUser Checks whether or not the specified username is from an external IDP
func IsIdpUser(username string, identityURL *string, identityTenantSubdomain *string) (bool, error) {
	matched, err := regexp.MatchString(`.*@cyberark\.cloud\.\d+`, username)
	if err != nil {
		return false, err
	}
	if matched {
		return false, nil
	}

	ai, err := NewIdsecIdentity(username, "", *identityURL, *identityTenantSubdomain, "", common.GetLogger("IsIdpUser", common.Unknown), false, false, nil)
	if err != nil {
		return false, err
	}

	resp, err := ai.startAuthentication()
	if err != nil {
		return false, err
	}

	return resp.Result.IdpRedirectURL != "", nil
}

// IsPasswordRequired Checks if a password is required for the specified username
func IsPasswordRequired(username string, identityURL string, identityTenantSubdomain string) bool {
	ai, err := NewIdsecIdentity(username, "", identityURL, identityTenantSubdomain, "", common.GetLogger("IsPasswordRequired", common.Unknown), false, false, nil)
	if err != nil {
		return true
	}
	resp, err := ai.startAuthentication()
	if err != nil {
		return true
	}
	if !resp.Success {
		return true
	}
	lastStartAuthResponses[fmt.Sprintf("%s_%s", ai.IdentityURL(), username)] = &lastStartAuthResponse{
		lastResponse: resp,
		timestamp:    time.Now(),
		cookies:      ai.session.GetCookies(),
	}
	return resp.Result.IdpRedirectURL == "" && len(resp.Result.Challenges) > 0 && resp.Result.Challenges[0].Mechanisms[0].Name == "UP"
}

// NewIdsecIdentity creates a new IdsecIdentity instance with the specified parameters.
func NewIdsecIdentity(username string, password string, identityURL string, identityTenantSubdomain string, mfaType string, logger *common.IdsecLogger, cacheAuthentication bool, loadCache bool, cacheProfile *models.IdsecProfile) (*IdsecIdentity, error) {
	var err error
	if mfaType == "" {
		mfaType = "email"
	}
	awsEnvObject, _ := commonmodels.GetAwsEnvFromList()
	identityAuth := &IdsecIdentity{
		username:            username,
		password:            password,
		mfaType:             mfaType,
		logger:              logger,
		cacheAuthentication: cacheAuthentication,
		isPolling:           false,
		loadedFromCache:     false,
	}

	if identityURL == "" {
		if identityTenantSubdomain != "" {
			identityURL, err = ResolveTenantFqdnFromTenantSubdomain(identityTenantSubdomain, awsEnvObject.RootDomain)
		} else {
			tenantSuffix := username[strings.Index(username, "@"):]

			identityURL, err = ResolveTenantFqdnFromTenantSuffix(tenantSuffix, awsEnvObject.IdentityEnvURL)
		}
	}
	if err != nil {
		return nil, err
	}
	identityAuth.session = common.NewSimpleIdsecClient(identityURL)
	identityAuth.session.SetHeaders(DefaultHeaders())

	if cacheAuthentication || loadCache {
		identityAuth.keyring = keyring.NewIdsecKeyring(strings.ToLower("IdsecIdentity"))
	}

	// Initialize cache manager
	cacheConfig := &authcommon.CacheConfig{
		Keyring:             identityAuth.keyring,
		CacheAuthentication: cacheAuthentication,
		Logger:              logger,
	}
	identityAuth.cacheManager = authcommon.NewCacheManager(cacheConfig)

	if loadCache && cacheProfile != nil {
		identityAuth.loadCache(cacheProfile)
	}
	return identityAuth, nil
}

func (ai *IdsecIdentity) loadCache(profile *models.IdsecProfile) bool {
	if ai.keyring == nil || profile == nil {
		return false
	}

	token, err := ai.keyring.LoadToken(profile, ai.username+"_identity", false)
	if err != nil {
		ai.logger.Error("Error loading token from cache: %v", err)
		return false
	}
	session, err := ai.keyring.LoadToken(profile, ai.username+"_identity_session", false)
	if err != nil {
		ai.logger.Error("Error loading session from cache: %v", err)
		return false
	}
	return ai.restoreCachedRefreshState(token, session)
}

func (ai *IdsecIdentity) restoreCachedRefreshState(token, session *auth.IdsecToken) bool {
	if token == nil || session == nil {
		return false
	}
	if (token.Username != "" && token.Username != ai.username) ||
		(session.Username != "" && session.Username != ai.username) {
		ai.logger.Warning("Cached identity refresh state belongs to a different user")
		return false
	}

	var sessionDetails identity.AdvanceAuthResult
	if err := json.Unmarshal([]byte(token.Token), &sessionDetails); err != nil {
		return false
	}
	if sessionDetails.Token == "" || sessionDetails.RefreshToken == "" || session.Endpoint == "" {
		ai.logger.Warning("Cached identity refresh state is incomplete")
		return false
	}
	claims, err := parseUnverifiedTokenClaims(sessionDetails.Token)
	if err != nil {
		ai.logger.Warning("Cached identity token is invalid: %v", err)
		return false
	}
	if _, err = requiredStringClaim(claims, "tenant_id"); err != nil {
		ai.logger.Warning("Cached identity token is invalid: %v", err)
		return false
	}

	sessionInfo := struct {
		Headers map[string]string `json:"headers"`
		Cookies map[string]string `json:"cookies"`
	}{}
	if err = json.Unmarshal([]byte(session.Token), &sessionInfo); err != nil {
		return false
	}
	loadedSession := common.NewSimpleIdsecClient(session.Endpoint)
	if len(sessionInfo.Headers) == 0 {
		loadedSession.SetHeaders(DefaultHeaders())
	} else {
		loadedSession.SetHeaders(sessionInfo.Headers)
	}
	if len(sessionInfo.Cookies) > 0 {
		loadedSession.SetCookies(sessionInfo.Cookies)
	}
	loadedSession.UpdateToken(sessionDetails.Token, "Bearer")

	ai.sessionDetails = &sessionDetails
	ai.sessionExp = token.ExpiresIn
	ai.session = loadedSession
	ai.loadedFromCache = true
	return true
}

// HasRefreshState reports whether the Identity session contains the minimum state
// needed for a non-interactive platform-token refresh.
func (ai *IdsecIdentity) HasRefreshState() bool {
	return ai.session != nil &&
		ai.session.BaseURL != "" &&
		ai.sessionDetails != nil &&
		ai.sessionDetails.Token != "" &&
		ai.sessionDetails.RefreshToken != ""
}

// LoadRefreshState hydrates an Identity session from the generic in-memory token.
// This is the runtime fallback when persistent caching is disabled or its records
// are unavailable/incomplete.
func (ai *IdsecIdentity) LoadRefreshState(token *auth.IdsecToken) error {
	if token == nil {
		return errors.New("identity refresh token is not available")
	}
	if token.Token == "" {
		return errors.New("identity access token is not available")
	}
	if token.RefreshToken == "" {
		return errors.New("identity refresh token is not available")
	}
	if token.Username != "" && token.Username != ai.username {
		return errors.New("identity refresh token belongs to a different user")
	}
	if token.AuthMethod != "" && token.AuthMethod != auth.Identity && token.AuthMethod != auth.Default {
		return fmt.Errorf("identity refresh token has incompatible auth method %q", token.AuthMethod)
	}
	claims, err := parseUnverifiedTokenClaims(token.Token)
	if err != nil {
		return err
	}
	if _, err = requiredStringClaim(claims, "tenant_id"); err != nil {
		return err
	}
	expiresAt := token.ExpiresIn
	if time.Time(expiresAt).IsZero() {
		expiresAt, err = tokenExpiration(token.Token)
		if err != nil {
			return err
		}
	}

	endpoint := token.Endpoint
	if endpoint == "" && ai.session != nil {
		endpoint = ai.session.BaseURL
	}
	if endpoint == "" {
		return errors.New("identity endpoint is not available")
	}

	session := common.NewSimpleIdsecClient(endpoint)
	session.SetHeaders(DefaultHeaders())
	session.UpdateToken(token.Token, "Bearer")

	if token.Metadata != nil {
		if encodedCookies, ok := token.Metadata["cookies"].(string); ok && encodedCookies != "" {
			cookies, err := base64.StdEncoding.DecodeString(encodedCookies)
			if err != nil {
				return fmt.Errorf("failed to decode identity refresh cookies: %w", err)
			}
			if err := common.UnmarshalCookies(cookies, session.GetCookieJar()); err != nil {
				return fmt.Errorf("failed to restore identity refresh cookies: %w", err)
			}
		}
	}

	ai.session = session
	ai.sessionDetails = &identity.AdvanceAuthResult{
		Token:         token.Token,
		RefreshToken:  token.RefreshToken,
		TokenLifetime: tokenLifetime(token.Token, expiresAt),
	}
	ai.sessionExp = expiresAt
	ai.loadedFromCache = false
	return nil
}

func (ai *IdsecIdentity) saveCache(profile *models.IdsecProfile) error {
	if ai.keyring != nil && profile != nil && ai.sessionDetails != nil {
		if time.Time(ai.sessionExp).IsZero() {
			delta := ai.sessionDetails.TokenLifetime
			if delta == 0 {
				delta = authcommon.DefaultTokenLifetimeSeconds
			}
			ai.sessionExp = authcommon.CalculateExpirationTime(delta)
		}
		sessionDetailsBytes, err := json.Marshal(ai.sessionDetails)
		if err != nil {
			return err
		}
		err = ai.keyring.SaveToken(profile, &auth.IdsecToken{
			Token:      string(sessionDetailsBytes),
			Username:   ai.username,
			Endpoint:   ai.session.BaseURL,
			TokenType:  auth.Internal,
			AuthMethod: auth.Other,
			ExpiresIn:  ai.sessionExp,
		}, ai.username+"_identity", false)
		if err != nil {
			return err
		}
		sessionInfo := map[string]interface{}{
			"headers": ai.session.GetHeaders(),
			"cookies": ai.session.GetCookies(),
		}
		sessionInfoBytes, err := json.Marshal(sessionInfo)
		if err != nil {
			return err
		}
		err = ai.keyring.SaveToken(profile, &auth.IdsecToken{
			Token:      string(sessionInfoBytes),
			Username:   ai.username,
			Endpoint:   ai.session.BaseURL,
			TokenType:  auth.Internal,
			AuthMethod: auth.Other,
			ExpiresIn:  ai.sessionExp,
		}, ai.username+"_identity_session", false)
		if err != nil {
			return err
		}
	}
	return nil
}

func (ai *IdsecIdentity) startAuthentication() (*identity.StartAuthResponse, error) {
	ai.logger.Info("Starting authentication with user %s and fqdn %s", ai.username, ai.session.BaseURL)
	response, err := ai.session.Post(
		context.Background(),
		"Security/StartAuthentication",
		map[string]interface{}{
			"User":                  ai.username,
			"Version":               "1.0",
			"PlatformTokenResponse": true,
			"AssociatedEntityType":  "API",
			"MfaRequestor":          "DeviceAgent",
		},
	)
	if err != nil {
		return nil, err
	}
	defer func(Body io.ReadCloser) {
		err := Body.Close()
		if err != nil {
			ai.logger.Warning("Error closing response body")
		}
	}(response.Body)

	var parsedRes identity.StartAuthResponse
	if err = json.NewDecoder(response.Body).Decode(&parsedRes); err != nil {
		return nil, err
	}
	if !parsedRes.Success {
		return nil, errors.New("failed to start authentication")
	}
	if len(parsedRes.Result.Challenges) == 0 && parsedRes.Result.IdpRedirectURL == "" {
		return nil, errors.New("no challenges or idp redirect url on start auth")
	}

	return &parsedRes, nil
}

func (ai *IdsecIdentity) advanceAuthentication(mechanismID string, sessionID string, answer string, action string, isIdpAuth bool) (interface{}, error) {
	ai.logger.Info("Advancing authentication with action %s", action)
	response, err := ai.session.Post(
		context.Background(),
		"Security/AdvanceAuthentication",
		map[string]interface{}{
			"SessionId":   sessionID,
			"MechanismId": mechanismID,
			"Action":      action,
			"Answer":      answer,
		},
	)
	if err != nil {
		return nil, err
	}
	defer func(Body io.ReadCloser) {
		err := Body.Close()
		if err != nil {
			ai.logger.Warning("Error closing response body")
		}
	}(response.Body)
	bodyBytes, err := io.ReadAll(response.Body)
	if err != nil {
		return nil, err
	}
	if isIdpAuth {
		var finalRes identity.IdpAuthStatusResponse
		if err = json.Unmarshal(bodyBytes, &finalRes); err != nil {
			return nil, err
		}
		return &finalRes, nil
	}
	var parsedRes identity.AdvanceAuthMidResponse
	if err = json.Unmarshal(bodyBytes, &parsedRes); err != nil {
		return nil, err
	}
	if parsedRes.Result.Summary == "LoginSuccess" {
		var finalRes identity.AdvanceAuthResponse
		if err = json.Unmarshal(bodyBytes, &finalRes); err != nil {
			return nil, err
		}
		return &finalRes, nil
	}
	return &parsedRes, nil
}

func (ai *IdsecIdentity) identityIdpAuthStatus(sessionID string) (*identity.IdpAuthStatusResponse, error) {
	ai.logger.Info("Checking identity idp authentication status with session %s", sessionID)
	response, err := ai.session.Post(
		context.Background(),
		"Security/OobAuthStatus",
		map[string]interface{}{
			"SessionId": sessionID,
		},
	)
	if err != nil {
		return nil, err
	}
	defer func(Body io.ReadCloser) {
		err := Body.Close()
		if err != nil {
			ai.logger.Warning("Error closing response body")
		}
	}(response.Body)
	bodyBytes, err := io.ReadAll(response.Body)
	if err != nil {
		return nil, err
	}
	ai.logger.Debug("[IDP-POLL] raw OobAuthStatus response: %s", string(bodyBytes))
	var parsedRes identity.IdpAuthStatusResponse
	if err := json.Unmarshal(bodyBytes, &parsedRes); err != nil {
		return nil, err
	}
	return &parsedRes, nil
}

func (ai *IdsecIdentity) performPinCodeIdpAuthentication(startAuthResponse *identity.StartAuthResponse, profile *models.IdsecProfile, interactive bool) error {
	if !interactive {
		return fmt.Errorf("%w: OOB PIN code authentication requires interactive mode", authcommon.ErrMFARequired)
	}
	var answer string
	prompt := &survey.Password{
		Message: "Please enter the PIN code displayed after you logged in to your identity provider",
	}
	err := survey.AskOne(prompt, &answer)
	if err != nil {
		return err
	}
	if answer == "" {
		return errors.New("PIN code cannot be empty")
	}
	oobAdvanceResp, err := ai.advanceAuthentication("OOBAUTHPIN", startAuthResponse.Result.IdpLoginSessionID, answer, "Answer", true)
	if err != nil {
		return err
	}
	if !oobAdvanceResp.(*identity.IdpAuthStatusResponse).Success {
		return errors.New("failed to perform idp authentication with OOB PIN")
	}
	if oobAdvanceResp.(*identity.IdpAuthStatusResponse).Result.Summary == "LoginSuccess" && oobAdvanceResp.(*identity.IdpAuthStatusResponse).Result.Token != "" {
		ai.sessionDetails = &identity.AdvanceAuthResult{
			Token:         oobAdvanceResp.(*identity.IdpAuthStatusResponse).Result.Token,
			TokenLifetime: oobAdvanceResp.(*identity.IdpAuthStatusResponse).Result.TokenLifetime,
			RefreshToken:  oobAdvanceResp.(*identity.IdpAuthStatusResponse).Result.RefreshToken,
		}
		ai.session.UpdateToken(oobAdvanceResp.(*identity.IdpAuthStatusResponse).Result.Token, "Bearer")
		delta := ai.sessionDetails.TokenLifetime
		if delta == 0 {
			delta = authcommon.DefaultTokenLifetimeSeconds
		}
		ai.sessionExp = authcommon.CalculateExpirationTime(delta)
		if ai.cacheAuthentication {
			if err := ai.saveCache(profile); err != nil {
				return err
			}
		}
		return nil
	}
	return errors.New("failed to perform idp authentication with OOB PIN, please try again")
}

func (ai *IdsecIdentity) performIdpAuthentication(startAuthResponse *identity.StartAuthResponse, profile *models.IdsecProfile, interactive bool) error {
	if ai.isPolling {
		return errors.New("MFA / IDP Polling is already in progress")
	}
	// A browser-based IdP login cannot be completed unattended. In silent or
	// agent mode the redirect URL is never shown, so polling would just sit
	// for secondsPollTime; fail fast instead. This is keyed on the process-wide
	// setting, not the `interactive` argument, which also folds in the profile's
	// identity_mfa_interactive and must not disable SSO in a terminal session.
	if !config.IsInteractive() {
		return fmt.Errorf("%w: identity provider (SSO) authentication requires a browser and interactive mode", authcommon.ErrMFARequired)
	}
	if interactive {
		// When stdout is reserved for machine-readable output (e.g. kubectl-login), use stderr.
		promptOut := io.Writer(os.Stdout)
		if config.IsStdoutReservedForData() {
			promptOut = os.Stderr
		}
		_, _ = fmt.Fprintf(promptOut, "\nYou are now being redirected from your browser to your external identity provider for authentication\n"+
			"If the browser did not open, you may also click the following URL to access your identity provider authentication\n\n"+
			"%s\n", startAuthResponse.Result.IdpRedirectShortURL)
	}

	// Error can be ignored
	_ = webbrowser.Open(startAuthResponse.Result.IdpRedirectShortURL)

	if startAuthResponse.Result.IdpOobAuthPinRequired {
		return ai.performPinCodeIdpAuthentication(startAuthResponse, profile, interactive)
	}

	ai.isPolling = true
	startTime := time.Now()

	for ai.isPolling {
		currentTime := time.Now()
		if currentTime.Sub(startTime) >= secondsPollTime {
			ai.isPolling = false
			return errors.New("timeout reached while polling for idp auth")
		}

		idpAuthStatus, err := ai.identityIdpAuthStatus(startAuthResponse.Result.IdpLoginSessionID)
		if err != nil {
			return err
		}
		ai.logger.Debug("[IDP-POLL] iteration: Success=%v State=%q Token(len)=%d Auth(len)=%d",
			idpAuthStatus.Success,
			idpAuthStatus.Result.State,
			len(idpAuthStatus.Result.Token),
			len(idpAuthStatus.Result.Auth))
		if !idpAuthStatus.Success {
			return fmt.Errorf("idp authentication failed: %s", idpAuthStatus.Message)
		}
		if idpAuthStatus.Result.State == "NotFound" {
			return errors.New("idp authentication session expired or was not found; the browser authentication may not have completed successfully")
		}
		if (idpAuthStatus.Result.State == "Success" || idpAuthStatus.Result.State == "LoginSuccess") && (idpAuthStatus.Result.Token != "" || idpAuthStatus.Result.Auth != "") {
			token := idpAuthStatus.Result.Token
			if token == "" {
				token = idpAuthStatus.Result.Auth
			}
			ai.sessionDetails = &identity.AdvanceAuthResult{
				Token:         token,
				TokenLifetime: idpAuthStatus.Result.TokenLifetime,
				RefreshToken:  idpAuthStatus.Result.RefreshToken,
			}
			ai.session.UpdateToken(token, "Bearer")
			delta := ai.sessionDetails.TokenLifetime
			if delta == 0 {
				delta = authcommon.DefaultTokenLifetimeSeconds
			}
			ai.sessionExp = authcommon.CalculateExpirationTime(delta)
			if ai.cacheAuthentication {
				if err := ai.saveCache(profile); err != nil {
					return err
				}
			}
			break
		}
		time.Sleep(msPollInterval)
	}
	return nil
}

func (ai *IdsecIdentity) pickMechanism(challenge *identity.Challenge) (*identity.Mechanism, error) {
	var supportedMechanisms []*identity.Mechanism
	for _, m := range challenge.Mechanisms {
		for _, sm := range supportedIdentityMechanisms {
			if strings.ToLower(m.Name) == sm {
				supportedMechanisms = append(supportedMechanisms, &m)
				break
			}
		}
	}
	options := make([]string, len(supportedMechanisms))
	for i, m := range supportedMechanisms {
		options[i] = factors[strings.ToLower(m.Name)]
	}

	prompt := &survey.Select{
		Message: "Please pick one of the following MFA methods",
		Options: options,
	}
	if ai.mfaType != "" {
		mfaTypeFactor := factors[strings.ToLower(ai.mfaType)]
		for _, option := range options {
			if option == mfaTypeFactor {
				prompt.Default = option
				break
			}
		}
	}

	var selectedOption string
	err := survey.AskOne(prompt, &selectedOption)
	if err != nil {
		return nil, err
	}
	for name, value := range factors {
		if value == selectedOption {
			selectedOption = name
			break
		}
	}
	ai.mfaType = selectedOption
	for _, m := range supportedMechanisms {
		if strings.ToLower(m.Name) == ai.mfaType {
			return m, nil
		}
	}
	return nil, errors.New("selected MFA method not found in supported mechanisms")
}

func (ai *IdsecIdentity) inputRoutine(chanWrite chan string, chanRead chan string, mechanism *identity.Mechanism, oobAdvanceResp *identity.AdvanceAuthMidResponse) {
	currentTry := 0
	for {
		if currentTry == mechanismRetryCount {
			chanWrite <- "ERROR"
			return
		}
		var answer string
		if oobAdvanceResp.Result.GeneratedAuthValue != "" {
			prompt := &survey.Password{
				Message: fmt.Sprintf("Sent Mobile Authenticator request to your device with a value of [%s]. Please follow the instructions to proceed with authentication or enter verification code here.", oobAdvanceResp.Result.GeneratedAuthValue),
			}
			err := survey.AskOne(prompt, &answer)
			if err != nil {
				chanWrite <- "ERROR"
				return
			}
		} else {
			prompt := &survey.Password{
				Message: mechanism.PromptMechChosen,
			}
			err := survey.AskOne(prompt, &answer)
			if err != nil {
				chanWrite <- "ERROR"
				return
			}
		}
		if answer == "" {
			chanWrite <- "ERROR"
			return
		}
		chanWrite <- answer
		time.Sleep(recvRoutineInterval)
		select {
		case response := <-chanRead:
			if response == "CONTINUE" {
				currentTry++
				continue
			}
			return
		default:
			continue
		}
	}
}

func (ai *IdsecIdentity) startInputRoutine(pipeWrite chan string, pipeRead chan string, mechanism *identity.Mechanism, oobAdvanceResp *identity.AdvanceAuthMidResponse) error {
	if ai.interactionRoutine != nil {
		return errors.New("interaction thread is already in progress")
	}
	ai.interactionRoutine = make(chan string)
	go ai.inputRoutine(pipeWrite, pipeRead, mechanism, oobAdvanceResp)
	return nil
}

func (ai *IdsecIdentity) stopInputRoutine(flush bool) {
	if ai.interactionRoutine != nil {
		close(ai.interactionRoutine)
		ai.interactionRoutine = nil
	}
}

func (ai *IdsecIdentity) pollAuthentication(profile *models.IdsecProfile, mechanism *identity.Mechanism, startAuthResponse *identity.StartAuthResponse, oobAdvanceResp *identity.AdvanceAuthMidResponse, isInteractive bool) error {
	if ai.isPolling {
		return errors.New("MFA Polling is already in progress")
	}
	ai.isPolling = true
	defer func() { ai.isPolling = false }()

	chanWrite := make(chan string)
	chanRead := make(chan string)

	if isInteractive {
		if err := ai.startInputRoutine(chanWrite, chanRead, mechanism, oobAdvanceResp); err != nil {
			return err
		}
	}

	startTime := time.Now()
	var advanceResp interface{} = nil
	var err error
	var flush = true
	for ai.isPolling {
		if time.Since(startTime) >= secondsPollTime {
			return errors.New("timeout reached while polling for user answer")
		}

		select {
		case mfaCode := <-chanWrite:
			if mfaCode == "ERROR" {
				return errors.New("failed to get answer for MFA factor")
			}
			advanceResp, err = ai.advanceAuthentication(mechanism.MechanismID, startAuthResponse.Result.SessionID, mfaCode, "Answer", false)
			if err != nil {
				return err
			}
			if _, ok := advanceResp.(*identity.AdvanceAuthResponse); ok {
				chanRead <- "DONE"
				flush = false
			} else if midResp, ok := advanceResp.(*identity.AdvanceAuthMidResponse); ok {
				if !midResp.Success {
					flush = false
					ai.isPolling = false
					if isInteractive {
						ai.stopInputRoutine(flush)
					}
					return errors.New("failed to advance authentication")
				}
				if midResp.Result.Summary == "NewPackage" {
					flush = false
					ai.isPolling = false
					if isInteractive {
						ai.stopInputRoutine(flush)
					}
					return nil
				}
			} else {
				chanRead <- "CONTINUE"
			}
		case <-time.After(msPollInterval):
			advanceResp, err = ai.advanceAuthentication(mechanism.MechanismID, startAuthResponse.Result.SessionID, "", "Poll", false)
			if err != nil {
				return err
			}
		}
		if advanceResp != nil {
			if _, ok := advanceResp.(*identity.AdvanceAuthResponse); ok {
				ai.isPolling = false
				if isInteractive {
					ai.stopInputRoutine(flush)
				}
				ai.sessionDetails = &advanceResp.(*identity.AdvanceAuthResponse).Result
				ai.session.UpdateToken(ai.sessionDetails.Token, "Bearer")
				delta := ai.sessionDetails.TokenLifetime
				if delta == 0 {
					delta = authcommon.DefaultTokenLifetimeSeconds
				}
				ai.sessionExp = authcommon.CalculateExpirationTime(delta)
				if ai.cacheAuthentication {
					if err := ai.saveCache(profile); err != nil {
						return err
					}
				}
				return nil
			} else if midResp, ok := advanceResp.(*identity.AdvanceAuthMidResponse); ok {
				if midResp.Result.Summary == "NewPackage" {
					ai.isPolling = false
					if isInteractive {
						ai.stopInputRoutine(flush)
					}
					return nil
				}
			}
		}
	}
	return nil
}

func (ai *IdsecIdentity) performUpAuthentication(
	profile *models.IdsecProfile, mechanism *identity.Mechanism, interactive bool,
	startAuthResponse *identity.StartAuthResponse,
	currentChallengeIdx int) (string, int, error) {
	currentChallengeIdx++
	if ai.password == "" {
		if !interactive {
			return "", -1, errors.New("no password and not interactive, cannot continue")
		}
		var answer string
		prompt := &survey.Password{
			Message: "Identity Security Platform Secret",
		}
		err := survey.AskOne(prompt, &answer)
		if err != nil {
			return "", -1, err
		}
		if answer == "" {
			return "", -1, errors.New("empty response by user")
		}
		ai.password = answer
	}
	advanceResp, err := ai.advanceAuthentication(mechanism.MechanismID, startAuthResponse.Result.SessionID, ai.password, "Answer", false)
	if err != nil {
		return "", -1, err
	}
	if _, ok := advanceResp.(*identity.AdvanceAuthResponse); ok && len(startAuthResponse.Result.Challenges) == 1 {
		ai.sessionDetails = &advanceResp.(*identity.AdvanceAuthResponse).Result
		ai.session.UpdateToken(ai.sessionDetails.Token, "Bearer")
		delta := ai.sessionDetails.TokenLifetime
		if delta == 0 {
			delta = authcommon.DefaultTokenLifetimeSeconds
		}
		ai.sessionExp = authcommon.CalculateExpirationTime(delta)
		if ai.cacheAuthentication {
			if err := ai.saveCache(profile); err != nil {
				return "", -1, err
			}
		}
		return "DONE", currentChallengeIdx, nil
	}
	if midResp, ok := advanceResp.(*identity.AdvanceAuthMidResponse); ok {
		if !midResp.Success {
			return "ERROR", currentChallengeIdx, fmt.Errorf("failed to advance auth [%v]", midResp.Message)
		}
	}
	return "CONTINUE", currentChallengeIdx, nil
}

// GetApps Returns the applications to which the user is logged in.
func (ai *IdsecIdentity) GetApps() (map[string]interface{}, error) {
	if ai.sessionDetails == nil {
		return nil, errors.New("identity authentication is required first")
	}

	// Save the current cookies
	cookies := ai.session.GetCookies()
	response, err := ai.session.Post(
		context.Background(),
		"UPRest/GetUPData",
		nil,
	)
	if err != nil {
		return nil, err
	}
	defer func(Body io.ReadCloser) {
		err := Body.Close()
		if err != nil {
			ai.logger.Warning("Error closing response body")
		}
	}(response.Body)

	// Restore the cookies
	ai.session.SetCookies(cookies)

	// Parse the response
	var result map[string]interface{}
	if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
		return nil, err
	}

	return result, nil
}

// AuthIdentity Authenticates to Identity with the information specified in the constructor.
// If MFA is configured and `interactive` is enabled, the user is prompted for the MFA secret.
// The auth token and other details are stored in the object for future use.
func (ai *IdsecIdentity) AuthIdentity(profile *models.IdsecProfile, interactive bool, force bool) error {
	ai.logger.Debug("Attempting to authenticate to Identity")

	// Check cache if enabled and not forced
	if ai.cacheManager.ShouldLoadFromCache(force, ai.loadedFromCache) {
		if ai.loadedFromCache {
			if ai.cacheManager.ValidateCachedToken(ai.sessionExp) {
				ai.logger.Info("Loaded identity details from cache")
				return nil
			}
		} else {
			ai.loadCache(profile)
			if ai.cacheManager.ValidateCachedToken(ai.sessionExp) {
				ai.logger.Info("Loaded identity details from cache")
				return nil
			}
		}
	}
	ai.sessionDetails = nil
	ai.session = common.NewSimpleIdsecClient(ai.session.BaseURL)
	ai.session.SetHeaders(DefaultHeaders())
	var startAuthResponse *identity.StartAuthResponse
	var err error
	cacheKey := fmt.Sprintf("%s_%s", ai.IdentityURL(), ai.username)
	if cachedResponse, exists := lastStartAuthResponses[cacheKey]; exists {
		if time.Since(cachedResponse.timestamp).Seconds() < secondsLastStartAuthRespDelta.Seconds() {
			startAuthResponse = cachedResponse.lastResponse
			ai.session.SetCookies(cachedResponse.cookies)
		}
		delete(lastStartAuthResponses, cacheKey)
	}

	if startAuthResponse == nil {
		startAuthResponse, err = ai.startAuthentication()
		if err != nil {
			return err
		}
	}

	if startAuthResponse.Result.IdpRedirectURL != "" {
		return ai.performIdpAuthentication(startAuthResponse, profile, interactive)
	}

	currentChallengeIdx := 0
	var result string
	if len(startAuthResponse.Result.Challenges[currentChallengeIdx].Mechanisms) > 1 && interactive {
		mechanism, err := ai.pickMechanism(&startAuthResponse.Result.Challenges[currentChallengeIdx])
		if err != nil {
			return err
		}
		if strings.ToLower(mechanism.Name) == "up" {
			result, currentChallengeIdx, err = ai.performUpAuthentication(profile, mechanism, interactive, startAuthResponse, currentChallengeIdx)
			if err != nil {
				return err
			}
			if result == "DONE" {
				return nil
			}
		} else {
			currentChallengeIdx++
			oobAdvanceResp, err := ai.advanceAuthentication(mechanism.MechanismID, startAuthResponse.Result.SessionID, "", "StartOOB", false)
			if err != nil {
				return err
			}
			err = ai.pollAuthentication(profile, mechanism, startAuthResponse, oobAdvanceResp.(*identity.AdvanceAuthMidResponse), interactive)
			if err != nil {
				return err
			}
			if ai.sessionDetails != nil {
				return nil
			}
		}
	} else {
		mechanism := &startAuthResponse.Result.Challenges[currentChallengeIdx].Mechanisms[0]
		if strings.ToLower(mechanism.Name) == "up" {
			result, currentChallengeIdx, err = ai.performUpAuthentication(profile, mechanism, interactive, startAuthResponse, currentChallengeIdx)
			if err != nil {
				return err
			}
			if result == "DONE" {
				return nil
			}
		}
	}
	if interactive {
		if _, err = ai.pickMechanism(&startAuthResponse.Result.Challenges[currentChallengeIdx]); err != nil {
			return err
		}
	}

	if ai.mfaType != "" && currentChallengeIdx == 1 {
		for _, mechanism := range startAuthResponse.Result.Challenges[currentChallengeIdx].Mechanisms {
			if strings.ToLower(mechanism.Name) == ai.mfaType {
				oobAdvanceResp, err := ai.advanceAuthentication(mechanism.MechanismID, startAuthResponse.Result.SessionID, "", "StartOOB", false)
				if err != nil {
					return err
				}
				return ai.pollAuthentication(profile, &mechanism, startAuthResponse, oobAdvanceResp.(*identity.AdvanceAuthMidResponse), interactive)
			}
		}
	}

	if !interactive {
		return fmt.Errorf("%w: user interaction is not supported while not interactive and mfa type given was not found", authcommon.ErrMFARequired)
	}

	for _, challenge := range startAuthResponse.Result.Challenges[currentChallengeIdx:] {
		mechanism, err := ai.pickMechanism(&challenge)
		if err != nil {
			return err
		}
		oobAdvanceResp, err := ai.advanceAuthentication(mechanism.MechanismID, startAuthResponse.Result.SessionID, "", "StartOOB", false)
		if err != nil {
			return err
		}
		if err := ai.pollAuthentication(profile, mechanism, startAuthResponse, oobAdvanceResp.(*identity.AdvanceAuthMidResponse), interactive); err != nil {
			return err
		}
	}
	return nil
}

// RefreshAuthIdentity Performs a token refresh with the object's existing details.
func (ai *IdsecIdentity) RefreshAuthIdentity(profile *models.IdsecProfile, interactive bool, force bool) error {
	if ai.sessionDetails == nil || ai.sessionDetails.Token == "" {
		// We only refresh platform token at the moment, call the normal authentication instead
		return ai.AuthIdentity(profile, interactive, force)
	}

	ai.logger.Debug("Attempting to refresh authenticate to Identity")
	var savedCookies map[string]string
	if ai.session != nil {
		savedCookies = ai.session.GetCookies()
	}
	ai.session = common.NewSimpleIdsecClient(ai.session.BaseURL)
	ai.session.SetHeaders(DefaultHeaders())

	// Decode the token to get the tenant ID.
	claims, err := parseUnverifiedTokenClaims(ai.sessionDetails.Token)
	if err != nil {
		return err
	}
	platformTenantID, err := requiredStringClaim(claims, "tenant_id")
	if err != nil {
		return err
	}

	refreshCookies := map[string]string{
		fmt.Sprintf("refreshToken-%s", platformTenantID): ai.sessionDetails.RefreshToken,
		fmt.Sprintf("idToken-%s", platformTenantID):      ai.sessionDetails.Token,
	}
	ai.session.SetCookies(refreshCookies)
	response, err := ai.session.Post(context.Background(), "OAuth2/RefreshPlatformToken", nil)
	if err != nil {
		return err
	}
	defer func(Body io.ReadCloser) {
		err := Body.Close()
		if err != nil {
			ai.logger.Warning("Error closing response body")
		}
	}(response.Body)

	if response.StatusCode != http.StatusOK {
		return errors.New("failed to refresh token")
	}

	var newToken, newRefreshToken string
	for _, cookie := range response.Cookies() {
		if cookie.Name == fmt.Sprintf("idToken-%s", platformTenantID) {
			newToken = cookie.Value
		}
		if cookie.Name == fmt.Sprintf("refreshToken-%s", platformTenantID) {
			newRefreshToken = cookie.Value
		}
	}

	if newToken == "" || newRefreshToken == "" {
		return errors.New("failed to retrieve refresh tokens cookies")
	}

	if savedCookies != nil {
		ai.session.SetCookies(savedCookies)
	}
	ai.session.UpdateToken(newToken, "Bearer")

	ai.sessionDetails.Token = newToken
	ai.sessionDetails.RefreshToken = newRefreshToken

	// Use the token's absolute expiration instead of extending it from the
	// current local time by its original lifetime.
	ai.sessionExp, err = tokenExpiration(newToken)
	if err != nil {
		return err
	}
	ai.sessionDetails.TokenLifetime = tokenLifetime(newToken, ai.sessionExp)

	if ai.cacheAuthentication {
		if err := ai.saveCache(profile); err != nil {
			return err
		}
	}

	return nil
}

// Session returns the current identity session
func (ai *IdsecIdentity) Session() *common.IdsecClient {
	return ai.session
}

// SessionToken returns the current identity session token if logged in
func (ai *IdsecIdentity) SessionToken() string {
	if ai.sessionDetails != nil {
		if ai.sessionDetails.Token != "" {
			return ai.sessionDetails.Token
		}
		if ai.sessionDetails.Auth != "" {
			return ai.sessionDetails.Auth
		}
	}
	return ""
}

// SessionDetails returns the current identity session details if logged in
func (ai *IdsecIdentity) SessionDetails() *identity.AdvanceAuthResult {
	return ai.sessionDetails
}

// SessionExp returns the absolute expiration time of the current identity session.
func (ai *IdsecIdentity) SessionExp() commonmodels.IdsecRFC3339Time {
	return ai.sessionExp
}

// IdentityURL returns the current identity URL
func (ai *IdsecIdentity) IdentityURL() string {
	return ai.session.BaseURL
}
