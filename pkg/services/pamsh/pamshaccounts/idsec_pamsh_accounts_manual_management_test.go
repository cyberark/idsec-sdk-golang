package pamshaccounts

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/cyberark/idsec-sdk-golang/pkg/common"
	"github.com/cyberark/idsec-sdk-golang/pkg/services/pamsh/pamshaccounts/internal"
	accountsmodels "github.com/cyberark/idsec-sdk-golang/pkg/services/pamsh/pamshaccounts/models"
)

// These tests pin what is sent to PVWA for secret management on a PAM Self-Hosted account: an
// explicit false and its manualManagementReason are sent, and an account without a
// secretManagement block sends nothing, so PVWA applies its default (true).

func captureCreateBody(t *testing.T, addAccount *accountsmodels.IdsecPamshAddAccount) map[string]interface{} {
	t.Helper()

	var payload map[string]interface{}
	parts := internal.SetupMockPVWAServicePartsWithTransport(t, roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/PasswordVault/API/Accounts") {
			body, err := io.ReadAll(req.Body)
			require.NoError(t, err)
			req.Body = io.NopCloser(bytes.NewReader(body))
			require.NoError(t, json.Unmarshal(body, &payload))
			return createdAccountResponse(req, "aid-manual", "manual-account")
		}
		return notFoundResponse(req)
	}))
	svc := newTestPamshAccountsService(parts)

	_, err := svc.Create(addAccount)
	require.NoError(t, err)
	require.NotNil(t, payload, "expected a POST to /PasswordVault/API/Accounts")
	return payload
}

func captureUpdateOperations(t *testing.T, updateAccount *accountsmodels.IdsecPamshUpdateAccount) []map[string]interface{} {
	t.Helper()

	var operations []map[string]interface{}
	parts := internal.SetupMockPVWAServicePartsWithTransport(t, roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method == http.MethodPatch && strings.Contains(req.URL.Path, "/PasswordVault/API/Accounts/"+updateAccount.AccountID) {
			body, err := io.ReadAll(req.Body)
			require.NoError(t, err)
			req.Body = io.NopCloser(bytes.NewReader(body))
			require.NoError(t, json.Unmarshal(body, &operations))
			return accountOKResponse(req, updateAccount.AccountID, "manual-account")
		}
		// Update falls back to a GET when it builds zero operations; serve it so a missing PATCH
		// surfaces as the assertion failure below and not as an unrelated 404.
		if req.Method == http.MethodGet && strings.Contains(req.URL.Path, "/PasswordVault/API/Accounts/"+updateAccount.AccountID) {
			return accountOKResponse(req, updateAccount.AccountID, "manual-account")
		}
		return notFoundResponse(req)
	}))
	svc := newTestPamshAccountsService(parts)

	_, err := svc.Update(updateAccount)
	require.NoError(t, err)
	return operations
}

func TestCreate_automatic_management_disabled_is_sent_with_reason(t *testing.T) {
	t.Parallel()

	payload := captureCreateBody(t, &accountsmodels.IdsecPamshAddAccount{
		Name:     "manual-account",
		SafeName: "safe-1",
		SecretManagement: &accountsmodels.IdsecPamshAccountSecretManagement{
			AutomaticManagementEnabled: common.Ptr(false),
			ManualManagementReason:     "Secret is managed by Terraform",
		},
	})

	secretManagement, ok := payload["secretManagement"].(map[string]interface{})
	require.True(t, ok, "secretManagement block must be sent when automatic management is disabled; PVWA would otherwise default it to enabled")
	require.Equal(t, false, secretManagement["automaticManagementEnabled"],
		"automaticManagementEnabled=false must be present in the body, not omitted")
	require.Equal(t, "Secret is managed by Terraform", secretManagement["manualManagementReason"])
}

func TestCreate_automatic_management_disabled_without_reason_is_sent(t *testing.T) {
	t.Parallel()

	payload := captureCreateBody(t, &accountsmodels.IdsecPamshAddAccount{
		Name:     "manual-account",
		SafeName: "safe-1",
		SecretManagement: &accountsmodels.IdsecPamshAccountSecretManagement{
			AutomaticManagementEnabled: common.Ptr(false),
		},
	})

	secretManagement, ok := payload["secretManagement"].(map[string]interface{})
	require.True(t, ok, "secretManagement block must be sent for an explicit false even with no reason")
	require.Equal(t, false, secretManagement["automaticManagementEnabled"])
	require.NotContains(t, secretManagement, "manualManagementReason")
}

func TestCreate_automatic_management_enabled_is_still_sent(t *testing.T) {
	t.Parallel()

	payload := captureCreateBody(t, &accountsmodels.IdsecPamshAddAccount{
		Name:     "auto-account",
		SafeName: "safe-1",
		SecretManagement: &accountsmodels.IdsecPamshAccountSecretManagement{
			AutomaticManagementEnabled: common.Ptr(true),
		},
	})

	secretManagement, ok := payload["secretManagement"].(map[string]interface{})
	require.True(t, ok)
	require.Equal(t, true, secretManagement["automaticManagementEnabled"])
}

func TestCreate_without_secret_management_sends_no_block(t *testing.T) {
	t.Parallel()

	payload := captureCreateBody(t, &accountsmodels.IdsecPamshAddAccount{
		Name:     "plain-account",
		SafeName: "safe-1",
	})

	require.NotContains(t, payload, "secretManagement",
		"an unconfigured block must not be sent so PVWA applies its own default")
}

func TestUpdate_automatic_management_disabled_is_patched_with_reason(t *testing.T) {
	t.Parallel()

	operations := captureUpdateOperations(t, &accountsmodels.IdsecPamshUpdateAccount{
		AccountID: "aid-manual-update",
		SecretManagement: &accountsmodels.IdsecPamshAccountSecretManagement{
			AutomaticManagementEnabled: common.Ptr(false),
			ManualManagementReason:     "Secret is managed by Terraform",
			LastModifiedTime:           99,
		},
	})

	value, found := patchReplaceValue(operations, "secretManagement/automaticManagementEnabled")
	require.True(t, found, "PATCH must switch an existing account to manual management; got paths %v", patchPaths(operations))
	require.Equal(t, false, value)

	value, found = patchReplaceValue(operations, "secretManagement/manualManagementReason")
	require.True(t, found, "PATCH must carry the manual management reason; got paths %v", patchPaths(operations))
	require.Equal(t, "Secret is managed by Terraform", value)

	require.NotContains(t, patchPaths(operations), "secretManagement/lastModifiedTime",
		"lastModifiedTime is read-only and PVWA rejects it (PASWS125E)")
}

func TestUpdate_automatic_management_disabled_without_other_changes_still_patches(t *testing.T) {
	t.Parallel()

	// A lone false is still a PATCH operation; with no operations Update would only do a GET.
	operations := captureUpdateOperations(t, &accountsmodels.IdsecPamshUpdateAccount{
		AccountID: "aid-manual-only",
		SecretManagement: &accountsmodels.IdsecPamshAccountSecretManagement{
			AutomaticManagementEnabled: common.Ptr(false),
		},
	})

	value, found := patchReplaceValue(operations, "secretManagement/automaticManagementEnabled")
	require.True(t, found, "a lone false must still produce a PATCH operation; got paths %v", patchPaths(operations))
	require.Equal(t, false, value)
}

func TestUpdate_without_secret_management_sends_no_secret_management_operations(t *testing.T) {
	t.Parallel()

	operations := captureUpdateOperations(t, &accountsmodels.IdsecPamshUpdateAccount{
		AccountID: "aid-no-sm",
		Address:   "10.0.0.9",
	})

	for _, path := range patchPaths(operations) {
		require.False(t, strings.HasPrefix(path, "secretManagement"),
			"unexpected secretManagement operation %q when the block is not configured", path)
	}
}

// TestGet_decodes_automatic_management_flag_from_pvwa pins the read side: the flag decodes exactly
// as PVWA reports it. A stored false must stay false (not be defaulted to true), otherwise
// Terraform would see a permanent diff against a correctly stored manual account.
func TestGet_decodes_automatic_management_flag_from_pvwa(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		body          string
		wantAutomatic *bool
		wantReason    string
	}{
		{
			name:          "false with reason",
			body:          `{"id":"a1","name":"n","secretManagement":{"automaticManagementEnabled":false,"manualManagementReason":"why"}}`,
			wantAutomatic: common.Ptr(false),
			wantReason:    "why",
		},
		{
			name:          "true without reason",
			body:          `{"id":"a1","name":"n","secretManagement":{"automaticManagementEnabled":true}}`,
			wantAutomatic: common.Ptr(true),
		},
		{
			// A response without the field decodes to nil, not false: "not reported" stays distinct
			// from "disabled".
			name:          "field missing decodes as nil",
			body:          `{"id":"a1","name":"n","secretManagement":{"lastModifiedTime":1}}`,
			wantAutomatic: nil,
		},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			parts := internal.SetupMockPVWAServicePartsWithTransport(t, roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.Method == http.MethodGet && strings.Contains(req.URL.Path, "/PasswordVault/API/Accounts/a1") {
					return &http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(strings.NewReader(tc.body)),
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Request:    req,
					}, nil
				}
				return notFoundResponse(req)
			}))
			svc := newTestPamshAccountsService(parts)

			account, err := svc.Get(&accountsmodels.IdsecPamshGetAccount{AccountID: "a1"})
			require.NoError(t, err)
			require.NotNil(t, account.SecretManagement)
			require.Equal(t, tc.wantAutomatic, account.SecretManagement.AutomaticManagementEnabled)
			require.Equal(t, tc.wantReason, account.SecretManagement.ManualManagementReason)
		})
	}
}
