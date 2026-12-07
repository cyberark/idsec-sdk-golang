package k8s

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/cyberark/idsec-sdk-golang/pkg/common"
	"github.com/cyberark/idsec-sdk-golang/pkg/common/isp"
)

const (
	cliSignatureHeader        = "X-CLI-Signature"
	cliSignatureWindowSeconds = int64(5)
	cliSignatureSeparator     = "|"
	// cliSignatureMinSkew is the smallest client/server clock difference worth
	// correcting for. A 403 with a smaller difference is not a clock problem
	// (e.g. a genuine permission error) and is returned as is.
	cliSignatureMinSkew = 2 * time.Second
)

// clockSkewOffset reports server-minus-local time for a 403 response that carries
// a valid Date header and a clock difference of at least cliSignatureMinSkew.
// Any 403 qualifies, because the DPA kubeconfig endpoint hides SCA's own
// "check if your time is in sync" message behind a generic 403 body.
func clockSkewOffset(resp *http.Response) (time.Duration, bool) {
	if resp == nil || resp.StatusCode != http.StatusForbidden {
		return 0, false
	}
	serverTime, err := http.ParseTime(resp.Header.Get("Date"))
	if err != nil {
		return 0, false
	}
	offset := serverTime.Sub(time.Now().UTC())
	if offset > -cliSignatureMinSkew && offset < cliSignatureMinSkew {
		return 0, false
	}
	return offset, true
}

// cliSignatureTimeWindow returns floor(UTC unix seconds / 5).
func cliSignatureTimeWindow(now time.Time) int64 {
	return now.UTC().Unix() / cliSignatureWindowSeconds
}

// normalizeCLISignaturePath returns the API-relative path with a leading slash.
func normalizeCLISignaturePath(route string) string {
	route = strings.TrimSpace(route)
	if route == "" {
		return "/"
	}
	if !strings.HasPrefix(route, "/") {
		return "/" + route
	}
	return route
}

// computeCLISignature builds Base64(HMAC-SHA256(ID_TOKEN, time_window|"|"|path)).
func computeCLISignature(idToken, requestPath string, now time.Time) string {
	message := strconv.FormatInt(cliSignatureTimeWindow(now), 10) +
		cliSignatureSeparator +
		normalizeCLISignaturePath(requestPath)
	mac := hmac.New(sha256.New, []byte(idToken))
	_, _ = mac.Write([]byte(message))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func withCLISignature(client *common.IdsecClient, route string, fn func() (*http.Response, error)) (*http.Response, error) {
	if client == nil {
		return nil, fmt.Errorf("ISP client is not available for CLI signature")
	}
	token := strings.TrimSpace(client.GetToken())
	if token == "" {
		return nil, fmt.Errorf("ISP auth token is not available for CLI signature")
	}
	defer client.RemoveHeader(cliSignatureHeader)

	client.SetHeader(cliSignatureHeader, computeCLISignature(token, route, time.Now().UTC()))
	resp, err := fn()
	if err != nil {
		return resp, err
	}
	offset, skewed := clockSkewOffset(resp)
	if !skewed {
		return resp, nil
	}
	// The local clock differs from the server's, so the signature was likely
	// rejected for that reason. Retry once, signing with the server-corrected time.
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	client.SetHeader(cliSignatureHeader, computeCLISignature(token, route, time.Now().UTC().Add(offset)))
	return fn()
}

func ispClientForSignature(c *isp.IdsecISPServiceClient) (*common.IdsecClient, error) {
	if c == nil || c.IdsecClient == nil {
		return nil, fmt.Errorf("ISP client is not available for CLI signature")
	}
	return c.IdsecClient, nil
}

// postWithCLISignature POSTs with X-CLI-Signature on the SCA ISP client.
func (s *IdsecSCAK8sService) postWithCLISignature(route string, body interface{}) (*http.Response, error) {
	ispClient := s.ISPClient()
	client, err := ispClientForSignature(ispClient)
	if err != nil {
		return nil, err
	}
	return withCLISignature(client, route, func() (*http.Response, error) {
		return ispClient.Post(context.Background(), route, body)
	})
}

// getWithCLISignatureForPath GETs at apiRoute but computes X-CLI-Signature using
// signatureRoute. Use when the HTTP endpoint is a proxy that internally forwards
// the request to a different SCA endpoint — the signature must match the path that
// the downstream service will verify it against.
func (s *IdsecSCAK8sService) getWithCLISignatureForPath(ispClient *isp.IdsecISPServiceClient, apiRoute, signatureRoute string, params interface{}) (*http.Response, error) {
	client, err := ispClientForSignature(ispClient)
	if err != nil {
		return nil, err
	}
	return withCLISignature(client, signatureRoute, func() (*http.Response, error) {
		return ispClient.Get(context.Background(), apiRoute, params)
	})
}
