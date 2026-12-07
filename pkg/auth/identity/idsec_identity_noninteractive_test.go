package identity

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	authcommon "github.com/cyberark/idsec-sdk-golang/pkg/auth/common"
	"github.com/cyberark/idsec-sdk-golang/pkg/common"
	"github.com/cyberark/idsec-sdk-golang/pkg/config"
	"github.com/cyberark/idsec-sdk-golang/pkg/models/common/identity"
)

// TestPerformIdpAuthentication_NonInteractiveFailsFast pins that an IdP (SSO)
// redirect in silent/agent mode returns ErrMFARequired immediately: no browser
// is opened and the IdP status endpoint is never polled, so the caller does not
// sit for secondsPollTime. The `interactive` argument is deliberately true to
// prove the guard keys on the process-wide config.IsInteractive().
func TestPerformIdpAuthentication_NonInteractiveFailsFast(t *testing.T) {
	config.DisableInteractive()
	t.Cleanup(config.EnableInteractive)

	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)

	ai := &IdsecIdentity{
		username: "user@test.com",
		logger:   CreateTestLogger(),
		session:  common.NewSimpleIdsecClient(srv.URL),
	}
	resp := &identity.StartAuthResponse{Result: identity.StartAuthResult{
		IdpRedirectURL:      "https://idp.example.invalid/redirect",
		IdpRedirectShortURL: "https://idp.example.invalid/short",
		IdpLoginSessionID:   "session-id",
	}}

	start := time.Now()
	err := ai.performIdpAuthentication(resp, CreateTestProfile("test"), true)
	if !errors.Is(err, authcommon.ErrMFARequired) {
		t.Fatalf("want ErrMFARequired, got %v", err)
	}
	if reason, ok := authcommon.Classify(err); !ok || reason != authcommon.ReasonMFARequired {
		t.Fatalf("want reason %q, got %q (ok=%v)", authcommon.ReasonMFARequired, reason, ok)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("non-interactive IdP auth took %s; it must fail fast", elapsed)
	}
	if n := calls.Load(); n != 0 {
		t.Fatalf("IdP endpoint was called %d times; it must not be polled when non-interactive", n)
	}
	if ai.isPolling {
		t.Fatal("isPolling left set after fail-fast")
	}
}
