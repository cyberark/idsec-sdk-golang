package policy

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/require"
	"github.com/cyberark/idsec-sdk-golang/pkg/common"
	"github.com/cyberark/idsec-sdk-golang/pkg/common/isp"
	"github.com/cyberark/idsec-sdk-golang/pkg/services"
)

const (
	testPolicyID = "policy-123"

	// uapPolicyNotFoundBody is the UAP response body for a policy that does not exist.
	uapPolicyNotFoundBody = `{"code":"UAP1001","message":"Policy not found","description":"The requested policy was not found"}`
)

// newMockPolicyBaseService returns an IdsecPolicyBaseService whose ISP client targets an httptest
// server answering every request with statusCode and body, plus the server cleanup.
// The client field is unexported, so it is injected via reflection (same as sca/internal.InjectISPClient).
func newMockPolicyBaseService(t *testing.T, statusCode int, body string) (*IdsecPolicyBaseService, func()) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(statusCode)
		_, _ = w.Write([]byte(body))
	}))

	client := common.NewIdsecClient("", "", "", "Authorization", nil, nil, "", false)
	client.BaseURL = srv.URL

	ispBase := &services.IdsecISPBaseService{}
	v := reflect.ValueOf(ispBase).Elem()
	clientField := v.FieldByName("client")
	clientField = reflect.NewAt(clientField.Type(), unsafe.Pointer(clientField.UnsafeAddr())).Elem()
	clientField.Set(reflect.ValueOf(&isp.IdsecISPServiceClient{IdsecClient: client}))

	return &IdsecPolicyBaseService{
		logger:              common.GetLogger("IdsecPolicyServiceTest", common.Unknown),
		IdsecISPBaseService: ispBase,
	}, srv.Close
}

// policyNotFoundCases covers how a non-200 response maps to common.ErrNotFound. Only a 404 carrying
// the UAP policy-not-found code is drift; anything else must stay a plain error so a caller never
// drops a live policy from state over a transient or unrelated failure.
var policyNotFoundCases = []struct {
	name         string
	statusCode   int
	body         string
	wantNotFound bool
}{
	{"404 with UAP1001 is not found", http.StatusNotFound, uapPolicyNotFoundBody, true},
	{"404 without UAP code is a plain error", http.StatusNotFound, `{"error":"route not found"}`, false},
	{"404 with empty body is a plain error", http.StatusNotFound, ``, false},
	{"400 is a plain error", http.StatusBadRequest, `{"code":"UAP1002","message":"bad request"}`, false},
	{"500 is a plain error", http.StatusInternalServerError, `{"error":"internal error"}`, false},
}

func TestBasePolicy_NotFound(t *testing.T) {
	for _, tt := range policyNotFoundCases {
		t.Run(tt.name, func(t *testing.T) {
			svc, cleanup := newMockPolicyBaseService(t, tt.statusCode, tt.body)
			defer cleanup()

			policy, err := svc.BasePolicy(testPolicyID, nil)
			require.Error(t, err)
			require.Nil(t, policy)
			require.Equal(t, tt.wantNotFound, errors.Is(err, common.ErrNotFound))
			if tt.wantNotFound {
				require.ErrorContains(t, err, testPolicyID)
				require.ErrorContains(t, err, "UAP1001")
			}
		})
	}
}

func TestBasePolicy_Success(t *testing.T) {
	svc, cleanup := newMockPolicyBaseService(t, http.StatusOK, `{"metadata":{"policyId":"policy-123","name":"p"}}`)
	defer cleanup()

	policy, err := svc.BasePolicy(testPolicyID, nil)
	require.NoError(t, err)
	require.NotNil(t, policy)
	require.Contains(t, policy, "metadata")
}

func TestBaseDeletePolicy_NotFound(t *testing.T) {
	for _, tt := range policyNotFoundCases {
		t.Run(tt.name, func(t *testing.T) {
			svc, cleanup := newMockPolicyBaseService(t, tt.statusCode, tt.body)
			defer cleanup()

			err := svc.BaseDeletePolicy(testPolicyID)
			require.Error(t, err)
			require.Equal(t, tt.wantNotFound, errors.Is(err, common.ErrNotFound))
			if tt.wantNotFound {
				require.ErrorContains(t, err, testPolicyID)
			}
		})
	}
}

func TestBaseDeletePolicy_Success(t *testing.T) {
	svc, cleanup := newMockPolicyBaseService(t, http.StatusOK, `{}`)
	defer cleanup()

	require.NoError(t, svc.BaseDeletePolicy(testPolicyID))
}

// TestBasePolicyStatus_PropagatesNotFound guards the %w chain through BasePolicyStatus, which wraps
// BasePolicy's error before returning it.
func TestBasePolicyStatus_PropagatesNotFound(t *testing.T) {
	svc, cleanup := newMockPolicyBaseService(t, http.StatusNotFound, uapPolicyNotFoundBody)
	defer cleanup()

	_, err := svc.BasePolicyStatus(testPolicyID, "", nil)
	require.ErrorIs(t, err, common.ErrNotFound)
}
