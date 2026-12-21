package applications

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cyberark/idsec-sdk-golang/pkg/auth"
	"github.com/cyberark/idsec-sdk-golang/pkg/common"
	authmodels "github.com/cyberark/idsec-sdk-golang/pkg/models/auth"
	applicationsmodels "github.com/cyberark/idsec-sdk-golang/pkg/services/pcloud/applications/models"
)

// BoolPtr is a helper function to create a pointer to a bool value.
func BoolPtr(b bool) *bool {
	return &b
}

// MockHTTPResponse creates a mock HTTP response with the given status code and body.
func MockHTTPResponse(statusCode int, body string) *http.Response {
	return &http.Response{
		StatusCode: statusCode,
		Body:       io.NopCloser(bytes.NewBufferString(body)),
		Header:     make(http.Header),
	}
}

// MockPostFunc creates a mock function for POST operations that returns the provided response.
func MockPostFunc(response *http.Response, err error) func(ctx context.Context, path string, body interface{}) (*http.Response, error) {
	return func(ctx context.Context, path string, body interface{}) (*http.Response, error) {
		return response, err
	}
}

// MockGetFunc creates a mock function for GET operations that returns the provided response.
func MockGetFunc(response *http.Response, err error) func(ctx context.Context, path string, params interface{}) (*http.Response, error) {
	return func(ctx context.Context, path string, params interface{}) (*http.Response, error) {
		return response, err
	}
}

// MockDeleteFunc creates a mock function for DELETE operations that returns the provided response.
func MockDeleteFunc(response *http.Response, err error) func(ctx context.Context, path string, body interface{}, params interface{}) (*http.Response, error) {
	return func(ctx context.Context, path string, body interface{}, params interface{}) (*http.Response, error) {
		return response, err
	}
}

func MockISPAuth() *auth.IdsecISPAuth {
	return &auth.IdsecISPAuth{
		IdsecAuthBase: &auth.IdsecAuthBase{
			Token: &authmodels.IdsecToken{
				Token:      "",
				TokenType:  authmodels.JWT,
				Username:   "mock-username@mock-domain.cyberark.cloud",
				Endpoint:   "https://mock-endpoint",
				AuthMethod: authmodels.Identity,
				Metadata: map[string]interface{}{
					"env": "dev",
				},
			},
		},
	}
}

// Sample JSON responses for testing
const (
	ApplicationResponseJSON = `{
		"application": {
			"app_i_d": "app-123",
			"app_name": "TestApp",
			"description": "Test Application",
			"location": "\\Location",
			"disabled": false,
			"business_owner_f_name": "John",
			"business_owner_l_name": "Doe",
			"business_owner_email": "john.doe@example.com"
		}
	}`

	ApplicationsListResponseJSON = `{
		"application": [
			{
				"app_i_d": "app-1",
				"app_name": "App1",
				"description": "Application 1",
				"location": "\\Location1",
				"disabled": false,
				"business_owner_f_name": "John",
				"business_owner_l_name": "Doe",
				"business_owner_email": "john.doe@example.com"
			},
			{
				"app_i_d": "app-2",
				"app_name": "App2",
				"description": "Application 2",
				"location": "\\Location2",
				"disabled": true,
				"business_owner_f_name": "Jane",
				"business_owner_l_name": "Smith",
				"business_owner_email": "jane.smith@example.com"
			}
		]
	}`

	AuthMethodResponseJSON = `{
		"authentication": [
			{
				"auth_i_d": "auth-123",
				"auth_type": "hash",
				"auth_value": "test-hash",
				"comment": "Test auth method"
			}
		]
	}`

	AuthMethodsListResponseJSON = `{
		"authentication": [
			{
				"auth_i_d": "auth-1",
				"auth_type": "hash",
				"auth_value": "hash1"
			},
			{
				"auth_i_d": "auth-2",
				"auth_type": "path",
				"auth_value": "/test/path"
			}
		]
	}`

	EmptyAuthMethodsResponseJSON = `{
		"authentication": []
	}`

	ErrorResponseJSON = `{
		"error": "operation failed"
	}`
)

func TestCreateApplication(t *testing.T) {
	tests := []struct {
		name              string
		createApplication *applicationsmodels.IdsecPCloudCreateApplication
		mockPostResponse  *http.Response
		mockGetResponse   *http.Response
		mockPostError     error
		expectedError     bool
		setupMock         func(service *IdsecPCloudApplicationsService)
	}{
		{
			name: "success_create_application",
			createApplication: &applicationsmodels.IdsecPCloudCreateApplication{
				AppID:       "app-123",
				Description: "Test Application",
				Location:    "\\Location",
			},
			mockPostResponse: MockHTTPResponse(http.StatusCreated, ""),
			mockGetResponse:  MockHTTPResponse(http.StatusOK, ApplicationResponseJSON),
			mockPostError:    nil,
			expectedError:    false,
		},
		{
			name: "error_post_request_failed",
			createApplication: &applicationsmodels.IdsecPCloudCreateApplication{
				AppID: "app-123",
			},
			mockPostResponse: nil,
			mockPostError:    errors.New("network error"),
			expectedError:    true,
		},
		{
			name: "error_non_201_status",
			createApplication: &applicationsmodels.IdsecPCloudCreateApplication{
				AppID: "app-123",
			},
			mockPostResponse: MockHTTPResponse(http.StatusBadRequest, ErrorResponseJSON),
			mockPostError:    nil,
			expectedError:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			service, err := NewIdsecPCloudApplicationsService(MockISPAuth())
			if err != nil {
				t.Fatalf("Failed to create IdsecPCloudApplicationsService: %v", err)
			}
			service.doPost = MockPostFunc(tt.mockPostResponse, tt.mockPostError)
			service.doGet = MockGetFunc(tt.mockGetResponse, nil)

			if tt.setupMock != nil {
				tt.setupMock(service)
			}

			result, err := service.Create(tt.createApplication)

			if tt.expectedError {
				if err == nil {
					t.Errorf("Expected error, got nil")
				}
				return
			}

			if err != nil {
				t.Errorf("Expected no error, got %v", err)
				return
			}

			if result == nil {
				t.Errorf("Expected application result, got nil")
			}
		})
	}
}

func TestApplication(t *testing.T) {
	tests := []struct {
		name            string
		getApplication  *applicationsmodels.IdsecPCloudGetApplication
		mockGetResponse *http.Response
		mockGetError    error
		expectedAppID   string
		expectedError   bool
	}{
		{
			name: "success_get_application",
			getApplication: &applicationsmodels.IdsecPCloudGetApplication{
				AppID: "app-123",
			},
			mockGetResponse: MockHTTPResponse(http.StatusOK, ApplicationResponseJSON),
			mockGetError:    nil,
			expectedAppID:   "app-123",
			expectedError:   false,
		},
		{
			name: "error_get_request_failed",
			getApplication: &applicationsmodels.IdsecPCloudGetApplication{
				AppID: "app-123",
			},
			mockGetResponse: nil,
			mockGetError:    errors.New("network error"),
			expectedError:   true,
		},
		{
			name: "error_non_200_status",
			getApplication: &applicationsmodels.IdsecPCloudGetApplication{
				AppID: "app-123",
			},
			mockGetResponse: MockHTTPResponse(http.StatusNotFound, ErrorResponseJSON),
			mockGetError:    nil,
			expectedError:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			service, err := NewIdsecPCloudApplicationsService(MockISPAuth())
			if err != nil {
				t.Fatalf("Failed to create IdsecPCloudApplicationsService: %v", err)
			}
			service.doGet = MockGetFunc(tt.mockGetResponse, tt.mockGetError)

			result, err := service.Get(tt.getApplication)

			if tt.expectedError {
				if err == nil {
					t.Errorf("Expected error, got nil")
				}
				return
			}

			if err != nil {
				t.Errorf("Expected no error, got %v", err)
				return
			}

			if result.AppID != tt.expectedAppID {
				t.Errorf("Expected app ID %s, got %s", tt.expectedAppID, result.AppID)
			}
		})
	}
}

func TestDeleteApplication(t *testing.T) {
	tests := []struct {
		name              string
		deleteApplication *applicationsmodels.IdsecPCloudDeleteApplication
		mockDeleteResp    *http.Response
		mockDeleteError   error
		expectedError     bool
	}{
		{
			name: "success_delete_application",
			deleteApplication: &applicationsmodels.IdsecPCloudDeleteApplication{
				AppID: "app-123",
			},
			mockDeleteResp:  MockHTTPResponse(http.StatusOK, ""),
			mockDeleteError: nil,
			expectedError:   false,
		},
		{
			name: "error_delete_request_failed",
			deleteApplication: &applicationsmodels.IdsecPCloudDeleteApplication{
				AppID: "app-123",
			},
			mockDeleteResp:  nil,
			mockDeleteError: errors.New("network error"),
			expectedError:   true,
		},
		{
			name: "error_non_200_status",
			deleteApplication: &applicationsmodels.IdsecPCloudDeleteApplication{
				AppID: "app-123",
			},
			mockDeleteResp:  MockHTTPResponse(http.StatusInternalServerError, ErrorResponseJSON),
			mockDeleteError: nil,
			expectedError:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			service, err := NewIdsecPCloudApplicationsService(MockISPAuth())
			if err != nil {
				t.Fatalf("Failed to create IdsecPCloudApplicationsService: %v", err)
			}
			service.doDelete = MockDeleteFunc(tt.mockDeleteResp, tt.mockDeleteError)

			err = service.Delete(tt.deleteApplication)

			if tt.expectedError {
				if err == nil {
					t.Errorf("Expected error, got nil")
				}
				return
			}

			if err != nil {
				t.Errorf("Expected no error, got %v", err)
			}
		})
	}
}

func TestListApplications(t *testing.T) {
	tests := []struct {
		name            string
		mockGetResponse *http.Response
		mockGetError    error
		expectedCount   int
		expectedError   bool
	}{
		{
			name:            "success_list_applications",
			mockGetResponse: MockHTTPResponse(http.StatusOK, ApplicationsListResponseJSON),
			mockGetError:    nil,
			expectedCount:   2,
			expectedError:   false,
		},
		{
			name:            "error_get_request_failed",
			mockGetResponse: nil,
			mockGetError:    errors.New("network error"),
			expectedError:   true,
		},
		{
			name:            "error_non_200_status",
			mockGetResponse: MockHTTPResponse(http.StatusInternalServerError, ErrorResponseJSON),
			mockGetError:    nil,
			expectedError:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			service, err := NewIdsecPCloudApplicationsService(MockISPAuth())
			if err != nil {
				t.Fatalf("Failed to create IdsecPCloudApplicationsService: %v", err)
			}
			service.doGet = MockGetFunc(tt.mockGetResponse, tt.mockGetError)

			result, err := service.List()

			if tt.expectedError {
				if err == nil {
					t.Errorf("Expected error, got nil")
				}
				return
			}

			if err != nil {
				t.Errorf("Expected no error, got %v", err)
				return
			}

			if len(result) != tt.expectedCount {
				t.Errorf("Expected %d applications, got %d", tt.expectedCount, len(result))
			}
		})
	}
}

func TestListApplicationsBy(t *testing.T) {
	enabledFilter := true
	tests := []struct {
		name            string
		filter          *applicationsmodels.IdsecPCloudApplicationsFilter
		mockGetResponse *http.Response
		mockGetError    error
		expectedCount   int
		expectedError   bool
	}{
		{
			name: "success_filter_by_location",
			filter: &applicationsmodels.IdsecPCloudApplicationsFilter{
				Location: "\\Location1",
			},
			mockGetResponse: MockHTTPResponse(http.StatusOK, ApplicationsListResponseJSON),
			mockGetError:    nil,
			expectedCount:   1,
			expectedError:   false,
		},
		{
			name: "success_filter_by_enabled",
			filter: &applicationsmodels.IdsecPCloudApplicationsFilter{
				OnlyEnabled: &enabledFilter,
			},
			mockGetResponse: MockHTTPResponse(http.StatusOK, ApplicationsListResponseJSON),
			mockGetError:    nil,
			expectedCount:   1,
			expectedError:   false,
		},
		{
			name: "success_filter_by_business_owner_email",
			filter: &applicationsmodels.IdsecPCloudApplicationsFilter{
				BusinessOwnerEmail: "john.doe@example.com",
			},
			mockGetResponse: MockHTTPResponse(http.StatusOK, ApplicationsListResponseJSON),
			mockGetError:    nil,
			expectedCount:   1,
			expectedError:   false,
		},
		{
			name:            "error_list_applications_failed",
			filter:          &applicationsmodels.IdsecPCloudApplicationsFilter{},
			mockGetResponse: nil,
			mockGetError:    errors.New("network error"),
			expectedError:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			service, err := NewIdsecPCloudApplicationsService(MockISPAuth())
			if err != nil {
				t.Fatalf("Failed to create IdsecPCloudApplicationsService: %v", err)
			}
			service.doGet = MockGetFunc(tt.mockGetResponse, tt.mockGetError)

			result, err := service.ListBy(tt.filter)

			if tt.expectedError {
				if err == nil {
					t.Errorf("Expected error, got nil")
				}
				return
			}

			if err != nil {
				t.Errorf("Expected no error, got %v", err)
				return
			}

			if len(result) != tt.expectedCount {
				t.Errorf("Expected %d applications, got %d", tt.expectedCount, len(result))
			}
		})
	}
}

func TestCreateApplicationAuthMethod(t *testing.T) {
	tests := []struct {
		name             string
		createAuthMethod *applicationsmodels.IdsecPCloudCreateApplicationAuthMethod
		mockPostResponse *http.Response
		mockGetResponse  *http.Response
		mockPostError    error
		expectedError    bool
		setupMock        func(service *IdsecPCloudApplicationsService)
	}{
		{
			name: "success_create_hash_auth_method",
			createAuthMethod: &applicationsmodels.IdsecPCloudCreateApplicationAuthMethod{
				AppID:     "app-123",
				AuthType:  applicationsmodels.ApplicationAuthMethodHash,
				AuthValue: "test-hash",
				Comment:   common.Ptr("Test hash method"),
			},
			mockPostResponse: MockHTTPResponse(http.StatusCreated, ""),
			mockGetResponse:  MockHTTPResponse(http.StatusOK, AuthMethodResponseJSON),
			mockPostError:    nil,
			expectedError:    false,
			setupMock: func(service *IdsecPCloudApplicationsService) {
				posted := false
				service.doPost = func(ctx context.Context, path string, body interface{}) (*http.Response, error) {
					posted = true
					return MockHTTPResponse(http.StatusCreated, ""), nil
				}
				service.doGet = func(ctx context.Context, path string, params interface{}) (*http.Response, error) {
					if !posted {
						return MockHTTPResponse(http.StatusOK, `{"authentication": []}`), nil
					}
					return MockHTTPResponse(http.StatusOK, AuthMethodResponseJSON), nil
				}
			},
		},
		{
			name: "success_create_path_auth_method",
			createAuthMethod: &applicationsmodels.IdsecPCloudCreateApplicationAuthMethod{
				AppID:                "app-123",
				AuthType:             applicationsmodels.ApplicationAuthMethodPath,
				AuthValue:            "/test/path",
				IsFolder:             BoolPtr(true),
				AllowInternalScripts: BoolPtr(false),
			},
			mockPostResponse: MockHTTPResponse(http.StatusCreated, ""),
			mockGetResponse:  MockHTTPResponse(http.StatusOK, AuthMethodResponseJSON),
			mockPostError:    nil,
			expectedError:    false,
			setupMock: func(service *IdsecPCloudApplicationsService) {
				posted := false
				service.doPost = func(ctx context.Context, path string, body interface{}) (*http.Response, error) {
					posted = true
					return MockHTTPResponse(http.StatusCreated, ""), nil
				}
				service.doGet = func(ctx context.Context, path string, params interface{}) (*http.Response, error) {
					if !posted {
						return MockHTTPResponse(http.StatusOK, `{"authentication": []}`), nil
					}
					// Return auth method with matching type
					pathAuthMethodJSON := `{
						"authentication": [
							{
								"auth_i_d": "auth-123",
								"auth_type": "path",
								"auth_value": "/test/path",
								"is_folder": true,
								"allow_internal_scripts": false
							}
						]
					}`
					return MockHTTPResponse(http.StatusOK, pathAuthMethodJSON), nil
				}
			},
		},
		{
			name: "error_hash_auth_missing_value",
			createAuthMethod: &applicationsmodels.IdsecPCloudCreateApplicationAuthMethod{
				AppID:    "app-123",
				AuthType: applicationsmodels.ApplicationAuthMethodHash,
			},
			mockPostResponse: nil,
			mockPostError:    nil,
			expectedError:    true,
		},
		{
			name: "error_unsupported_auth_type",
			createAuthMethod: &applicationsmodels.IdsecPCloudCreateApplicationAuthMethod{
				AppID:    "app-123",
				AuthType: "unsupported",
			},
			mockPostResponse: nil,
			mockPostError:    nil,
			expectedError:    true,
		},
		{
			name: "error_post_request_failed",
			createAuthMethod: &applicationsmodels.IdsecPCloudCreateApplicationAuthMethod{
				AppID:     "app-123",
				AuthType:  applicationsmodels.ApplicationAuthMethodHash,
				AuthValue: "test-hash",
			},
			mockPostResponse: nil,
			mockPostError:    errors.New("network error"),
			mockGetResponse:  MockHTTPResponse(http.StatusOK, `{"authentication": []}`),
			expectedError:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			service, err := NewIdsecPCloudApplicationsService(MockISPAuth())
			if err != nil {
				t.Fatalf("Failed to create IdsecPCloudApplicationsService: %v", err)
			}

			if tt.setupMock != nil {
				tt.setupMock(service)
			} else {
				service.doPost = MockPostFunc(tt.mockPostResponse, tt.mockPostError)
				service.doGet = MockGetFunc(tt.mockGetResponse, nil)
			}

			result, err := service.CreateAuthMethod(tt.createAuthMethod)

			if tt.expectedError {
				if err == nil {
					t.Errorf("Expected error, got nil")
				}
				return
			}

			if err != nil {
				t.Errorf("Expected no error, got %v", err)
				return
			}

			if result == nil {
				t.Errorf("Expected auth method result, got nil")
			}
		})
	}
}

// SFDCI-250: several certificate serial number methods on one AppID must each resolve to their own auth ID.
func TestCreateAuthMethodMultipleCertificatesSameType(t *testing.T) {
	t.Parallel()

	existing := `{"authentication": [
		{"auth_i_d": "1", "auth_type": "certificateSerialNumber", "auth_value": "AAAA"},
		{"auth_i_d": "2", "auth_type": "certificateSerialNumber", "auth_value": "BBBB"}
	]}`
	afterCreate := `{"authentication": [
		{"auth_i_d": "1", "auth_type": "certificateSerialNumber", "auth_value": "AAAA"},
		{"auth_i_d": "2", "auth_type": "certificateSerialNumber", "auth_value": "BBBB"},
		{"auth_i_d": "3", "auth_type": "certificateSerialNumber", "auth_value": "CCCC"}
	]}`

	service, err := NewIdsecPCloudApplicationsService(MockISPAuth())
	if err != nil {
		t.Fatalf("Failed to create IdsecPCloudApplicationsService: %v", err)
	}
	posts := 0
	service.doPost = func(ctx context.Context, path string, body interface{}) (*http.Response, error) {
		posts++
		return MockHTTPResponse(http.StatusCreated, ""), nil
	}
	service.doGet = func(ctx context.Context, path string, params interface{}) (*http.Response, error) {
		if posts == 0 {
			return MockHTTPResponse(http.StatusOK, existing), nil
		}
		return MockHTTPResponse(http.StatusOK, afterCreate), nil
	}

	result, err := service.CreateAuthMethod(&applicationsmodels.IdsecPCloudCreateApplicationAuthMethod{
		AppID:     "app-123",
		AuthType:  applicationsmodels.ApplicationAuthMethodCertificateSerialNumber,
		AuthValue: "CCCC",
	})
	if err != nil {
		t.Fatalf("Expected no error, got %v", err)
	}
	if result.AuthID != "3" {
		t.Errorf("Expected auth ID 3, got %s", result.AuthID)
	}
	if posts != 1 {
		t.Errorf("Expected exactly 1 POST, got %d", posts)
	}
}

func TestGetAuthMethod(t *testing.T) {
	tests := []struct {
		name            string
		getAuthMethod   *applicationsmodels.IdsecPCloudGetApplicationAuthMethod
		mockGetResponse *http.Response
		mockGetError    error
		expectedAuthID  string
		expectedError   bool
	}{
		{
			name: "success_get_auth_method",
			getAuthMethod: &applicationsmodels.IdsecPCloudGetApplicationAuthMethod{
				AppID:  "app-123",
				AuthID: "auth-123",
			},
			mockGetResponse: MockHTTPResponse(http.StatusOK, AuthMethodResponseJSON),
			mockGetError:    nil,
			expectedAuthID:  "auth-123",
			expectedError:   false,
		},
		{
			name: "error_auth_method_not_found",
			getAuthMethod: &applicationsmodels.IdsecPCloudGetApplicationAuthMethod{
				AppID:  "app-123",
				AuthID: "nonexistent",
			},
			mockGetResponse: MockHTTPResponse(http.StatusOK, EmptyAuthMethodsResponseJSON),
			mockGetError:    nil,
			expectedError:   true,
		},
		{
			name: "error_get_request_failed",
			getAuthMethod: &applicationsmodels.IdsecPCloudGetApplicationAuthMethod{
				AppID:  "app-123",
				AuthID: "auth-123",
			},
			mockGetResponse: nil,
			mockGetError:    errors.New("network error"),
			expectedError:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			service, err := NewIdsecPCloudApplicationsService(MockISPAuth())
			if err != nil {
				t.Fatalf("Failed to create IdsecPCloudApplicationsService: %v", err)
			}
			service.doGet = MockGetFunc(tt.mockGetResponse, tt.mockGetError)

			result, err := service.GetAuthMethod(tt.getAuthMethod)

			if tt.expectedError {
				if err == nil {
					t.Errorf("Expected error, got nil")
				}
				return
			}

			if err != nil {
				t.Errorf("Expected no error, got %v", err)
				return
			}

			if result.AuthID != tt.expectedAuthID {
				t.Errorf("Expected auth ID %s, got %s", tt.expectedAuthID, result.AuthID)
			}
		})
	}
}

func TestDeleteApplicationAuthMethod(t *testing.T) {
	tests := []struct {
		name             string
		deleteAuthMethod *applicationsmodels.IdsecPCloudDeleteApplicationAuthMethod
		mockDeleteResp   *http.Response
		mockDeleteError  error
		expectedError    bool
	}{
		{
			name: "success_delete_auth_method",
			deleteAuthMethod: &applicationsmodels.IdsecPCloudDeleteApplicationAuthMethod{
				AppID:  "app-123",
				AuthID: "auth-123",
			},
			mockDeleteResp:  MockHTTPResponse(http.StatusOK, ""),
			mockDeleteError: nil,
			expectedError:   false,
		},
		{
			name: "error_delete_request_failed",
			deleteAuthMethod: &applicationsmodels.IdsecPCloudDeleteApplicationAuthMethod{
				AppID:  "app-123",
				AuthID: "auth-123",
			},
			mockDeleteResp:  nil,
			mockDeleteError: errors.New("network error"),
			expectedError:   true,
		},
		{
			name: "error_non_200_status",
			deleteAuthMethod: &applicationsmodels.IdsecPCloudDeleteApplicationAuthMethod{
				AppID:  "app-123",
				AuthID: "auth-123",
			},
			mockDeleteResp:  MockHTTPResponse(http.StatusInternalServerError, ErrorResponseJSON),
			mockDeleteError: nil,
			expectedError:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			service, err := NewIdsecPCloudApplicationsService(MockISPAuth())
			if err != nil {
				t.Fatalf("Failed to create IdsecPCloudApplicationsService: %v", err)
			}
			service.doDelete = MockDeleteFunc(tt.mockDeleteResp, tt.mockDeleteError)

			err = service.DeleteAuthMethod(tt.deleteAuthMethod)

			if tt.expectedError {
				if err == nil {
					t.Errorf("Expected error, got nil")
				}
				return
			}

			if err != nil {
				t.Errorf("Expected no error, got %v", err)
			}
		})
	}
}

func TestListApplicationAuthMethods(t *testing.T) {
	tests := []struct {
		name            string
		listAuthMethods *applicationsmodels.IdsecPCloudListApplicationAuthMethods
		mockGetResponse *http.Response
		mockGetError    error
		expectedCount   int
		expectedError   bool
	}{
		{
			name: "success_list_auth_methods",
			listAuthMethods: &applicationsmodels.IdsecPCloudListApplicationAuthMethods{
				AppID: "app-123",
			},
			mockGetResponse: MockHTTPResponse(http.StatusOK, AuthMethodsListResponseJSON),
			mockGetError:    nil,
			expectedCount:   2,
			expectedError:   false,
		},
		{
			name: "success_empty_auth_methods",
			listAuthMethods: &applicationsmodels.IdsecPCloudListApplicationAuthMethods{
				AppID: "app-456",
			},
			mockGetResponse: MockHTTPResponse(http.StatusOK, EmptyAuthMethodsResponseJSON),
			mockGetError:    nil,
			expectedCount:   0,
			expectedError:   false,
		},
		{
			name: "error_get_request_failed",
			listAuthMethods: &applicationsmodels.IdsecPCloudListApplicationAuthMethods{
				AppID: "app-123",
			},
			mockGetResponse: nil,
			mockGetError:    errors.New("network error"),
			expectedError:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			service, err := NewIdsecPCloudApplicationsService(MockISPAuth())
			if err != nil {
				t.Fatalf("Failed to create IdsecPCloudApplicationsService: %v", err)
			}
			service.doGet = MockGetFunc(tt.mockGetResponse, tt.mockGetError)

			result, err := service.ListAuthMethods(tt.listAuthMethods)

			if tt.expectedError {
				if err == nil {
					t.Errorf("Expected error, got nil")
				}
				return
			}

			if err != nil {
				t.Errorf("Expected no error, got %v", err)
				return
			}

			if len(result) != tt.expectedCount {
				t.Errorf("Expected %d auth methods, got %d", tt.expectedCount, len(result))
			}
		})
	}
}

func TestListApplicationAuthMethodsBy(t *testing.T) {
	tests := []struct {
		name            string
		filter          *applicationsmodels.IdsecPCloudApplicationAuthMethodsFilter
		mockGetResponse *http.Response
		mockGetError    error
		expectedCount   int
		expectedError   bool
	}{
		{
			name: "success_filter_by_auth_types",
			filter: &applicationsmodels.IdsecPCloudApplicationAuthMethodsFilter{
				AppID:     "app-123",
				AuthTypes: []string{applicationsmodels.ApplicationAuthMethodHash},
			},
			mockGetResponse: MockHTTPResponse(http.StatusOK, AuthMethodsListResponseJSON),
			mockGetError:    nil,
			expectedCount:   1,
			expectedError:   false,
		},
		{
			name: "success_no_filter",
			filter: &applicationsmodels.IdsecPCloudApplicationAuthMethodsFilter{
				AppID: "app-123",
			},
			mockGetResponse: MockHTTPResponse(http.StatusOK, AuthMethodsListResponseJSON),
			mockGetError:    nil,
			expectedCount:   2,
			expectedError:   false,
		},
		{
			name: "error_list_failed",
			filter: &applicationsmodels.IdsecPCloudApplicationAuthMethodsFilter{
				AppID: "app-123",
			},
			mockGetResponse: nil,
			mockGetError:    errors.New("network error"),
			expectedError:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			service, err := NewIdsecPCloudApplicationsService(MockISPAuth())
			if err != nil {
				t.Fatalf("Failed to create IdsecPCloudApplicationsService: %v", err)
			}
			service.doGet = MockGetFunc(tt.mockGetResponse, tt.mockGetError)

			result, err := service.ListAuthMethodsBy(tt.filter)

			if tt.expectedError {
				if err == nil {
					t.Errorf("Expected error, got nil")
				}
				return
			}

			if err != nil {
				t.Errorf("Expected no error, got %v", err)
				return
			}

			if len(result) != tt.expectedCount {
				t.Errorf("Expected %d auth methods, got %d", tt.expectedCount, len(result))
			}
		})
	}
}

func TestApplicationsStats(t *testing.T) {
	tests := []struct {
		name                  string
		mockGetResponse       *http.Response
		mockGetError          error
		expectedAppsCount     int
		expectedDisabledCount int
		expectedError         bool
	}{
		{
			name:                  "success_get_stats",
			mockGetResponse:       MockHTTPResponse(http.StatusOK, ApplicationsListResponseJSON),
			mockGetError:          nil,
			expectedAppsCount:     2,
			expectedDisabledCount: 1,
			expectedError:         false,
		},
		{
			name:            "error_list_applications_failed",
			mockGetResponse: nil,
			mockGetError:    errors.New("network error"),
			expectedError:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			service, err := NewIdsecPCloudApplicationsService(MockISPAuth())
			if err != nil {
				t.Fatalf("Failed to create IdsecPCloudApplicationsService: %v", err)
			}
			service.doGet = func(ctx context.Context, path string, params interface{}) (*http.Response, error) {
				// First call is ListApplications, second is ListApplicationAuthMethods
				if tt.mockGetError != nil {
					return nil, tt.mockGetError
				}
				// Return applications list first, then empty auth methods
				if path == applicationsURL {
					return MockHTTPResponse(http.StatusOK, ApplicationsListResponseJSON), nil
				}
				return MockHTTPResponse(http.StatusOK, EmptyAuthMethodsResponseJSON), nil
			}

			result, err := service.Stats()

			if tt.expectedError {
				if err == nil {
					t.Errorf("Expected error, got nil")
				}
				return
			}

			if err != nil {
				t.Errorf("Expected no error, got %v", err)
				return
			}

			if result.ApplicationsCount != tt.expectedAppsCount {
				t.Errorf("Expected %d applications, got %d", tt.expectedAppsCount, result.ApplicationsCount)
			}

			if len(result.DisabledApps) != tt.expectedDisabledCount {
				t.Errorf("Expected %d disabled apps, got %d", tt.expectedDisabledCount, len(result.DisabledApps))
			}
		})
	}
}

func TestServiceConfig(t *testing.T) {
	tests := []struct {
		name          string
		expectedError bool
	}{
		{
			name:          "success_get_service_config",
			expectedError: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			service, err := NewIdsecPCloudApplicationsService(MockISPAuth())
			if err != nil {
				t.Fatalf("Failed to create IdsecPCloudApplicationsService: %v", err)
			}

			result := service.ServiceConfig()

			if tt.expectedError {
				if err == nil {
					t.Errorf("Expected error, got nil")
				}
				return
			}

			if !reflect.DeepEqual(result, ServiceConfig) {
				t.Errorf("Expected service config %+v, got %+v", ServiceConfig, result)
			}
		})
	}
}

func TestParseCertKeyValStrings(t *testing.T) {
	tests := []struct {
		name        string
		raw         interface{}
		expected    []map[string]interface{}
		expectError bool
	}{
		{name: "empty_string", raw: "", expected: []map[string]interface{}{}},
		{name: "blank_string", raw: "   ", expected: []map[string]interface{}{}},
		{name: "list_with_empty_item", raw: []interface{}{""}, expected: []map[string]interface{}{}},
		{name: "single_string", raw: "CN=a", expected: []map[string]interface{}{{"key": "CN", "value": "a"}}},
		{name: "list_skips_empty_items", raw: []interface{}{"CN=a", "", "O=b"}, expected: []map[string]interface{}{{"key": "CN", "value": "a"}, {"key": "O", "value": "b"}}},
		{name: "invalid_format", raw: "garbage", expectError: true},
		{name: "unsupported_type", raw: 5, expectError: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := parseCertKeyValStrings(tt.raw)
			if tt.expectError {
				if err == nil {
					t.Fatalf("Expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("Expected no error, got %v", err)
			}
			if !reflect.DeepEqual(result, tt.expected) {
				t.Errorf("Expected %v, got %v", tt.expected, result)
			}
		})
	}
}

func TestListAuthMethodsSingleAttributeCertificates(t *testing.T) {
	body := `{"authentication":[
{"authID":"1","AuthType":"certificateattr","Subject":"","Issuer":"","SubjectAlternativeName":"DNS Name=host.example.com"},
{"authID":"2","AuthType":"certificateattr","Subject":"CN=myapp","Issuer":"","SubjectAlternativeName":""},
{"authID":"3","AuthType":"certificateattr","Subject":"","Issuer":"CN=Test CA","SubjectAlternativeName":""}]}`
	service, err := NewIdsecPCloudApplicationsService(MockISPAuth())
	if err != nil {
		t.Fatalf("Failed to create IdsecPCloudApplicationsService: %v", err)
	}
	service.doGet = MockGetFunc(MockHTTPResponse(http.StatusOK, body), nil)

	result, err := service.ListAuthMethods(&applicationsmodels.IdsecPCloudListApplicationAuthMethods{AppID: "app-123"})
	if err != nil {
		t.Fatalf("Expected no error, got %v", err)
	}
	if len(result) != 3 {
		t.Fatalf("Expected 3 auth methods, got %d", len(result))
	}
	if len(result[0].Subject) != 0 || len(result[0].Issuer) != 0 || len(result[0].SubjectAlternativeName) != 1 {
		t.Errorf("SAN-only method parsed wrong: %+v", result[0])
	}
	if len(result[1].Subject) != 1 || len(result[1].Issuer) != 0 || len(result[1].SubjectAlternativeName) != 0 {
		t.Errorf("Subject-only method parsed wrong: %+v", result[1])
	}
	if len(result[2].Subject) != 0 || len(result[2].Issuer) != 1 || len(result[2].SubjectAlternativeName) != 0 {
		t.Errorf("Issuer-only method parsed wrong: %+v", result[2])
	}
	if result[0].SubjectAlternativeName[0].Key != "DNS Name" || result[0].SubjectAlternativeName[0].Value != "host.example.com" {
		t.Errorf("SAN value parsed wrong: %+v", result[0].SubjectAlternativeName[0])
	}
}

// fakeAuthMethodsAPI is a minimal in-memory pCloud auth methods API for create tests.
type fakeAuthMethodsAPI struct {
	mu      sync.Mutex
	records []map[string]interface{}
	posts   int

	// loseOverlapping makes a POST that starts while another one is in flight answer 201 without
	// storing its record, which is what the real tenant does to parallel creates on one application.
	loseOverlapping bool
	// rendezvous makes every POST wait until that many POSTs are in flight (or 2s pass), so a test
	// can force an overlap without relying on timing
	rendezvous  int32
	met         atomic.Bool
	inFlight    atomic.Int32
	maxInFlight atomic.Int32
	lost        atomic.Int32
}

func (f *fakeAuthMethodsAPI) post(_ context.Context, _ string, body interface{}) (*http.Response, error) {
	current := f.inFlight.Add(1)
	defer f.inFlight.Add(-1)
	for {
		seen := f.maxInFlight.Load()
		if current <= seen || f.maxInFlight.CompareAndSwap(seen, current) {
			break
		}
	}
	if f.rendezvous > 0 {
		// Once enough POSTs have met, latecomers must not wait for partners that already left
		deadline := time.Now().Add(2 * time.Second)
		for !f.met.Load() && time.Now().Before(deadline) {
			if f.inFlight.Load() >= f.rendezvous {
				f.met.Store(true)
				break
			}
			time.Sleep(time.Millisecond)
		}
	}
	if f.loseOverlapping {
		// Hold the request open long enough for a parallel one to overlap with it
		time.Sleep(20 * time.Millisecond)
		if f.inFlight.Load() > 1 {
			f.lost.Add(1)
			f.mu.Lock()
			f.posts++
			f.mu.Unlock()
			return MockHTTPResponse(http.StatusCreated, ""), nil
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.posts++
	in := body.(map[string]interface{})["authentication"].(map[string]interface{})
	record := map[string]interface{}{
		"auth_i_d":  fmt.Sprintf("%d", len(f.records)+1),
		"auth_type": in["AuthType"],
	}
	for from, to := range map[string]string{
		"AuthValue": "auth_value", "Subject": "subject", "Issuer": "issuer",
		"SubjectAlternativeName": "subject_alternative_name", "Namespace": "namespace",
		"Image": "image", "EnvVarName": "env_var_name", "EnvVarValue": "env_var_value",
	} {
		if v, ok := in[from]; ok {
			record[to] = v
		}
	}
	// Like the real API, unset certificate attributes come back as empty strings
	if in["AuthType"] == applicationsmodels.ApplicationAuthMethodCertificateAttr {
		for _, key := range []string{"subject", "issuer", "subject_alternative_name"} {
			if _, ok := record[key]; !ok {
				record[key] = ""
			}
		}
	}
	f.records = append(f.records, record)
	return MockHTTPResponse(http.StatusCreated, ""), nil
}

func (f *fakeAuthMethodsAPI) get(_ context.Context, _ string, _ interface{}) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	body, err := json.Marshal(map[string]interface{}{"authentication": f.records})
	if err != nil {
		return nil, err
	}
	return MockHTTPResponse(http.StatusOK, string(body)), nil
}

func newServiceWithFakeAPI(t *testing.T) (*IdsecPCloudApplicationsService, *fakeAuthMethodsAPI) {
	t.Helper()
	service, err := NewIdsecPCloudApplicationsService(MockISPAuth())
	if err != nil {
		t.Fatalf("Failed to create IdsecPCloudApplicationsService: %v", err)
	}
	fake := &fakeAuthMethodsAPI{records: []map[string]interface{}{}}
	service.doPost = fake.post
	service.doGet = fake.get
	return service, fake
}

func certAttrCreate(sanValue string) *applicationsmodels.IdsecPCloudCreateApplicationAuthMethod {
	return &applicationsmodels.IdsecPCloudCreateApplicationAuthMethod{
		AppID:    "app-123",
		AuthType: applicationsmodels.ApplicationAuthMethodCertificateAttr,
		SubjectAlternativeName: []applicationsmodels.IdsecPCloudApplicationAuthMethodCertKeyVal{
			{Key: "DNS Name", Value: sanValue},
		},
	}
}

func TestCreateAuthMethodCertificateAttrSequentialDistinctIDs(t *testing.T) {
	t.Parallel()
	service, fake := newServiceWithFakeAPI(t)

	first, err := service.CreateAuthMethod(certAttrCreate("a.example.com"))
	if err != nil {
		t.Fatalf("Expected no error, got %v", err)
	}
	second, err := service.CreateAuthMethod(certAttrCreate("b.example.com"))
	if err != nil {
		t.Fatalf("Expected no error, got %v", err)
	}
	if first.AuthID == second.AuthID {
		t.Errorf("Expected distinct auth IDs, both got %s", first.AuthID)
	}
	if second.SubjectAlternativeName[0].Value != "b.example.com" {
		t.Errorf("Second create returned the wrong record: %+v", second)
	}
	if fake.posts != 2 {
		t.Errorf("Expected 2 POSTs, got %d", fake.posts)
	}
}

func TestCreateAuthMethodCertificateAttrConcurrentDistinctIDs(t *testing.T) {
	t.Parallel()
	service, fake := newServiceWithFakeAPI(t)
	fake.loseOverlapping = true

	values := []string{"a.example.com", "b.example.com", "c.example.com", "d.example.com"}
	results := make([]*applicationsmodels.IdsecPCloudApplicationAuthMethod, len(values))
	errs := make([]error, len(values))
	var wg sync.WaitGroup
	for i, value := range values {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i], errs[i] = service.CreateAuthMethod(certAttrCreate(value))
		}()
	}
	wg.Wait()

	seen := map[string]bool{}
	for i, value := range values {
		if errs[i] != nil {
			t.Fatalf("Create %d failed: %v", i, errs[i])
		}
		if results[i].SubjectAlternativeName[0].Value != value {
			t.Errorf("Create %d got the record of another create: %+v", i, results[i])
		}
		seen[results[i].AuthID] = true
	}
	if len(seen) != len(values) {
		t.Errorf("Expected %d distinct auth IDs, got %d", len(values), len(seen))
	}
	if fake.posts != len(values) {
		t.Errorf("Expected %d POSTs, got %d", len(values), fake.posts)
	}
	if lost := fake.lost.Load(); lost != 0 {
		t.Errorf("%d overlapping POSTs lost their record, writes to one application must be serialized", lost)
	}
}

func TestCreateAuthMethodKubernetesDistinctIDs(t *testing.T) {
	t.Parallel()
	service, _ := newServiceWithFakeAPI(t)

	create := func(namespace string) *applicationsmodels.IdsecPCloudCreateApplicationAuthMethod {
		image, envName, envValue := "img", "ENV", "val"
		return &applicationsmodels.IdsecPCloudCreateApplicationAuthMethod{
			AppID: "app-123", AuthType: applicationsmodels.ApplicationAuthMethodKubernetes, AuthValue: "k8s",
			Namespace: &namespace, Image: &image, EnvVarName: &envName, EnvVarValue: &envValue,
		}
	}
	first, err := service.CreateAuthMethod(create("ns-a"))
	if err != nil {
		t.Fatalf("Expected no error, got %v", err)
	}
	second, err := service.CreateAuthMethod(create("ns-b"))
	if err != nil {
		t.Fatalf("Expected no error, got %v", err)
	}
	if first.AuthID == second.AuthID || *second.Namespace != "ns-b" {
		t.Errorf("Expected distinct records, got %+v and %+v", first, second)
	}
}

func TestCreateAuthMethodDifferentApplicationsAreNotSerialized(t *testing.T) {
	t.Parallel()
	service, fake := newServiceWithFakeAPI(t)
	fake.rendezvous = 2

	var wg sync.WaitGroup
	for _, appID := range []string{"app-a", "app-b"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			create := certAttrCreate(appID + ".example.com")
			create.AppID = appID
			if _, err := service.CreateAuthMethod(create); err != nil {
				t.Errorf("Expected no error for %s, got %v", appID, err)
			}
		}()
	}
	wg.Wait()

	if fake.maxInFlight.Load() < 2 {
		t.Errorf("Expected POSTs for different applications to overlap, max in flight was %d", fake.maxInFlight.Load())
	}
}

// Application IDs may be case-insensitive on the server, so differing casing must share one lock.
func TestCreateAuthMethodLockIgnoresApplicationIDCase(t *testing.T) {
	t.Parallel()
	service, fake := newServiceWithFakeAPI(t)
	fake.loseOverlapping = true

	var wg sync.WaitGroup
	for i, appID := range []string{"CaseApp", "caseapp", "CASEAPP"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			create := certAttrCreate(fmt.Sprintf("%d.example.com", i))
			create.AppID = appID
			if _, err := service.CreateAuthMethod(create); err != nil {
				t.Errorf("Expected no error for %s, got %v", appID, err)
			}
		}()
	}
	wg.Wait()

	if fake.maxInFlight.Load() != 1 {
		t.Errorf("Expected writes to one application to be serialized, max in flight was %d", fake.maxInFlight.Load())
	}
}

// When the API reformats a value nothing matches, and create must not wait out every retry while it
// holds the application lock.
func TestCreateAuthMethodReformattedValueReturnsWithoutWaiting(t *testing.T) {
	t.Parallel()
	service, _ := newServiceWithFakeAPI(t)
	posted := false
	service.doPost = func(ctx context.Context, path string, body interface{}) (*http.Response, error) {
		posted = true
		return MockHTTPResponse(http.StatusCreated, ""), nil
	}
	service.doGet = func(ctx context.Context, path string, params interface{}) (*http.Response, error) {
		if !posted {
			return MockHTTPResponse(http.StatusOK, `{"authentication": []}`), nil
		}
		return MockHTTPResponse(http.StatusOK, `{"authentication": [{"auth_i_d": "1", "auth_type": "certificateattr", "subject": "", "issuer": "", "subject_alternative_name": "dns name = A.EXAMPLE.COM"}]}`), nil
	}

	start := time.Now()
	result, err := service.CreateAuthMethod(certAttrCreate("a.example.com"))
	if err != nil {
		t.Fatalf("Expected no error, got %v", err)
	}
	if result.AuthID != "1" {
		t.Errorf("Expected the only new record, got %+v", result)
	}
	if elapsed := time.Since(start); elapsed >= authMethodCreationRetryDelay {
		t.Errorf("Expected create to return on the first listing, it took %v", elapsed)
	}
}

func TestUpdateAuthMethodDoesNotDeadlock(t *testing.T) {
	t.Parallel()
	service, fake := newServiceWithFakeAPI(t)
	service.doDelete = func(ctx context.Context, path string, body interface{}, params interface{}) (*http.Response, error) {
		fake.mu.Lock()
		defer fake.mu.Unlock()
		fake.records = fake.records[:0]
		return MockHTTPResponse(http.StatusOK, ""), nil
	}
	created, err := service.CreateAuthMethod(certAttrCreate("a.example.com"))
	if err != nil {
		t.Fatalf("Expected no error, got %v", err)
	}

	done := make(chan error, 1)
	go func() {
		_, err := service.UpdateAuthMethod(&applicationsmodels.IdsecPCloudUpdateApplicationAuthMethod{
			IdsecPCloudCreateApplicationAuthMethod: *certAttrCreate("b.example.com"),
			AuthID:                                 created.AuthID,
		})
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Expected no error, got %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("UpdateAuthMethod did not return, the application lock is probably taken twice")
	}
}

func TestCreateAuthMethodReleasesLockOnError(t *testing.T) {
	t.Parallel()
	service, fake := newServiceWithFakeAPI(t)
	failing := true
	service.doPost = func(ctx context.Context, path string, body interface{}) (*http.Response, error) {
		if failing {
			return MockHTTPResponse(http.StatusInternalServerError, ""), nil
		}
		return fake.post(ctx, path, body)
	}
	if _, err := service.CreateAuthMethod(certAttrCreate("a.example.com")); err == nil {
		t.Fatal("Expected the first create to fail")
	}
	failing = false

	done := make(chan error, 1)
	go func() {
		_, err := service.CreateAuthMethod(certAttrCreate("b.example.com"))
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Expected no error, got %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("create blocked, the application lock was not released after an error")
	}
}

// An update re-creates the method from the stored state, where the unset attributes are empty lists.
// The API rejects an empty list ("invalid parameter - Subject"), so it must not be sent.
func TestCreateAuthMethodOmitsEmptyCertificateAttributes(t *testing.T) {
	t.Parallel()
	service, _ := newServiceWithFakeAPI(t)
	var sent map[string]interface{}
	service.doPost = func(ctx context.Context, path string, body interface{}) (*http.Response, error) {
		sent = body.(map[string]interface{})["authentication"].(map[string]interface{})
		return MockHTTPResponse(http.StatusCreated, ""), nil
	}
	service.doGet = func(ctx context.Context, path string, params interface{}) (*http.Response, error) {
		if sent == nil {
			return MockHTTPResponse(http.StatusOK, `{"authentication": []}`), nil
		}
		return MockHTTPResponse(http.StatusOK, `{"authentication": [{"auth_i_d": "1", "auth_type": "certificateattr", "subject": "", "issuer": "", "subject_alternative_name": "DNS Name=a.example.com"}]}`), nil
	}

	create := certAttrCreate("a.example.com")
	create.Subject = []applicationsmodels.IdsecPCloudApplicationAuthMethodCertKeyVal{}
	create.Issuer = []applicationsmodels.IdsecPCloudApplicationAuthMethodCertKeyVal{}
	if _, err := service.CreateAuthMethod(create); err != nil {
		t.Fatalf("Expected no error, got %v", err)
	}
	for _, key := range []string{"Subject", "Issuer"} {
		if _, ok := sent[key]; ok {
			t.Errorf("Expected %s to be omitted when empty, got %v", key, sent[key])
		}
	}
	if _, ok := sent["SubjectAlternativeName"]; !ok {
		t.Errorf("Expected SubjectAlternativeName to be sent")
	}
}
