package models

import (
	"reflect"
	"strings"
	"testing"

	"github.com/cyberark/idsec-sdk-golang/pkg/common"
)

func normalizeUpdateAccountSerializedPayload(payload map[string]interface{}) {
	if secret, ok := payload["secret"].(string); ok && secret == "" {
		delete(payload, "secret")
	}
}

func TestIdsecPamshUpdateAccount_SerializeJSONCamel(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		input    *IdsecPamshUpdateAccount
		expected map[string]interface{}
	}{
		{
			name: "success_secret_management",
			input: &IdsecPamshUpdateAccount{
				AccountID: "aid-1",
				SecretManagement: &IdsecPamshAccountSecretManagement{
					AutomaticManagementEnabled: common.Ptr(true),
					ManualManagementReason:     "reason",
				},
			},
			expected: map[string]interface{}{
				"id": "aid-1",
				"secretManagement": map[string]interface{}{
					"automaticManagementEnabled": true,
					"manualManagementReason":     "reason",
				},
			},
		},
		{
			name: "success_top_level_fields",
			input: &IdsecPamshUpdateAccount{
				AccountID: "aid-2",
				Name:      "updated-name",
				Address:   "10.0.0.2",
			},
			expected: map[string]interface{}{
				"id":      "aid-2",
				"name":    "updated-name",
				"address": "10.0.0.2",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			result, err := common.SerializeJSONCamel(tt.input)
			if err != nil {
				t.Fatalf("SerializeJSONCamel() error = %v", err)
			}
			normalizeUpdateAccountSerializedPayload(result)

			if !reflect.DeepEqual(result, tt.expected) {
				t.Errorf("SerializeJSONCamel() = %#v, want %#v", result, tt.expected)
			}
		})
	}
}

// TestIdsecPamshAccountSecretManagement_AutomaticManagementEnabledTags checks what defines how
// automatic_management_enabled behaves for Terraform users:
//
//   - the field is a *bool, so false (disabled) is distinct from nil (not set). With omitempty,
//     nil is left out of the request and a pointer to false is sent.
//   - default:"true": leaving the attribute out keeps PVWA's default, automatic management on.
func TestIdsecPamshAccountSecretManagement_AutomaticManagementEnabledTags(t *testing.T) {
	t.Parallel()

	field, ok := reflect.TypeOf(IdsecPamshAccountSecretManagement{}).FieldByName("AutomaticManagementEnabled")
	if !ok {
		t.Fatal("IdsecPamshAccountSecretManagement.AutomaticManagementEnabled not found")
	}

	if field.Type != reflect.TypeOf((*bool)(nil)) {
		t.Errorf("field type = %v, want *bool: a plain bool cannot tell false from not set", field.Type)
	}

	jsonTag := field.Tag.Get("json")
	if name := strings.Split(jsonTag, ",")[0]; name != "automatic_management_enabled" {
		t.Errorf("json name = %q, want %q", name, "automatic_management_enabled")
	}
	if !strings.Contains(jsonTag, "omitempty") {
		t.Errorf("json tag %q must contain omitempty so a nil pointer is left out of the request", jsonTag)
	}

	if got := field.Tag.Get("default"); got != "true" {
		t.Errorf(`default tag = %q, want "true": it must mirror PVWA's default so an omitted attribute plans as automatic`, got)
	}
}

// TestIdsecPamshUpdateAccount_SerializesExplicitFalse checks the serialized form end to end for the
// update model: a pointer to false is sent, so a disabled setting reaches PVWA.
func TestIdsecPamshUpdateAccount_SerializesExplicitFalse(t *testing.T) {
	t.Parallel()

	payload, err := common.SerializeJSONCamel(&IdsecPamshUpdateAccount{
		AccountID: "a1",
		SecretManagement: &IdsecPamshAccountSecretManagement{
			AutomaticManagementEnabled: common.Ptr(false),
			ManualManagementReason:     "reason",
		},
	})
	if err != nil {
		t.Fatalf("SerializeJSONCamel() error = %v", err)
	}

	secretManagement, ok := payload["secretManagement"].(map[string]interface{})
	if !ok {
		t.Fatalf("secretManagement missing or wrong type in %v", payload)
	}
	if value, present := secretManagement["automaticManagementEnabled"]; !present || value != false {
		t.Errorf("automaticManagementEnabled = %v (present=%v), want explicit false", value, present)
	}
	if secretManagement["manualManagementReason"] != "reason" {
		t.Errorf("manualManagementReason = %v, want %q", secretManagement["manualManagementReason"], "reason")
	}
}

// TestIdsecPamshUpdateAccount_OmitsUnsetAutomaticManagement checks that a secret_management block
// without automatic_management_enabled sends no value for it, so PVWA keeps its own default, while
// the reason is still sent.
func TestIdsecPamshUpdateAccount_OmitsUnsetAutomaticManagement(t *testing.T) {
	t.Parallel()

	payload, err := common.SerializeJSONCamel(&IdsecPamshUpdateAccount{
		AccountID:        "a1",
		SecretManagement: &IdsecPamshAccountSecretManagement{ManualManagementReason: "reason"},
	})
	if err != nil {
		t.Fatalf("SerializeJSONCamel() error = %v", err)
	}

	secretManagement, ok := payload["secretManagement"].(map[string]interface{})
	if !ok {
		t.Fatalf("secretManagement missing or wrong type in %v", payload)
	}
	if value, present := secretManagement["automaticManagementEnabled"]; present {
		t.Errorf("automaticManagementEnabled = %v, want it left out when not set", value)
	}
	if secretManagement["manualManagementReason"] != "reason" {
		t.Errorf("manualManagementReason = %v, want %q", secretManagement["manualManagementReason"], "reason")
	}
}

// TestPamshAccountModels_UsernameTags pins the username field across the three account models.
//
// The models are merged into one Terraform schema by their mapstructure tag, so a mismatch yields
// two attributes (username and user_name) for one PVWA field. The json tag sets the wire key only on
// the two models that are sent to PVWA, where PVWA documents the field as userName. The read model is
// never sent, so its json tag stays username and its marshalled output does not change.
func TestPamshAccountModels_UsernameTags(t *testing.T) {
	t.Parallel()

	for name, model := range map[string]interface{}{
		"IdsecPamshAccount":       IdsecPamshAccount{},
		"IdsecPamshAddAccount":    IdsecPamshAddAccount{},
		"IdsecPamshUpdateAccount": IdsecPamshUpdateAccount{},
	} {
		field, ok := reflect.TypeOf(model).FieldByName("Username")
		if !ok {
			t.Fatalf("%s.Username not found", name)
		}
		if got := strings.Split(field.Tag.Get("mapstructure"), ",")[0]; got != "username" {
			t.Errorf("%s mapstructure name = %q, want %q", name, got, "username")
		}
	}

	for name, model := range map[string]interface{}{
		"IdsecPamshAddAccount":    IdsecPamshAddAccount{},
		"IdsecPamshUpdateAccount": IdsecPamshUpdateAccount{},
	} {
		field, _ := reflect.TypeOf(model).FieldByName("Username")
		if got := strings.Split(field.Tag.Get("json"), ",")[0]; got != "user_name" {
			t.Errorf("%s json name = %q, want %q (serialized as userName)", name, got, "user_name")
		}
	}
}
