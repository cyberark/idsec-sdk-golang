//go:build (e2e && pamsh) || e2e

// Package pamsh holds E2E testutils against CyberArk PAS via PVWA. These testutils call a real PVWA
// base URL over TLS; run them only in an environment that trusts that endpoint (for example a
// container with your corporate CA / client cert installed). See testutils/e2e/README.md for env vars.
package pamsh

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cyberark/idsec-sdk-golang/pkg/common"
	pamshaccounts "github.com/cyberark/idsec-sdk-golang/pkg/services/pamsh/pamshaccounts"
	accountsmodels "github.com/cyberark/idsec-sdk-golang/pkg/services/pamsh/pamshaccounts/models"
	pamshsafes "github.com/cyberark/idsec-sdk-golang/pkg/services/pamsh/pamshsafes"
	"github.com/cyberark/idsec-sdk-golang/tests/e2e/framework"
)

// TestPamshAccountLifecycleInDedicatedSafe creates a dedicated safe, creates an account in it,
// updates the account, reads it back via Get, and registers both for framework cleanup (LIFO).
// Requires: IDSEC_E2E_PVWA_* (see framework auth_providers).
func TestPamshAccountLifecycleInDedicatedSafe(t *testing.T) {
	framework.Run(t, func(ctx *framework.TestContext) {
		framework.LogSection(t, "Test: pamsh account lifecycle in dedicated safe")

		safe := createPamshTestSafe(t, ctx, "E2E PAMSH dedicated safe for account lifecycle", "e2e-pamsh-acc-safe")
		t.Logf("Safe created: %s (ID: %s)", safe.SafeName, safe.SafeID)

		accountsSvc := pamshAccountsService(t, ctx)

		accountName := framework.RandomResourceName("e2e-account")
		t.Logf("Creating account in safe %q: %s", safe.SafeName, accountName)

		account := createPamshTestAccount(t, ctx, accountsSvc, &accountsmodels.IdsecPamshAddAccount{
			SafeName:   safe.SafeName,
			Name:       accountName,
			Username:   "e2e-test-user",
			Address:    "e2e-test.example.com",
			PlatformID: pamshE2EActivePlatformID,
			Secret:     "TestPassword123!",
		})
		assert.Equal(t, accountName, account.Name)
		assert.Equal(t, "e2e-test-user", account.Username)
		t.Logf("Account created: %s (ID: %s)", account.Name, account.AccountID)

		t.Log("Updating account address...")
		updated, err := accountsSvc.Update(&accountsmodels.IdsecPamshUpdateAccount{
			AccountID: account.AccountID,
			Address:   "updated.example.com",
		})
		require.NoError(t, err, "Failed to update account")
		require.NotNil(t, updated)
		assert.Equal(t, "updated.example.com", updated.Address)
		// An update that leaves the username unset must not clear it.
		assert.Equal(t, "e2e-test-user", updated.Username, "address-only update changed the username")

		retrieved, err := accountsSvc.Get(&accountsmodels.IdsecPamshGetAccount{
			AccountID: account.AccountID,
		})
		require.NoError(t, err, "Failed to retrieve account after update")
		assert.Equal(t, "updated.example.com", retrieved.Address)
		assert.Equal(t, "e2e-test-user", retrieved.Username)

		// The username is PATCHed as /userName, the name PVWA documents.
		t.Log("Updating account username...")
		updated, err = accountsSvc.Update(&accountsmodels.IdsecPamshUpdateAccount{
			AccountID: account.AccountID,
			Username:  "e2e-test-user-updated",
		})
		require.NoError(t, err, "Failed to update account username")
		assert.Equal(t, "e2e-test-user-updated", updated.Username)

		retrieved = getPamshAccount(t, accountsSvc, account.AccountID)
		assert.Equal(t, "e2e-test-user-updated", retrieved.Username)
		assert.Equal(t, "updated.example.com", retrieved.Address, "username-only update changed the address")
		t.Log("Account lifecycle steps completed; safe and account cleanup run via framework")
	}, pamshsafes.ServiceConfig, pamshaccounts.ServiceConfig)
}

// TestPamshAccountPlatformAccountPropertiesKeepCase creates an account with platform account properties,
// updates one of them, and reads the account back via Get. The property names are case-sensitive PVWA names
// (e.g. "Location"), so they must be sent and returned exactly as given.
// Requires: IDSEC_E2E_PVWA_* (see framework auth_providers).
func TestPamshAccountPlatformAccountPropertiesKeepCase(t *testing.T) {
	framework.Run(t, func(ctx *framework.TestContext) {
		framework.LogSection(t, "Test: pamsh account platform account properties keep their case")

		safe := createPamshTestSafe(t, ctx, "E2E PAMSH dedicated safe for platform account properties", "e2e-pamsh-props-safe")
		accountsSvc := pamshAccountsService(t, ctx)

		// Location and OwnerName are optional properties of the WinServerLocal platform.
		account := createPamshTestAccount(t, ctx, accountsSvc, &accountsmodels.IdsecPamshAddAccount{
			SafeName:   safe.SafeName,
			Name:       framework.RandomResourceName("e2e-account"),
			Username:   "e2e-test-user",
			Address:    "e2e-test.example.com",
			PlatformID: "WinServerLocal",
			Secret:     "TestPassword123!",
			PlatformAccountProperties: map[string]interface{}{
				"Location":  "IT",
				"OwnerName": "MSSPAdmin",
			},
		})
		assert.Equal(t, map[string]interface{}{"Location": "IT", "OwnerName": "MSSPAdmin"}, account.PlatformAccountProperties)

		updated, err := accountsSvc.Update(&accountsmodels.IdsecPamshUpdateAccount{
			AccountID: account.AccountID,
			PlatformAccountProperties: map[string]interface{}{
				"Location":  "FR",
				"OwnerName": "MSSPAdmin",
			},
		})
		require.NoError(t, err, "Failed to update account")
		assert.Equal(t, map[string]interface{}{"Location": "FR", "OwnerName": "MSSPAdmin"}, updated.PlatformAccountProperties)

		retrieved, err := accountsSvc.Get(&accountsmodels.IdsecPamshGetAccount{AccountID: account.AccountID})
		require.NoError(t, err, "Failed to retrieve account")
		assert.Equal(t, map[string]interface{}{"Location": "FR", "OwnerName": "MSSPAdmin"}, retrieved.PlatformAccountProperties)
	}, pamshsafes.ServiceConfig, pamshaccounts.ServiceConfig)
}

const (
	pamshE2EManualReason        = "Secret is managed by Terraform"
	pamshE2EManualReasonChanged = "Reason changed by Terraform"
)

// getPamshAccount reads the account back through the SDK (decoded model).
func getPamshAccount(t *testing.T, svc *pamshaccounts.IdsecPamshAccountsService, accountID string) *accountsmodels.IdsecPamshAccount {
	t.Helper()
	account, err := svc.Get(&accountsmodels.IdsecPamshGetAccount{AccountID: accountID})
	require.NoError(t, err, "Failed to read account back from PVWA")
	require.NotNil(t, account)
	return account
}

// checkPamshSecretManagement reads the account back and asserts the stored automatic-management
// flag. The assertion is non-fatal, so the remaining steps and cases still run and one run reports
// every mismatch. It returns the stored block, or an empty one when PVWA returned none, for
// assertions on the reason.
func checkPamshSecretManagement(t *testing.T, svc *pamshaccounts.IdsecPamshAccountsService, accountID string, wantAutomatic bool, step string) *accountsmodels.IdsecPamshAccountSecretManagement {
	t.Helper()
	account := getPamshAccount(t, svc, accountID)
	if !assert.NotNil(t, account.SecretManagement, "%s: PVWA returned no secretManagement block", step) {
		return &accountsmodels.IdsecPamshAccountSecretManagement{}
	}
	stored := account.SecretManagement
	assert.Equal(t, common.Ptr(wantAutomatic), stored.AutomaticManagementEnabled,
		"%s: unexpected automaticManagementEnabled (stored reason=%q)", step, stored.ManualManagementReason)
	return stored
}

// newManagementTestAccount builds the create request shared by the secret management tests.
// Every account gets a unique address: several accounts live in one safe, and a PVWA configured to
// block duplicate accounts (same safe, address, username and platform) would otherwise answer 409
// and make these tests fail for a reason unrelated to secret management.
func newManagementTestAccount(safeName, namePrefix string, sm *accountsmodels.IdsecPamshAccountSecretManagement) *accountsmodels.IdsecPamshAddAccount {
	name := framework.RandomResourceName(namePrefix)
	return &accountsmodels.IdsecPamshAddAccount{
		SafeName:         safeName,
		Name:             name,
		Username:         "e2e-test-user",
		Address:          name + ".example.com",
		PlatformID:       pamshE2EActivePlatformID,
		Secret:           "TestPassword123!",
		SecretManagement: sm,
	}
}

// TestPamshAccountCreateManagementModes creates accounts with and without secret management and
// checks what PVWA stored: no block stays automatic (PVWA's default), and automatic management
// disabled, with or without a reason, is stored as manual. One safe is shared by all cases, and a
// mismatch in one case does not stop the others.
func TestPamshAccountCreateManagementModes(t *testing.T) {
	framework.Run(t, func(ctx *framework.TestContext) {
		framework.LogSection(t, "Test: pamsh account create with each secret management mode")

		safe := createPamshCPMTestSafe(t, ctx, "E2E PAMSH safe for secret management create modes", "e2e-pamsh-mgmt")
		accountsSvc := pamshAccountsService(t, ctx)

		cases := []struct {
			name             string
			secretManagement *accountsmodels.IdsecPamshAccountSecretManagement
			wantAutomatic    bool
			wantReason       string
			wantAnyReason    bool // PVWA fills in a placeholder reason when none is sent
		}{
			{
				name:             "no block keeps the PVWA default (automatic)",
				secretManagement: nil,
				wantAutomatic:    true,
			},
			{
				name: "manual with reason",
				secretManagement: &accountsmodels.IdsecPamshAccountSecretManagement{
					AutomaticManagementEnabled: common.Ptr(false),
					ManualManagementReason:     pamshE2EManualReason,
				},
				wantAutomatic: false,
				wantReason:    pamshE2EManualReason,
			},
			{
				name:             "manual without reason",
				secretManagement: &accountsmodels.IdsecPamshAccountSecretManagement{AutomaticManagementEnabled: common.Ptr(false)},
				wantAutomatic:    false,
				wantAnyReason:    true,
			},
		}

		for _, tc := range cases {
			t.Logf("Case: %s", tc.name)
			// Helpers get the outer t on purpose: cleanup closures run after this loop and must not
			// log through a finished subtest.
			account := createPamshTestAccount(t, ctx, accountsSvc, newManagementTestAccount(safe.SafeName, "e2e-mgmt", tc.secretManagement))

			stored := checkPamshSecretManagement(t, accountsSvc, account.AccountID, tc.wantAutomatic, tc.name)
			if tc.wantReason != "" {
				assert.Equal(t, tc.wantReason, stored.ManualManagementReason, "%s: stored reason", tc.name)
			}
			if tc.wantAnyReason {
				// A manual account always carries a reason, so an empty one means PVWA stored nothing.
				assert.NotEmpty(t, stored.ManualManagementReason, "%s: a manual account must have a reason", tc.name)
			}
		}
	}, pamshsafes.ServiceConfig, pamshaccounts.ServiceConfig)
}

// TestPamshAccountManagementLifecycle takes one account through every secret_management change a
// Terraform user can make, reading it back from PVWA after each step:
//
//  1. create with defaults       -> automatic
//  2. switch to manual + reason  -> manual (the reason is new, so this also checks `replace` works
//     for a property the account doesn't have yet)
//  3. apply the same config      -> still manual, nothing changes (no permanent Terraform diff)
//  4. change only the reason     -> new reason, still manual
//  5. switch back to automatic   -> automatic, and PVWA clears the reason by itself
func TestPamshAccountManagementLifecycle(t *testing.T) {
	framework.Run(t, func(ctx *framework.TestContext) {
		framework.LogSection(t, "Test: pamsh account secret management lifecycle")

		safe := createPamshCPMTestSafe(t, ctx, "E2E PAMSH safe for secret management lifecycle", "e2e-pamsh-life")
		accountsSvc := pamshAccountsService(t, ctx)
		account := createPamshTestAccount(t, ctx, accountsSvc, newManagementTestAccount(safe.SafeName, "e2e-life", nil))

		update := func(step string, sm *accountsmodels.IdsecPamshAccountSecretManagement) {
			t.Helper()
			t.Logf("Step: %s", step)
			_, err := accountsSvc.Update(&accountsmodels.IdsecPamshUpdateAccount{
				AccountID:        account.AccountID,
				SecretManagement: sm,
			})
			assert.NoError(t, err, "%s: PVWA rejected the update", step)
		}

		checkPamshSecretManagement(t, accountsSvc, account.AccountID, true, "1 create with defaults")

		manual := &accountsmodels.IdsecPamshAccountSecretManagement{
			AutomaticManagementEnabled: common.Ptr(false),
			ManualManagementReason:     pamshE2EManualReason,
		}

		update("2 switch to manual with reason", manual)
		stored := checkPamshSecretManagement(t, accountsSvc, account.AccountID, false, "2 switch to manual with reason")
		assert.Equal(t, pamshE2EManualReason, stored.ManualManagementReason, "2: stored reason")

		update("3 re-apply identical config", manual)
		stored = checkPamshSecretManagement(t, accountsSvc, account.AccountID, false, "3 re-apply identical config")
		assert.Equal(t, pamshE2EManualReason, stored.ManualManagementReason, "3: stored reason")

		update("4 change only the reason", &accountsmodels.IdsecPamshAccountSecretManagement{
			AutomaticManagementEnabled: common.Ptr(false),
			ManualManagementReason:     pamshE2EManualReasonChanged,
		})
		stored = checkPamshSecretManagement(t, accountsSvc, account.AccountID, false, "4 change only the reason")
		assert.Equal(t, pamshE2EManualReasonChanged, stored.ManualManagementReason, "4: stored reason")

		update("5 switch back to automatic", &accountsmodels.IdsecPamshAccountSecretManagement{AutomaticManagementEnabled: common.Ptr(true)})
		stored = checkPamshSecretManagement(t, accountsSvc, account.AccountID, true, "5 switch back to automatic")
		assert.Empty(t, stored.ManualManagementReason, "5: PVWA must clear the reason when automatic management is re-enabled")
	}, pamshsafes.ServiceConfig, pamshaccounts.ServiceConfig)
}
