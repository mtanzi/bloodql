# VAULT-72 A refused renewal is said once and tried again after a new token

**Steps.** Hold a login whose renewal Vault refuses. Then change the token file.

**Expected.** BloodQL says once that Vault would not renew. It does not ask again until the token file changes, and then asks once more.

**Why it exists.** A refused renewal was final and silent, so a session died at the end of its first lease without a reason.

**Checked by.** `app/vault_lease_tests.blood` through `tools/vault_lease.py`
