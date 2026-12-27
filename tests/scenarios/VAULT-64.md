# VAULT-64 Only a shared login is waited for

**Steps.** Ask a slow Vault twice at once for a static login of one connection.

**Expected.** Both answers come after the time of one.

**Why it exists.** Sessions waited for each other also for logins that are never shared.

**Checked by.** `app/vault_share_tests.blood` through `tools/vault_lease.py shares`
