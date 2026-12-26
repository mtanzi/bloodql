# VAULT-26 Static roles and KV secrets sign in with the user from Vault

**Steps.** Open connections with a static role and with a KV secret on PostgreSQL, and with a KV secret on MySQL and ClickHouse.

**Expected.** Each session is the user that Vault gave.

**Why it exists.** Every engine reads the user in its own place.

**Checked by.** `app/vault_sign_in_tests.blood` through `tools/vault_sign_in.py`
