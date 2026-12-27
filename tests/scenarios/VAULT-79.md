# VAULT-79 A password from Vault is not in the environment of pg_dump

**Steps.** Back up a Vault connection and one with a typed password, with a stand-in for `pg_dump` that notes its environment and descriptor 3.

**Expected.** For Vault the environment has no `PGPASSWORD` and the service file on descriptor 3 has the password. A typed password goes as before.

**Why it exists.** Other programs of the same person can read the environment of a running backup.

**Checked by.** `app/vault_sign_in_tests.blood` through `tools/vault_sign_in.py`
