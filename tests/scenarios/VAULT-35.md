# VAULT-35 A test of a connection with a password has no Vault step

**Steps.** Click Test connection with the right and with a wrong password.

**Expected.** The steps are Network and Sign in as before, without a Vault step.

**Why it exists.** Vault must not change what other connections show.

**Checked by.** `app/vault_sign_in_tests.blood` through `tools/vault_sign_in.py`
