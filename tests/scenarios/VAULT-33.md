# VAULT-33 A test of a good Vault connection passes every step and leaves no database user

**Steps.** Choose Sign in with Vault with a dynamic role and click Test connection. Look for the database user it signed in as.

**Expected.** Vault, Network and Sign in pass, in this order, and the user is gone from the database.

**Why it exists.** A test must say that the whole way works and must not leave users behind.

**Checked by.** `app/vault_sign_in_tests.blood` through `tools/vault_sign_in.py`
