# VAULT-44 A test of the connection names the missing key

**Steps.** Click Test connection for a KV connection whose key name is not in the secret, in both versions.

**Expected.** The test stops at the Vault step, the hint names the key that was not found and what to check, no value is shown and Sign in is not tried.

**Why it exists.** The person who tests is the one who can correct the name.

**Checked by.** `app/vault_sign_in_tests.blood` through `tools/vault_sign_in.py`, and `app/reach.blood` for the words
