# VAULT-11 An expired token and a policy are told apart

**Steps.** Ask the lab's Vault with a token that has run out and with one whose policy allows nothing.

**Expected.** The first is `vault-token` and the second `vault-denied`.

**Why it exists.** One is mended by signing in again and the other is not.

**Checked by.** `app/vault_env_tests.blood` through `tools/vault_client.py`
