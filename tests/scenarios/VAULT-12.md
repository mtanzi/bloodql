# VAULT-12 A Vault that says a little now and then is given up on

**Steps.** Ask a stand-in that sends a header every two seconds and never ends.

**Expected.** After 20 seconds it is `vault-unreachable`.

**Why it exists.** Every single read is in time, so only a limit on all of it keeps the app from waiting for ever.

**Checked by.** `app/vault_env_tests.blood` through `tools/vault_client.py`
