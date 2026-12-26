# VAULT-32 No token and no password is logged, saved or said

**Steps.** Sign in with a dynamic role, a static role and a KV secret, then fail in every way, also with a Vault that repeats the token and a password in its answer. Search the logs, the saved files and every message.

**Expected.** Neither the token nor a password is anywhere. A file that is not a token is not sent, and a token written where the path of its file goes is not repeated.

**Why it exists.** Logs and messages travel into reports and to agents.

**Checked by.** `app/vault_sign_in_tests.blood` through `tools/vault_sign_in.py`, and `tools/vault_secrets.py`
