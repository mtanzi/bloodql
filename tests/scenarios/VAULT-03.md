# VAULT-03 A wrong path is a clear failure

**Steps.** Read a role that does not exist, a secret that does not exist and an engine that does not exist. Read with a wrong token.

**Expected.** Each is refused with a status of 400, 403 or 404 and a list of errors, and no login. A missing role or engine is named. A secret that does not exist is a 404 with an empty list, which is how Vault answers.

**Why it exists.** The client has to tell a wrong path from a login, so the lab has to fail the way Vault does.

**Checked by.** `tools/vault.py`
