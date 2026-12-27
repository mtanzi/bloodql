# VAULT-76 A command that is interrupted gives back its login

**Steps.** Send SIGINT, SIGTERM and SIGHUP to `mcp`, `query` and `run` while each holds a login.

**Expected.** The lease is ended first, and the program then ends by the signal.

**Why it exists.** Ctrl C, a logout or an agent program that stops its server left a database user until its lease ended.

**Checked by.** `tools/vault_safety.py`
