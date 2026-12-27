# VAULT-54 Over plain HTTP localhost is 127.0.0.1

**Steps.** Listen on the same port of 127.0.0.1 and of ::1 and connect with `http://localhost`. Then listen on ::1 only.

**Expected.** The token goes to 127.0.0.1 only. With nothing there, the connection fails.

**Why it exists.** Another user of the computer could listen on ::1 and get the token.

**Checked by.** `tools/vault_safety.py`
