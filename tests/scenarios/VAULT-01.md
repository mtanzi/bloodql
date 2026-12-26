# VAULT-01 Vault starts with the lab

**Steps.** Run `bin/lab up vault` twice, then `bin/lab status`.

**Expected.** Both runs succeed. The list shows `vault` as up with its address, and it listens on 127.0.0.1 only.

**Why it exists.** Signing in with Vault has to be tested without a real Vault.

**Checked by.** `tools/vault.py`
