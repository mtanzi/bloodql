# VAULT-80 The program cannot answer anybody with a password from Vault

**Steps.** Build the program and look for the engine that asks Vault and answers with the login.

**Expected.** It is not there. The tests add it to their own build.

**Why it exists.** A way that hands a password to the layer of the window only has to be called once to be a leak.

**Checked by.** `tools/vault_safety.py`
