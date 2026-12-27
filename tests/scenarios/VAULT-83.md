# VAULT-83 A Vault that says nothing is waited for once while a login is held

**Steps.** Hold a login in the last third of its lease, against a stand-in that never answers, and open six tabs of the connection at once.

**Expected.** All six get the held login after one wait, and Vault is asked once.

**Why it exists.** Each tab repeated the whole attempt after the one before it, so the sixth failed although the login had been valid all along.

**Checked by.** `tools/vault_held.py`, which needs no lab
