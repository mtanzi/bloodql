# VAULT-84 After a failure the held login is given at once

**Steps.** After Vault failed to renew a held login, open a tab before it is time to ask again, and one while somebody else asks again.

**Expected.** Both get the held login at once.

**Why it exists.** A login that works was kept waiting for a Vault that does not.

**Checked by.** `tools/vault_held.py`, which needs no lab
