# VAULT-71 A lease that comes without a login is given back

**Steps.** Read a path whose answer has a lease but no user and password.

**Expected.** The failure is that of a secret without a login, and the lease is ended.

**Why it exists.** One lease was left behind for each attempt, for example with a role that gives keys or certificates.

**Checked by.** `tools/vault_safety.py`
