# VAULT-81 The sample policy of the help works

**Steps.** Give a token the policy from the help, with the role of the lab, and read each type of secret, look the token up, renew a lease and revoke it.

**Expected.** All of it is allowed.

**Why it exists.** A policy that is copied from the help and does not work sends people to whoever runs their Vault for nothing.

**Checked by.** `tools/vault.py`
