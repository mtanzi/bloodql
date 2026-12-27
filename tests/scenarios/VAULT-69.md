# VAULT-69 A refused path can also be an expired token

**Steps.** Read a path with a token that Vault answers only `permission denied` for.

**Expected.** The hint and the message say that the policy does not allow it or that the token has expired.

**Why it exists.** A Vault that does not say `invalid token` made an expired token look like a policy problem.

**Checked by.** `app/reach.blood`, `app/vault_tests.blood`
