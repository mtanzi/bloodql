# VAULT-87 A refused revoke is said once, and no message takes the place of another

**Steps.** Disconnect three times with a token that may not end leases, then with a token that ends soon, then from a Vault that cannot be asked.

**Expected.** The refusal is said once for each token. The token that ends soon and the lease that stays are both said. What could not be asked is said each time.

**Why it exists.** People on the default policy got the same warning again and again, and it hid that the token was about to end.

**Checked by.** `tools/vault_held.py`, which needs no lab
