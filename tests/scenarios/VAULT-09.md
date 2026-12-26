# VAULT-09 A missing token or a Vault that is not there is named

**Steps.** Ask with no token file, an empty one, a blank one, one with two words and one that is too long. Ask with addresses and paths that cannot be read, on a port where nothing listens, and on one that takes the call and says nothing.

**Expected.** Each is `vault-token-file`, `vault-address`, `vault-path` or `vault-unreachable`, and the silent port is given up on in time.

**Why it exists.** Vault is often not signed in to or out of reach, and that must be said rather than waited for.

**Checked by.** `app/vault_tests.blood`
