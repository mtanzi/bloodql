# VAULT-39 A KV secret without a named key says which key was not found

**Steps.** Read KV secrets that lack one key, both keys, or hold no text under one, in both versions, from written answers and from the lab.

**Expected.** The failure is that of a secret without a login. Its hint names the key that was not found, or that holds no text, and never a value. A token written where a key name goes is not repeated.

**Why it exists.** A mistyped key name looks like a wrong secret unless the name is said.

**Checked by.** `app/vault_tests.blood`
