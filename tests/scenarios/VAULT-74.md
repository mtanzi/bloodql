# VAULT-74 A Vault at an IPv6 address is reached, and this computer is one thing

**Steps.** Ask `http://[::1]`, `http://127.0.0.2`, addresses of other computers over plain HTTP and addresses with brackets around something else.

**Expected.** Every loopback address is taken over plain HTTP, other computers need https, brackets hold an IPv6 address only, and the header `Host` has the brackets.

**Why it exists.** `http://[::1]:8200` could not be read, and `http://127.0.0.2` was told to use https.

**Checked by.** `app/vault_tests.blood`, `tools/vault_safety.py`
