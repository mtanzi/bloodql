# VAULT-36 A test against a Vault that is cut off stops at the Vault step

**Steps.** Run `bin/lab break vault cut` and click Test connection for a Vault connection. Run `bin/lab fix vault` after it.

**Expected.** The test gives up on Vault, stops at the Vault step with its hint and does not try Sign in.

**Why it exists.** A server that takes a connection and says nothing is what a dropped VPN looks like.

**Checked by.** `app/vault_sign_in_tests.blood` through `tools/vault_sign_in.py`
