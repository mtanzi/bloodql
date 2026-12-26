# VAULT-47 A Vault on this computer takes a token with a chosen id

**Steps.** For a Vault address on this computer, name a token file that holds a token with an id somebody chose, such as `root` or the one of the lab, and then files of two lines, of two words and with nothing in them.

**Expected.** The chosen ids are sent on. The other files are the failure `vault-token-file`.

**Why it exists.** A dev server is often started with a chosen token id, and Vault does not let such an id begin as its own tokens do.

**Checked by.** `app/vault_tests.blood`
