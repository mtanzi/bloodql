# VAULT-46 A Vault on another computer is sent only a Vault token

**Steps.** For a Vault address that is not this computer, name a token file that holds one word, an API key, a private key of several lines, and fake tokens in the newer and the older formats.

**Expected.** Only the fake tokens are sent on. Every other file is the failure `vault-token-file`, which says that it does not hold a Vault token and to run `vault login`, and no message or hint has anything of the file in it.

**Why it exists.** A token file that pointed at an API key sent the key to the Vault address.

**Checked by.** `app/vault_tests.blood`
