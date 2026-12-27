# VAULT-51 A token written in any field of Vault is not saved and not repeated

**Steps.** Write a token, in the newer and the older shape, into the secret path, the address, the namespace, the token file, the CA certificate and each key name. Save, and connect with a file written by hand.

**Expected.** The form refuses it and empties the field after another way to sign in is chosen. The client refuses it before anything is sent. No message has it.

**Why it exists.** Only the token file was looked at, so a token pasted elsewhere was saved and said in messages.

**Checked by.** `app/form.blood` and `app/vault_tests.blood`
