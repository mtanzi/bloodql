# VAULT-04 A broken Vault can be fixed

**Steps.** Cut off, stop and slow down the lab's Vault, and fix it after each. Try to give it an expired certificate.

**Expected.** A Vault that is cut off or stopped shows as down. After each fix a new user and the static user sign in. The certificate is refused, since it has none.

**Why it exists.** A Vault that does not answer is something the app has to cope with, and it forgets everything when it stops.

**Checked by.** `tools/vault.py`
