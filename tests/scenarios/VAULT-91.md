# VAULT-91 A notification of a failed job does not say where Vault is

**Steps.** Let an export, an import, a backup and a care task fail because Vault cannot be reached.

**Expected.** The card in the window says what Vault said. A notification of the system gets the one sentence for that failure.

**Why it exists.** A notification on a lock screen showed the address of Vault.

**Checked by.** `app/jobs.blood`
