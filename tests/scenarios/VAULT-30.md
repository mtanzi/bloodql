# VAULT-30 A connection from somebody else never signs in with Vault

**Steps.** Import a file that has Vault settings, also unused ones, and paste a link that names some.

**Expected.** Each comes in as a connection with a password and no setting of Vault. What the other BloodQL on this computer saved keeps its settings.

**Why it exists.** A file written by hand or by an older version can still ask for the token of whoever opens it.

**Checked by.** `app/sharing.blood`
