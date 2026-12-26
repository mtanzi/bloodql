# VAULT-13 A held login is reused, renewed or read anew by the time it has left

**Steps.** Ask what is done with leases of an hour, of six seconds and of one second at different times, renewable and not.

**Expected.** Reused while more than a third of its time, or a minute, is left. Then renewed, or read anew when it cannot be renewed. One that is over is read anew.

**Why it exists.** Renewing too late loses the user, and too early asks Vault for nothing.

**Checked by.** `app/vault_lease_tests.blood`
