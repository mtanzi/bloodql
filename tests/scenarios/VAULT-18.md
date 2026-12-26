# VAULT-18 A lease that is over or cannot be renewed gives way to a new login

**Steps.** Move the clock into the last minute of a lease that a stand-in refuses to renew. Move it past a lease of the real Vault.

**Expected.** A new login both times. The stand-in was asked once to renew for the role's time, and both of its leases were ended.

**Why it exists.** A refused renewal must not leave the person with a user that is about to vanish.

**Checked by.** `app/vault_lease_tests.blood` through `tools/vault_lease.py`
