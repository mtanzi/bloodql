# VAULT-60 A held login that the database refuses is read anew

**Steps.** Hold a login, drop its user in the database and open another session.

**Expected.** The new session works with a new user, and so does the first one at its next query.

**Why it exists.** A login that had been taken back was used again until its lease ran out by the local clock.

**Checked by.** `app/vault_share_tests.blood` through `tools/vault_lease.py shares`
