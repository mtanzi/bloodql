# VAULT-65 A login stays for the next session for a moment

**Steps.** Query with one session, close it, query with another and close that.

**Expected.** Both have the same user, and it is gone within seconds after the last one.

**Why it exists.** One session after another must not make a user each, and the last one must not leave one behind.

**Checked by.** `app/vault_share_tests.blood` through `tools/vault_lease.py shares`
