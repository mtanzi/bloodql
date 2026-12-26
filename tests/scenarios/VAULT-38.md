# VAULT-38 Both versions of KV give the login, under the usual or own key names

**Steps.** Read KV version 1 and version 2 secrets with no key names, with both names and with one name, from written answers and from the lab. Read an answer of a database role with key names set.

**Expected.** Each gives the user and the password under the names asked for, and `username` and `password` where none is given. A database role ignores the key names. Neither version of KV has a lease to renew or end.

**Why it exists.** The two versions put the values at different depths, and many teams name the keys otherwise.

**Checked by.** `app/vault_tests.blood`
