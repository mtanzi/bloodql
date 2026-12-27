# VAULT-38 Both versions of KV give the login, under the usual or own key names

**Steps.** With the type KV, read secrets of version 1 and version 2 with no key names, with both names and with one name, from written answers and from the lab. Read written answers of version 1 whose keys are named `data` and `metadata`, with and without all that marks version 2. Read an answer of a database role with key names set.

**Expected.** Each gives the user and the password under the names asked for, and `username` and `password` where none is given. Only an answer with all of the mark is read as version 2. A database role ignores the key names. Vault gives neither version of KV a lease to renew or end.

**Why it exists.** The two versions put the values at different depths and nobody chooses between them, and many teams name the keys otherwise.

**Checked by.** `app/vault_tests.blood`
