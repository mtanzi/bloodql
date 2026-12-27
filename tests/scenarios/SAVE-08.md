# SAVE-08 The file of the connections is only for its owner

**Steps.** Save connections, and save them again over a file that others can read.

**Expected.** Both times the file has mode 0600.

**Why it exists.** It names where Vault is and was made with mode 0644.

**Checked by.** `app/store.blood`
