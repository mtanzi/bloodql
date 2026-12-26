# CONN-32 A saved connection records where its login comes from

**Steps.** Save a connection for each source, which is a password, a command and Vault, and read the file again. Read a file from before there was a choice, and one with a source that is not understood.

**Expected.** Each comes back as it was saved. An older file, or an unknown source, means Command when there is a command and Password when there is none. Only the settings of Vault are in the file, never a token or a password.

**Why it exists.** Logins from Vault need their settings kept, and nothing about the files people already have may change.

**Checked by.** `app/connection.blood`
