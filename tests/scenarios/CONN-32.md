# CONN-32 A saved connection records where its login comes from

**Steps.** Save a connection for each source, which is a password, a command and Vault, and read the file again. Read a file from before there was a choice, and one with a source that is not understood. Connect with that one.

**Expected.** Each comes back as it was saved. An older file means Command when there is a command and Password when there is none. A source that only a newer version knows is written back as it was, and connecting says that the connection was made by a newer version and reaches no server. Only the settings of Vault are in the file, never a token or a password.

**Why it exists.** Logins from Vault need their settings kept, and nothing about the files people already have may change.

**Checked by.** `app/connection.blood`
