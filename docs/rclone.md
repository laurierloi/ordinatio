# Syncing with rclone

`ord` works on a folder, and something has to carry that folder between machines. Usually this is
the desktop program of Google Drive or Dropbox. Where there is none, as for Google Drive on Linux,
or on a server or in a cloud container, `ord sync` can do it through [rclone](https://rclone.org),
which reaches Google Drive, Dropbox, OneDrive, S3, SFTP and many others.

**Use one or the other on a machine.** A folder that a desktop program already syncs needs no remote.
Other machines may use the desktop program on the same cloud folder.

## Set up

1. Install rclone (tested with 1.76; 1.60 passed the same tests on a plain folder), and set up the account with `rclone config`. The account and its keys stay in
   rclone's configuration; `ord` never sees them. For a machine without a browser, rclone describes
   [other ways](https://rclone.org/remote_setup/).
2. Try it: `rclone lsf gdrive:` shows the top folders.
3. For a new Scriptorium, or to join one from another machine:

       ord init ~/Scriptorium --config ~/my-scriptorium --as user:me --remote gdrive:Scriptorium

   For a folder that `ord` already uses:

       ord remote set gdrive:Scriptorium
       ord sync

`ord sync --watch` then sends each edit at once and asks the remote every 60 seconds
(`--every <seconds>`). `ord sync --local` leaves the remote out. `ord remote` shows what is set, and
`ord remote off` ends it without deleting anything.

### Google Drive

- **Make your own client ID.** rclone's shared one
  [stops working during 2026](https://rclone.org/drive/#making-your-own-client-id); that page has the steps.
- **Choose the scope `drive`.** With `drive.file`, rclone does not see files that you add in the
  Drive app or on the web.
- To work inside one folder, give its ID as `root_folder_id` in `rclone config`.

## What it does

- Below the remote folder, `ord` uses only `files/` and `.ordinatio/`. Everything else there is left alone.
- Edits, new files, moves and deletions made on the remote, for example on a phone, arrive as if they
  had been made on this machine. If both sides changed a file, both versions are kept, and
  `ord diff` and `ord resolve` work as usual.
- If most files are suddenly missing on the remote, nothing is deleted here until you run
  `ord sync --confirm-deletes`.
- A file that `ord` refuses to store, for example because it holds a password, is not sent.
- Without a connection, edits are stored locally and sent later.

Everyone who can open the remote folder can read all documents in it, whatever their `visibility` says.

## Problems

| Message | Meaning |
| --- | --- |
| `RemoteFailed` | rclone reported an error, which is shown. Try `rclone lsf <remote>`. |
| `RemoteGone` | The folder was moved, renamed or emptied. Nothing was changed. |
| `MachineNameTaken` | Two computers use the same `--machine` name. Run `ord init` on one of them with a new name. |
| `DoubledFile` | Google Drive holds two files with one name. Rename or delete one there. |
| `OtherInstance` | The remote folder belongs to a different Scriptorium. |

`ORD_RCLONE` names another `rclone` program. Its own settings, such as `RCLONE_CONFIG` or
`RCLONE_BWLIMIT`, work as usual. Google's own documents (Docs, Sheets) are left out.
