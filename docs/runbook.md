# Runbook: backup and recovery

`deploy/drill.sh` rehearses this with a throwaway database. Run it after every upgrade of
PostgreSQL, and rehearse with a real backup twice a year.

## What to keep

| What | How | Without it |
| --- | --- | --- |
| Database | `deploy/backup.sh` every night, and the log archive (`wal`) all the time | Everything is lost |
| Objects | Versioning in the bucket, and a copy in another place (`mc mirror`) | Texts are lost |
| `key_file` | By hand, **not** beside the objects | All encrypted objects are lost |
| `<data>/keys`, `<data>/secrets` | Not needed | Everyone signs in again; secrets are entered again |
| Scriptorium repository | It is a Git repository | Rights and rules are lost |

Copy the backups and the log archive to another machine. Keep backups for 30 days, and
the log archive back to the oldest one. Someone who can read a backup can read every
document; with `key_file` in use, they also need that file.

Order matters: objects are written before the database refers to them, and removed at
least `garbage_hours` after. So copy the database first and the objects after it, and
set `garbage_hours` higher than the time between two copies of the bucket.

## Check

    ordinatio-server fsck        # exit code 1 means that something is missing

It compares the database with the storage and changes nothing. Run it every week.

## Going back to a moment

After a wrong deletion of many documents, or damage to the database:

1. Stop the server. Leave the storage as it is: it also holds newer objects, which do no harm.
2. Check the backup: `sha256sum -c SHA256SUMS`.
3. Unpack `base.tar.gz` into an empty data folder with mode 700, `pg_wal.tar.gz` into its
   `pg_wal`, and create an empty file `recovery.signal` there.
4. Start PostgreSQL with

       restore_command = 'cp /wal/%f %p'
       recovery_target_time = '2026-12-25 01:20:00+00'
       recovery_target_action = 'promote'

5. Run `ordinatio-server fsck`. For each missing object, restore its version in the bucket, or copy it from
   the mirror. The backup's `objects.txt` lists what must be there.
6. End all sessions, because the way back may have undone a suspension:

       UPDATE principals SET token_epoch = token_epoch + 1000;

7. Compare the rights with the repository, and correct them:
   `ord admin diff`, then `ord admin apply`.
8. **Erase again what was erased since that moment.** Look for `hard_purge` in the log of the
   damaged database, if it can still be read. Do the same for revoked shares (`unshare`).
9. Start the server. Mounted folders get the older texts, and edits that were not sent yet
   show up as conflicts.

## One document

A person can do this alone. `ord log <path>` lists the versions, also of a deleted document, and
`ord show <path> --version <id>` prints one. `ord restore <path>` brings back a deleted document, and
with `--version <id>` an older text. Nothing is lost by it, because restoring adds a version.

## If a key leaks

- **Signing key:** `ordinatio-server keys new`, delete the leaked file from `<data>/keys`, restart.
  Tokens signed with it end immediately, and sessions renew themselves.
- **Object key:** add a line with `ordinatio-server object-key <name>` at the top of `key_file`,
  run `ordinatio-server rewrap` until it prints 0, then remove the old line.
- **Database or storage password:** change it there and in `secrets/`, then restart.
- **A person's or agent's token:** `ord admin suspend <principal>`, and `--off` later.

## Erasing for good

`ord purge <uri> --confirm` removes every version and leaves a marker without content. With `key_file`,
the object's own key is destroyed as well, so copies of the object are unreadable. Backups
of the database still hold that wrapped key until they expire: 30 days in the plan above.
