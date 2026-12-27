#!/bin/bash
# Rehearses docs/runbook.md with a throwaway database on this computer: installation,
# a backup, an accident, and the way back to the moment before it. Needs PostgreSQL's
# programs and a release build with --features ordinatio-cli/postgres.
#   deploy/drill.sh [<folder with initdb and pg_ctl>]
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
pg=${1:-$(ls -d /usr/lib/postgresql/*/bin | tail -1)}
export PATH="$here/target/release:$pg:$PATH"
t=$(mktemp -d); chmod 755 "$t"; mkdir "$t/wal" "$t/pg" "$t/backups"
# PostgreSQL refuses to run as root.
if [ "$(id -u)" = 0 ]; then chown -R postgres "$t/wal" "$t/pg" "$t/backups"; as() { su postgres -s /bin/bash -c "PATH='$PATH' $*"; }; else as() { bash -c "$*"; }; fi
finish() { as "pg_ctl -D $t/pg/data -m immediate stop" >/dev/null 2>&1 || true; as "pg_ctl -D $t/pg/restored -m immediate stop" >/dev/null 2>&1 || true; rm -rf "$t"; }
trap finish EXIT
step() { printf '\n== %s\n' "$*"; }
start() { as "pg_ctl -w -D $1 -l $t/pg/log -o \"-c listen_addresses= -c unix_socket_directories=$t/pg $2\" start" >/dev/null; }
db="host=$t/pg dbname=ordinatio"

step "1. Database with an archive of all changes"
as "initdb -D $t/pg/data -A trust -U postgres" >/dev/null
start "$t/pg/data" "-c archive_mode=on -c wal_level=replica -c archive_command='test ! -f $t/wal/%f && cp %p $t/wal/%f'"
createdb -h "$t/pg" -U postgres ordinatio
ord admin setup --db "$db user=postgres"
psql -q -h "$t/pg" -U postgres ordinatio -v app="'a'" -v maint="'b'" -v auth="'c'" -v admin="'d'" -f "$here/deploy/logins.sql"

step "2. Identities, keys and settings"
cp -r "$here/examples/scriptorium-personal" "$t/scriptorium"
sed -i 's/^    bundles: \[maintainer\]/&\n    capabilities: ["admin:iam", "admin:audit"]/' "$t/scriptorium/identities/iam.yaml"
ord admin apply --config "$t/scriptorium" --as user:me --db "$db user=ord_admin"
cat > "$t/server.toml" <<S
public_url = "http://127.0.0.1:18420"
listen = "127.0.0.1:18420"
config = "scriptorium"
data = "data"
[database]
runtime = "$db user=ord_app"
maintenance = "$db user=ord_maint"
auth = "$db user=ord_auth"
[storage]
kind = "folder"
path = "objects"
key_file = "object-keys"
S
(umask 077; ordinatio-server --settings "$t/server.toml" object-key first 2>/dev/null > "$t/object-keys" || ordinatio-server object-key first > "$t/object-keys")
ordinatio-server --settings "$t/server.toml" keys new >/dev/null
ordinatio-server --settings "$t/server.toml" check

step "3. The server starts and answers"
ordinatio-server --settings "$t/server.toml" run 2>/dev/null & server=$!
for _ in $(seq 50); do curl -fs --noproxy '*' http://127.0.0.1:18420/readyz && break; sleep 0.1; done
curl -fs --noproxy '*' http://127.0.0.1:18420/.well-known/jwks.json | grep -q '"kty"'
kill "$server"; wait "$server" 2>/dev/null || true

step "4. A synced folder moves in"
export ORDINATIO_DATA="$t/laptop"
ord init "$t/folder" --config "$t/scriptorium" --as user:me >/dev/null
echo "written before the backup" > "$t/folder/files/work/one.md"; ord sync >/dev/null
ordinatio-server --settings "$t/server.toml" import "$t/folder"

step "5. Backup"
as "PGHOST=$t/pg PGUSER=postgres $here/deploy/backup.sh $t/backups"
backup=$(ls -d "$t"/backups/2*)

step "6. More work, then an accident"
echo "written after the backup" > "$t/folder/files/work/two.md"; ord sync >/dev/null
ordinatio-server --settings "$t/server.toml" import "$t/folder"
q() { psql -h "$t/pg" -U postgres ordinatio -AtXc "$1"; }
sleep 1; moment=$(q "SELECT now()"); sleep 1
q "DROP TABLE document_versions CASCADE" 2>/dev/null; q "SELECT pg_switch_wal()" >/dev/null
for _ in $(seq 50); do [ "$(q "SELECT last_archived_wal IS NOT NULL AND last_failed_time IS NULL FROM pg_stat_archiver")" = t ] && break; sleep 0.1; done
as "pg_ctl -D $t/pg/data -m fast stop" >/dev/null

step "7. Back to $moment"
(cd "$backup" && sha256sum --quiet -c SHA256SUMS)
as "mkdir -m 700 $t/pg/restored && tar -xzf $backup/base/base.tar.gz -C $t/pg/restored && tar -xzf $backup/base/pg_wal.tar.gz -C $t/pg/restored/pg_wal && touch $t/pg/restored/recovery.signal"
start "$t/pg/restored" "-c restore_command='cp $t/wal/%f %p' -c recovery_target_time='$moment' -c recovery_target_action=promote"
for _ in $(seq 100); do [ "$(q "SELECT pg_is_in_recovery()")" = f ] && break; sleep 0.1; done

step "8. Everything is there, and every object belongs to it"
ordinatio-server --settings "$t/server.toml" fsck
q "SELECT path FROM documents ORDER BY path" | tee "$t/paths" | grep -c . >/dev/null
grep -q '^one.md$' "$t/paths" && grep -q '^two.md$' "$t/paths"
# Tokens from before the accident must not outlive changes that the way back undid.
q "UPDATE principals SET token_epoch = token_epoch + 1000" >/dev/null

step "9. A lost object is noticed"
rm "$(find "$t/objects" -type f | head -1)"
if ordinatio-server --settings "$t/server.toml" fsck; then echo "fsck missed it"; exit 1; fi
printf '\nThe drill succeeded.\n'
