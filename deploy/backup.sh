#!/bin/sh
# A full copy of the database and a list of all objects that belong to it.
#   PGHOST=... PGUSER=postgres deploy/backup.sh <folder> [<database>]
# The objects themselves are never changed, so copying new ones is enough: use the
# replication of your storage, or `mc mirror`. See docs/runbook.md.
set -eu
umask 077
to=${1:?folder}/$(date -u +%Y%m%dT%H%M%SZ)
db=${2:-ordinatio}
mkdir -p "$to.part"
pg_basebackup -D "$to.part/base" -Ft -z -Xs --checkpoint=fast
# After the copy, so that the list never misses an object that the copy needs.
psql -d "$db" -AtX -v ON_ERROR_STOP=1 -c "
  SELECT blob_sha256 FROM documents UNION SELECT blob_sha256 FROM document_versions
  UNION SELECT last_blob_sha256 FROM document_tombstones WHERE last_blob_sha256 IS NOT NULL ORDER BY 1" > "$to.part/objects.txt"
(cd "$to.part" && find . -type f ! -name SHA256SUMS -exec sha256sum {} + > SHA256SUMS)
mv "$to.part" "$to"
echo "$to"
