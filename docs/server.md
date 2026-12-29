# The team server

`ordinatio-server` gives a team one Scriptorium. Documents live in PostgreSQL and in
object storage. People sign in with the account they already have, and agents get short
tokens for one job.

Before other people rely on it, have someone outside the project review the sign-in, token
and access code. Its author tested it, but nobody else has looked at it.
[status.md](status.md) lists what was tested.

## Install on one machine

You need Docker with Compose, a domain name that points to the machine, and a copy of
`examples/scriptorium-team` as a Git repository of your own. In its `scriptorium.toml`, let
`[packs]` point to where you keep the packs: an `https` address of a Git repository that needs
no password, or a folder inside your own repository, such as `packs/scriptorium-base`. The
server runs in a container and cannot see other folders. Then pin the packs and commit:

    ord pack update --config . && git add -A && git commit -m "Pin the packs"

1. Put your domain into `deploy/Caddyfile` and `deploy/server.toml`.
2. Make the secrets. Nobody else needs to see them:

       cd deploy && mkdir -m 700 secrets && umask 077
       new() { openssl rand -hex 24; }
       new > secrets/db_superuser
       APP=$(new) MAINT=$(new) AUTH=$(new) ADMIN=$(new) S3=$(new)
       printf 'MINIO_ROOT_USER=ordinatio\nMINIO_ROOT_PASSWORD=%s\n' "$S3" > secrets/objects.env
       printf '"ord_app" "%s"\n"ord_maint" "%s"\n"ord_auth" "%s"\n' "$APP" "$MAINT" "$AUTH" > secrets/pgbouncer-users.txt
       c="host=pgbouncer port=6432 dbname=ordinatio"
       cat > secrets/server.env <<END
       ORD_DB_RUNTIME=$c user=ord_app password=$APP
       ORD_DB_MAINTENANCE=$c user=ord_maint password=$MAINT
       ORD_DB_AUTH=$c user=ord_auth password=$AUTH
       ORD_DB_ADMIN=host=db dbname=ordinatio user=ord_admin password=$ADMIN
       S3_ENDPOINT=https://objects:9000
       S3_ACCESS_KEY=ordinatio
       S3_SECRET_KEY=$S3
       END
       openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 -subj /CN=objects \
         -addext "subjectAltName=DNS:objects,DNS:localhost" -keyout secrets/objects.key -out secrets/objects.crt
       chmod 644 secrets/objects.crt secrets/pgbouncer-users.txt

   `openssl req` makes a certificate for the connection between the server and the
   storage, which the server only opens encrypted. It is valid for ten years. To replace it, run
   them again and restart both.

   The server and PgBouncer read the last two files as other users, so these are readable for
   everyone. The folder around them stays closed.

3. Start the database, create its tables, then the logins:

       export SCRIPTORIUM=/path/to/your/repository
       docker compose up -d db objects && docker compose build server
       docker compose run --rm --entrypoint ord -e PGPASSWORD="$(cat secrets/db_superuser)" server \
         admin setup --db "host=db dbname=ordinatio user=postgres"
       docker compose exec -T db psql -U postgres ordinatio \
         -v app="'$APP'" -v maint="'$MAINT'" -v auth="'$AUTH'" -v admin="'$ADMIN'" < logins.sql
       docker compose exec objects sh -c 'mc alias set o https://localhost:9000 "$MINIO_ROOT_USER" "$MINIO_ROOT_PASSWORD" && mc mb --with-versioning o/ordinatio'

4. Bring in people, agents and sign-in services from your repository, make a signing key,
   and start:

       docker compose run --rm --entrypoint sh server -c \
         'ord admin apply --config /etc/ordinatio/scriptorium --as user:lead --db "$ORD_DB_ADMIN"'
       docker compose run --rm server keys new
       docker compose run --rm server check
       docker compose up -d

   Later changes to `identities/` need the same `ord admin apply`. Sessions of people whose rights
   changed end at once. After other changes to the repository, restart the server.

`deploy/drill.sh` rehearses the same installation without Docker, on a throwaway database.
Both images are built on GitHub for every change. The whole installation was tried once by hand;
[status.md](status.md) says how far.

## Sign-in services

Register the address `https://<your domain>/v1/auth/callback` at each service, then describe the
service in `identities/providers.yaml`:

```yaml
providers:
  - id: google
    kind: oidc
    issuer: https://accounts.google.com
    client_id: 1234.apps.googleusercontent.com
    client_secret_env: GOOGLE_CLIENT_SECRET      # the name of the secret, not the secret
    allowed_hosted_domains: [example.com]
  - id: entra
    kind: oidc
    issuer: https://login.microsoftonline.com/<tenant id>/v2.0
    client_id: <application id>
    client_secret_env: ENTRA_CLIENT_SECRET
    subject: "tid:oid"                           # the same person in every application
  - id: github
    kind: oauth2
    issuer: https://github.com
    client_id: <client id>
    client_secret_env: GITHUB_CLIENT_SECRET
    authorize_url: https://github.com/login/oauth/authorize
    token_url: https://github.com/login/oauth/access_token
    user_url: https://api.github.com/user
  - id: actions                                  # jobs of GitHub Actions
    kind: workload_jwt
    issuer: https://token.actions.githubusercontent.com
    audiences: [ordinatio]
```

The secret goes into `secrets/server.env`, or into a file of that name in `<data>/secrets/`.
In `identities/iam.yaml`, each person lists their accounts:

```yaml
  - id: "user:lead"
    identities:
      - { provider: google, sub: "108…" }
      - { provider: github, sub: "583231" }       # the number, not the name
```

An account that is not listed cannot get in. The page that refuses it shows its `sub`, so
that a person can send it to you.

## Use

    ord login https://ordinatio.example.com           # add --device without a browser here
    ord mount team ~/team --watch                     # a folder that stays current
    ord share plan.md --link                          # needs `policy.public_links = true`
    ord token mint --agent agent:helper --slice team --ttl 1h

A job in GitHub Actions needs no stored secret:

```yaml
permissions: { id-token: write }
steps:
  - run: ord login https://ordinatio.example.com --workload actions
  - run: ord mount team work --ephemeral -- ./job.sh
```

A token with `--slice` finds, reads and saves only documents of that slice, and can make
proposals. With `ord request`, it can ask a person to accept one, to bring back, share or erase a document, or to start an action. A person answers with `ord approve`; for an
action, add `--config <folder>` with the settings that define it, since the program runs on your computer.

Any other sandbox gets `ORD_SERVER` and `ORD_TOKEN` in its environment. A place without a
connection gets `ord bundle <slice>`.

Scheduled agents are described in `roles/*.yaml`. A timer calls `ord run exec <role> -- <command>`
as often as you like, for example every ten minutes; the command runs once for each time
in the role's schedule, even with several timers.

A slice can also be edited in a Git branch or a shared folder: mount it there, let people
edit, and run `ord push`. Every rule applies to what comes back.

## A synced folder moves in

Let all machines sync and resolve the conflicts. Then run `ordinatio-server import <folder>` with
the server's settings. The whole history moves, and the folder stays as it is.

## Reference

| Setting in `server.toml` | Meaning |
| --- | --- |
| `public_url` | The address in every token and link. Must be HTTPS. |
| `listen`, `behind_tls_proxy` | The server has no TLS of its own and refuses an outside address without the promise of a proxy |
| `metrics_listen`, `otlp_endpoint` | Prometheus page; OpenTelemetry over HTTP |
| `[database]` | Connections for requests, maintenance and sign-in |
| `[storage]` | `folder` or `s3`, `key_file` for encryption, `ca_file` for storage with a certificate of your own, `direct_downloads`, `garbage_hours` |
| `[limits]` | Connections, event streams, requests per second |

`/healthz` says that the process runs, and `/readyz` that the database answers. The proxy
must overwrite `X-Forwarded-For`.
