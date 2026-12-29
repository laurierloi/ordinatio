# Ordinatio

Plain Markdown files for people and agents, with history, privacy rules, conflict
handling and a graph behind them. It implements the design specification
"Ordinatio & Scriptorium 2.0".

> **Early software: expect bugs, and keep a backup of your notes.** Please report what you find.
>
> - GitHub runs the tests on Linux and Windows, but nobody has used `ord` on a real Windows
>   computer yet, and the team server is not tested there. On macOS they run only by hand.
> - Syncing with the real Google Drive or Dropbox was never tested, only with stand-ins.
> - Do not put the team server on the internet yet. Nobody outside the project has reviewed its
>   sign-in, token and access code.

## What works

| Batch | State |
| --- | --- |
| 2: pure crates | Done |
| 3: local mode with `ord`, for a Drive or Dropbox folder | Done |
| 4: team server with sign-in, PostgreSQL and S3 | Done, tested on one Linux machine with stand-ins for the outside services. **It needs a review by someone else before a team relies on it.** |
| 5: packs, proposals, document migrations, digest, validators | Done |

[docs/status.md](docs/status.md) lists every requirement, how it was checked, and what was not verified.
[docs/decisions.md](docs/decisions.md) explains differences from the specification.

## Start

Needs a recent stable Rust and a few system libraries. On Debian and Ubuntu:
`apt install libsqlite3-dev libcurl4 libssl3 libzstd1`. On macOS: `brew install openssl zstd`, and
`export LIBRARY_PATH=$(brew --prefix openssl)/lib:$(brew --prefix)/lib`.
Nothing is downloaded during the build.

`deploy/self-contained.sh` builds an `ord` that needs none of these libraries where it runs.
GitHub builds one for Linux and Windows with every change; see the artifacts of the latest run
of `ci`. For macOS, start the workflow `macos` by hand.

    cargo build --release -p ordinatio-cli
    cp -r examples/scriptorium-personal ~/my-scriptorium      # then edit identities/ and domains/
    target/release/ord init ~/Dropbox/Scriptorium --config ~/my-scriptorium --as user:me
    target/release/ord sync --watch

Write Markdown files below `~/Dropbox/Scriptorium/files/<domain>/`. On a second computer,
copy the configuration, let the folder sync, and run the same `ord init`. Run `ord help` for all
commands.

Without a desktop program for your storage, as with Google Drive on Linux, `ord` can do the syncing
itself through [rclone](https://rclone.org): `ord remote set gdrive:Scriptorium`. See
[docs/rclone.md](docs/rclone.md).

Try it on a copy of your notes first: `ord sync` adds frontmatter to every Markdown file
in the folder.

Every version is kept, and a deleted document can come back:

    ord search "how do we name branches"        # finds the closest if no document has all the words
    ord log work/rules/naming.md                # its versions, also after it was deleted
    ord restore work/rules/naming.md            # add --version <id> to go back to an older text

An agent gets its own folder with only what it may see:

    ord mount work ~/agent-work --as agent:helper
    ord push ~/agent-work

Inside that folder, `ord` acts as the agent. This prevents mistakes, but a program that runs
under your account can still open your files. See [docs/decisions.md](docs/decisions.md).

What an agent may not do itself, such as putting a rule in force, it can ask for:

    ord request "Everyone needs this" -- promote <proposal> --to canonical --type rule --path rules/naming.md
    ord approve                                     # for you: what waits
    ord approve <request>                           # the exact command, the risk, the reason and the text
    ord approve <request> --version <id>            # runs exactly that, and closes the request
    ord promote <request> --reject "<reason>"

The same works for any program of yours, such as a release: name it under `[[actions]]` in
`scriptorium.toml`. An agent asks with `ord request "<why>" --domain <domain> -- action <name>`, and it starts when you approve:

    [[actions]]
    id = "release"
    description = "Builds a version and publishes it"
    run = "actions/release.sh sha256:<output of sha256sum>"
    env = ["GH_TOKEN"]                              # all that it gets of your variables
    risk = "high"

If you share a folder between computers without a server, let it finish syncing before you approve: until then, another
computer does not know that a request is closed.

An agent can also ask to bring a document back, to share it or stop sharing it, and, on a team server, to erase it for good. You see
the text, and who can read it before and after:

    ord request "It was deleted by mistake" -- restore work/rules/naming.md     # or an older text, with --version <id>
    ord request "Ana needs the plan" -- share work/plan.md --with user:ana      # add --write to let them edit
    ord request "It names a customer" -- purge work/plan.md

`ord log <request>` tells the agent what you decided, and why. You can also let one agent go through the requests with you in a chat, and
approve after your yes: give it [this skill](deploy/helper/SKILL.md). It then has your rights, so read
[what that means](docs/decisions.md#work-of-agents) first.

To give an agent texts that you do not trust, put it in a container. It then has its folder, and
reaches only the hosts that you name:

    docker build -t ord-agent deploy/agent
    deploy/agent/run.sh work agent:helper --allow api.anthropic.com --env ANTHROPIC_API_KEY -- claude -p "<task>"

[docs/decisions.md](docs/decisions.md#work-of-agents) says what Ordinatio enforces, and what has to
come from the place where the agent runs.

An agent can also read across everything once and propose what to use, improve or structure:

    ord dream                                       # with Claude Code
    ord dream --with ~/code/alpha -- <command>...   # another program, which also reads the code

It gets its task as the last argument, and can only add proposals, such as those in `dreams/`. Of several instances,
`--ctx=<instance>` names one. To adapt it, bring your own `roles/dreamer.yaml` in a later pack:

    id: dreamer
    principal: "agent:dreamer"
    slice: alpha                  # what it reads, with skills/** and dreams/**
    max_proposals: 3
    prompt: |
      Go once over everything here and dream: what does it show that nobody has written down yet?
    focus: Compare the plans with the code. Records in project/alpha/log/ go stale quickly.

The template `dream` can be replaced in the same way. For more than fits in a prompt, `guide:` names a skill to
follow. A second role with a `prompt` or a `guide` is a second dreamer, and `ord dream <role>` names the one you want. Whoever starts it needs the rights
`dream:read_coextent` and `dream:write_proposal` too.

Your own documents are private until you share them:

    ord share work/plan.md --with user:guest        # or without --with, for everyone
    ord share work/project/alpha --recursive        # shows what it covers; add --yes to do it
    ord shares
    ord unshare work/project/alpha --recursive

The file then says `visibility: scoped` and `shared_with: [...]`. In a Drive or Dropbox folder,
this governs `ord` and mounted folders. It does not hide files from people who can open the
synced folder itself.

## For a team

[docs/server.md](docs/server.md) describes the installation, sign-in services and daily use;
[docs/runbook.md](docs/runbook.md) backup and recovery. In short:

    ord login https://ordinatio.example.com
    ord mount team ~/team --watch
    ord token mint --agent agent:helper --slice team --ttl 1h

## Between instances

    ord transfer export --project alpha --strip-private --sign key.pem --out alpha.scr.tar.zst
    ord transfer import alpha.scr.tar.zst --from <public key>

What arrives is private, and counts as untrusted until a person promotes it.

## Test

    cargo test --workspace --release
    ORD_CLOUD_ROUNDS=600 cargo test --release -p ordinatio-engine --test cloud
    ORD_SCALE=50000 cargo test --release -p ordinatio-engine --test scale
    ORD_TEST_PG="host=localhost user=postgres" cargo test --release --workspace --features ordinatio-cli/postgres
    ORD_TEST_RCLONE=1 cargo test --release -p ordinatio-driver-rclone     # fails if rclone is missing
    deploy/agent/test.sh                            # a hostile agent in a container; needs Docker and `ord`
    deploy/drill.sh                                 # installation, backup and recovery
    tools/chaos.py                                  # killed syncs, a failing remote, edits during a sync; needs rclone
    cargo mutants -p ordinatio-policy               # do the tests notice changes to the access rules?

GitHub runs the last two once a week, and when you start the workflow `deep` by hand.

`ORD_TEST_PG` must be a superuser connection to a server used only for testing: the tests
create databases and login roles without passwords. With a socket folder as `host`, the server
tests also go through a connection pooler. They need `python3`.

## Layout

| Path | Contents |
| --- | --- |
| `crates/ordinatio-core`, `-parser`, `-policy`, `-protocol` | Rules and types, without any I/O |
| `crates/ordinatio-store` | Objects, journal, SQLite and PostgreSQL stores |
| `crates/ordinatio-config` | Configuration repositories and pinned packs |
| `crates/ordinatio-engine` | Saving, syncing, promoting, slices, maintenance |
| `crates/ordinatio-gateway-core`, `-driver-sync` | Mounted folders |
| `crates/ordinatio-driver-rclone` | Exchanges a synced folder with a remote through `rclone` |
| `crates/ordinatio-contract` | The suite that both stores must pass |
| `crates/ordinatio-objects`, `-client` | Encrypted objects and S3; the client of the server |
| `crates/ordinatio-sqlite`, `-pg`, `-crypto`, `-net`, `-bundle` | Thin layers over system libraries, the only crates with `unsafe` code |
| `bins/ordinatio-cli` | The `ord` command |
| `bins/ordinatio-server` | The team server |
| `deploy/` | Containers for the server and for agents, settings, backup script and drill |
| `packs/`, `examples/` | Starter packs and two example configurations |

## License

Copyright 2026 Laurier Loiselle. Licensed under the [Apache License 2.0](LICENSE).
