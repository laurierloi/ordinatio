# Differences from the specification, and gaps it leaves

## Dependencies

The crates use only the Rust standard library, because the build environment had no
access to crates.io. Section 3.2 lists packages for these jobs:

| Specified | Used here | If you switch |
| --- | --- | --- |
| `serde`, `serde_json` | `ordinatio_core::json` | JSON field names already match the structs |
| `serde_yaml_ng`, `indexmap` | `ordinatio_parser::yaml` | Healing needs the line range of each key, which `serde_yaml_ng` does not give |
| `pulldown-cmark` | `ordinatio_parser::markdown` | Compare conditional handling with the existing tests first |
| `sha2`, `hex`, `ulid`, `chrono`, `thiserror`, `async-trait` | Small modules in `ordinatio-core`; native async traits | Direct replacements |
| `proptest` | Seeded generators inside the tests | Optional |

The YAML reader rejects anchors, aliases, tags and multi-line keys. Such a file is left
untouched and reported. Headings are recognized in the `#` style only.

## Additions

- `HealContext.defaults`: step 4 of the precedence list ("domain defaults") had no input.
- `PrefixMap` also names the predicates for plain links, `refs`, `derived_from` and
  `superseded_by`. INV-01 rules out fixing them in code. A plain `[[scr://...]]` link
  gets `scr:references` in the packs and examples (confirmed on 24 December 2026).
- Healing edits single lines rather than writing the frontmatter anew, so comments,
  quoting and key order survive.

## Interpretations to confirm

1. **Default role bundles (7.3)** are not in the engine. INV-01 forbids role names there,
   so they belong in `scriptorium-base`. Only the agent ceiling (INV-08) is built in.
2. **Changing the owner** needs `doc:change_visibility`. People can share and unshare their
   own documents without it (confirmed on 24 December 2026). Agents never can.
3. **Trust claims are capped.** An agent that writes `source_trust: human_authored` gets
   `agent_derived`. A path rule can lower the cap further, as for `inbox/mobile/`.
4. **Private documents and nested delegation.** `owner_agents_allowed` applies to an agent
   whose chain ends at the owner.
5. **`model_policy: none`** blocks every agent. People can still read the document.
6. **Domain-wide documents** can be read, but not changed, by a caller limited to projects.
7. **Values in conditions** may contain letters, digits and `_ - . : / @`. The grammar
   leaves `value` undefined.
8. **A stray `endif` or `else`** hides everything back to the previous complete block,
   since an opening tag may have been mistyped.
9. **An unclosed code fence** does not turn off the conditional tags after it.

10. **An agent's own right to dream** must also belong to the person it works for, since
    delegation only narrows.
11. **Paths under `attest_globs`** (`rules/`, `skills/`, and files such as `**/CLAUDE.md`) steer
    others. Saving there always needs `doc:promote_canonical`, whatever tier the file claims. Text
    that is not `human_authored` needs a person who says that they answer for it. All path
    patterns ignore upper and lower case.
12. **A derived copy is shared**, so making one needs the right to share the source, unless
    it is shared already. The copy keeps the source's `upstream_acl`.
13. **Deleted documents keep their read rule.** Events and markers about them go only to
    those who could read them.
14. **Reading an old version** needs ownership or `doc:change_visibility`, because it may
    date from when the document was private. Bringing one back needs that too, and the right to
    save there. Bringing back a deleted document needs `doc:restore`, which the
    agents of the examples do not have. Without it, `ord log` does not admit that there was one.

15. **`ord new` in a mounted folder** writes the document there, and `ord push` stores it once it
    is filled in. Elsewhere it stores the document at once.

16. **`ord log` and `ord restore`** are additions. Restoring takes the text and the fields that
    describe it, including how far it is trusted. Address, owner and readers, tier, model
    policy, `status` and `superseded_by` stay as they are now, so that an old text cannot undo a later decision.

## Search and index

- **A search without a result is asked again with any of the words** instead of all, and the
  answer says so (`only_some_words`). Rare words count more. Common English and French words such
  as "how" are left out, since they say nothing about the subject. There is no stemming: "rules"
  does not find "rule".
- **Outdated documents come last,** both in a search and by a mark in `_index.md` that names what
  replaced them.
- **A summary in `_index.md`** is the `description` of a document, or else its first sentence,
  never one under a condition. Text marked `untrusted_external` shows only its title, because
  agents may follow what the index says. On a server that is older than this, descriptions
  appear once a document is saved again.

## Sharing

- **The state shows in the file:** `visibility`, and a generated `shared_with` line. Who
  shared, when, and through which recursive share is kept in the journal; `ord shares` lists it.
- **`visibility` can also be edited by hand.** Only a line that the person changed counts. An
  old or missing line decides nothing.
- **The latest decision wins, separately from the text.** An edit made on a computer that
  was offline does not bring back access that was revoked meanwhile.
- **Revoking ignores template rules, unsaved edits and the like.** Nothing should delay it.
- **Recursive shares** cover a folder, or everything reachable by links from a document.
  They include only documents that the caller owns, and need `--yes` after a preview. They
  apply to what exists at that moment: later documents need the command again.
- **Recursive revoking is exact.** It ends what came through that share. A document that
  was also shared on its own stays shared, and the command says so.
- **Revoking cannot recall copies.** Whoever could read a document may have kept it. In a
  Drive or Dropbox folder, everyone with access to the folder itself can open every file
  in it. The rules here apply to mounted folders, to `ord` and to the team database.
- **There are two kinds of links.** The `scr://` address opens with `ord` for those who have access.
  `ord share --link` makes a web address that opens without signing in. It exists only on a
  team server with `policy.public_links = true`, is shown once, and ends with `ord unshare`.
- **A file and its description are shared together.**

## Files without frontmatter

- `<file>.meta.yaml` holds the usual frontmatter of the file it describes. It is a document of
  its own, but always has the owner and the readers of that file. The owner adds it; after
  that, everyone who may edit the file may edit it.
- If both are new, the description is stored first, so that the file is never visible with
  other settings. After changes on two machines, the later decision about readers counts
  for both.
- `rdf_quads` assertions are written as `refs` and `relations`, as in Markdown files.

## Transfers and bundles

- **An export is for people without any role.** Conditional blocks for some readers are left
  out, and so is every document that links to something not shared with everyone.
- **The signature covers the list of contents.** `ord transfer import --from <key>` insists on it.
  A valid signature does not raise the trust of a document; a person still has to.
- **Imported documents are private** to whoever imported them, until they share or promote them.
- `ord bundle <slice>` is the snapshot of FR-25. The projected bridge is a mounted folder that
  happens to be a Git branch or a synced folder.

## Validators

- `allowed_hooks` takes files of the instance's own repository with their SHA-256. A validator
  from a pack has to be copied there on purpose.
- A validator gets a cleared environment, an empty folder and limited time. **It is not a
  sandbox**: it can use the network and read files as the user who runs it.
- Validators run with `ord validate`, not on every save. In a team, run it in CI.

## Work of agents

**What Ordinatio enforces**, on the server for everyone, and locally for whoever goes through `ord`:

- **An agent asks, a person decides.** With `ord request`, an agent asks a person to accept a proposal, to bring back, share or erase
  a document, or to start one of the `[[actions]]` in `scriptorium.toml`. The request is a proposal itself, so the same limits, rejections and history apply.
  `ord approve` shows it, and then runs exactly that, once, with the rights of the person.
  - *What an approval covers:* the command with the path where the text goes, the text as it would be stored, the text that it
    replaces, who can read both now, and the hash and the variables of an action's program. The approval names a hash of all that.
    If any of it changes, the person looks again.
  - *With a team server:* `ord` works out that hash itself, runs only the command that it read and that the person saw, and only one
    of the kinds below. A server that was taken over can still lie about texts and store what it likes, but it cannot start
    anything else on the computer of the person.
  - *Once:* the request is closed before its command runs. On a team server that holds for everyone. In a folder that a service such
    as Dropbox keeps the same, two computers that have not heard from each other yet can each run the same request once.
  - *What can be asked for:* `promote`, `restore`, `share`, `unshare`, `purge` and `action`. Each request is about one document, because
    nobody reads a whole folder, or everything that a document links to, before a yes. A link that opens without signing in stays a
    task for the person: whoever makes it gets to see it. An agent can still describe any other wish in a proposal.
  - *What a person sees:* for `restore`, the text that comes back, the one that it replaces, and who can read it. For `share`, the whole text,
    with the description of a file, and who can read it before and after. For `purge`, the newest text, how many versions go with it,
    and which documents link to its address. It does not look for the same words elsewhere, such as in the proposal that a text came from.
  - *Deleted documents:* an agent can ask to bring back what it could read until it was deleted. It hears that the document is
    deleted, as it does in its own folder, and nothing about its versions.
  - *What is checked first:* an approval counts only once, so the text is checked at its new place before, and the program too. If the
    command still fails, for example because someone saved in that instant, the request stays closed and `ord` prints the command.
  - *Who learns what:* a request is stored where its document is, and names it by address. Only a person hears the paths and
    texts behind it. For an action, an agent that works in several domains names one with `--domain`.
  - *Actions:* the program gets exactly the words shown, its folder, and only the variables under `env`. What it reads by itself is
    not part of the approval. On a team server, it runs on the computer of the person, with `--config <folder>`.
  - *Only the sign-in of a person can approve.* Each request has a `risk`, `low` or `high`, which only helps to choose what to read first.
  - *A helper can carry it out.* An agent with the skill in [deploy/helper](../deploy/helper/SKILL.md) goes through the requests with a
    person in a chat, and approves after their yes. **This is an exception to the ceiling for agents (INV-08):** it works with the
    sign-in of the person, so `ord` cannot tell whether there was a yes. A misled helper could approve, or do anything else that the
    person may do. So the skill is in no pack. You install it for one agent, which gets no other work and no other texts.
  - *What it must not read:* `ord approve --cloud` leaves out what no model in the cloud may read (`model_policy`), in the list, for
    one request, and when it approves. The skill tells the helper to use it, but nothing forces it to: with the sign-in of a person,
    `ord` does not know that a model asks. Texts are `local_only` unless a setting says otherwise, so a helper in the cloud sees only
    what you opened to such models. Of any other request it sees who asked, the risk, the address of the request, the name of the
    command, and the address of the document or the name of the action, but these last two only if the command is one that `ord request`
    could have written. An address holds the type of its document, which its author chooses unless the domain has `allowed_types`.
  - *What stays of a decision:* who made it, when, the reason of a rejection, and the `--note` of an approval. `ord log <request>` shows
    it to whoever asked, and to whoever may bring the request back. A note is the helper's own account, not proof. Neither may contain secrets.
- **Accepting shows the text first.** `ord promote … --attest-trust` without `--version` only shows it, and prints the command
  that accepts exactly this version. With `--into`, it also names the version of the document that is replaced. If one of them
  changes, the person has to look again.
- **Only Markdown can be accepted into another document** (`--into`).
- **Names that start with a dot are settings.** `.claude/settings.json` can start programs, and so can many others, so
  there is no list of them. A mounted folder never holds such a file from the Scriptorium, whoever stored it, and one that a program
  makes there stays local: `ord push` names it, and a folder that would be removed is kept, as it is for any other file that was not stored. Only what someone writes into a generated file, such as `_index.md`, is replaced. A document that seems to have been moved to such a name is not deleted. Elsewhere, only a person can store one. Other names that programs follow by themselves, such as
  `CLAUDE.md`, belong in `attest_globs`.
- **`read_only` and `writable`** in `identities/` limit what a principal changes. They belong to the principal and not to
  the slice, since an agent could mount another slice. What `read_only` says of a file also holds for its description. With `writable`, the description needs a pattern too. Proposals stay possible.
- **Trust follows the source.** What an agent derives from a document is trusted no more than that
  document. This relies on `derived_from`: an agent that hides its source is not caught.
- **Hidden text is shown, not judged.** Invisible characters are refused under `attest_globs`, and give a warning elsewhere.
  Joined emoji, flags, and the marks that Persian, Hebrew or Indian scripts need are let through, one at a time and only where
  they have an effect. Soft hyphens and rare variants of Chinese characters count as invisible too. Whether a visible sentence is
  meant to mislead an agent is for the reader to say.
  - *Searched:* names of files and folders, Markdown, its settings and those in a `.meta.yaml`, also where they spell a character
    as `"\u200B"`, and other files that are text. A file of one of the `allow_inline_text_types` is always taken for text,
    and always read as UTF-8, by every check and wherever `ord` shows it. A file that is marked as UTF-16 can be read as two different
    texts, so it is refused under `attest_globs` and gives a warning elsewhere. The search for secrets tries every reading.
    In a file that is no text, it counts only known forms, such as tokens, because chance can look like the others.
  - *Where it shows:* whenever a document is saved, by `ord push`, `ord sync`, an import, a promotion or a restore, and in
    `ord lint`. The digest names it for proposals, updates from packs, and untrusted Markdown outside the inbox. It searches the first 256 KB of each, so that
    nobody has to wait for it, and marks a longer one.
  - *Comments and outside images* give a warning in Markdown and in settings, if the text is a proposal, not trusted, or under
    `attest_globs`. This knows the usual ways to write them, and a renderer may know others.
  - *Other files* with bytes that are not UTF-8 are searched as far as possible. Under `attest_globs` they are refused, except for pictures,
    PDF, sound, fonts and archives whose name and beginning agree. Elsewhere, and in those, some hidden text can be missed: if a tenth of the
    characters or more are unreadable, only several different invisible ones in a row count, because chance produces single ones. The
    digest does not say that it searched only the beginning of a picture or another of the known kinds.
  - *Not searched:* characters that a body or a data file writes as a code, such
    as `&#8203;`, since the code itself can be seen; other ways to hide text on a page, such as HTML styles; and what is no
    document, such as the reason of a rejection or the model that a run reports. What `ord` installs directly from a pack that you trust is refused under `attest_globs` like
    any other text, but gives no warning elsewhere. A text that was stored before this check shows up in `ord lint` and the digest.
- **`policy.max_waiting_proposals`** (20) limits how many proposals of one agent wait at a time. `ord digest` shows
  requests first, and at most five proposals of each agent.

**What the environment has to enforce:**

| Limit | Where |
| --- | --- |
| Files outside the slice, and hosts on the internet | A container, such as [deploy/agent](../deploy/agent/run.sh), or the sandbox of the agent's program |
| That an agent cannot act as you | The same, or a team server and a token. On your own computer, a program under your account can run `ord approve --as user:…`. |
| Which tools and connectors an agent has | The program that runs it, and the settings of a scheduled task |
| What a model may cost | The account of the model's provider |
| Who merges code | Branch protection on GitHub |

- **`ord` starts programs with a clean environment:** an agent or an action gets a few harmless
  variables such as `PATH`, and what `--env <NAME>` or `env` names. This keeps secrets out of
  its variables. It is not a sandbox: the program can still read your files.
- **`ord dream` starts Claude Code without your own settings and connectors**, and without any from the folder. It
  passes on only its sign-in variables.
- **`deploy/agent/run.sh` is the wall.** The container holds one mounted slice. It has no `ord`, no sign-in and
  no network. The hosts that you allow, by name, are reached through a proxy at the other end of a socket file,
  because every Docker network would also lead to your own computer. Pushing happens outside,
  with the rights of the agent.

## Local mode

- **SQLite is called directly** through a small wrapper, instead of `sqlx`. `notify` is
  replaced by polling twice a second, which also works on synced and network folders.
- **The storage traits are not async.** Both databases are used through blocking calls.
  They also take the caller, because row security needs it.
- **Journal lines have a few more fields** than section 5.6 shows: `event`, `merges`,
  `fork`, `grants`, `shares`, `access_at`, `access_only`, `attested_by` and the lifecycle fields. Without them, a rebuild would
  lose information. Lines in the documented form are still read.
- **A deletion adds a version**, so that it takes part in conflict handling.
- **After concurrent edits**, the later one is shown, and the other is kept as a conflict.
  An edit wins over a deletion or expiry.
- **Two files with one name**, created on different machines, are both kept. The second is
  shown as `name~~xxxxxxxx.md`.
- **Clocks may be wrong.** A new record is always later than all known ones.
- **Saving a file while `ord` runs is safe,** also in mounted folders. `ord` prepares the new text
  and looks at the file once more right before it replaces it. If the file changed, it stays, and the
  next run takes it in as an edit. Only a save in the instant between that look and the replacement
  could still be overwritten.
- **Many missing files are not deleted** unless you confirm, because an unmounted folder
  looks the same.
- **Snapshots** are checked copies of the index. The journal is never shortened.
- **Git history of the synced folder:** Drive and Dropbox keep old versions themselves, so
  erasing a document there is up to that service.
- **On your own computer, an agent's identity is a habit, not a wall.** What an agent
  starts through `ord mount --ephemeral` or `ord run exec` acts as that agent (`ORD_AS`), and
  so does every command inside a folder that the agent mounted. A person there adds
  `--as user:…`. But a program that runs under your account can read the synced folder
  directly. To hold an agent that you do not trust, use a container, another account on
  the computer, or a team server with a token for one slice.

## Remotes through rclone

- **An addition.** The specification expects the program of a sync service to carry the folder.
  `ord remote` replaces that program where there is none.
- **`rclone bisync` is not used.** It compares files without knowing their history, and would
  have to guess which side counts. The journal says it, so `rclone` only lists, copies and
  deletes files that `ord` names.
- **Objects, then the journal, then files** are sent in this order, and a journal is replaced only
  by one that continues it. So another machine never sees a change without its explanation
  (INV-10), and two machines with one name are stopped.
- **A file that no journal explains is an edit by a person.** It becomes a version, or a
  concurrent version if both sides changed. Putting back exactly an older text of the same file
  on the remote is therefore not noticed, and the current text returns.
- **Only stored texts are sent.** A file that `ord` refuses, for example because of a password in
  it, stays on the machine. A desktop program would upload it.
- **Conflict notes and error reports are not sent.** Every machine makes its own.
- **`.ordignore` and index snapshots are not sent** either.
- **A short gap remains.** `ord` looks at a file on the remote again just before replacing it. An
  edit made there in the seconds after that is overwritten. Google Drive and Dropbox keep it in the
  file's version history.

## Team database

- **A third role, `scr_maintenance`,** runs expiry and imports, and owns the few functions
  that look past row security. Requests never use it. The specification has only two roles.
- **The read rule is written once** in the migration and used in three places. Tests
  compare it with the policy crate.
- **Reading a document is not enough to change its links and statements.** Row security
  asks for the same rights as for the document.
- **Very long texts are found by their beginning.** PostgreSQL's index takes 1 MB of
  different words for one text; beyond that, only the first 200,000 characters count.
- **libpq, libcurl, libcrypto and libzstd are system libraries.** `ord` needs libpq only with
  `--features postgres`, and libcurl only with `remote`, which is on by default.
- **Schema steps are recorded** in `schema_steps`. `ord admin setup` adds the missing ones, so it
  also updates an existing database.
- PostgreSQL search does not fold accents, while SQLite's does.

- **`ord hold`** needs `doc:delete_hard`. The specification names the flag, but no command.

## Network server

- **Signing in another device takes a click.** Many services answer without asking when
  someone is signed in already, so a link alone could sign in a stranger's device. The last
  page names the code and the person. It accepts an answer only from the same browser and
  the same site.
- **A token for a slice reaches nothing beside it:** no search result, address, hash or
  older version, and no saving outside, apart from proposals. Its events say that something
  changed elsewhere, but not what. New routes are closed to such tokens until listed.
- **Only a person starts a scheduled agent outside its schedule**, since each window brings
  a new allowance of proposals.
- **Clients never see the storage's own error messages.** They are in the server's log.
- **An agent may hold rights that agents rarely need,** such as `doc:delete_hard`. `ord admin
  validate`, `ord admin apply` and `ord fsck` name them, but do not refuse.

- **No framework.** `axum`, `rustls`, `openidconnect` and `jsonwebtoken` could not be downloaded, so HTTP/1.1
  parsing, sign-in flows and the token format are written here. All cryptography comes
  from OpenSSL, and all outgoing HTTPS from libcurl. This is the part that most needs a
  review by someone else. Moving `http.rs` and `token.rs` to those packages later does not
  change the API.
- **No TLS in the server.** It refuses an outside address unless a proxy is promised.
- **Storage is always encrypted on the way**, also between two containers of one machine. A storage of your own
  gets a certificate of its own, and `ca_file` trusts it for the storage alone, not for sign-in services.
- **Every request asks the database** whether the session, the people in the chain and their
  rights are still valid. That costs about a millisecond, and makes revoking immediate.
- **`scr_auth` is a fourth role,** for sign-in only. Requests cannot read sessions.
- **Exports to other systems** are claimed and confirmed over the API, so that each version
  leaves once. The programs that talk to Jira, Linear and others are not part of this.
- **The `sync-journal` switch** does not exist. The server never opens a journal, except in
  `ordinatio-server import`.

## Packs

- **Trust levels:** `verified` and `org_internal` packs may add and update documents.
  `community` packs can only make proposals. Signatures are not checked; the pinned commit
  and content hash are.
- **Packs cannot define people, agents or settings.**
- **`ord dream` is an addition.** It does on a synced folder what `ord run exec dreamer` does with a
  team server, when a person starts it. It ignores the role's schedule and stores nothing if there
  are more dreams than the role allows. The specification has no `prompt`,
  `guide` and `focus` in a role. They keep names of an instance out of the code (INV-01). The base pack uses a
  prompt, because agents found the same things with it as with a skill. Every task says that text in documents
  is not an instruction, whatever the role says. Claude Code is not started for an agent
  with `model_policy_floor: local_only`.
- `ord promote <proposal> --into <document>` is an addition. Without it, updates and
  migrations arriving as proposals would have to be copied by hand.
  A document follows its pack again once it is exactly what the pack would have stored there, access included.
  A document that differs, for example because it is private here, still gets proposals.
  Accepting a proposal never opens a document to more models or to dreaming: the stricter `model_policy` and `no_dream` of the two stay.
- A rejected proposal is recognized by its words and sources, not by its name. People can
  propose it again at once; agents have to wait 90 days, unless configured otherwise.
