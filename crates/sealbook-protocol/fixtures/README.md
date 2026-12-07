# Shared client fixtures

Documents that every client must agree on.

## Who reads them

| reader | how |
| --- | --- |
| Rust | `concat!(env!("CARGO_MANIFEST_DIR"), "/../sealbook-protocol/fixtures/...")` |
| TypeScript | `readFixture("...")` from `sealbook-web/src/test/fixtures.ts` |
| Kotlin | `SharedFixtures.read("...")` from `sealbook-app`'s test sources |

The TypeScript and Kotlin readers resolve a sibling `sealbook` checkout, which
both builds already require for the wasm module and the JNI library.

## Contents

- `design/tokens.json` — the colour tokens every client paints with: the
  dark surfaces, text, danger, and the six accent pairs, plus the light
  surfaces and the darker accent pairs that keep contrast on them (`colors_light`,
  `accents_light`; only the desktop app paints with those so far). Web's `index.css` and
  `ACCENT_COLORS`, Android's `Color.kt` and `AccentKey`, and Firefox's popup
  stylesheet are each held to it by a test, so a colour changes here first.

- `notes/markdown.json` - note bodies and the block tree the reader shows for
  each. Web and Android each parse every input and compare the tree (without
  `line`). The web parser is the reference: change a rule there, regenerate with
  `REGENERATE_MARKDOWN_FIXTURE=1 npx vitest run src/lib/markdownCorpus.test.ts`
  in `sealbook-web`, then make Android agree. Android has no image inline, so it
  skips inputs that hold an `attachment:` reference.

- `live/scenario.json` - the steps of the live-server scenario: register, write
  two contacts and a note, delete one contact, read back, sign in again, and
  refuse a wrong password. Not part of `corpus.json`; it needs a server. Run
  `scripts/e2e-hosts.sh`, which starts one `sealbook-server` and drives web
  (`src/test/liveServer.test.ts`, wasm under Node) and Android
  (`LiveServerTest`, native library under a JVM) against it. Both skip when
  `SEALBOOK_E2E_SERVER` is unset.

- `crypto/known-answers.json` - fixed inputs and the outputs the pinned crypto
  crates must give for them: an IKM to its X-Wing public key, a stored device
  wrap to its collection key, fixed seeds to the ML-DSA-65 and Ed25519 public
  keys and a signature that verifies under them, and a fixed phrase to its
  lookup id, recovery public keys and the phrase wrap (the unbound form from
  before protocol v2 and the bound form it writes now). Every other test generates
  fresh keys, so only these notice a dependency changing how it expands a seed,
  which would lock out every stored device secret and every phrase. `hpke`,
  `x-wing`, `ml-kem` and `ml-dsa` are pinned with `=` in the workspace
  `Cargo.toml`; an upgrade is a deliberate change that either passes these
  unchanged or ships with a rotation. Run by
  `crates/sealbook-crypto/tests/known_answers.rs`. Regenerate only for such a
  change:

  ```
  REGENERATE_CRYPTO_FIXTURE=1 cargo test -p sealbook-crypto --test known_answers -- --ignored regenerate
  ```

- `payloads/chats.json` - chat conversation and chat part writes and parses,
  for the imported message archive. Every case is in `corpus.json`.

- `payloads/drive.json` - drive folder and drive file writes and parses.
  Hand-written drafts with core's output; every case is in `corpus.json`. The
  web runner has no drive operations and is no longer kept current.

- `payloads/trash.json` - the trash rules in core's `trash` module: stamping
  and restoring a payload, and which items a trashed one hides, lists,
  re-homes, purges and expires. Hand-written; every case is in `corpus.json`, so
  Rust, the web and Android all run it.

- `v1.0.0-account-export.json` — the v1.0.0 release's own account export,
  carrying a content type that release had no parser for and a payload that is
  not JSON. Pins that both the CLI and the web importer still round-trip every
  object a released client could have written.
- `payloads/calendar-event.json`, `payloads/calendar.json`,
  `payloads/calendar-archived.json` — the output of the writers that predate
  `sealbook-core`, which was sealbook-web's `putCalendarEvent` and
  `putCalendar`, moved to payload 1.1 by hand (the version, the two dates, the
  event's calendar, no `favorite: false`). Superseded as the calendar document
  by `payloads/calendars.json` below. The released 1.0 spelling is in
  `payloads/upgrade.json` now. Each must still read and write back unchanged
  through core, which
  `calendarParity.test.ts`, Android's `CalendarWireParityTest` and this crate's
  `tests/fixtures.rs` are what assert.

- `rosters/chain-with-revoke.json` — three roster steps under one collection
  key: alpha alone, alpha and beta, then alpha again with beta revoked. Carries
  the collection key and the device ids, so a reader can verify the chain rather
  than only parse it. Pins the one case no other fixture covers, a device that
  was in the account and is no longer, and it is what `sealbook-core`'s roster
  tests, `sealbook-web/src/lib/rosterParity.test.ts` and Android's
  `RosterChainTest` are all held to.

  Generated from fixed seeds by the ignored
  `regenerate_the_roster_chain_fixture` test in
  `crates/sealbook-core/tests/roster.rs`:

  ```
  REGENERATE_ROSTER_FIXTURE=1 cargo test -p sealbook-core -- --ignored regenerate
  ```

  `the_checked_in_fixture_is_what_the_generator_builds` compares transcripts
  rather than bytes, because ML-DSA signing need not be deterministic.

- `rosters/legacy.json` - alpha's genesis roster as a release before key
  commitments sealed it: no `key_commitment`, not migrated, signed under the v1
  transcript, and the pin a device enrolled then holds on it. Verifies by its
  MAC alone, and core reports `key_committed: false` and `migrated: false` for
  it. The account then owes one rotation whatever the server says: the key it
  holds is only to be read with, and what it adopts is checked against the vault. Built from `chain-with-revoke.json` by the
  ignored `regenerate_the_legacy_roster_fixture` test, with the same command.
  Read by `sealbook-core`'s roster tests, `sealbook-web/src/lib/client.test.ts`
  and Android's `KeyAdoptionTest`.

- `manifests/one-write.json` — a five-object collection in four buckets, with
  its signed manifest served both ways (whole, and as the two buckets one write
  touches) and the root that write produces. Signed by the same alpha device as
  the roster fixture, under the same collection, so the two describe one
  account. Pins that the bucketed check and the whole-collection check reach the
  same root, which is the property the bucket read rests on, and it is what
  `sealbook-core`'s manifest tests,
  `sealbook-web/src/lib/manifestParity.test.ts` and Android's
  `ManifestChainTest` are all held to.

  Generated from fixed seeds by the ignored `regenerate_the_manifest_fixture`
  test in `crates/sealbook-core/tests/manifest.rs`:

  ```
  REGENERATE_MANIFEST_FIXTURE=1 cargo test -p sealbook-core -- --ignored regenerate
  ```

  As with the roster fixture, the check compares the digests and the root rather
  than the bytes.

- `changes/unreadable-rows.json` - the row outcomes of a full read and what
  core's `unreadable_rows` makes of them: a count of the rows that did not
  open, or `WrongCollectionKey` when the collection key opened none of them,
  so that a key the server substituted reads as an error rather than an empty
  vault. Part of `corpus.json`, so every host runs it.

- `changes/paged-walk.json` — one collection served as two pages of the change
  feed, with the request path each page answers, and the signed manifest both
  pages carry. Holds every row kind a read has to tell apart: a superseded
  revision still in the log, a row-level tombstone, a sealed tombstone, and a
  row sealed under a key epoch the reader has not caught up to. Signed by the
  same alpha device as the roster and manifest fixtures and under the same
  collection, so all three describe one account. Pins the object set, the
  tombstones and the unreadable list a read produces, which is phase 3's whole
  claim, and it is what `sealbook-core`'s sync tests,
  `sealbook-web/src/lib/syncParity.test.ts` and Android's `VaultWalkTest` are
  all held to.

  Generated from fixed seeds by the ignored `regenerate_the_sync_fixture` test
  in `crates/sealbook-core/tests/sync.rs`:

  ```
  REGENERATE_SYNC_FIXTURE=1 cargo test -p sealbook-core -- --ignored regenerate
  ```

  The check compares the verdicts and the request paths rather than the bytes,
  because the AEAD nonce is random and ML-DSA signing need not be
  deterministic.

- `rotation/plan.json` — one collection as a verified read leaves it, with the
  plan a rotation makes for it: which rows are re-sealed and at which revision,
  which tombstone the manifest carries, which row is retired, and the sequence
  and epoch the rotation advances to. Alongside it the row a rotation refuses on
  and the nine rosters that decide who keeps a wrap of the new key, with the
  devices to revoke as a list that must be strictly ascending. Under the
  same collection and alpha device as the fixtures above. Pins the one rule no
  server check covers: a rotation refuses on a row it cannot re-seal where every
  other read counts it and carries on, which is the area of the 2026-10-20
  tombstone bug. Read by `sealbook-core`'s rotation tests,
  `sealbook-web/src/lib/rotationParity.test.ts` and Android's
  `VaultRotationTest`.

  Generated from fixed seeds by the ignored `regenerate_the_rotation_fixture`
  test in `crates/sealbook-core/tests/rotation.rs`:

  ```
  REGENERATE_ROTATION_FIXTURE=1 cargo test -p sealbook-core -- --ignored regenerate
  ```

  The check compares the plan and the verdicts rather than the bytes, because
  the AEAD nonce is random, which also means a carried tombstone's digest is of
  the bytes that run stored.

- `pairing/handshake.json` — one account mid-pairing, as both sides see it: the
  join response the new device checks, the status response the approver
  previews, the code both sides have to compute from those, and the roster the
  approval extends. Alongside them every refusal either side can raise, the
  forms of the code a user may type, and the lookup paths a typed code resolves
  to. The sealed pin is 48 bytes: the roster sequence, the approving device's
  manifest sequence and the roster transcript, and the refusals include the old
  40-byte form and a manifest sequence of 0. Under the same collection and alpha
  device as the fixtures above, with the joining device as delta. Pins the rule the server cannot check for either
  side: each computes the confirmation code itself and only ever compares the
  server's copy against it, because a server that substituted the joining
  device's keys could show the real code and keep the ones it swapped in. Read
  by `sealbook-core`'s pairing tests,
  `sealbook-web/src/lib/pairingParity.test.ts` and Android's
  `DevicePairingTest`.

  Generated from fixed seeds by the ignored `regenerate_the_pairing_fixture`
  test in `crates/sealbook-core/tests/pairing.rs`:

  ```
  REGENERATE_PAIRING_FIXTURE=1 cargo test -p sealbook-core -- --ignored regenerate
  ```

  The check compares the codes, the refusals and the served responses rather
  than an approval's bytes, because the HPKE wrap in one is freshly random.

- `auth/account.json` is one signed-in account, and every decision the four
  auth flows make that is not fresh randomness: the usernames and phrases a user
  actually types and what each one is sent or derived as, the path each round
  posts to, the login responses and which form of the device wrap each opens and
  what rotation the server says is owed, the recovery start response as the server serves it, and every refusal any flow
  can raise. Under the same collection and alpha device as the fixtures above.
  Pins the decisions the three clients had each been making for themselves: that
  a username is trimmed before it is sent, that a phrase is lowercased before it
  is parsed, that the collection the server echoes has to be the one the genesis
  roster was signed over, and that a login with no wrap for this device is a
  revoked device rather than a crypto error. Read by `sealbook-core`'s auth
  tests, `sealbook-web/src/lib/authParity.test.ts` and Android's
  `AccountAuthTest`.

  Generated from fixed seeds by the ignored `regenerate_the_auth_fixture` test
  in `crates/sealbook-core/tests/auth.rs`:

  ```
  REGENERATE_AUTH_FIXTURE=1 cargo test -p sealbook-core -- --ignored regenerate
  ```

  The check compares the usernames, phrases, paths, wrap choices and refusals
  rather than the request bodies, because almost every body here is an OPAQUE
  message, an HPKE wrap or a signature over one, and so differs on every run.
  The recovery start response is the generator's output once for the same
  reason: the phrase wrap in it carries a fresh nonce.

- `crypto/padme.json` - lengths and what Padme pads each to, computed
  independently of the Rust. An attachment is padded to this length before it is
  chunked. Read by `crates/sealbook-crypto/tests/known_answers.rs`.

- `attachments/attachments.json`

  Pins how an attachment's size becomes its padded size and chunk count, the paths of the four
  rounds, the nonce header, the per-chunk digests and the content hash rolled
  from them, the sweep's grace period, and what each refusal is called. Read by
  `sealbook-core`'s attachment tests,
  `sealbook-web/src/lib/attachmentParity.test.ts` and Android's
  `AttachmentTest`.

  Generated by the ignored `regenerate` test in
  `crates/sealbook-core/tests/attachments.rs`:

  ```
  REGENERATE_ATTACHMENT_FIXTURE=1 cargo test -p sealbook-core --test attachments -- --ignored regenerate
  ```

  `sealed_chunk` is the generator's output once, because `encrypt_chunk` draws a
  fresh nonce and so cannot be re-derived. Every language opens that one chunk,
  which is what proves the three agree on the chunk AAD rather than only on the
  key: the same chunk is also tried one position along, under one more chunk,
  and under another attachment and collection, and all four must fail.

- `payloads/notes.json` is the note and notebook plaintext itself, byte for
  byte: a draft and the one spelling it writes, a stored payload and the record
  it reads back as, for the cases the three clients disagreed about. Whether a
  title is trimmed, what an untitled and an unparsable note are listed as, which
  name an unnamed notebook takes, whether an edit keeps a field the editing host
  cannot show, and what happens to a payload from a newer schema major. Read by
  `sealbook-core`'s note tests, `sealbook-web/src/lib/noteParity.test.ts` and
  Android's `NotePayloadTest`.

  Generated by the ignored `regenerate` test in
  `crates/sealbook-core/tests/notes.rs`:

  ```
  REGENERATE_NOTE_FIXTURE=1 cargo test -p sealbook-core --test notes -- --ignored regenerate
  ```

  Unlike every fixture above it this one pins bytes rather than verdicts, and it
  can because core writes the payload for all three hosts: `serde_json::Map` is
  ordered, so one payload has one spelling. That is also why it is the only
  fixture with no randomness in it — there is no key, nonce or signature at this
  layer, just the clock, which core takes from its caller and the fixture fixes.

- `payloads/upgrade.json` is the 1.0 to 1.1 payload upgrade, `upgrade(content_type,
  from)` in core: `upgrades` rows carry a stored payload and the one spelling it
  comes out as, for every type, an event with no calendar, a Card whose name,
  photo, nicknames, pronouns and dates exist only under legacy keys, a Card
  holding both a legacy and a canonical value (the canonical one wins) and a key
  at each nesting level that has to survive. `untouched` rows come back as
  `null`: already current, from a later major, of a type core does not know, or
  not an object. The upgrade is idempotent, invents no date, and is what every
  rotation applies to a vault. A client that runs it must agree byte for byte.

- `payloads/calendars.json` is the calendar and event plaintext itself, byte
  for byte, as `payloads/notes.json` is for notes: a draft and the one spelling
  it writes, a stored payload and the record it reads back as, for the cases the
  three clients disagreed about. Whether a field is trimmed, whether an absent
  one is omitted or written null, which name an unnamed calendar takes, whether a
  rename keeps the colour and the flags, what becomes of a repeat rule this build
  cannot name, how reminders are ordered and which ones are carried unread, and
  what happens to a payload from a newer schema major. The constants include
  the reminder presets and the label every client shows for each. Read by
  `sealbook-core`'s calendar tests,
  `sealbook-web/src/lib/calendarParity.test.ts` and Android's
  `CalendarPayloadTest`.

  Generated by the ignored `regenerate` test in
  `crates/sealbook-core/tests/calendars.rs`:

  ```
  REGENERATE_CALENDAR_FIXTURE=1 cargo test -p sealbook-core --test calendars -- --ignored regenerate
  ```

  It needs no `now`, unlike the note fixture: nothing in a calendar payload comes
  from a clock.

One payload per remaining content type is phase 8 work in `UNIFICATION_PLAN.md`,
added as each type moves into `sealbook-core`.

## The corpus manifest

`corpus.json` is the contract for the payload fixtures: the tasks, bookmarks,
notes, calendars, contacts and settings files under `payloads/`. A client that
runs every table it lists, and gets every expected value, reads and writes those
payloads as the others do, plus the offline queue and merge rules in
`offline/offline.json`. The rest of this directory (rosters, manifests,
changes, rotation, pairing, auth, attachments) is protocol and is read by
hand-written tests.

### Shape

```
{ "fixtures": [ { "file": "payloads/tasks.json",
                  "tables": [ { "table": "writes", "op": "task.write",
                                "args": ["draft", "$now"], "expect": "payload" } ] } ] }
```

A fixture file is one JSON object. It may carry a `now` and any number of tables,
each an array of rows. A row is an object with a `case` (its name, quoted in a
failure) and the fields a table's `args` and `expect` name.

For each row of each listed table a runner:

1. builds the arguments, in order, from `args`: a name is that field of the row,
   `$now` is the fixture's own `now`, and `{"value": x}` is the literal `x`. A
   field the row lacks is `null`;
2. calls `op` with them;
3. compares the result with the row's `expect` field, deep-equal for JSON and
   exact for strings. A write returns the payload text, so the comparison is on
   bytes, and a parse returns the record as the core type serialises.

An operation that refuses returns the string `error: <message>`, and the row's
expected value is that same string.

The fixture's other keys (`constants`, `refusals`, the scenario tables) are not
in the manifest. They stay hand-written because they test a host's own
constants or error type, not a pure function of the payload.

### Operations

Every `op` names one function of `sealbook-core`, in the form `<type>.<verb>`:
`write` takes a draft (and the clock when the table passes `$now`) and returns
the payload text, `parse` takes an id and the stored text and returns the
record; `tone` and `normalize_due` are the two rules that are not a payload
read or write. The `trash.*` operations take a kind in core's snake_case payload kinds and
`TrashNode` lists, and `trash.hidden` returns its ids sorted. The `offline.*`
operations are the queue and merge rules:
`offline.outbox_push` folds a row's `pushes` through `outbox_push` from an empty
outbox, the one operation a runner composes rather than calls once, and
`offline.merge` returns the outcome in serde's tagged form with an absent
`payload` as `null`. Rust calls them directly, the web through the wasm
module and Android through uniffi, so a client does not implement an operation:
it binds it. A runner that meets an `op` it does not know fails the run, so a
fixture cannot name one a host has not wired.

### What a fifth client has to do

1. Bind `sealbook-core` (wasm, uniffi, or link the crate) and expose each `op`
   in the registry.
2. Read `corpus.json`, then each listed file, and run the loop above.
3. Read the fixture files from this directory rather than a copy.

The existing runners are `crates/sealbook-core/tests/corpus.rs`,
`sealbook-web/src/test/corpus.test.ts` and `sealbook-app`'s `CorpusTest.kt`.
Firefox imports the web library and does not run its own.

### Forward compatibility

The cases that decide whether two implementations drift live in the tables:

- unknown keys at the top level, and inside contact entries, repeat rules, a
  rule's `nthWeekday`, and work, date and social entries, are kept on a save;
- a stored later minor version is kept on a save, and is not stamped back to 1.0;
- a payload from a newer major is read for display and refused on write, with
  `PayloadSchema`.

### Fuzzed cases

`payloads/fuzz.json` is generated. Every parse row's stored payload is mutated
(unknown keys, wrong types, dropped keys, odd versions, integers past 2^53,
astral and bidirectional text), and every write row's draft is perturbed
(padded, blank, repeated or dropped text, dropped or nulled fields, duplicated
list entries). Core's output for each mutant is the expected value, and a draft
core cannot read is dropped. Write rows carry their own `now`.

The `sealed_rows` table does the same for sealed objects, through `open_row`:
well-formed rows of several envelopes (a payload, an empty one, a sealed
tombstone, a future envelope version, a damaged envelope, a payload that is not
UTF-8), each also with a flipped ciphertext or nonce bit, truncated, a padded
size off by one, under another object id, collection or key, a short nonce, a
row-level tombstone, and ciphertext that is not base64. The nonces come from the
system generator, so regenerating changes the bytes but not the outcomes. It is listed in the manifest like any other file, so no host needs code
for it. Regenerate with a seed to hunt for a divergence:

```
FUZZ_SEED=12345 cargo test -p sealbook-core --test corpus -- --ignored regenerate
```

A seed that makes a host disagree with core is kept by committing the file it
wrote. The web and Android repositories each run this nightly (`fuzz.yml`),
with the date as the seed, against their pinned core.

### Adding a case

Add a row to the table that covers it. No runner changes. For a new operation,
add its line to each runner's registry and a table to the manifest. For a new
payload type, add a fixture file, list it in `corpus.json`, and add its
operations to the three registries.

## Adding one

A fixture is only worth keeping if more than one implementation reads it, or if
it is output from a release that can no longer be regenerated. Name it for what
it pins, note it in the table above, and say in the comment which drift it
catches.

- `imports/contacts.vcf`, `imports/contacts.csv`, `imports/calendar.ics` and
  `imports/expected.json` — sample files for the web and Android importers, and
  the stored payloads both must produce from them. Written by hand, not
  generated; `expected.json` is the contact and event payloads (timestamps
  without `created`/`updated`, instants without milliseconds) after each
  client's own parser and core's writer. Held by `importParity.test.ts` and
  Android's `ImportParityTest`.


- `offline/offline.json` - the outbox, the three-way merge and the flush plan
  for offline editing. `outbox` pushes writes in order and holds the combined
  outbox and the listed view; `merge` holds `merge_payload`'s outcome for one
  case per rule, including a conflicted copy, a container conflict and
  attachments; `flush` holds the plan for a queued write against each state the
  server's copy can be in; `settle` holds `outbox_settle_sent`'s result for a
  flush that found a write edited again while it was in flight; `batch` holds
  `flush_batch_len` for a queue, which never splits the writes that settle one
  entry. Generated from core by the ignored `regenerate` test in
  `sealbook-core/tests/offline.rs`, which says how to run it. `outbox`, `merge`
  and `flush` are listed in `corpus.json` under four `offline.*` operations;
  `settle` and `batch` are read by core's tests only until a runner binds them.

- `changes/walked-rows.json` - the rows of an incremental read set against the
  signed manifest entries for them, with core's answer for each case:
  `Verified`, `Moved` (the manifest is past a row, so read again) or
  `ManifestError` (a forged tombstone, a relabelled older ciphertext, an
  unlisted or newer object). The cases are the web client's
  `walkedRows.test.ts`. Generated by the ignored `regenerate` test in
  `sealbook-core/tests/walked_rows.rs`, which says how to run it. Read by core's
  tests only until a runner binds `check_rows_against_entries`.
