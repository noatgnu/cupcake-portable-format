# Versioning and Backward Compatibility Policy

## Core guarantee

**A newer Cupcake release MUST be able to restore `.cupcakebackup` archives created by any older shipped Cupcake
release completely offline, with no network access.**

Older Cupcake releases MAY require an app update to read archives created with a newer format version.

## Independent version axes

Three versions evolve independently so changes in one layer do not churn unaffected layers:

1. **Envelope version** (`CUPCAKEB` header byte 8, currently `1`): cryptography, KDF, framing, and authentication.
2. **Payload container version** (`CUPPAY01` manifest `version`, currently `1`): archive layout, hashing, and entry
   framing.
3. **Record schema version** (`CUPPAY01` manifest `recordSchemaVersion`, currently `1`): logical record table set,
   field meanings, and link semantics.

Exporting `appVersion` and `schemaVersion` in `metadata` are diagnostic provenance only and MUST NOT gate restore.

## Rules for v1 (frozen upon `v1.0.0`)

- Never change the meaning, units, or required fields of an existing v1 schema after `v1.0.0` is tagged.
- Readers MUST accept unknown optional fields in v1 objects where skipping them preserves meaning, while still rejecting
  unknown record table identifiers (`records/<unknown>.ndjson`) so data is never silently dropped.
- Distinguish absent optional fields from explicit `null` where the schema defines different semantics (for example,
  absent/null optional server ID arrays mean unknown, whereas `[]` means known empty).

## Minor contract versions

A minor contract version (`v1.1.0`, ...) only adds optional fields to v1 schemas, under the reader rule above, or adds
an optional record table that writers omit when it would be empty. Older readers reject an archive containing that
table with `unsupportedRecordType`, which the core guarantee allows, and still read every archive without it. It keeps
`recordSchemaVersion` at `1`, keeps every earlier fixture byte-identical, and adds new fixtures for the new fields.
`v1.1.0` added the authorship fields described in `records-v1.md`. `v1.2.0` added `metadata_tables.sessionAnnotationId`
for tables owned by a session annotation. `v1.3.0` added optional `sessions.completedStepIds` and
`sessions.completedStepReagentIds` for device-local Bench Mode checklist progress. `v1.4.0` added the optional
`transcription_terms` table for dictation terms. `v1.5.0` added the optional `instrument_job_notes` table for the notes
that a job's requester and core staff add to an instrument job.

## Introducing version 2 or later

- Increment `recordSchemaVersion` (and add `schemas/v2/` and `fixtures/v2/`) whenever a breaking meaning change or a new
  required record table is introduced.
- Keep `schemas/v1/` and `fixtures/v1/` immutable forever.
- New clients keep the v1 reader and upgrade decoded v1 records into the current logical model in staging before
  publishing a restored offline notebook.
- Older clients reject unsupported newer versions cleanly with a clear message instructing the user to update Cupcake,
  leaving existing notebooks untouched.

## Immutable fixtures and CI gating

- Every released contract tag (`v1.0.0`, `v1.1.0`, `v2.0.0`, ...) freezes its fixtures under `fixtures/v<major>/`.
- Fixtures MUST NEVER be edited in place after release; add new fixture files for new coverage instead.
- Each consumer repository (Apple, Android, backend) pins a contract tag as a git submodule and runs conformance checks
  in CI against both positive and negative fixtures.

## One example per contract version

Every contract version keeps at least one positive `notebook` fixture written exactly as that version defined it, so
every later client is tested on importing backups from every earlier version, not only the newest.

- Each manifest entry names the contract version that added it in `introducedIn`.
- `fixtures/frozen.json` records the SHA-256 of every fixture file under the version that added it. It is written only
  by `node tools/freeze-fixtures.mjs --version <x.y.z>`, which refuses to change a version that already has a git tag.
- `tools/generate-fixtures.mjs` refuses to overwrite a frozen file with different bytes, and the conformance suite
  fails if a frozen file changed or was deleted, if a fixture is not frozen, or if a frozen version has no notebook
  fixture.

Introducing a new contract version:

1. Bump `VERSION`, `package.json` and `contractVersion` in the generator.
2. Add new fixture files for the new fields or tables (never rewrite an older fixture), at least one positive notebook
   fixture, and set its `introducedIn` in the generator's `INTRODUCED_IN` map.
3. Run `node tools/generate-fixtures.mjs`, `node tools/freeze-fixtures.mjs --version <x.y.z>`, then
   `node tools/conformance.mjs`.
4. Commit and tag `v<x.y.z>`.
5. In each client, move the `cupcake-portable-format` submodule to the new tag
   (`git -C cupcake-portable-format fetch --tags && git -C cupcake-portable-format checkout v<x.y.z>`) and commit the
   submodule pointer. Client tests read every `fixtures/v*/manifest.json` from the submodule, so backups from all
   earlier versions keep being imported by the new client.
