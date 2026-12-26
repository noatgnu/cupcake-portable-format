# Record Schema Specification (Version 1)

Record schema version 1 defines 29 logical record tables stored as UTF-8 newline-delimited JSON (NDJSON, one JSON object
per non-empty line) inside `records/<table_name>.ndjson`.

All 29 tables have normative JSON Schemas (Draft 2020-12) in `schemas/v1/`.

## Supported record tables

| Table identifier (`records/<id>.ndjson`) | Schema file | Required uniqueness key |
| --- | --- | --- |
| `notebook_provenance` | `notebook-provenance-v1.schema.json` | `id` (at most 1 record per notebook) |
| `projects` | `project-v1.schema.json` | `id` |
| `lab_groups` | `lab-group-v1.schema.json` | `id` |
| `storage_objects` | `storage-object-v1.schema.json` | `id` |
| `stored_reagents` | `stored-reagent-v1.schema.json` | `id` |
| `reagent_actions` | `reagent-action-v1.schema.json` | `id` |
| `stored_reagent_annotations` | `stored-reagent-annotation-v1.schema.json` | `id` |
| `reagent_subscriptions` | `reagent-subscription-v1.schema.json` | `id` |
| `instruments` | `instrument-v1.schema.json` | `id` |
| `instrument_usages` | `instrument-usage-v1.schema.json` | `id` |
| `maintenance_logs` | `maintenance-log-v1.schema.json` | `id` |
| `instrument_jobs` | `instrument-job-v1.schema.json` | `id` |
| `instrument_job_annotations` | `instrument-job-annotation-v1.schema.json` | `id` |
| `metadata_tables` | `metadata-table-v1.schema.json` | `id` |
| `metadata_table_templates` | `metadata-table-template-v1.schema.json` | `id` |
| `favourite_metadata_options` | `favourite-metadata-option-v1.schema.json` | `id` |
| `sample_pools` | `sample-pool-v1.schema.json` | `id` |
| `sessions` | `session-v1.schema.json` | `id` |
| `protocols` | `protocol-v1.schema.json` | `id` (plus section & step IDs across protocols) |
| `protocol_ratings` | `protocol-rating-v1.schema.json` | `id` |
| `step_variations` | `step-variation-v1.schema.json` | `id` |
| `reagents` | `reagent-v1.schema.json` | `id` |
| `step_reagents` | `step-reagent-v1.schema.json` | `id` |
| `annotations` | `annotation-v1.schema.json` | `id` |
| `annotation_folders` | `annotation-folder-v1.schema.json` | `id` |
| `folder_annotations` | `folder-annotation-v1.schema.json` | `id` |
| `time_keepers` | `time-keeper-v1.schema.json` | `id` |
| `pending_operations` | `pending-operation-v1.schema.json` | `id` |
| `transcription_terms` (contract 1.4.0) | `transcription-term-v1.schema.json` | `id` |
| `instrument_job_notes` (contract 1.5.0) | `instrument-job-note-v1.schema.json` | `id` |

Readers MUST reject any `records` entry whose identifier is not in the table above with `unsupportedRecordType`.

## General conventions

- **Notebook-local UUIDs**: Canonical lowercase RFC 4122 UUIDs (`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`).
- **Source server IDs**: Positive signed 64-bit decimal strings (`^[1-9][0-9]{0,18}$`) stored separately from notebook-local
  UUIDs so JSON parsers without 64-bit integer precision never lose bits.
- **Timestamps**: Unix milliseconds in the exact IEEE-754 integer range `[-9007199254740991, 9007199254740991]`, or
  ISO-8601 strings where explicitly defined by the schema.
- **Secrets excluded**: Passwords, access tokens, API keys, and metadata table `shareToken` secrets MUST NOT be written
  into any record table.

## Authorship (contract 1.1.0)

Contract 1.1.0 adds optional author fields. They are backward compatible: 1.0.0 archives omit them, and 1.0.0 readers
skip them as unknown optional fields.

| Table | Fields | Meaning |
| --- | --- | --- |
| `annotations` | `createdByServerId`, `createdByUsername` | The account that wrote the note on the server. |
| `stored_reagent_annotations` | `createdByServerId`, `createdByUsername` | The account that added the document. |
| `reagent_actions` | `createdByServerId`, `createdByUsername` | The account that recorded the action. |
| `time_keepers` | `createdByServerId`, `createdByUsername` | The account that owns the timer. |
| `instrument_usages` | `createdByServerId`, `createdByUsername` | The account that made the booking. |
| `annotation_folders` | `createdByServerId`, `createdByUsername` | The folder owner. |
| `folder_annotations` | `createdByServerId`, `createdByUsername` | The account that added the note to the folder. |
| `sessions` | `source.ownerUsername` | The session owner's username, next to the existing `source.ownerServerId`. |
| `protocols` | `source.ownerUsername` | The protocol owner's username, next to the existing `source.ownerServerId`. |

- Server IDs use the source server ID string convention above. Usernames are display text only. Where the server
  reports only a display name for the author (annotation folders and folder annotations report `owner_name`, which is
  the full name or else the username), writers put that name in `createdByUsername`.
- Writers fill these fields only for records that reached the server, from the author the server reported. A record
  created locally and never synced has no server author: it was written by the exporting account.
- The exporting account is `notebook_provenance.currentUserServerId` (with `username`). No separate manifest field is
  added.
- Readers MUST treat an absent or `null` author as unknown, never as the exporting account, unless the record has no
  `sourceServerId` (or, for sessions and protocols, no `source.serverId`).

## Session annotation tables (contract 1.2.0)

Contract 1.2.0 adds one optional field to `metadata_tables`:

| Field | Meaning |
| --- | --- |
| `sessionAnnotationId` | The session annotation (an `annotations` record with a null `stepId`) that owns this table, for example the "Bench values" note Bench Mode writes structured values into. |

- Absent or `null` means the table belongs to no session annotation. 1.0.0 and 1.1.0 archives omit it, and readers
  from those versions skip it as an unknown optional field.
- A table that has not reached the server has a null `sourceServerId`, and its columns carry `localTempColumnId`.
  Readers keep the link even when they assign new local identifiers to the table and its columns.
- Clients queue values for these tables as pending operations that name the column, not a column identifier, so a
  restored archive can replay them after its tables are renumbered. Both platforms write the operation
  `setSessionAnnotationMetadataValue` with the JSON payload `{"columnName", "value"}`, and `relatedId` is the session
  annotation. A text session annotation queued for creation uses `createSessionTextAnnotation`.

## Session checklist progress (contract 1.3.0)

Contract 1.3.0 adds two optional fields to `sessions`:

| Field | Meaning |
| --- | --- |
| `completedStepIds` | Lowercase UUIDs of protocol steps checked off in Bench Mode or Session Detail for this session. |
| `completedStepReagentIds` | Lowercase UUIDs of step reagents (`step_reagents.id`) checked off for this session. |

- Absent, `null`, or `[]` means no checked items. 1.0.0, 1.1.0, and 1.2.0 archives omit these fields, and older readers
  skip them as unknown optional fields (losing only local checklist progress).
- Checklist progress is device-local state with no server model or outbox operations; backend and web imports accept
  and ignore these fields, and backend/web exports omit them.
- Client imports remap these UUIDs whenever a session or its steps/step reagents receive new local identifiers during
  restore (such as recreating a session from a backup copy or restoring into another account), and drop any unknown or
  unmapped identifiers.

## Dictation terms (contract 1.4.0)

Contract 1.4.0 adds the optional `transcription_terms` table: words and names the user wants dictation to recognise,
with an optional spoken form ("rab eight a" for `RAB8A`).

| Field | Meaning |
| --- | --- |
| `text` | The term exactly as it should appear in a transcript. |
| `spokenForm` | How it is said aloud, or `""` when not given. |
| `scope` | `global` (the exporting user's own list), `project`, or `protocol`. |
| `projectId` / `projectServerId` | The project for `project` terms. `projectId` is set when the project is in this notebook. |
| `protocolId` / `protocolServerId` | The protocol for `protocol` terms. `protocolId` is set when the protocol is in this notebook. |
| `canEdit` | Whether the exporting account could change the term on the server. |
| `pendingDeletion` / `pendingUpdate` | A local delete or edit that has not reached the server. |

- A `global` term names no parent. A `project` term names a project and no protocol, and a `protocol` term the reverse.
  Validators reject any other combination with `malformedBackup`.
- Writers omit the table when the notebook has no terms, so a notebook without terms stays readable by 1.0.0 to 1.3.0
  readers. Those readers reject an archive that contains the table with `unsupportedRecordType`, so no term is ever
  dropped silently.
- Both platforms queue changes as the pending operations `createTranscriptionTerm`, `updateTranscriptionTerm`, and
  `deleteTranscriptionTerm`, with `relatedId` set to the term `id`. The delete operation carries the term's server ID
  in its payload, encoded the way each platform encodes its other delete operations.

## Instrument job notes (contract 1.5.0)

Contract 1.5.0 adds the optional `instrument_job_notes` table: the notes, photos, sketches, videos and audio recordings
that a job's requester and its core staff add to an instrument job. Booking annotations stay in
`instrument_job_annotations`; a writer puts every other job annotation here.

| Field | Meaning |
| --- | --- |
| `id` | The note's local UUID. It is a client UUID on both platforms, so a note keeps its identity across restores. |
| `sourceServerId` | The instrument job annotation's server ID, or `null` while the note has not reached the server. |
| `sourceAnnotationServerId` | The underlying annotation's server ID, which transcription events refer to. |
| `instrumentJobId` | The job the note belongs to. |
| `annotationType` | `text`, `image`, `video`, `audio`, `sketch`, or `file`. |
| `text` | The note text. Media notes may leave it `""`. |
| `role` | `user` when posted as the requester, `staff` when posted as core staff, or `""` when an unsynced note leaves the choice to the server. |
| `scratched` | Whether the note is crossed out. |
| `transcribed` / `transcription` / `language` / `translation` | The transcript of an audio or video note, as WebVTT, and its language and English translation. |
| `canEdit` / `canDelete` | Whether the exporting account could change or delete the note on the server. |
| `attachment` | The note's file, under the same rules as `annotations.attachment`. |

- Writers omit the table when the notebook has no job notes, so such a notebook stays readable by 1.0.0 to 1.4.0
  readers. Those readers reject an archive that contains the table with `unsupportedRecordType`, so no note is ever
  dropped silently.
- A note `id` MUST NOT also appear in `annotations`, because both tables key attachments by record `id`.
- Both platforms queue job note changes as the pending operations `createInstrumentJobTextNote`,
  `createInstrumentJobFileNote` (a media upload, so a local target needs its attachment bytes),
  `updateInstrumentJobNoteTranscription`, and `requestInstrumentJobNoteTranscription`, each with `relatedId` set to
  the note `id`.

## Deterministic UUID v3 derivations

For server-keyed entities that do not carry a native local UUID on both clients, both Apple and Android derive the
notebook-local UUID as an RFC 4122 version 3 (MD5-based) UUID from the UTF-8 string below (using the MD5 digest with
version nibble `3` and RFC 4122 variant bits `10xx`):

| Entity | Input UTF-8 string |
| --- | --- |
| Lab group | `cupcake:portable:v1:lab-group:<serverId>` |
| Storage object | `cupcake:portable:v1:storage-object:<serverId>` |
| Instrument | `cupcake:portable:v1:instrument:<serverId>` |
| Stored reagent annotation | `cupcake:portable:v1:stored-reagent-annotation:<serverId>` |
| Reagent subscription | `cupcake:portable:v1:reagent-subscription:<serverId>` |
| Maintenance log | `cupcake:portable:v1:maintenance-log:<serverId>` |
| Instrument job annotation | `cupcake:portable:v1:instrument-job-annotation:<serverId>` |
| Android step reagent definition | `cupcake:portable:v1:android:step-reagent:<linkUuid>` |

## Cross-record referential integrity

Restore validators MUST check all of the following before publishing a restored notebook:

1. **Uniqueness**: No duplicate `id` within any record table, and no duplicate section `id` or step `id` across all
   protocols.
2. **Sessions -> Protocols**: Every UUID in `session.protocolIds` MUST exist in `protocols`.
3. **Step reagents -> Steps & Reagents**: `stepId` MUST exist in a protocol step and `reagentId` MUST exist in
   `reagents`.
4. **Step variations -> Steps**: `stepId` MUST exist in a protocol step.
5. **Protocol ratings -> Protocols**: `protocolId` MUST exist in `protocols`.
6. **Annotations -> Sessions & Steps**: `sessionId` MUST exist in `sessions`; when `stepId` is non-null, it MUST exist
   in a protocol step.
7. **Annotation folders -> Sessions & Parent folders**: When `sessionId` is non-null, it MUST exist in `sessions`; when
   `parentFolderId` is non-null, it MUST exist in `annotation_folders`.
8. **Folder annotations -> Folders**: `folderId` MUST exist in `annotation_folders`.
9. **Time keepers -> Sessions & Steps**: `sessionId` MUST exist in `sessions`; when `stepId` is non-null, it MUST exist
   in a protocol step.
10. **Storage objects -> Parent storage**: When `parentStorageObjectId` is non-null, it MUST exist in `storage_objects`.
11. **Lab groups -> Parent group**: When `parentGroupId` is non-null, it MUST exist in `lab_groups`.
12. **Stored reagents -> Storage & Reagents**: When `storageObjectId` is non-null, it MUST exist in `storage_objects`;
    when `reagentId` is non-null, it MUST exist in `reagents`.
13. **Reagent actions / annotations / subscriptions -> Stored reagents**: `storedReagentId` MUST exist in
    `stored_reagents`.
14. **Instrument usages / maintenance logs -> Instruments**: When `instrumentId` is non-null, it MUST exist in
    `instruments`.
15. **Instrument jobs -> References**: When non-null, `projectId`, `instrumentId`, and `labGroupId` MUST exist in their
    respective tables.
16. **Metadata tables -> Instrument jobs**: When `instrumentJobId` is non-null, it MUST exist in `instrument_jobs`.
17. **Instrument job annotations -> Instrument jobs**: `instrumentJobId` MUST exist in `instrument_jobs`.
18. **Sample pools -> Metadata tables**: When `metadataTableId` is non-null, it MUST exist in `metadata_tables`.
19. **Metadata tables -> Session annotations** (contract 1.2.0): When `sessionAnnotationId` is non-null, it MUST exist
    in `annotations` as a record whose `stepId` is null.
20. **Transcription terms -> Projects & Protocols** (contract 1.4.0): When non-null, `projectId` MUST exist in
    `projects` and `protocolId` MUST exist in `protocols`.
21. **Instrument job notes -> Instrument jobs** (contract 1.5.0): `instrumentJobId` MUST exist in `instrument_jobs`.

## Attachment coverage rules

1. For every annotation, and every instrument job note (contract 1.5.0), with a non-null `attachment`:
   - If `attachment.origin == "pendingLocal"`, `attachments/<annotation.id>.bin` MUST exist in the payload entries.
     Missing bytes MUST fail with `missingAttachment`.
   - If `attachment.origin == "server"`, `attachments/<annotation.id>.bin` MUST either exist in the payload entries OR
     `<annotation.id>` MUST appear in `manifest.metadata.excludedAttachments`. If neither is true, fail with
     `missingAttachment`.
2. For every `pending_operations` record representing a queued media upload whose `targetKind == "local"`, the
   corresponding attachment bytes MUST exist in the payload entries.
3. Every `pending_operations` record MUST have `dispatch == "paused"`. Restored notebooks MUST keep these operations
   outside the live sync outbox until explicit user reconciliation.
