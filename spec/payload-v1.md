# Payload Container Specification (Version 1)

The decrypted plaintext stream of a `.cupcakebackup` envelope is a `CUPPAY01` container holding a JSON manifest and
concatenated entry payloads.

## Binary layout

| Offset | Length | Field | Description |
| --- | --- | --- | --- |
| 0 | 8 | `magic` | ASCII bytes `CUPPAY01` (`43 55 50 50 41 59 30 31`) |
| 8 | 4 | `manifestLength` | Unsigned 32-bit big-endian byte length of UTF-8 manifest JSON |
| 12 | `manifestLength` | `manifestJson` | UTF-8 JSON object conforming to `schemas/v1/manifest-v1.schema.json` |
| `12 + manifestLength` | sum of `entry.byteCount` | `entries` | Raw entry bytes concatenated in exact manifest order, with no per-entry headers or padding |

## Limits

- `1 <= manifestLength <= 1048576` (1 MiB). Reject `0` or values above 1 MiB as `sizeLimitExceeded`.
- `entries.length + metadata.excludedAttachments.length <= 8192`. Reject above 8,192 as `sizeLimitExceeded`.
- Total container size and sum of entry bytes MUST NOT exceed `64 GiB` (`68719476736` bytes) or a smaller caller-supplied
  extraction cap (`sizeLimitExceeded`).

## Manifest rules

1. `version` MUST equal `1`. Reject other values as `invalidManifest`.
2. `recordSchemaVersion` MUST be an integer and MUST equal `1` for v1 readers.
   - If missing or not an integer, reject as `invalidManifest`.
   - If an integer greater than the highest supported record schema version (or unsupported), reject as
     `unsupportedRecordSchema`.
3. `metadata`:
   - `platform`: `"apple"` or `"android"`.
   - `appVersion`: string identifying exporting client version (informational).
   - `schemaVersion`: string identifying exporting client database schema version (informational).
   - `excludedAttachments`: array of canonical lowercase UUIDs (`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`).
     MUST NOT contain duplicates.
4. `entries`:
   - Each entry has `kind` (`"records"` or `"attachment"`), `identifier`, `byteCount`, and `sha256` (64 lowercase hex
     characters).
   - When `kind == "records"`, `identifier` MUST match `^[a-z0-9_]{1,64}$`. Extracted path is
     `records/<identifier>.ndjson`.
   - When `kind == "attachment"`, `identifier` MUST be a canonical lowercase UUID. Extracted path is
     `attachments/<identifier>.bin`.
   - Duplicate `(kind, identifier)` entries MUST be rejected as `invalidManifest`.
   - An attachment UUID MUST NOT appear in both `entries` (with `kind == "attachment"`) and
     `metadata.excludedAttachments`; reject overlap as `invalidManifest`.

## Extraction and integrity verification

1. Construct output filenames strictly from validated identifiers (`records/<id>.ndjson` and `attachments/<uuid>.bin`).
   Never trust arbitrary paths.
2. Read exactly `entry.byteCount` bytes for each entry in manifest order, compute SHA-256, and compare with
   `entry.sha256`. Reject any mismatch or premature EOF as `invalidContents`.
3. After the last entry, verify the input stream is at EOF. Reject any trailing bytes as `invalidContents`.
4. Stage extraction in a private temporary directory (`0700`) and publish atomically only after every entry verifies.
   On any error, delete the staging directory and leave existing notebooks untouched.
