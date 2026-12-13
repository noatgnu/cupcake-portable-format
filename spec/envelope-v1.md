# Encrypted Envelope Specification (Version 1)

A `.cupcakebackup` file is a single binary stream encrypted with AES-256-GCM in fixed-size chunks. The envelope hides
the manifest, all record tables, and all attachments inside the authenticated ciphertext stream.

## File type registration

- File extension: `.cupcakebackup`
- Apple UTType: `info.proteo.cupcake.backup` (conforms to `public.data`)
- MIME type: `application/vnd.cupcake.backup`

Readers MUST validate the envelope magic bytes and version independently of the file extension.

## Outer header (37 bytes)

| Offset | Length | Field | Description |
| --- | --- | --- | --- |
| 0 | 8 | `magic` | ASCII bytes `CUPCAKEB` (`43 55 50 43 41 4b 45 42`) |
| 8 | 1 | `version` | Unsigned 8-bit integer, MUST be `1` |
| 9 | 4 | `iterations` | Unsigned 32-bit big-endian PBKDF2 iteration count |
| 13 | 16 | `salt` | Cryptographically random 16-byte salt |
| 29 | 8 | `noncePrefix` | Cryptographically random 8-byte nonce prefix |

### Header bounds

- Writers MUST use `600000` PBKDF2 iterations.
- Readers MUST accept iteration counts in the inclusive range `600000` to `2000000` and reject values outside this range
  as `unsupportedFormat` before deriving a key.
- Readers MUST reject any other `magic` or `version` as `unsupportedFormat`.

## Key derivation

1. Normalize the user passphrase using Unicode Normalization Form C (NFC) and encode as UTF-8.
2. Require the UTF-8 byte length to be between `1` and `1024` bytes inclusive. Reject empty or oversized passphrases as
   `invalidPassphrase`.
3. Derive a 32-byte master key using PBKDF2-HMAC-SHA256 with the UTF-8 passphrase bytes, the 16-byte `salt`, and
   `iterations`.
4. Derive a 32-byte AES-256 content key using HKDF-SHA256:
   - IKM: the 32-byte PBKDF2 output
   - Salt: empty byte string (`""`)
   - Info: ASCII/UTF-8 bytes `Cupcake notebook backup v1`
   - Length: 32 bytes

## Chunk framing

The bytes following the 37-byte header are a sequence of zero-based frames (`frameIndex = 0, 1, 2, ...`):

| Field | Length | Description |
| --- | --- | --- |
| `plaintextLength` | 4 bytes | Unsigned 32-bit big-endian integer (`0 <= plaintextLength <= 1048576`) |
| `ciphertext` | `plaintextLength` bytes | AES-256-GCM ciphertext |
| `tag` | 16 bytes | AES-256-GCM authentication tag |

### Nonce and Additional Authenticated Data (AAD)

- **Nonce (12 bytes)**: `noncePrefix` (8 bytes) concatenated with `frameIndex` (4-byte unsigned big-endian integer).
- **AAD (45 bytes)**: the complete 37-byte outer header concatenated with `frameIndex` (4-byte unsigned big-endian
  integer) and `plaintextLength` (4-byte unsigned big-endian integer).

### Stream termination and limits

- Full data frames carry `1048576` bytes (1 MiB). The final data frame MAY be shorter (`1` to `1048575` bytes).
- Every valid stream MUST terminate with an authenticated empty frame (`plaintextLength = 0`, 0 bytes of ciphertext,
  16-byte tag), including when the total plaintext is empty.
- Readers MUST enforce:
  - Maximum total plaintext: `64 GiB` (`68719476736` bytes), or a smaller caller-supplied cap (`sizeLimitExceeded`).
  - `plaintextLength <= 1048576`; reject larger values as `malformedFile`.
  - No non-empty data frame may follow a short frame (`plaintextLength < 1048576`); reject as `malformedFile`.
  - No trailing bytes after the terminating empty frame; reject as `malformedFile`.
  - Truncated header or frame; reject as `malformedFile` (or `unsupportedFormat` if header is missing/short).
  - Tag verification failure (wrong passphrase, flipped bit, swapped frames); reject as `authenticationFailed`.
