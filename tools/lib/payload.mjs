import crypto from "node:crypto";

export const PAYLOAD_MAGIC = Buffer.from("CUPPAY01", "ascii");
export const CONTAINER_VERSION = 1;
export const SUPPORTED_RECORD_SCHEMA_VERSION = 1;
export const MAX_MANIFEST_BYTES = 1_048_576;
export const MAX_ENTRIES = 8_192;
export const MAX_PAYLOAD_BYTES = 64 * 1024 * 1024 * 1024;

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const RECORD_ID_RE = /^[a-z0-9_]{1,64}$/;
const SHA256_RE = /^[0-9a-f]{64}$/;

export class PayloadError extends Error {
  constructor(code, message) {
    super(message || code);
    this.name = "PayloadError";
    this.code = code;
  }
}

export function sha256Hex(buffer) {
  return crypto.createHash("sha256").update(buffer).digest("hex");
}

function uint32BE(value) {
  const buf = Buffer.alloc(4);
  buf.writeUInt32BE(value >>> 0, 0);
  return buf;
}

export function validateManifest(manifest, maximumExtractedBytes = MAX_PAYLOAD_BYTES) {
  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) {
    throw new PayloadError("invalidManifest", "Manifest must be a JSON object.");
  }
  if (manifest.version !== CONTAINER_VERSION) {
    throw new PayloadError("invalidManifest", `Unsupported container version ${manifest.version}.`);
  }
  if (!Number.isInteger(manifest.recordSchemaVersion)) {
    throw new PayloadError("invalidManifest", "Missing or non-integer recordSchemaVersion.");
  }
  if (manifest.recordSchemaVersion !== SUPPORTED_RECORD_SCHEMA_VERSION) {
    throw new PayloadError(
      "unsupportedRecordSchema",
      `Unsupported recordSchemaVersion ${manifest.recordSchemaVersion}.`
    );
  }
  const meta = manifest.metadata;
  if (!meta || typeof meta !== "object" || Array.isArray(meta)) {
    throw new PayloadError("invalidManifest", "Manifest metadata must be an object.");
  }
  if (meta.platform !== "apple" && meta.platform !== "android") {
    throw new PayloadError("invalidManifest", `Invalid platform ${meta.platform}.`);
  }
  if (typeof meta.appVersion !== "string" || typeof meta.schemaVersion !== "string") {
    throw new PayloadError("invalidManifest", "appVersion and schemaVersion must be strings.");
  }
  if (!Array.isArray(meta.excludedAttachments) || !Array.isArray(manifest.entries)) {
    throw new PayloadError("invalidManifest", "excludedAttachments and entries must be arrays.");
  }
  if (manifest.entries.length + meta.excludedAttachments.length > MAX_ENTRIES) {
    throw new PayloadError("sizeLimitExceeded", "Entry and exclusion count exceeds limit.");
  }

  const excludedSet = new Set();
  for (const id of meta.excludedAttachments) {
    if (typeof id !== "string" || !UUID_RE.test(id)) {
      throw new PayloadError("invalidManifest", `Invalid excluded attachment UUID: ${id}`);
    }
    if (excludedSet.has(id)) {
      throw new PayloadError("invalidManifest", `Duplicate excluded attachment UUID: ${id}`);
    }
    excludedSet.add(id);
  }

  const seenPaths = new Set();
  let totalBytes = 0;
  for (const entry of manifest.entries) {
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
      throw new PayloadError("invalidManifest", "Entry must be an object.");
    }
    if (entry.kind !== "records" && entry.kind !== "attachment") {
      throw new PayloadError("invalidManifest", `Invalid entry kind: ${entry.kind}`);
    }
    if (typeof entry.identifier !== "string") {
      throw new PayloadError("invalidManifest", "Entry identifier must be a string.");
    }
    if (entry.kind === "records") {
      if (!RECORD_ID_RE.test(entry.identifier)) {
        throw new PayloadError("invalidManifest", `Invalid record identifier: ${entry.identifier}`);
      }
    } else {
      if (!UUID_RE.test(entry.identifier)) {
        throw new PayloadError("invalidManifest", `Invalid attachment identifier: ${entry.identifier}`);
      }
      if (excludedSet.has(entry.identifier)) {
        throw new PayloadError("invalidManifest", `Attachment appears in both entries and excludedAttachments: ${entry.identifier}`);
      }
    }
    const path = entry.kind === "records"
      ? `records/${entry.identifier}.ndjson`
      : `attachments/${entry.identifier}.bin`;
    if (seenPaths.has(path)) {
      throw new PayloadError("invalidManifest", `Duplicate entry path: ${path}`);
    }
    seenPaths.add(path);

    if (!Number.isInteger(entry.byteCount) || entry.byteCount < 0) {
      throw new PayloadError("invalidManifest", `Invalid byteCount for ${path}`);
    }
    if (typeof entry.sha256 !== "string" || !SHA256_RE.test(entry.sha256)) {
      throw new PayloadError("invalidManifest", `Invalid sha256 for ${path}`);
    }
    totalBytes += entry.byteCount;
    if (totalBytes > maximumExtractedBytes || totalBytes > MAX_PAYLOAD_BYTES) {
      throw new PayloadError("sizeLimitExceeded", "Extracted bytes exceed limit.");
    }
  }
}

export function packPayload(metadata, sources) {
  const entries = sources.map((source) => {
    const data = Buffer.isBuffer(source.data) ? source.data : Buffer.from(source.data);
    return {
      kind: source.kind,
      identifier: source.identifier,
      byteCount: data.length,
      sha256: sha256Hex(data)
    };
  });
  const manifest = {
    version: CONTAINER_VERSION,
    recordSchemaVersion: SUPPORTED_RECORD_SCHEMA_VERSION,
    metadata,
    entries
  };
  validateManifest(manifest);
  const manifestJson = Buffer.from(JSON.stringify(manifest), "utf8");
  if (manifestJson.length < 1 || manifestJson.length > MAX_MANIFEST_BYTES) {
    throw new PayloadError("sizeLimitExceeded", "Manifest size out of bounds.");
  }
  return Buffer.concat([
    PAYLOAD_MAGIC,
    uint32BE(manifestJson.length),
    manifestJson,
    ...sources.map((s) => (Buffer.isBuffer(s.data) ? s.data : Buffer.from(s.data)))
  ]);
}

export function unpackPayload(payloadBuffer, options = {}) {
  const bytes = Buffer.isBuffer(payloadBuffer) ? payloadBuffer : Buffer.from(payloadBuffer);
  const maximumExtractedBytes = options.maximumExtractedBytes ?? MAX_PAYLOAD_BYTES;

  if (bytes.length < 12 || !bytes.subarray(0, 8).equals(PAYLOAD_MAGIC)) {
    throw new PayloadError("invalidManifest", "Missing or invalid CUPPAY01 magic.");
  }
  const manifestLength = bytes.readUInt32BE(8);
  if (manifestLength < 1 || manifestLength > MAX_MANIFEST_BYTES) {
    throw new PayloadError("sizeLimitExceeded", `Manifest length ${manifestLength} out of bounds.`);
  }
  if (12 + manifestLength > bytes.length) {
    throw new PayloadError("invalidContents", "Truncated manifest JSON.");
  }
  let manifest;
  try {
    manifest = JSON.parse(bytes.subarray(12, 12 + manifestLength).toString("utf8"));
  } catch {
    throw new PayloadError("invalidManifest", "Manifest JSON could not be parsed.");
  }
  validateManifest(manifest, maximumExtractedBytes);

  let pos = 12 + manifestLength;
  const files = new Map();
  for (const entry of manifest.entries) {
    if (pos + entry.byteCount > bytes.length) {
      throw new PayloadError("invalidContents", `Truncated entry ${entry.identifier}.`);
    }
    const content = bytes.subarray(pos, pos + entry.byteCount);
    pos += entry.byteCount;
    const actualHash = sha256Hex(content);
    if (actualHash !== entry.sha256) {
      throw new PayloadError("invalidContents", `SHA-256 mismatch for ${entry.identifier}.`);
    }
    const path = entry.kind === "records"
      ? `records/${entry.identifier}.ndjson`
      : `attachments/${entry.identifier}.bin`;
    files.set(path, content);
  }
  if (pos !== bytes.length) {
    throw new PayloadError("invalidContents", "Trailing bytes after last payload entry.");
  }
  return { manifest, files };
}
