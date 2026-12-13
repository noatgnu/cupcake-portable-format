import crypto from "node:crypto";

export const ENVELOPE_MAGIC = Buffer.from("CUPCAKEB", "ascii");
export const ENVELOPE_VERSION = 1;
export const HEADER_SIZE = 37;
export const DEFAULT_ROUNDS = 600_000;
export const MIN_ROUNDS = 600_000;
export const MAX_ROUNDS = 2_000_000;
export const CHUNK_SIZE = 1_048_576;
export const TAG_SIZE = 16;
export const MAX_PAYLOAD_BYTES = 64 * 1024 * 1024 * 1024;
export const HKDF_INFO = Buffer.from("Cupcake notebook backup v1", "utf8");

export class EnvelopeError extends Error {
  constructor(code, message) {
    super(message || code);
    this.name = "EnvelopeError";
    this.code = code;
  }
}

function uint32BE(value) {
  const buf = Buffer.alloc(4);
  buf.writeUInt32BE(value >>> 0, 0);
  return buf;
}

function deriveKey(passphrase, salt, rounds) {
  if (typeof passphrase !== "string") {
    throw new EnvelopeError("invalidPassphrase", "Passphrase must be a string.");
  }
  const normalized = passphrase.normalize("NFC");
  const passwordBytes = Buffer.from(normalized, "utf8");
  if (passwordBytes.length < 1 || passwordBytes.length > 1024) {
    throw new EnvelopeError("invalidPassphrase", "Passphrase UTF-8 length must be 1..1024 bytes.");
  }
  const master = crypto.pbkdf2Sync(passwordBytes, salt, rounds, 32, "sha256");
  return Buffer.from(crypto.hkdfSync("sha256", master, Buffer.alloc(0), HKDF_INFO, 32));
}

export function encryptEnvelope(plaintextBuffer, passphrase, options = {}) {
  const plaintext = Buffer.isBuffer(plaintextBuffer) ? plaintextBuffer : Buffer.from(plaintextBuffer);
  const rounds = options.rounds ?? DEFAULT_ROUNDS;
  if (!Number.isInteger(rounds) || rounds < MIN_ROUNDS || rounds > MAX_ROUNDS) {
    throw new EnvelopeError("unsupportedFormat", `PBKDF2 iterations ${rounds} out of allowed bounds.`);
  }
  const salt = options.salt ? Buffer.from(options.salt) : crypto.randomBytes(16);
  const noncePrefix = options.noncePrefix ? Buffer.from(options.noncePrefix) : crypto.randomBytes(8);
  if (salt.length !== 16 || noncePrefix.length !== 8) {
    throw new EnvelopeError("malformedFile", "Salt must be 16 bytes and noncePrefix must be 8 bytes.");
  }
  const header = Buffer.concat([
    ENVELOPE_MAGIC,
    Buffer.from([ENVELOPE_VERSION]),
    uint32BE(rounds),
    salt,
    noncePrefix
  ]);
  const key = deriveKey(passphrase, salt, rounds);
  const parts = [header];

  let offset = 0;
  let frameIndex = 0;
  while (true) {
    const chunk = plaintext.subarray(offset, offset + CHUNK_SIZE);
    const lenBuf = uint32BE(chunk.length);
    const idxBuf = uint32BE(frameIndex);
    const nonce = Buffer.concat([noncePrefix, idxBuf]);
    const aad = Buffer.concat([header, idxBuf, lenBuf]);
    const cipher = crypto.createCipheriv("aes-256-gcm", key, nonce);
    cipher.setAAD(aad);
    const ciphertext = Buffer.concat([cipher.update(chunk), cipher.final()]);
    const tag = cipher.getAuthTag();
    parts.push(lenBuf, ciphertext, tag);

    if (chunk.length === 0) {
      break;
    }
    offset += chunk.length;
    frameIndex += 1;
    if (offset === plaintext.length) {
      const endLen = uint32BE(0);
      const endIdx = uint32BE(frameIndex);
      const endNonce = Buffer.concat([noncePrefix, endIdx]);
      const endAad = Buffer.concat([header, endIdx, endLen]);
      const endCipher = crypto.createCipheriv("aes-256-gcm", key, endNonce);
      endCipher.setAAD(endAad);
      const endCt = Buffer.concat([endCipher.update(Buffer.alloc(0)), endCipher.final()]);
      const endTag = endCipher.getAuthTag();
      parts.push(endLen, endCt, endTag);
      break;
    }
  }
  return Buffer.concat(parts);
}

export function decryptEnvelope(envelopeBuffer, passphrase, options = {}) {
  const bytes = Buffer.isBuffer(envelopeBuffer) ? envelopeBuffer : Buffer.from(envelopeBuffer);
  const maximumPlaintextBytes = Math.min(options.maximumPlaintextBytes ?? MAX_PAYLOAD_BYTES, MAX_PAYLOAD_BYTES);

  if (bytes.length < HEADER_SIZE) {
    throw new EnvelopeError("unsupportedFormat", "Envelope shorter than 37-byte header.");
  }
  const header = bytes.subarray(0, HEADER_SIZE);
  if (!header.subarray(0, 8).equals(ENVELOPE_MAGIC) || header[8] !== ENVELOPE_VERSION) {
    throw new EnvelopeError("unsupportedFormat", "Unsupported envelope magic or version.");
  }
  const rounds = header.readUInt32BE(9);
  if (rounds < MIN_ROUNDS || rounds > MAX_ROUNDS) {
    throw new EnvelopeError("unsupportedFormat", `Unsupported PBKDF2 iteration count ${rounds}.`);
  }
  const salt = header.subarray(13, 29);
  const noncePrefix = header.subarray(29, 37);
  const key = deriveKey(passphrase, salt, rounds);

  let pos = HEADER_SIZE;
  let frameIndex = 0;
  let remaining = maximumPlaintextBytes;
  let sawShortChunk = false;
  const chunks = [];

  while (true) {
    if (pos + 4 > bytes.length) {
      throw new EnvelopeError("malformedFile", "Truncated frame length.");
    }
    const lenBuf = bytes.subarray(pos, pos + 4);
    const length = lenBuf.readUInt32BE(0);
    pos += 4;

    if (length > CHUNK_SIZE || (sawShortChunk && length !== 0)) {
      throw new EnvelopeError("malformedFile", `Invalid frame length ${length}.`);
    }
    if (length > remaining) {
      throw new EnvelopeError("sizeLimitExceeded", "Plaintext exceeds maximum allowed size.");
    }
    if (pos + length + TAG_SIZE > bytes.length) {
      throw new EnvelopeError("malformedFile", "Truncated frame ciphertext or tag.");
    }
    const ciphertext = bytes.subarray(pos, pos + length);
    pos += length;
    const tag = bytes.subarray(pos, pos + TAG_SIZE);
    pos += TAG_SIZE;

    const idxBuf = uint32BE(frameIndex);
    const nonce = Buffer.concat([noncePrefix, idxBuf]);
    const aad = Buffer.concat([header, idxBuf, lenBuf]);
    let plaintext;
    try {
      const decipher = crypto.createDecipheriv("aes-256-gcm", key, nonce);
      decipher.setAAD(aad);
      decipher.setAuthTag(tag);
      plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    } catch {
      throw new EnvelopeError("authenticationFailed", "AES-256-GCM authentication failed.");
    }

    if (length === 0) {
      if (pos !== bytes.length) {
        throw new EnvelopeError("malformedFile", "Trailing bytes after terminating empty frame.");
      }
      return Buffer.concat(chunks);
    }

    chunks.push(plaintext);
    remaining -= length;
    sawShortChunk = length < CHUNK_SIZE;
    frameIndex += 1;
  }
}
