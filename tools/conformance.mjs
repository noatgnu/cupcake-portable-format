#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { decryptEnvelope } from "./lib/envelope.mjs";
import { sha256Hex, unpackPayload } from "./lib/payload.mjs";
import { loadV1Schemas, validateNotebookV1 } from "./lib/notebook-validator.mjs";
import { catalogFiles, compareVersions, fileSha256, listCatalogs, loadFrozen } from "./lib/frozen.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const SCHEMAS_DIR = path.join(ROOT, "schemas", "v1");
const FIXTURES_DIR = path.join(ROOT, "fixtures", "v1");

function parseArgs(argv) {
  const args = { command: "suite" };
  let i = 0;
  if (argv[0] && !argv[0].startsWith("--")) {
    args.command = argv[0];
    i = 1;
  }
  while (i < argv.length) {
    const flag = argv[i];
    if (flag === "--file" && i + 1 < argv.length) {
      args.file = argv[i + 1];
      i += 2;
    } else if (flag === "--passphrase" && i + 1 < argv.length) {
      args.passphrase = argv[i + 1];
      i += 2;
    } else {
      throw new Error(`Unknown argument: ${flag}`);
    }
  }
  return args;
}

function runPositiveCase(item, schemas) {
  const filePath = path.join(FIXTURES_DIR, item.file);
  const raw = fs.readFileSync(filePath);

  if (item.kind === "envelope") {
    const plaintext = decryptEnvelope(raw, item.passphrase);
    assert.equal(plaintext.toString("utf8"), item.expectedPlaintextUtf8);
    return;
  }

  if (item.kind === "payload") {
    const { manifest, files } = unpackPayload(raw);
    assert.equal(manifest.metadata.platform, item.expectedPlatform);
    assert.deepEqual([...files.keys()], item.expectedEntryPaths);
    return;
  }

  if (item.kind === "encrypted-payload") {
    const decrypted = decryptEnvelope(raw, item.passphrase);
    const { manifest, files } = unpackPayload(decrypted);
    assert.equal(manifest.metadata.platform, item.expectedPlatform);
    assert.deepEqual([...files.keys()], item.expectedEntryPaths);
    return;
  }

  if (item.kind === "notebook") {
    const decrypted = decryptEnvelope(raw, item.passphrase);
    const { manifest, files } = unpackPayload(decrypted);
    const summary = validateNotebookV1(manifest, files, schemas);
    const expected = JSON.parse(fs.readFileSync(path.join(FIXTURES_DIR, item.expectedFile), "utf8"));
    assert.equal(manifest.recordSchemaVersion, expected.recordSchemaVersion);
    assert.equal(manifest.metadata.platform, expected.platform);
    assert.deepEqual(summary.recordCounts, expected.recordCounts);
    assert.deepEqual(summary.excludedAttachments, expected.excludedAttachments);
    const actualAttachmentHashes = {};
    for (const attId of summary.attachmentIds) {
      actualAttachmentHashes[attId] = sha256Hex(files.get(`attachments/${attId}.bin`));
    }
    assert.deepEqual(actualAttachmentHashes, expected.attachmentsSha256);
    return;
  }

  throw new Error(`Unsupported positive fixture kind: ${item.kind}`);
}

function runNegativeCase(item, schemas) {
  const filePath = path.join(FIXTURES_DIR, item.file);
  const raw = fs.readFileSync(filePath);
  let actualError = null;

  try {
    if (item.kind === "envelope") {
      decryptEnvelope(raw, item.passphrase);
    } else if (item.kind === "payload") {
      unpackPayload(raw);
    } else if (item.kind === "notebook") {
      const decrypted = decryptEnvelope(raw, item.passphrase);
      const { manifest, files } = unpackPayload(decrypted);
      validateNotebookV1(manifest, files, schemas);
    } else {
      throw new Error(`Unsupported negative fixture kind: ${item.kind}`);
    }
  } catch (err) {
    actualError = err.code || err.message;
  }

  assert.equal(
    actualError,
    item.expectedError,
    `Expected error ${item.expectedError} for ${item.id}, got ${actualError}`
  );
}

function checkFrozenFixtures() {
  const frozen = loadFrozen();
  const contractVersion = fs.readFileSync(path.join(ROOT, "VERSION"), "utf8").trim();
  const versions = new Set();
  let checked = 0;
  for (const { major, catalog } of listCatalogs()) {
    for (const [relativePath, introducedIn] of catalogFiles(major, catalog)) {
      assert.ok(introducedIn, `${relativePath} has no introducedIn version in ${major}/manifest.json`);
      assert.ok(
        compareVersions(introducedIn, contractVersion) <= 0,
        `${relativePath} is introducedIn ${introducedIn}, newer than VERSION ${contractVersion}`
      );
      const expected = frozen.versions[introducedIn]?.[relativePath];
      assert.ok(expected, `${relativePath} is not frozen. Run: node tools/freeze-fixtures.mjs --version ${introducedIn}`);
      assert.equal(
        fileSha256(path.join(ROOT, "fixtures", relativePath)),
        expected,
        `${relativePath} changed after contract ${introducedIn} froze it. Restore it and add a new fixture instead.`
      );
      versions.add(introducedIn);
      checked += 1;
    }
  }
  for (const [version, files] of Object.entries(frozen.versions)) {
    for (const relativePath of Object.keys(files)) {
      assert.ok(fs.existsSync(path.join(ROOT, "fixtures", relativePath)), `Frozen fixture ${relativePath} (${version}) was deleted`);
    }
  }
  const withNotebook = new Set(
    listCatalogs().flatMap(({ catalog }) => catalog.positive.filter((item) => item.kind === "notebook").map((item) => item.introducedIn))
  );
  for (const version of Object.keys(frozen.versions)) {
    assert.ok(withNotebook.has(version), `Contract ${version} has no positive notebook fixture`);
  }
  console.log(`PASS [frozen] ${checked} fixture files unchanged across contracts ${[...versions].sort(compareVersions).join(", ")}`);
}

function runSuite() {
  checkFrozenFixtures();
  const schemas = loadV1Schemas(SCHEMAS_DIR);
  const catalog = JSON.parse(fs.readFileSync(path.join(FIXTURES_DIR, "manifest.json"), "utf8"));
  let passed = 0;

  for (const item of catalog.positive) {
    runPositiveCase(item, schemas);
    console.log(`PASS [positive] ${item.id}`);
    passed += 1;
  }
  for (const item of catalog.negative) {
    runNegativeCase(item, schemas);
    console.log(`PASS [negative] ${item.id} -> ${item.expectedError}`);
    passed += 1;
  }

  console.log(`\nConformance suite passed: ${passed}/${catalog.positive.length + catalog.negative.length} checks.`);
}

function verifyBackupFile(filePath, passphrase) {
  if (!filePath || typeof passphrase !== "string") {
    throw new Error("Usage: node tools/conformance.mjs verify --file <path> --passphrase <passphrase>");
  }
  const schemas = loadV1Schemas(SCHEMAS_DIR);
  const raw = fs.readFileSync(filePath);
  const decrypted = decryptEnvelope(raw, passphrase);
  const { manifest, files } = unpackPayload(decrypted);
  const summary = validateNotebookV1(manifest, files, schemas);
  console.log(JSON.stringify({
    valid: true,
    envelopeVersion: 1,
    payloadVersion: manifest.version,
    recordSchemaVersion: manifest.recordSchemaVersion,
    metadata: manifest.metadata,
    recordCounts: summary.recordCounts,
    attachmentCount: summary.attachmentIds.length,
    excludedAttachmentCount: summary.excludedAttachments.length
  }, null, 2));
}

function verifyPayloadFile(filePath) {
  if (!filePath) {
    throw new Error("Usage: node tools/conformance.mjs verify-payload --file <path>");
  }
  const schemas = loadV1Schemas(SCHEMAS_DIR);
  const raw = fs.readFileSync(filePath);
  const { manifest, files } = unpackPayload(raw);
  const summary = validateNotebookV1(manifest, files, schemas);
  console.log(JSON.stringify({
    valid: true,
    payloadVersion: manifest.version,
    recordSchemaVersion: manifest.recordSchemaVersion,
    metadata: manifest.metadata,
    recordCounts: summary.recordCounts,
    attachmentCount: summary.attachmentIds.length,
    excludedAttachmentCount: summary.excludedAttachments.length
  }, null, 2));
}

const args = parseArgs(process.argv.slice(2));
if (args.command === "suite") {
  runSuite();
} else if (args.command === "verify") {
  verifyBackupFile(args.file, args.passphrase);
} else if (args.command === "verify-payload") {
  verifyPayloadFile(args.file);
} else {
  throw new Error(`Unknown command: ${args.command}`);
}
