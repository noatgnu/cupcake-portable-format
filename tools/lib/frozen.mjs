import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
export const FIXTURES_ROOT = path.join(ROOT, "fixtures");
export const FROZEN_FILE = path.join(FIXTURES_ROOT, "frozen.json");

export function fileSha256(filePath) {
  return crypto.createHash("sha256").update(fs.readFileSync(filePath)).digest("hex");
}

export function loadFrozen() {
  if (!fs.existsSync(FROZEN_FILE)) return { versions: {} };
  return JSON.parse(fs.readFileSync(FROZEN_FILE, "utf8"));
}

export function saveFrozen(frozen) {
  const versions = {};
  for (const version of Object.keys(frozen.versions).sort(compareVersions)) {
    const files = frozen.versions[version];
    versions[version] = Object.fromEntries(Object.keys(files).sort().map((key) => [key, files[key]]));
  }
  fs.writeFileSync(FROZEN_FILE, JSON.stringify({ versions }, null, 2) + "\n");
}

export function frozenHashFor(frozen, relativePath) {
  for (const [version, files] of Object.entries(frozen.versions)) {
    if (files[relativePath]) return { version, sha256: files[relativePath] };
  }
  return null;
}

export function compareVersions(a, b) {
  const pa = a.split(".").map(Number);
  const pb = b.split(".").map(Number);
  for (let i = 0; i < 3; i += 1) {
    if (pa[i] !== pb[i]) return pa[i] - pb[i];
  }
  return 0;
}

export function listCatalogs() {
  return fs
    .readdirSync(FIXTURES_ROOT, { withFileTypes: true })
    .filter((entry) => entry.isDirectory() && /^v[0-9]+$/.test(entry.name))
    .map((entry) => entry.name)
    .sort((a, b) => Number(a.slice(1)) - Number(b.slice(1)))
    .map((major) => ({
      major,
      dir: path.join(FIXTURES_ROOT, major),
      catalog: JSON.parse(fs.readFileSync(path.join(FIXTURES_ROOT, major, "manifest.json"), "utf8"))
    }));
}

export function catalogFiles(major, catalog) {
  const files = new Map();
  for (const item of [...catalog.positive, ...catalog.negative]) {
    for (const file of [item.file, item.expectedFile].filter(Boolean)) {
      const key = `${major}/${file}`;
      if (!files.has(key)) files.set(key, item.introducedIn);
    }
  }
  return files;
}
