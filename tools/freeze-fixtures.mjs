#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { FIXTURES_ROOT, ROOT, catalogFiles, fileSha256, listCatalogs, loadFrozen, saveFrozen } from "./lib/frozen.mjs";

function parseVersion(argv) {
  const index = argv.indexOf("--version");
  const version = index >= 0 ? argv[index + 1] : fs.readFileSync(path.join(ROOT, "VERSION"), "utf8").trim();
  if (!/^[0-9]+\.[0-9]+\.[0-9]+$/.test(version ?? "")) {
    throw new Error("Usage: node tools/freeze-fixtures.mjs [--version <major.minor.patch>]");
  }
  return version;
}

function isTagged(version) {
  try {
    return execFileSync("git", ["tag", "--list", `v${version}`], { cwd: ROOT, encoding: "utf8" }).trim() !== "";
  } catch {
    return false;
  }
}

const version = parseVersion(process.argv.slice(2));
const frozen = loadFrozen();
const recorded = frozen.versions[version] ?? {};
const next = {};

for (const { major, catalog } of listCatalogs()) {
  for (const [relativePath, introducedIn] of catalogFiles(major, catalog)) {
    if (introducedIn !== version) continue;
    next[relativePath] = fileSha256(path.join(FIXTURES_ROOT, relativePath));
  }
}

if (Object.keys(next).length === 0) {
  throw new Error(`No fixture in any manifest is marked introducedIn ${version}.`);
}

const changed = Object.keys({ ...recorded, ...next }).filter((key) => recorded[key] !== next[key]);
if (changed.length > 0 && Object.keys(recorded).length > 0 && isTagged(version)) {
  throw new Error(`Contract ${version} is tagged; its fixtures cannot change: ${changed.join(", ")}`);
}

frozen.versions[version] = next;
saveFrozen(frozen);
console.log(`Froze ${Object.keys(next).length} fixture file(s) for contract ${version} (${changed.length} changed).`);
