#!/usr/bin/env node
// Sets one version for every Prodify app: package.json, src-tauri/Cargo.toml and src-tauri/tauri.conf.json.
// The Android app reads package.json itself (versionName, and versionCode = major·1000000 + minor·1000 + patch).
//
//   node spec/tools/version.mjs            show the version in each file
//   node spec/tools/version.mjs 1.32.0     set it
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const at = p => fileURLToPath(new URL('../../' + p, import.meta.url));
const FILES = [
  ['package.json', /^(\s*"version"\s*:\s*")([^"]+)(")/m],
  ['src-tauri/tauri.conf.json', /^(\s*"version"\s*:\s*")([^"]+)(")/m],
  ['src-tauri/Cargo.toml', /^(version\s*=\s*")([^"]+)(")/m],
];

const next = process.argv[2];
if (next && !/^\d+\.\d+\.\d+$/.test(next)) {
  console.error('Give the version as MAJOR.MINOR.PATCH, for example 1.32.0');
  process.exit(1);
}
for (const [file, re] of FILES) {
  const text = readFileSync(at(file), 'utf8'), m = text.match(re);
  if (!m) { console.error(`${file}: no version found`); process.exitCode = 1; continue }
  if (next) writeFileSync(at(file), text.replace(re, `$1${next}$3`));
  console.log(`${file.padEnd(28)} ${m[2]}${next && next !== m[2] ? ` → ${next}` : ''}`);
}
if (next) {
  const [a, b, c] = next.split('.').map(Number);
  console.log(`${'android (from package.json)'.padEnd(28)} ${next}, versionCode ${a * 1_000_000 + b * 1_000 + c}`);
}
