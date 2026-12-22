#!/usr/bin/env node
// Télécharge les vecteurs NIST ACVP figés par crates/synco-e2ee/tests/vectors/acvp.lock.json
// (crates/synco-e2ee/tests/vectors/acvp/, hors git) et vérifie leur SHA-256. Rien n'est retéléchargé si le
// fichier présent a la bonne empreinte. Un écart d'empreinte est une erreur (fichier non écrit).
//
//   node scripts/fetch-acvp.mjs        puis    cargo test -p synco-e2ee --test pq_acvp
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const LOCK = JSON.parse(readFileSync(path.join(ROOT, 'crates/synco-e2ee/tests/vectors/acvp.lock.json'), 'utf8'));
const DIR = path.join(ROOT, 'crates/synco-e2ee/tests/vectors/acvp');
const sha256 = (buf) => createHash('sha256').update(buf).digest('hex');

mkdirSync(DIR, { recursive: true });
let failed = false;
for (const [name, expected] of Object.entries(LOCK.files)) {
  const file = path.join(DIR, `${name}.json`);
  if (existsSync(file) && sha256(readFileSync(file)) === expected) continue;
  const url = LOCK.source.replace('{commit}', LOCK.commit).replace('{name}', name);
  const res = await fetch(url);
  if (!res.ok) { console.error(`fetch-acvp : ${name} : HTTP ${res.status}`); failed = true; continue; }
  const buf = Buffer.from(await res.arrayBuffer());
  const got = sha256(buf);
  if (got !== expected) { console.error(`fetch-acvp : ${name} : empreinte ${got} ≠ ${expected}`); failed = true; continue; }
  writeFileSync(file, buf);
  console.error(`fetch-acvp : ${name} OK`);
}
process.exit(failed ? 1 : 0);
