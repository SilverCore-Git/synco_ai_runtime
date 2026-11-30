/**
 * Génère `docs/plan/vectors/file-v2.json` depuis le code **réel** de l'app (`fileKeyV3.ts`, `chunkedCryptoCore.ts`,
 * `crypto.ts#wrapFileKey`) : fichiers E2EE v3 et anciens, un ou plusieurs morceaux, et cas refusés. Les IV sont
 * aléatoires côté app : les vecteurs sont des valeurs produites une fois, que la crate Rust ne fait que lire.
 *
 *   export PATH=$HOME/.bun/bin:$PATH
 *   SYNCO_APP=/chemin/vers/synco_app bun crates/synco-e2ee/tests/ts/gen-file-vectors.ts
 *
 * Lecture seule de synco_app. Rejoué par `cargo test -p synco-e2ee --test file_v2`.
 */
import { writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';

const here = dirname(new URL(import.meta.url).pathname);
const app = resolve(process.env.SYNCO_APP ?? join(here, '../../../../../synco_app'));
const core = await import(join(app, 'src/assets/utils/chunkedCryptoCore.ts'));
const v3 = await import(join(app, 'src/assets/utils/fileKeyV3.ts'));
const appCrypto = await import(join(app, 'src/assets/utils/crypto.ts'));

const hex = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
const b64 = (b: Uint8Array) => btoa(String.fromCharCode(...b));
const bytes = (n: number, seed: number) => Uint8Array.from({ length: n }, (_, i) => (i * 7 + seed) & 0xff);
const aes = (raw: Uint8Array, usage: KeyUsage[]) => crypto.subtle.importKey('raw', raw, { name: 'AES-GCM', length: 256 }, false, usage);

const KEK_RAW = bytes(32, 0x11);
const DEK_RAW = bytes(32, 0x55);
const OTHER_KEK_RAW = bytes(32, 0x77);
const UID = bytes(16, 0xa0);
const PREFIX = bytes(8, 0x30);
const kek = await aes(KEK_RAW, ['encrypt', 'decrypt']);
const dek = await aes(DEK_RAW, ['encrypt', 'decrypt']);

/** Chiffre `plain` en morceaux de `chunkSize` (comme `uploadFile`/`chunkedCrypto`). */
async function encryptFile(plain: Uint8Array, chunkSize: number, fileUid?: Uint8Array): Promise<Uint8Array[]> {
    const count = core.chunkCountForPlain(plain.length, chunkSize);
    const out: Uint8Array[] = [];
    for (let i = 0; i < count; i++) {
        const { start, end } = core.plainChunkRange(i, plain.length, chunkSize);
        out.push(new Uint8Array(await core.encryptChunk(dek, PREFIX, i, i === count - 1, plain.slice(start, end), fileUid)));
    }
    return out;
}
const join_ = (parts: Uint8Array[]) => Uint8Array.from(parts.flatMap((p) => [...p]));

interface Case {
    name: string;
    kekHex: string;
    encryptedFileKey: string;
    iv: string;
    expectedName: string;
    encryptedB64: string;
    expect: 'ok' | string;
    plainB64?: string;
    manifest?: { name: string; mime: string; size: number } | null;
}

const cases: Case[] = [];
const ivOf = (chunkSize: number) => core.formatFileIv({ chunkSize, noncePrefix: PREFIX });
const manifestOf = (name: string, size: number) => ({ v: 3, name, mime: 'text/markdown', size });

async function v3Case(name: string, plain: Uint8Array, chunkSize: number, expectedName = 'notes.md'): Promise<void> {
    const efk = await v3.wrapFileKeyV3(DEK_RAW.buffer.slice(0) as ArrayBuffer, kek, UID, manifestOf('notes.md', plain.length));
    const enc = join_(await encryptFile(plain, chunkSize, UID));
    cases.push({
        name, kekHex: hex(KEK_RAW), encryptedFileKey: efk, iv: ivOf(chunkSize), expectedName, encryptedB64: b64(enc), expect: 'ok',
        plainB64: b64(plain), manifest: manifestOf('notes.md', plain.length),
    });
}

const text = new TextEncoder().encode('# Notes\nBonjour à tous — réunion à 10 h.\n');
await v3Case('v3, un seul morceau de 4 Mio', text, 4 * 1024 * 1024);
await v3Case('v3, trois morceaux dont un dernier partiel', bytes(150, 3), 64);
await v3Case('v3, plusieurs morceaux pleins (taille multiple du morceau)', bytes(128, 9), 64);
await v3Case('v3, fichier vide : un morceau de 0 octet', new Uint8Array(0), 4 * 1024 * 1024);

// Ancien format : DEK emballée sans AAD ni manifeste, morceaux sans fileUid.
{
    const plain = bytes(100, 5);
    const efk = await appCrypto.wrapFileKey(DEK_RAW.buffer.slice(0) as ArrayBuffer, kek);
    cases.push({
        name: 'ancien format (sans manifeste ni fileUid), deux morceaux', kekHex: hex(KEK_RAW), encryptedFileKey: efk, iv: ivOf(64),
        expectedName: 'peu importe', encryptedB64: b64(join_(await encryptFile(plain, 64))), expect: 'ok', plainB64: b64(plain), manifest: null,
    });
}

// Refus.
{
    const plain = bytes(150, 3);
    const good = cases[1]!;
    const chunks = await encryptFile(plain, 64, UID);
    const bad = (name: string, expect: string, patch: Partial<Case>) => cases.push({ ...good, name, expect, plainB64: undefined, ...patch });
    bad('mauvaise clé d\'espace', 'file_unusable', { kekHex: hex(OTHER_KEK_RAW) });
    bad('nom de l\'enregistrement différent du manifeste', 'file_substituted', { expectedName: 'autre.md' });
    bad('nom absent', 'file_substituted', { expectedName: '' });
    const parts = good.encryptedFileKey.split(':');
    const altered = Uint8Array.from(atob(parts[1]!), (c) => c.charCodeAt(0));
    altered[0] = altered[0]! ^ 1;
    bad('fileUid altéré', 'file_unusable', { encryptedFileKey: `v3:${b64(altered)}:${parts[2]}:${parts[3]}` });
    bad('clé emballée tronquée', 'file_unusable', { encryptedFileKey: `v3:${parts[1]}:${parts[2]!.slice(0, 20)}:${parts[3]}` });
    bad('forme v3 incomplète', 'file_unusable', { encryptedFileKey: `v3:${parts[1]}:${parts[2]}` });
    const flipped = join_(chunks);
    flipped[10] = flipped[10]! ^ 1;
    bad('un bit du premier morceau altéré', 'file_unusable', { encryptedB64: b64(flipped) });
    bad('morceaux échangés', 'file_unusable', { encryptedB64: b64(join_([chunks[1]!, chunks[0]!, chunks[2]!])) });
    bad('dernier morceau retiré (troncature à une frontière) : taille ≠ manifeste', 'file_substituted', { encryptedB64: b64(join_(chunks.slice(0, 2))) });
    bad('morceau ajouté : taille ≠ manifeste', 'file_substituted', { encryptedB64: b64(join_([...chunks, chunks[0]!])) });
    bad('préfixe de nonce différent', 'file_unusable', { iv: core.formatFileIv({ chunkSize: 64, noncePrefix: bytes(8, 0x31) }) });
    bad('taille de morceau annoncée différente : taille ≠ manifeste', 'file_substituted', { iv: ivOf(32) });
    bad('iv d\'un ancien format v1', 'file_unusable', { iv: 'AAECAwQFBgcICQoL' });
    bad('iv avec taille de morceau nulle', 'file_unusable', { iv: `v2:0:${b64(PREFIX)}` });
    bad('contenu trop court (moins d\'une étiquette)', 'file_unusable', { encryptedB64: b64(new Uint8Array(10)) });
    bad('contenu vide', 'file_unusable', { encryptedB64: '' });
    // Manifeste dont la taille ne correspond pas au clair reçu : contenu substitué.
    const wrongSize = await v3.wrapFileKeyV3(DEK_RAW.buffer.slice(0) as ArrayBuffer, kek, UID, manifestOf('notes.md', 149));
    bad('taille du manifeste différente du clair', 'file_substituted', { encryptedFileKey: wrongSize });
    // Morceaux chiffrés sous un autre fileUid (fichier d'un même espace) : refusés.
    const otherUid = bytes(16, 0xb0);
    bad('morceaux d\'un autre fichier (autre fileUid)', 'file_unusable', { encryptedB64: b64(join_(await encryptFile(plain, 64, otherUid))) });
}

// Ancien format (sans manifeste) : seul le drapeau « dernier » de l'AAD détecte la troncature à une frontière.
{
    const plain = bytes(150, 3);
    const legacy = await appCrypto.wrapFileKey(DEK_RAW.buffer.slice(0) as ArrayBuffer, kek);
    const chunks = await encryptFile(plain, 64);
    const base = { kekHex: hex(KEK_RAW), encryptedFileKey: legacy, iv: ivOf(64), expectedName: 'x', manifest: null };
    cases.push({ ...base, name: 'ancien format : dernier morceau retiré', encryptedB64: b64(join_(chunks.slice(0, 2))), expect: 'file_unusable' });
    cases.push({ ...base, name: 'ancien format : morceaux échangés', encryptedB64: b64(join_([chunks[1]!, chunks[0]!, chunks[2]!])), expect: 'file_unusable' });
}

const out = {
    description: 'Fichiers E2EE v2/v3 de l\'app (fileKeyV3.ts, chunkedCryptoCore.ts, crypto.ts#wrapFileKey) : clé d\'espace, clé du fichier emballée, morceaux. Générés par crates/synco-e2ee/tests/ts/gen-file-vectors.ts.',
    cases,
};
writeFileSync(join(here, '../../../../docs/plan/vectors/file-v2.json'), `${JSON.stringify(out, null, 2)}\n`);
console.log(`${cases.length} cas`);
