/**
 * Test croisé Rust → TS (lot L07) : le code **réel** de synco_app relit ce que le worker a écrit.
 *
 *   export PATH=$HOME/.bun/bin:$PATH
 *   bun crates/worker/tests/ts/read-from-worker.ts            (synco_app à côté de synco_ai_runtime)
 *   SYNCO_APP=/chemin/vers/synco_app bun crates/worker/tests/ts/read-from-worker.ts   (sinon, ex. worktree)
 *
 * Lecture seule de synco_app : `decryptAiField` (crypto.ts), `decryptThreadKeyWithRsa` (crypto.ts),
 * `verifyRt1Envelope`, `verifyMandateVersioned`, `rt1Verdict` (runtimeDelegation.ts) et les fonctions
 * du plan d'action (aiActionPlan.ts, L01c) sont importés ; `decryptGatewaySessionMessages` et
 * `convertStoredMessagesToChatMessages` (non exportés d'AIService.ts) sont extraits du source tel
 * quel et transpilés par Bun, sans rien écrire dans synco_app.
 * Fixture : crates/worker/tests/fixtures/transcript-from-worker.json (régénérée par
 * `L07_WRITE_FIXTURES=1 cargo test -p synco-ai-runtime-worker --test agent create_thread`).
 */
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';

const here = dirname(new URL(import.meta.url).pathname);
const app = resolve(process.env.SYNCO_APP ?? join(here, '../../../../../synco_app'));
const fixture = JSON.parse(readFileSync(join(here, '../fixtures/transcript-from-worker.json'), 'utf8'));

const crypto_ = await import(join(app, 'src/assets/utils/crypto.ts'));
const memInj = await import(join(app, 'src/services/agent/memoryInjection.ts'));
const rd = await import(join(app, 'src/assets/utils/runtimeDelegation.ts'));

let failures = 0;
function check(cond: boolean, what: string): void {
    if (cond) console.log(`ok   ${what}`);
    else {
        failures++;
        console.error(`ÉCHEC ${what}`);
    }
}

/** Extrait une fonction de premier niveau d'AIService.ts (source de l'app, inchangée). */
function extract(source: string, name: string): string {
    const start = source.search(new RegExp(`(async )?function ${name}\\(`));
    if (start < 0) throw new Error(`fonction ${name} introuvable dans AIService.ts`);
    let depth = 0;
    for (let i = source.indexOf('{', source.indexOf(')', start)); i < source.length; i++) {
        if (source[i] === '{') depth++;
        if (source[i] === '}' && --depth === 0) return source.slice(start, i + 1);
    }
    throw new Error(`fin de ${name} introuvable`);
}

// Constante fléchée sur une instruction (fin au premier `;` de fin de ligne).
function extractConst(source: string, name: string): string {
    const start = source.search(new RegExp(`const ${name}\\b`));
    if (start < 0) throw new Error(`constante ${name} introuvable dans AIService.ts`);
    const end = source.indexOf(';\n', start);
    if (end < 0) throw new Error(`fin de ${name} introuvable`);
    return source.slice(start, end + 1);
}

const aiService = readFileSync(join(app, 'src/services/AIService.ts'), 'utf8');
const ts = [
    extractConst(aiService, 'isCompactionStored'),
    extract(aiService, 'decryptGatewaySessionMessages'),
    extract(aiService, 'convertStoredMessagesToChatMessages'),
].join('\n\n');
const js = new Bun.Transpiler({ loader: 'ts' }).transformSync(ts);
const factory = new Function('decryptAiField', 'stripInjectedMemory', `${js}\nreturn { decryptGatewaySessionMessages, convertStoredMessagesToChatMessages };`);
const { decryptGatewaySessionMessages, convertStoredMessagesToChatMessages } = factory(crypto_.decryptAiField, memInj.stripInjectedMemory);

const hexToBytes = (h: string) => Uint8Array.from(h.match(/../g)!.map((b) => parseInt(b, 16)));
const ck = await crypto.subtle.importKey('raw', hexToBytes(fixture.ckHex), { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);

// 1. Historique : déchiffré par le chemin de l'app, identique au clair attendu.
const clear = await decryptGatewaySessionMessages(ck, fixture.sessionId, fixture.messages);
check(JSON.stringify(clear.map((m: any) => m.content)) === JSON.stringify(fixture.expectedClear.map((m: any) => m.content)), 'content déchiffré');
const flat = JSON.stringify(clear);
check(!flat.includes('Contenu illisible') && !flat.includes('Résultat illisible'), 'aucun champ illisible (marqueurs de l\'app)');
const calls = clear.flatMap((m: any) => m.toolCalls ?? []);
check(calls.length === 1 && calls[0].name === 'create_thread' && Array.isArray(calls[0].arguments.threads), 'arguments d\'outil déchiffrés (objet JSON)');
const toolMsg = clear.find((m: any) => m.role === 'tool');
check(Array.isArray(toolMsg?.toolResult?.threads) && toolMsg.toolResult.threads.length === 2, 'résultat d\'outil déchiffré');

// 2. Affichage : la timeline d'OrgAI.vue reconstruite depuis l'historique.
const chat = convertStoredMessagesToChatMessages(clear);
check(chat.length === 2 && chat[0].role === 'user' && chat[1].viaAgentLoop === true, 'un tour utilisateur, un tour assistant');
const parts = chat[1].parts;
const tool = parts.find((p: any) => p.type === 'tool')?.tool;
check(tool?.status === 'done' && tool?.name === 'create_thread' && tool?.category === 'client', 'outil affiché « done » (ToolStepItem)');
check(parts.some((p: any) => p.type === 'text' && p.text === 'Salons créés.'), 'texte final affiché');
check(chat[1].usage?.totalTokens === 26, 'usage cumulé du tour');

// 3. Salon créé par le runtime : clé ouverte par le membre, enveloppe rt1 vérifiée.
const t = fixture.thread;
const priv = await crypto.subtle.importKey('jwk', t.memberPrivateJwk, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['decrypt']);
const threadKey = await crypto_.decryptThreadKeyWithRsa(t.encryptedKey, priv);
const raw = await crypto.subtle.exportKey('raw', threadKey);
check(raw.byteLength === 32, 'clé de salon ouverte (decryptThreadKeyWithRsa)');
let verified = true;
try {
    await rd.verifyRt1Envelope(t.cskPublic, raw, { ctx: t.ctx, version: t.version, commitment: t.commitment, signature: t.signature }, t.delegationId);
} catch (e) {
    verified = false;
    console.error(e);
}
check(verified, 'enveloppe rt1 vérifiée (verifyRt1Envelope)');
let forged = false;
try {
    await rd.verifyRt1Envelope(t.cskPublic, raw, { ctx: t.ctx, version: t.version, commitment: t.commitment, signature: t.signature }, 'autre-delegation');
} catch {
    forged = true;
}
check(forged, 'enveloppe refusée pour une autre délégation');

// 4. Réparation d'enveloppe avec une délégation renouvelée (L08c, revue L08b constat 2) : le superviseur
//    signe avec la délégation de la trame (`delegationId`), pas celle du créateur du salon.
//    Fixture : crates/supervisor/tests/fixtures/repose-delegation-renouvelee.json (régénérée par
//    `L08C_WRITE_FIXTURES=1 cargo test -p synco-ai-runtime --test integration delegation_renouvelee`).
const repose = JSON.parse(readFileSync(join(here, '../../../supervisor/tests/fixtures/repose-delegation-renouvelee.json'), 'utf8')).thread;
const reposeKey = hexToBytes(repose.keyHex).buffer as ArrayBuffer;
const reposeEnvelope = { ctx: repose.ctx, version: repose.version, commitment: repose.commitment, signature: repose.signature };
check(repose.delegationId !== repose.creatorDelegationId, 'vecteur : délégation de la trame ≠ délégation du créateur');
let reposeOk = true;
try {
    await rd.verifyRt1Envelope(repose.cskPublic, reposeKey, reposeEnvelope, repose.delegationId);
} catch (e) {
    reposeOk = false;
    console.error(e);
}
check(reposeOk, 'enveloppe reposée vérifiée avec la délégation renouvelée (verifyRt1Envelope)');
let reposeForged = false;
try {
    await rd.verifyRt1Envelope(repose.cskPublic, reposeKey, reposeEnvelope, repose.creatorDelegationId);
} catch {
    reposeForged = true;
}
check(reposeForged, 'enveloppe reposée refusée pour la délégation du créateur');

// 5. Plan d'action et mandat v2 (L01c) : le code de l'app relit les chiffrés et les signatures produits
//    par la crate (docs/plan/vectors, figés par L00f) avec ses fonctions pures.
const ap = await import(join(app, 'src/assets/utils/aiActionPlan.ts'));
const vectors = join(here, '../../../../docs/plan/vectors');
const planVec = JSON.parse(readFileSync(join(vectors, 'action-plan.json'), 'utf8'));
const mandateVec = JSON.parse(readFileSync(join(vectors, 'mandate-v2.json'), 'utf8'));
const planCk = hexToBytes(planVec.ckHex);
const ptc = planVec.pendingToolCall;
const plan = await ap.decryptPlan(planCk, planVec.sessionId, ptc.planId, ptc.args);
check(ap.jcs(plan) === planVec.planCanonical, 'plan de pendingToolCall déchiffré (decryptPlan), JCS identique');
const manifest = ap.ToolManifest.fromJson(planVec.toolManifest);
const graph = ap.validatePlan(plan, { sessionId: planVec.sessionId, maxLifetimeSecs: 604800, manifest, mode: 'plan', createThreadAsk: true, availableTools: new Set(['create_thread', 'create_folder', 'create_file']) });
check(JSON.stringify(graph.levels()) === JSON.stringify(planVec.planLevels), 'plan validé, niveaux identiques (validatePlan)');
const digests = await ap.planServerDigests(plan);
check(digests.get(5) === planVec.serverDigests[0].sha256Hex, 'serverDigests identique (planServerDigests)');
const result = await ap.decryptPhaseResult(planCk, planVec.sessionId, planVec.planId, 'device', 1, graph, planVec.planResultValue);
check(result.outcomes.length === 4, 'plan_result:1 déchiffré et recontrôlé (decryptPhaseResult)');
let crossed = false;
try {
    await ap.decryptPhaseResult(planCk, planVec.sessionId, planVec.planId, 'agent', 1, graph, planVec.planResultValue);
} catch (e) {
    crossed = (e as { code?: string }).code === 'field_authentication_failed';
}
check(crossed, 'plan_result refusé comme plan_agent_result');
const owner = mandateVec.keys.ownerRsaSpkiHex;
const m = await rd.verifyMandateVersioned(mandateVec.userSignKey, mandateVec.context, mandateVec.fprHex, mandateVec.wrap, mandateVec.signatureAuto, { mandateVersion: 2, mode: 'auto', ownerRsaSpkiHex: owner });
check(m.mode === 'auto' && rd.rt1Verdict(m, true) === 'verified', 'mandat v2 auto signé par la crate vérifié (verifyMandateVersioned)');
let swapped = false;
try {
    await rd.verifyMandateVersioned(mandateVec.userSignKey, mandateVec.context, mandateVec.fprHex, mandateVec.wrap, mandateVec.signatureAuto, { mandateVersion: 2, mode: 'plan', ownerRsaSpkiHex: owner });
} catch {
    swapped = true;
}
check(swapped, 'mandat v2 auto présenté en plan : refusé');

// 6. Message de salon écrit par le worker en mode autonome (L15-rt, 12 §4.3, §10.7) : `m3` `rt1:` à sept parties,
//    signé par la csk du superviseur, enveloppe { salt, text }. Le code RÉEL de l'app le déchiffre, vérifie l'auteur
//    (`createRt1AuthorVerifier` : mandat v2, certificat du runtime, csk couvrant td) et la déclaration du texte
//    (`verifyTextDeclaration`). Fixture : crates/worker/tests/fixtures/message-from-worker.json (régénérée par
//    `L15RT_WRITE_FIXTURES=1 cargo test -p synco-ai-runtime-worker --test autonomous_messages`).
{
    const fx = JSON.parse(readFileSync(join(here, '../fixtures/message-from-worker.json'), 'utf8'));
    const am = await import(join(app, 'src/assets/utils/agentMessage.ts'));
    const verifier = await import(join(app, 'src/services/aiRuntime/rt1MessageVerifier.ts'));
    const m = fx.message;
    const p = am.parseM3Iv(m.iv);
    check(p.author === `rt1:${fx.mandate.delegationId}` && typeof p.td === 'string', 'iv m3 rt1: à sept parties (parseM3Iv)');
    const key = await crypto.subtle.importKey('raw', hexToBytes(fx.threadKeyHex), { name: 'AES-GCM' }, false, ['decrypt']);
    const b64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
    const plain = new TextDecoder().decode(await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: b64(p.iv), additionalData: new TextEncoder().encode(am.threadAadV3(fx.threadId, m.senderId, p.clientMsgId, p.author, p.rev)) },
        key, b64(m.content)));
    const envelope = am.parseTextEnvelope(plain);
    check(envelope?.text === fx.expectedText, 'enveloppe { salt, text } déchiffrée (threadAadV3, parseTextEnvelope)');
    const keyOf: Record<string, string> = { [fx.adminId]: fx.adminSignKey, [fx.userId]: fx.userSignKey };
    const verifyWith = (pub: string, bytes: Uint8Array, sig: Uint8Array) => crypto.subtle.importKey('jwk', JSON.parse(pub), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'])
        .then((k) => crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, k, sig as BufferSource, bytes as BufferSource));
    const deps = {
        api: { request: async (_m: string, path: string) => (path.endsWith(`/delegations/${fx.mandate.delegationId}/mandate`) ? { status: 200, body: fx.mandate } : { status: 404, body: {} }) },
        signTrust: { verify: async (_u: string, served: string | null, verify: (k: string) => Promise<boolean>) => (served && (await verify(served)) ? 'trusted' : 'none') },
        signKeyOf: (_o: string, u: string) => keyOf[u] ?? null,
        production: true,
    };
    const rt1 = verifier.createRt1AuthorVerifier(deps);
    const signed = am.threadSignedV3(fx.threadId, m.senderId, p.clientMsgId, p.author, p.iv, m.content, p.rev, p.td);
    const input = { delegationId: fx.mandate.delegationId, senderId: m.senderId, threadId: fx.threadId, orgId: fx.orgId, signed: new TextEncoder().encode(signed), signature: b64(p.signature) };
    check(await rt1(input) === 'verified', 'auteur rt1: vérifié par l\'app (mandat v2 auto, certificat, csk)');
    const withoutTd = am.threadSignedV3(fx.threadId, m.senderId, p.clientMsgId, p.author, p.iv, m.content, p.rev, null);
    check(await rt1({ ...input, signed: new TextEncoder().encode(withoutTd) }) === 'invalid', 'septième partie ôtée : signature csk refusée');
    check(await rt1({ ...input, senderId: 'autre-utilisateur' }) === 'invalid', 'autre expéditeur que le mandat : refusé');
    const reader = { orgId: fx.orgId, threadId: fx.threadId, senderId: m.senderId, messageId: m.id, replyToId: m.replyToId ?? null, rev: p.rev };
    const signer = { verifySigner: async (_s: string, bytes: Uint8Array, sig: Uint8Array) => ((await verifyWith(fx.userSignKey, bytes, sig)) ? 'trusted' : 'none') };
    const textCheck = await am.verifyTextDeclaration(reader, p.td, plain, signer);
    check(textCheck.state === 'text_verified' && textCheck.display === fx.expectedText, 'déclaration du texte vérifiée par le lecteur (text_verified)');
    const otherSigner = { verifySigner: async (_s: string, bytes: Uint8Array, sig: Uint8Array) => ((await verifyWith(fx.otherSignKey, bytes, sig)) ? 'trusted' : 'none') };
    check((await am.verifyTextDeclaration(reader, p.td, plain, otherSigner)).reason === 'bad_signature', 'déclaration vérifiée avec une autre clé : bad_signature');
}

// 7. Attente retenue par la garde web (L20 SR1) : `pendingToolCall` scellé par le worker (AAD
//    `sessionId:<toolCallId>:pending_tool_call`), ouvert par le code RÉEL de l'app (`pendingSeal.ts`, `webGuard.ts`),
//    puis décision chiffrée que le worker accepterait (même AAD que `transcript::open_confirm`, cf. vecteurs).
//    Fixture : crates/worker/tests/fixtures/pending-from-worker.json (régénérée par
//    `L20_WRITE_FIXTURES=1 cargo test -p synco-ai-runtime-worker --test web confirm_en_clair`).
{
    const fx = JSON.parse(readFileSync(join(here, '../fixtures/pending-from-worker.json'), 'utf8'));
    const ps = await import(join(app, 'src/services/aiRuntime/conversation/pendingSeal.ts'));
    const wg = await import(join(app, 'src/services/aiRuntime/conversation/webGuard.ts'));
    const key = await crypto.subtle.importKey('raw', hexToBytes(fx.ckHex), { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
    const p = fx.pendingToolCall;
    check(p.guard === undefined, 'attente : plus de garde à part');
    const seal = await ps.openPendingSeal(key, fx.sessionId, p, p.id);
    check(seal?.name === 'web_search' && typeof seal?.nonce === 'string', 'attente scellée ouverte (openPendingSeal), nom et aléa');
    const g = await wg.loadWebGuard({ fetchPending: async () => p, openKey: async () => key }, fx.sessionId, p.id);
    check(JSON.stringify(g) === JSON.stringify(wg.parseGuard(JSON.stringify(fx.expectedGuard))), 'garde lue dans l\'attente scellée (loadWebGuard)');
    check((await ps.openPendingSeal(key, fx.sessionId, { ...p, name: 'web_fetch' }, p.id)) === null, 'attente renommée par le serveur : refusée');
    const v = await ps.sealConfirm(key, fx.sessionId, p.id, seal.nonce, 'accept');
    const back = JSON.parse(await crypto_.decryptAiField(key, fx.sessionId, p.id, `confirm:${seal.nonce}`, v));
    check(back.v === 1 && back.decision === 'accept', 'décision confirm chiffrée sous confirm:<nonce> (sealConfirm)');
}

if (failures > 0) {
    console.error(`${failures} échec(s)`);
    process.exit(1);
}
console.log('test croisé Rust → TS : OK');
