# 05 — Flux client ↔ runtime (WebSocket direct)

Le client (synco_app) parle **directement** au runtime (P6) pour suivre une conversation en mode
runtime : flux d'évènements en direct, envoi de messages et de décisions. L'historique enregistré vient
de l'API (déchiffré localement). Conventions : [00 §3](00-vue-ensemble.md).

## 1. Connexion (révisé après L05, 2026-11-20)

```
wss://<url du runtime>/v1/conversations/<sessionId>/ws
```

1. Le client obtient un ticket `srt1` (02 §3) et l'URL du runtime par
   `POST /api/orgs/:orgId/ai/sessions/:sessionId/runtime-ticket`.
2. Le runtime n'accepte la mise à niveau que si l'en-tête `Origin` est dans ses origines configurées
   (origine de l'app web, schémas des applis Capacitor / Tauri) ; sinon `403` HTTP.
3. Première trame du client, **dans les 5 s** (la spec proposait 10 s ; L05 l'a raccourci pour
   limiter les connexions inoccupées, `crates/supervisor/src/client_ws.rs:HELLO_TIMEOUT`) : `hello`
   (§6.1) avec le ticket. Le ticket n'est jamais mis dans l'URL (les mandataires inverses journalisent
   les URL). Passé ce délai : fermeture `4408`.
4. Le runtime vérifie le ticket (02 §5, `conv` = `<sessionId>` du chemin), que la conversation lui est
   autorisée (autorisation **connue** de l'utilisateur du ticket, 04 §3 ; persistée et réconciliée
   avec l'API, 03 §9) et répond `ready` (§5.1), sinon ferme (§7).

**Connexions non authentifiées** (révisé après L05 ; `crates/supervisor/src/server.rs:MAX_UNAUTHENTICATED_*`) :
au plus **8 WebSocket par adresse** et **256 au total** sans `hello` vérifié ; au-delà, la mise à
niveau est refusée par une réponse HTTP **`429`**. La place est rendue dès le ticket vérifié. L'adresse
est celle de la connexion, ou, derrière un mandataire, l'entrée de `X-Forwarded-For` située à
`trust_proxy_hops` depuis la **droite** (jamais au-delà de l'entrée la plus à droite, que le client ne
peut pas forger).

**Pas de TLS natif (D10, v1)** : le runtime sert ces endpoints en HTTP sur une adresse de boucle
locale (sauf option explicite) et un **mandataire inverse obligatoire** termine le `wss://` avec un
certificat reconnu par les navigateurs (01 §3 ; Q7).

Au plus 5 connexions simultanées par conversation (plusieurs onglets ou appareils du même
utilisateur) ; toutes reçoivent les mêmes évènements.

## 2. Trames

- Trames **texte** JSON (UTF-8), une trame = un message. Trames binaires refusées (`4400`).
- Enveloppe commune : `{ "v": 1, "t": "<type>", … }`. Champ inconnu : ignoré par le client,
  **refusé** par le runtime (désérialisation stricte, `4400`).
- Tailles maximales : client → runtime 256 Kio ; runtime → client 1 Mio (un `snapshot` plus gros
  est remplacé par `ready { mode: "reload" }` : le client relit l'historique par l'API).

## 3. Époques et numéros de séquence

- `epoch` = `leaseEpoch` du bail du worker en cours (07 §4) : il augmente à chaque lancement de worker
  pour cette conversation, y compris après un redémarrage du runtime.
- `seq` : entier commençant à 1 pour chaque `epoch`, +1 par évènement envoyé, attribué par le
  **worker** (il entre dans l'AAD des deltas).
- Tout évènement runtime → client porte `epoch` et `seq`, sauf `ready`, `queued`, `pong`.
- Le superviseur garde, par conversation, un tampon circulaire des derniers évènements (09 §2 :
  2 000 évènements ou 4 Mio) pour la reprise.

Reprise : le client envoie dans `hello` le dernier `{ epoch, seq }` reçu. Même `epoch` et `seq + 1`
encore dans le tampon → le runtime rejoue la suite (`ready { mode: "replay" }`) ; sinon il envoie
`ready { mode: "snapshot" }` puis un `snapshot`.

Précisions (révisé après L05, 2026-11-20 ; `client_ws.rs:ready_plan`, `register` ; 06 §4.2) :

- sans `resume` (première connexion alors qu'un worker tourne), le rejeu part du **début de l'époque**
  courante ;
- `snapshot` n'est annoncé que si le worker a démarré **et** que la demande lui est réellement partie
  (`snapshot_request`, 06 §4.2) ; sinon `ready { mode: "reload" }` (le client relit l'historique par
  l'API puis se reconnecte). Idem si la trame `snapshot` dépasse 1 Mio ;
- **ordre côté client** : entre `ready { snapshot }` et le `snapshot` lui-même, le client peut recevoir
  des évènements en direct ; il les **garde en tampon** et n'applique après le `snapshot` que ceux dont
  `seq` est **supérieur** à celui du `snapshot` ; le `snapshot` n'est envoyé qu'au client demandeur ;
- le repli `reload` est décidé **par le runtime** (canal du worker plein ou worker pas démarré,
  trame trop grande) : le client le traite comme en §5.1 (relire l'historique par l'API, puis se
  reconnecter).

## 4. Chiffrement des champs sensibles

Tout contenu de conversation dans une trame est chiffré par la clé de conversation `CK` au format
`gcm1:` (03 §6.3), pour qu'un mandataire TLS, un journal du runtime ou un relais éventuel (D10) n'ait
jamais de clair. Le format et l'AAD sont **ceux des champs persistés** ; les deltas ont des noms de
champ propres, avec `epoch` et `seq`, pour qu'un delta ne puisse être ni rejoué ni déplacé.

| Trame | Champ | `messageId` de l'AAD | `fieldName` de l'AAD | Clair |
|---|---|---|---|---|
| `text` | `delta` | id du message assistant | `ws:text:<epoch>:<seq>` | texte |
| `thinking` | `delta` | id du message assistant | `ws:thinking:<epoch>:<seq>` | texte |
| `subagent` | `delta` | `toolCallId` du `spawn_subagent` | `ws:subagent:<epoch>:<seq>` | texte |
| `subagent` | `title` | `toolCallId` du `spawn_subagent` | `subagent_title` | texte |
| `tool_call` | `args` | id du message assistant | `tool_call_arguments:<toolCallId>` | JSON |
| `tool_result` | `result` | id du message `tool` | `tool_result` | JSON |
| `snapshot` | `state` | `__snapshot__` | `snapshot:<epoch>:<seq>` | JSON (§5.2) |
| `error` | `detail` (facultatif) | `__error__` | `error:<epoch>:<seq>` | texte |
| `message` (client) | `content` | `id` du message | `content` | texte |
| `answer` (client) | `value` | `__answer__` | `answer:<toolCallId>` | texte |
| `confirm` (client) | `value` | `toolCallId` | `confirm:<nonce>` | JSON `{ v: 1, decision }` (§6.2.1) |
| `pendingToolCall` (persisté) | `args` | `toolCallId` | `pending_tool_call` | JSON `{ v: 2, id, name, args, nonce, guard, accepted }` (§6.2.1) |

AAD complète : `utf8(sessionId ":" messageId ":" fieldName)`. Exemple : `text`, `epoch` 2, `seq` 42,
« Bonjour » →
`gcm1:7+/v7+/v7+/v7+/vz06FC0lBPxpIkGJG6F0dJbtwRzSPLvs=` avec l'AAD
`0f0e0d0c-0b0a-4908-8706-050403020100:3c2b1a09-8f7e-4d6c-9b5a-493827161504:ws:text:2:42`
([exemples/exemples.json](exemples/exemples.json), clé `gcm1ws`).

En clair : types, identifiants, statuts, nom des outils, `mutating`, `category`, usage (tokens),
codes d'erreur.

## 5. Runtime → client

### 5.1 `ready`

```json
{ "v": 1, "t": "ready", "status": "running", "rev": 12, "epoch": 2, "lastSeq": 41, "mode": "replay" }
```

`status` : statut de la conversation (08) ; `rev` : révision enregistrée dans l'API ; `mode` :
`replay` | `snapshot` | `idle` (aucun worker : l'historique de l'API suffit) | `reload` (relire
l'historique puis se reconnecter).

Valeurs réelles (révisé après L05, 2026-11-20) : **`rev` vaut 0 quand un worker tourne** (`replay`,
`snapshot`) : le superviseur ne connaît pas la révision de l'API sans appel ; le client lit `rev` dans
l'historique de l'API et s'appuie sur `baseRev` du `snapshot`. Sans worker (`idle`), `status`, `rev` et
`epoch` viennent d'un `GET /conversations/:sessionId` (`rev`, `leaseEpoch`) ; **si l'API ne répond
pas**, le runtime envoie `ready { mode: "reload", rev: 0, epoch: 0 }` avec le dernier statut connu ; si
l'API répond que l'autorisation est révoquée, expirée, invalide ou hors périmètre : fermeture `4403`.
Source : `client_ws.rs:handle`.

**Amendé par L17-spec (2026-12-01)** : `ready` porte en plus **`caps`** (tableau de chaînes, facultatif)
qui annonce ce que le runtime sait recevoir et émettre : `attachments` (champ `attachments` de
`message`, §6.2), `steps` et `subagent` (trames du §5.3). Le client ignore un champ inconnu (§2) : un
client ancien n'est pas gêné ; un client à jour **n'envoie `attachments` que si `caps` le contient** (un
runtime ancien fermerait en `4400` sur ce champ inconnu) et, sinon, refuse la jointure d'un extrait de MP
avec « Mettez à jour le serveur IA de votre organisation ».

### 5.2 `snapshot`

```json
{ "v": 1, "t": "snapshot", "epoch": 2, "seq": 42, "baseRev": 12, "state": "gcm1:…" }
```

`state` déchiffré : `{ "messages": StoredMessage[], "status": "...", "pendingToolCall": {...} | null }`
— les messages **postérieurs** à `baseRev` (étape en cours, pas encore enregistrée), champs déjà en
clair à l'intérieur (ils sont protégés par le chiffrement de `state`). Si l'historique du client est
antérieur à `baseRev`, il le relit d'abord.

### 5.3 Évènements de déroulement

| `t` | Champs (en plus de `epoch`, `seq`) | Sens |
|---|---|---|
| `text` | `messageId`, `delta` (chiffré) | Morceau de réponse |
| `thinking` | `messageId`, `delta` (chiffré) | Morceau de raisonnement |
| `tool_call` | `messageId`, `toolCallId`, `name`, `category`, `mutating`, `interactive`, `status`, `args` (chiffré) | Appel d'outil créé ou changé d'état (`pending` → `accepted`/`rejected` → `executing` → `done`/`error`, `ToolCallStatus`, `synco_api/src/services/ai/types.ts:1`) |
| `tool_result` | `messageId` (message `tool`), `toolCallId`, `name`, `result` (chiffré) | Résultat |
| `status` | `status`, `reason?` (code) | Changement d'état de la conversation (08) |
| `usage` | `messageId`, `promptTokens?`, `completionTokens?`, `totalTokens?`, `reasoningTokens?` | Usage d'un appel au fournisseur (comme `UsageInfo`, `types.ts:12-17`) |
| `error` | `code`, `detail?` (chiffré) | Erreur de la conversation (le statut suit dans un `status`) |
| `artifact` | `messageId`, `toolCallId`, `artifactId` (identifiants seulement) | **Ajoutée par L00g (13 §6.1).** Artefact déposé, lisible par `GET …/artifacts/:artifactId` ; nom, extension et taille restent dans `meta` chiffré |

Correspondance avec l'affichage existant (`WireEvent`, `synco_api/src/services/ai/types.ts:44-53`) :
`tool_call` `pending` + `category` `server` ≈ `tool_call_pending` ; `tool_call` `pending` + `client` ou
`interactive` ≈ `tool_call_client_required` ; `tool_result` ≈ `tool_call_result` ; `status` `idle`
≈ `done`. L12 adapte la source d'évènements derrière une interface commune.

**Amendé par L17-spec (2026-12-01 ; 15 §1, §2, §6.8)** : trames ajoutées, avec `epoch` et `seq` comme les
autres ; émises par le worker **parent** (un enfant n'a pas `CK` et n'émet rien vers les clients).

| `t` | Champs | Sens |
|---|---|---|
| `steps` | `messageId`, `toolCallId` (de `update_steps`), `done`, `total` (entiers, clair), `steps` (chiffré sous `CK` avec la **même AAD que les arguments** de l'appel `update_steps` (`tool_call_arguments:<toolCallId>`, `messageId` de la trame) ; le clair est ces arguments, la liste de 15 §1.3 est sous `steps`) | Liste d'étapes réécrite. `done`/`total` en clair ne quittent jamais le flux direct (l'API ne les voit pas, 15 §1.3) ; le dock affiche « étape 3/7 » sans déchiffrer |
| `subagent` | `messageId`, `toolCallId` (du `spawn_subagent`), `childId`, `profile` (`synco` \| `web` \| `analyst`), `state` (`queued` \| `running` \| `done` \| `failed` \| `cancelled` \| `budget_exceeded` \| `timeout`), `model`, `tier` (`light` \| `main` \| `strong`), `title` (chiffré), `delta?` (chiffré), `actions?` (entier : outils `auto` exécutés), `tokens?` (entier) | État et flux direct d'un sous-agent (carte « Sous-tâche »). Le parent chiffre sous `CK` le texte reçu en clair de l'enfant par le superviseur (06 §3.4) ; rien n'est écrit dans l'historique avant le résultat (15 §2.6) |

**Précisé par L17-sub-rt-2 (2026-12-07, champs dédiés après revue)** : dans `subagent`, `title` est chiffré sous le
champ `subagent_title` et `delta` sous `ws:subagent:<epoch>:<seq>` de la trame, l'un et l'autre avec le
**`toolCallId`** comme `messageId` de l'AAD (jamais l'identifiant d'un message de l'historique). Champs propres à cette
trame : un delta de `subagent` ne se déchiffre ni comme un delta de `text` ni l'inverse, un titre de sous-tâche ni
comme le titre de la conversation (§4).

`usage` gagne `model?` (chaîne ≤ 512), `tier?` (`light` \| `main` \| `strong`) et `childId?` (appel fait
pour un enfant ; ses tokens sont imputés à la conversation, 15 §6.8). Champs absents (runtime ancien) :
modèle de la conversation, palier `main`, parent.

### 5.4 Accusés et maintien

- `queued` : `{ "v": 1, "t": "queued", "id": "<id de l'élément>" }`, envoyé **après** que l'élément
  a été rendu durable dans l'API (`POST /api/runtime/v1/conversations/:id/inbox`, 04 §4.2). Le
  runtime y dépose la trame reçue **sans son champ `v`** (`{ t, … }` : le schéma de l'API est strict,
  révisé après la vague B, 2026-11-19 ; `synco_api/src/services/aiRuntime/conversationValidation.ts:217-223`).
  Un doublon (`200`) donne lieu au même `queued`.

  **Dépôt refusé (révisé après L05, 2026-11-20)** : aucun évènement `error` ne peut être émis sans
  `epoch` (§3), donc le runtime **ferme le WebSocket** : `4429` (`inbox_full`, `rate_limited`,
  `rt_rate_limited`), `4403` (`auth_revoked`, `auth_expired`, `auth_invalid`, `out_of_scope`,
  `delegation_expired`, `delegation_revoked` ; raison `revoked`), `4404` (`not_runtime`), `4500` (toute
  autre cause : API injoignable, erreur interne). Pas de `queued` dans ces cas ; l'élément n'est pas
  transmis au worker. Source : `client_ws.rs:run_connection`.
- `pong` : réponse à `ping`.

## 6. Client → runtime

### 6.1 `hello`

```json
{ "v": 1, "t": "hello", "ticket": "srt1.…", "resume": { "epoch": 2, "seq": 41 } }
```

`resume` vaut `null` à la première connexion.

### 6.2 Éléments de boîte de réception

Chaque élément est durable : le runtime le dépose dans la boîte de réception de la conversation
(API) avant d'envoyer `queued`, puis le worker le consomme à l'étape suivante (`consumedInbox` dans
l'écriture de l'historique, 04 §4.2). Si le WebSocket n'est pas disponible, le client dépose le même
élément par l'API : `POST /api/orgs/:orgId/ai/sessions/:sessionId/inbox` (L03), qui réveille le
runtime (`conversation.wake`). Ids idempotents :

| `t` | Champs | `id` de l'élément | Effet |
|---|---|---|---|
| `message` | `id` (UUID v4 tiré par le client), `content` (chiffré), `createdAt` (ISO 8601) | `id` | Message utilisateur : devient tel quel un `StoredMessage` `user`. Pendant un tour : mis en file, pris en compte à l'étape suivante. |
| `confirm` | `toolCallId`, `decision` : `accept` \| `reject`, `value` (chiffré, §6.2.1) | `confirm:<toolCallId>` | Décision sur un outil en `awaiting_confirmation` ; seule `value` fait foi |
| `answer` | `toolCallId`, `value` (chiffré) | `answer:<toolCallId>` | Réponse à `ask_question` |
| `upload` | `toolCallId`, `ref` | `upload:<toolCallId>` | Référence d'une image envoyée par la voie normale (`request_image_upload`) ; le format exact de `ref` est fixé par L12 |
| `cancel` | `id` (UUID v4) | `cancel:<id>` | Annuler le tour en cours (08 §4) |

**Amendé par L17-spec (2026-12-01 ; 15 §3.2, §3.6)** : `message` accepte un champ facultatif
**`attachments`** (`gcm1:` sous `CK`, AAD `sessionId:id:attachments`, 03 §6.3) dont le clair est le JSON
`{ "v": 1, "contextRefs"?: [{ "kind", "id", "range"? }], "dmExcerpt"?: { "dmId", "peerId", "range", "messages": [{ "at", "from": "me" | "peer", "text" }] } }`
(au plus 5 `contextRefs`, 1 `dmExcerpt` de 200 messages et 64 Kio de texte ; la trame reste ≤ 256 Kio).
Le worker le recopie dans le `StoredMessage` `user` (`attachments`, chiffré) ; l'extrait est injecté
enveloppé `untrusted` (15 §3.6). Envoyé seulement si `ready.caps` contient `attachments` (§5.1). Le
dépôt par l'API (ci-dessous) accepte le même champ (`gcm1:`, ≤ 256 Kio) ; un ancien `message` sans
`attachments` reste valide. Les `contextRefs` déjà portés ailleurs par un client antérieur (L14 §7.3)
restent lus (formats rétrocompatibles), le nouveau client écrit `attachments`.

Un élément qui ne correspond pas à l'état (décision pour un outil qui n'attend rien, double réponse)
est consommé et ignoré, avec un évènement `error { code: "stale_decision" }`.

### 6.2.1 Décision `confirm` authentifiée et attente scellée (amendé par L20, 2026-12-08, revue SR1)

La trame `confirm` transite toujours par le serveur Synco (boîte de réception). Avant L20, seule la décision en
clair existait : un serveur malveillant, qui lit `pendingToolCall.id`, pouvait valider à la place de l'utilisateur
un `web_fetch` retenu par la garde de fuite (10 §4.4), ou retirer le champ `guard` pour qu'aucun motif ne
s'affiche. Désormais :

- **Attente scellée** : hors plan (`propose_actions` garde 12 §3.4), le worker écrit `pendingToolCall.args` =
  `gcm1:` sous `CK`, AAD `sessionId:<toolCallId>:pending_tool_call`, clair
  `JCS({ v: 2, id, name, args, nonce, guard, accepted })`. `id` est lié par l'AAD et `name` recopié (le clair
  servi doit porter les mêmes, sinon l'attente est ignorée) ; `nonce` est un UUID v4 tiré par le worker pour
  **cette** attente ; `guard` est le clair `{ v: 1, reasons, spans }` de la garde web, ou `null` ; `accepted` vaut
  `true` seulement pour un appel déjà accepté qui n'attend plus qu'une clé (`awaiting_key`). Le champ `guard` à
  part n'est plus écrit. Le `snapshot` (chiffré en entier) porte `nonce` et `guard` en clair dans
  `pendingToolCall`.
- **Décision** : `value` = `gcm1:` sous `CK`, AAD `sessionId:<toolCallId>:confirm:<nonce>`, clair
  `{ v: 1, decision }`. Elle lie la session, l'appel, le type de trame et l'attente : une décision d'une autre
  attente, d'un autre appel ou une `answer` ne s'ouvre pas. Le worker **refuse toute** trame `confirm` sans
  `value` valide, ou dont `decision` en clair contredit `value` (consommée, `stale_decision`) ; il ne lit jamais
  `decision` en clair. `value` reste facultatif à l'analyse (`ClientFrame`, dépôt par l'API) pour qu'un ancien
  client ne soit pas coupé : sa décision est simplement sans effet.
- **Reprise** (08 §5) : un appel `accepted` dans l'historique (statut en clair) n'est relancé que si l'attente
  scellée porte `accepted: true` pour cet `id` et ce `name` ; sinon `tool_call_unverified`, même pour un outil
  non mutant. L'appel qui **est** l'attente en cours, non acceptée sous scellé, redevient `pending` quel que soit
  son statut en clair (`executing`, `accepted`) : l'utilisateur décide toujours. Un appel `executing` non mutant
  n'est relancé que si sa politique effective est `auto` (sinon `tool_call_unverified`), et un outil web repasse
  alors par la garde (10 §4.4), jamais relancé tel quel : le drapeau `mutating`, servi par l'API, ne suffit jamais
  à autoriser une relance.
- **App** : la décision est chiffrée avec l'aléa lu dans le `snapshot` ou dans l'attente scellée relue par l'API
  (jamais dans un champ en clair) ; les motifs de la garde viennent de l'attente scellée. Sans attente vérifiable,
  rien ne part ; un envoi web sans garde scellée n'est jamais accepté (refus possible).
- **Rétrocompatibilité** : l'ancien format (`args` sous `__pending__:pending_tool_call_args`, `guard` à part sous
  `sessionId:<toolCallId>:web_guard`) est encore lu par le worker, jamais écrit. Il n'a pas d'aléa : le worker en
  tire un à la lecture, une décision pour cette attente est donc `stale_decision`, et l'attente est réécrite au
  nouveau format (l'utilisateur confirme une seconde fois). Un ancien `awaiting_key` n'a pas `accepted` : l'appel
  est clos `tool_call_unverified` à la reprise.
- **Vecteurs** : `crates/synco-e2ee/tests/vectors/conversation-fields.json` (cas `pending_tool_call`,
  `confirm:<nonce>`, produits par `pendingSeal.ts` de l'app) ; sens Rust → TS :
  `crates/worker/tests/fixtures/pending-from-worker.json`, relu par `read-from-worker.ts`.
- **Limite** : un serveur qui rejoue l'état entier d'une conversation (historique, attente et décision d'une même
  époque) rejoue aussi une décision déjà donnée par l'utilisateur pour cet appel ; il ne peut pas en fabriquer.

Dépôt par l'API (révisé après la vague B, 2026-11-19 ; `synco_api/src/routes/aiRuntimeSessions.ts:85-103`,
`depositInboxItem`, `synco_api/src/services/aiRuntime/conversationLifecycle.ts:398-460`) :

- corps = la trame **sans `v`** : `{ "t": "message", "id", "content", "createdAt" }`,
  `{ "t": "confirm", "toolCallId", "decision", "value"? }` (§6.2.1), `{ "t": "answer", "toolCallId", "value" }`,
  `{ "t": "upload", "toolCallId", "ref" }` (`ref` ≤ 512), `{ "t": "cancel", "id" }` ; strict,
  identifiants conformes à 00 §3.2, `content` / `value` en `gcm1:` ;
- réponse `201 { id, status }` pour un nouvel élément, `200 { id, status }` pour un doublon (même
  `id`, rien n'est rejoué) ; `status` = statut de la conversation **après** la transition éventuelle
  de 08 §2 ;
- refus : `400 invalid_body`, `404 not_found` (conversation absente ou d'un autre), `409 not_runtime`,
  `429 inbox_full` (100 éléments non consommés), `429 rate_limited` (20 dépôts / 10 s par
  conversation ; compteur distinct de celui du runtime) ;
- un nouvel élément déposé par l'API **réveille toujours** le runtime (`conversation.wake`), sauf si
  la conversation est désormais `cancelled` ; un élément déposé par le runtime (`source = "ws"`) ne
  le réveille pas (le runtime le sait déjà).

### 6.3 `ping`

`{ "v": 1, "t": "ping" }` toutes les 25 s ; sans trame reçue pendant 60 s, chaque côté ferme.
Côté runtime (révisé après L05, 2026-11-20) : la fermeture est `1000` avec la raison `idle_timeout`
(toute trame reçue, `ping` compris, remet le compteur à zéro ; `IDLE_TIMEOUT_SECS`).

Débit client → runtime : 20 trames / 10 s par connexion, au-delà `4429`.

## 7. Fermetures et codes d'erreur (révisé après L05, 2026-11-20)

| Code WebSocket | Raison (code machine) | Sens |
|---|---|---|
| `4400` | `bad_frame` | Trame invalide, binaire, trop grande, champ inconnu |
| `4401` | code de ticket (02 §10) | Ticket refusé |
| `4403` | `forbidden` / `revoked` | Conversation non autorisée sur ce runtime, ou révoquée en cours de route ; aussi dépôt de boîte refusé pour autorisation (§5.4) |
| `4404` | `not_runtime` | La conversation n'est pas (ou plus) en mode runtime (aussi : dépôt de boîte refusé, §5.4) |
| `4408` | `hello_timeout` | Pas de `hello` en 5 s (révisé après L05) |
| `1000` | `idle_timeout` | Aucune trame reçue pendant 60 s (§6.3 ; révisé après L05) |
| `4409` | `too_many_connections` | Plus de 5 connexions |
| `4429` | `rate_limited` | Débit dépassé, ou dépôt de boîte refusé pour `inbox_full` / limite de débit (§5.4) |
| `4503` | `shutting_down` | Arrêt du runtime ; se reconnecter avec backoff |
| `4500` | `internal` | Erreur interne (aussi : dépôt de boîte refusé pour une autre cause, §5.4) |

Codes de l'évènement `error` (sans fermeture) : `stale_decision`, `key_unavailable`,
`provider_error`, `budget_exceeded`, `step_limit`, `confirmation_timeout`, `tool_failed`,
`internal`.

Reconnexion du client : backoff 1 s → 30 s avec gigue ; nouveau ticket à chaque tentative ; après
`4401 ticket_expired` une seule nouvelle tentative immédiate.

## 8. Journaux

Le runtime ne journalise ni ticket, ni valeur `gcm1:`, ni contenu de trame. Seuls : `sessionId`,
type de trame, taille, code de fermeture.

## 9. Mode dégradé (runtime injoignable, D10)

Si le client ne joint pas le runtime (hors réseau de l'entreprise, runtime arrêté) :

- historique en lecture seule par l'API (`GET /api/orgs/:orgId/ai/sessions/:id`, déchiffré avec `CK`),
  statut à jour (écrit par le worker) ; la réponse porte aussi `regime`, `status`, `runtimeId`, `rev`,
  `lastErrorCode`, `awaitingKey`, `statusChangedAt` (révisé après la vague B, 2026-11-19), et l'API
  émet `ai:session-status` `{ orgId, sessionId, status, lastErrorCode, regime? }` sur le socket du
  propriétaire à chaque transition ;
- les messages et décisions passent par la boîte de réception de l'API (§6.2) ; ils seront traités
  quand le runtime les verra ;
- pas de flux en direct ; indicateur « runtime injoignable ».

Un relais du flux par l'API n'est pas prévu en v1 (D10) ; s'il était décidé, les trames de ce
document pourraient être relayées telles quelles (contenu déjà chiffré).

## 10. Exemple de séquence

```
C → R  {"v":1,"t":"hello","ticket":"srt1.ai-2026-11.eyJ…","resume":null}
R → C  {"v":1,"t":"ready","status":"idle","rev":12,"epoch":1,"lastSeq":0,"mode":"idle"}
C → R  {"v":1,"t":"message","id":"3c2b1a09-…","content":"gcm1:…","createdAt":"2026-11-18T10:00:00.000Z"}
R → C  {"v":1,"t":"queued","id":"3c2b1a09-…"}
R → C  {"v":1,"t":"status","epoch":2,"seq":1,"status":"running"}
R → C  {"v":1,"t":"text","epoch":2,"seq":2,"messageId":"9a8b…","delta":"gcm1:…"}
R → C  {"v":1,"t":"tool_call","epoch":2,"seq":3,"messageId":"9a8b…","toolCallId":"call_1","name":"create_task","category":"server","mutating":true,"interactive":false,"status":"pending","args":"gcm1:…"}
R → C  {"v":1,"t":"status","epoch":2,"seq":4,"status":"awaiting_confirmation"}
C → R  {"v":1,"t":"confirm","toolCallId":"call_1","decision":"accept","value":"gcm1:…"}
R → C  {"v":1,"t":"queued","id":"confirm:call_1"}
R → C  {"v":1,"t":"tool_call","epoch":3,"seq":1,…,"status":"executing","args":"gcm1:…"}
R → C  {"v":1,"t":"tool_result","epoch":3,"seq":2,"messageId":"7c6d…","toolCallId":"call_1","name":"create_task","result":"gcm1:…"}
R → C  {"v":1,"t":"usage","epoch":3,"seq":3,"messageId":"9a8b…","promptTokens":812,"completionTokens":64,"totalTokens":876}
R → C  {"v":1,"t":"status","epoch":3,"seq":4,"status":"idle"}
```

(L'`epoch` change après la confirmation parce que le worker s'est arrêté pendant l'attente, 08 §4.)
