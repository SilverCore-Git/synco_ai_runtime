# 14 — Rotation des clés de salon et d'espace après un retrait, et `CK` liée à l'org

Figé par le lot de spec **L21 + L00h** (2026-11-30 ; PC101, PC81, avec PC109 et PC110). Conventions :
[00 §3](00-vue-ensemble.md). Vecteurs figés : [vectors/key-rotation.json](vectors/key-rotation.json)
(vectors/README.md §5). Ce document **amende** 03 §2, §6.2, §8 et §10.1, 04 §4.3 et 07 : en cas d'écart, il
fait foi. Les décisions laissées à l'utilisateur sont au §11 ; tant qu'elles ne sont pas tranchées, les
options recommandées s'appliquent.

## 1. Problème et menace traitée

Aujourd'hui, retirer un membre d'un salon privé, d'un espace ou de l'org **supprime ses copies** de clé
(`removeThreadMembers`, `synco_api/src/services/threadsService.ts:167-217` ; `revokeSpaceMembership` et
`revokeOrgMembership`, `synco_api/src/services/membershipRevocation.ts:30`, `:88`) et lui retire l'accès côté
API. Mais la clé **ne change pas** : l'ex-membre la garde sur ses appareils (cache, épingle, export), et tout
ce qui sera écrit ensuite reste chiffré sous elle.

| Adversaire (03_securite §2) | Sans rotation | Avec rotation |
|---|---|---|
| Ex-membre seul | Rien de neuf : l'API lui refuse le contenu | Idem |
| Ex-membre + serveur compromis (ou fuite de base, sauvegarde) | Lit **tout le contenu futur** du salon ou de l'espace | Lit l'historique antérieur au retrait (déjà vu, risque assumé), **rien après** |
| Ex-membre + runtime d'un autre membre compromis | Idem | Le runtime n'a que ce que son délégant lui donne (§7) |

La rotation protège donc **le futur**, jamais le passé. Ce n'est pas une révocation de lecture de l'historique :
un nouveau membre qui reçoit la clé courante lit tout l'historique (§3.3), comme aujourd'hui.

**Limite inhérente, documentée** : l'appartenance est décidée par l'API. Un serveur malveillant peut garder
l'ex-membre dans la liste des membres (les appareils lui scellent alors la nouvelle clé) ou ne jamais exiger la
rotation après un départ volontaire. Ni la rotation ni aucun mécanisme client ne corrige cela ; c'est la même
limite que l'ajout de membres aujourd'hui. Le seul cas où un appareil honnête **voit** le retrait est celui où
il le fait : c'est pourquoi l'appareil qui retire renouvelle lui-même, sans attendre l'API (§4.1).

## 2. Ce qui change, en bref

1. Les clés de **salon** deviennent versionnées (`ThreadKey.version`, `Thread.keyVersion`), comme les clés
   d'espace (`WorkspaceKey.version`) le sont déjà.
2. Un retrait crée une **rotation exigée** (`E2eeKeyRotation`) pour chaque clé que l'ex-membre détenait.
3. Tant qu'une rotation est exigée, l'API **refuse toute écriture** chiffrée sous l'ancienne version
   (`409 key_rotation_required`) : rien de neuf n'est jamais écrit sous une clé que l'ex-membre connaît.
4. Un **appareil d'un membre restant** (celui qui a retiré, sinon le prochain qui écrit) tire `K_n`, la scelle
   pour chaque membre restant, signe l'enveloppe FC4 de la version `n`, et dépose un **maillon de chaîne**
   `skc1` : `K_{n-1}` chiffrée sous `K_n`. Un bail (`updateMany` conditionné) départage deux appareils.
5. Les copies par membre de l'ancienne version sont **supprimées** au commit : l'historique se relit en
   remontant la chaîne depuis la clé courante (§3). Le coût en base reste d'**une** ligne par membre et par clé,
   quel que soit le nombre de rotations.
6. Le runtime reçoit la nouvelle version par la synchro P11 ; il remonte la chaîne pour l'historique et ne
   renouvelle jamais lui-même en v1 (§7, décision D2).
7. **L00h** : l'enveloppe FC4 d'une `CK` signe `aiconv:<orgId>:<sessionId>` ; l'appareil ne délègue une `CK`
   que si cette enveloppe, signée par lui, nomme l'org courante. Le registre local `rt-conv:<user>:<org>`
   n'est plus écrit et ne sert plus que de repli pour les anciennes `CK` (§8).

## 3. Versions et chaîne de clés

### 3.1 Versions

| Clé | Contexte FC4 | Version courante | Copies par membre |
|---|---|---|---|
| Salon | `thread:<threadId>` | `Thread.keyVersion` (nouveau, défaut `1`) | `ThreadKey` : **une** ligne par (salon, membre), champ `version` (nouveau, défaut `1`) ; unicité `(threadId, userId)` **inchangée** |
| Espace | `space:<workspaceId>` | `max(WorkspaceKey.version)` de l'espace (inchangé) | `WorkspaceKey` : une ligne par (espace, membre, version) ; après une rotation de ce document, seule la version courante garde des copies (§4.4) |

Lecture des anciens formats : une `ThreadKey` sans `version` vaut `1` ; un `Message` sans `keyVersion` vaut
`1` ; les anciennes versions d'espace **sans maillon** gardent leurs copies par membre et se lisent comme
aujourd'hui (une version par ligne).

Épinglage (`pinOrCheckKey`, `synco_app/src/assets/utils/keyPinning.ts:56`) : inchangé, par `(ctx, version)` ;
le code de l'app qui fige un salon à la version `1` (`ThreadView.vue:388`, `:440` ; `fileKeys.ts:57-58`, `:67-68` ;
`services/aiRuntime/defaults.ts:87`) passe à la version servie. Constat : `ThreadView.vue` épingle la clé du
salon **sans** vérifier son enveloppe FC4 (seul `fileKeys.ts:57` le fait) ; le lot de code ajoute la
vérification du §3.4 au chemin de `ThreadView`.

### 3.2 Maillon `skc1`

```
aad   = "synco-key-chain-v1|" ctx "|" n                      ctx = thread:<id> | space:<id>, n ≥ 2 = version de K_n
iv    = 12 octets aléatoires
chain = "skc1." b64u(iv ‖ AES-256-GCM(K_n, iv, K_{n-1}, aad = utf8(aad)))       (85 caractères exactement)
```

Ouverture : préfixe `skc1.`, longueur exacte, `b64u` strict, `n ≥ 2`, GCM valide, clair de **32 octets** ;
sinon `chain_invalid` (code interne, jamais transmis). L'AAD lie le maillon à son contexte et à sa version : un
maillon ne se déplace ni d'un salon à un autre, ni d'un salon à un espace, ni d'une version à une autre
(vecteurs `chainCases`).

Stockage : `E2eeKeyChainLink { kind, ref, version = n, chain, createdBy, createdAt }`, unique
`(kind, ref, version)`, **jamais remplacé** (07, §9). L'API ne peut ni l'ouvrir ni le vérifier.

### 3.3 Relire l'historique

Pour un contenu marqué `keyVersion = v` avec une clé courante `K_n` (`n > v`) : récupérer les maillons
`n, n-1, …, v+1` (`GET /api/e2ee/key-chain/:kind/:ref?from=n`, §5.1), ouvrir chacun avec la clé obtenue au pas
précédent, garder les clés dérivées **en mémoire** (cache de session, effacé au verrouillage comme
`registerKeyCache`). Une clé dérivée est **authentique** au sens de FC4 : elle sort d'un chiffré authentifié
sous une clé déjà vérifiée. Si une épingle existe pour `(ctx, v)`, la clé dérivée doit lui être égale, sinon
`KeyChangedError` (une chaîne qui contredit une épingle est une attaque ou un bogue) ; sinon elle est épinglée.

Le maillon prouve aussi que **le rotateur détenait `K_{n-1}`** : un membre de l'org qui n'a jamais eu la clé ne
peut pas introduire de version `n` cohérente avec l'historique (le lecteur qui a épinglé `K_{n-1}` le
détecte). Un ex-membre, lui, détient `K_{n-1}` : c'est le contrôle d'appartenance de l'API (§1, limite) et
l'enveloppe FC4 (§3.4) qui l'écartent.

### 3.4 Enveloppe FC4 d'une version `n ≥ 2`

Format FC4 **inchangé** (`synco-key-envelope-v1|ctx|n|commitment`, `keyEnvelope.ts:28-30`), signé par la clé
d'identité du rotateur ; `creatorId` = rotateur, posé par l'API. Même valeur sur toutes les copies de la
version (comme `POST /api/spaces/:id/key/share`). Règles du lecteur, **plus strictes** que pour la version 1 :

- version `n ≥ 2` **sans** enveloppe → refus (`untrusted-creator`) : l'API ne peut pas injecter une version
  non signée ; le TOFU de `verifyKeyEnvelopeIfPresent` (`keyEnvelope.ts:124-146`) ne vaut que pour `n = 1` ;
- `creatorId` d'un utilisateur, signature vérifiée par `verifyKeyEnvelopeFrom` (résultat `trusted` ou
  `history`) ; `rt1:` refusé pour `n ≥ 2` en v1 (D2 = A) ;
- `creatorId` doit être un membre du salon ou de l'espace **dans la liste servie** au moment de la première
  vue (contrôle faible, l'API la sert ; il écarte au moins un ex-membre qu'elle a correctement retiré) ;
- la vérification n'a lieu qu'à la **première vue** de la version courante ; les versions plus anciennes,
  dérivées par la chaîne, ne demandent pas d'enveloppe (§3.3).

## 4. Rotation

### 4.1 Déclencheurs

| Évènement | Clés à renouveler | Créé par |
|---|---|---|
| `removeThreadMembers` (route, outil, exécutant d'appareil ou runtime) | le salon | API, dans la transaction du retrait |
| `revokeSpaceMembership` (retrait d'un espace, départ volontaire de l'espace) | l'espace, et chaque salon de l'espace où un retiré avait une `ThreadKey` | idem |
| `revokeOrgMembership` (expulsion, départ de l'org) | chaque espace et chaque salon où il avait une copie | idem |
| Suppression de compte (`privacy/accountDeletion.ts`) | idem, pour chaque org | idem |
| Rotation manuelle (admin `SPACE_MANAGE` pour un espace ; propriétaire ou `THREAD_MANAGE` pour un salon privé) | la clé choisie | route `claim` avec `manual: true` |

Le bannissement de la plateforme ne déclenche rien (l'utilisateur reste membre ; l'accès est coupé par
`banMiddleware`). Une réinitialisation E2EE d'un membre (`/e2ee/v4/reset`, `needsReadd`) non plus.

**Rotation immédiate par l'appareil qui retire** (D1 = C) : quand le retrait vient d'un **appareil humain**
(écran de gestion du salon ou de l'espace, expulsion, exécutant d'appareil d'un plan), cet appareil enchaîne,
en tâche de fond et sans bloquer l'écran, la rotation de **chaque** clé concernée (file locale, une rotation
à la fois). C'est le seul cas où un appareil honnête voit le retrait (§1) ; il ne dépend donc pas du drapeau
posé par l'API. Les autres déclencheurs (départ volontaire, runtime, suppression de compte, appareil qui
retire fermé avant la fin) sont **paresseux** : la rotation est faite par le prochain appareil qui veut écrire
(§4.2).

**Regroupement** : une rotation exigée est unique par `(kind, ref, fromVersion)` (`createMany` avec
`skipDuplicates`) ; un second retrait avant le commit ne crée rien de plus. Un retrait **pendant** la
préparation (bail pris) n'en crée pas non plus : la copie scellée pour le retiré est écartée au commit
(§4.4) et il n'a jamais reçu `K_n`.

### 4.2 Écritures bloquées et rotation paresseuse

Est une **écriture** sous la clé d'un salon : un message (`send-message`, `edit-message`, canal du runtime
`POST /e2ee/threads/:id/messages`, `PATCH /e2ee/messages/:id`), une pièce jointe (`StoredFile.keyVersion`,
transferts du CDN), l'ajout de membres (qui scelle la clé), l'ouverture d'un appel chiffré avec la clé du salon
(`useLiveKit.ts`). Sous la clé d'un espace : tout fichier ou dossier chiffré par `resolveFileKek`
(`synco_app/src/assets/utils/fileKeys.ts:64`). Le lot de code dresse la liste exacte (grep de `getThreadKey`,
`getWorkspaceKey`, `resolveFileKek`) et la met dans la feature.

Règle de l'API pour toute écriture (`keyVersion` envoyé par le client ; absent = ancien client) — vecteurs
`writeCases` :

| État de la clé | `keyVersion` | Verdict |
|---|---|---|
| rotation exigée non commitée | quelconque | `409 key_rotation_required` |
| pas de rotation exigée | absent et version courante `1` | accepté (ancien client, salon jamais renouvelé) |
| pas de rotation exigée | = version courante | accepté |
| pas de rotation exigée | absent avec version courante ≥ 2, ou ≠ courante | `409 key_rotated` |
| | entier < 1 ou non entier | `400 invalid_body` |

Côté app : sur `key_rotation_required`, l'appareil prend le bail (§4.3), renouvelle, puis rejoue l'écriture
**une** fois ; si le bail est tenu par un autre (`409 rotation_claimed`), il attend `thread:key-rotated` /
`space:key-rotated` (au plus `retryAfter` secondes, puis nouvel essai de bail) avec un état visible dans le
compositeur (« Renouvellement de la clé du salon… »), le message restant en brouillon. Sur `key_rotated` :
recharger la clé courante, rechiffrer, rejouer une fois.

Un appel en cours au moment du commit garde sa clé jusqu'à sa fin (limite) ; l'API sort déjà le retiré de la
salle (à vérifier par le lot ; sinon, l'ajouter au retrait).

### 4.3 Bail de rotation

`POST /api/e2ee/key-rotations/:kind/:ref/claim` (`kind` ∈ `thread`, `space`) prend le bail par `updateMany`
conditionné (`completedAt = null` et `claimExpiresAt < maintenant` ou nul), incrémente `claimEpoch`, pose
`claimedBy`, `claimExpiresAt = maintenant + 120 s`. Conditions : appelant membre, accès actuel
(`requireThreadAccess` / `requireSpaceAccess`), détenteur de la copie de la version courante ; rotation exigée
existante, sinon `404 no_rotation` (sauf `manual: true` avec le droit du §4.1, qui la crée). Réponse
`{ rotationId, epoch, fromVersion, toVersion = fromVersion + 1, claimExpiresAt, recipientCount }`.
Bail tenu par un autre → `409 rotation_claimed { retryAfter }`.

Chaque dépôt de copies renouvelle le bail. Un bail expiré est repris par le suivant : les copies de l'époque
précédente sont **effacées** à la prise (jamais mélangées). Deux appareils de la même personne sont deux
prétendants comme les autres.

### 4.4 Préparation et commit

1. `GET /api/e2ee/key-rotations/:rotationId/recipients?cursor=` → pages de 500 `{ userId, publicKey }` : membres
   **actuels** de la ressource qui ont une clé publique (même source que `listSpaceMemberKeys`). Le
   client vérifie chaque clé publique comme pour un partage (épingles d'identité de `keyTrust.ts`).
2. Le client tire `K_n`, calcule `commitment`, signe l'enveloppe (§3.4), scelle `K_n` en RSA-OAEP pour chaque
   destinataire et produit le maillon `skc1` (§3.2).
3. `POST /api/e2ee/key-rotations/:rotationId/copies { epoch, copies: [{ userId, encryptedKey }] }` (1 à 500
   par requête ; `encryptedKey` ≤ 4 096 caractères) → `201 { staged }`. Époque dépassée →
   `409 rotation_lost`.
4. `POST /api/e2ee/key-rotations/:rotationId/commit { epoch, commitment, signature, chain }` → `200 { version }`.
   Dans **une** transaction (relecture des membres sous la transaction) :
   - bail et époque valides, sinon `409 rotation_lost` ; `commitment` et `signature` **obligatoires** (≤ 200),
     `chain` conforme à §3.2 (forme seulement), sinon `400 invalid_body` ;
   - complétude (vecteurs `commitCases`) : chaque membre actuel avec clé publique a une copie, sinon
     `400 rotation_incomplete` ; les copies destinées à un non-membre (retiré pendant la préparation) sont
     **écartées** ;
   - salon : `ThreadKey` de la ressource supprimées puis recréées en version `n` (`deleteMany` + `createMany`),
     `Thread.keyVersion = n` ; espace : `WorkspaceKey` de version `n` créées, celles de version `n − 1`
     supprimées (les plus anciennes sans maillon restent) ;
   - `E2eeKeyChainLink` créé ; rotation `completedAt`, copies préparées supprimées.
5. Après la transaction : socket `thread:key-rotated { threadId, version }` (salle du salon) ou
   `space:key-rotated { spaceId, version }` (salle de l'espace) ; évènement de journal (07, §9).

Les membres sans clé publique, et ceux ajoutés plus tard, reçoivent la version courante par les voies de
partage existantes (`request-thread-keys`, `GET /api/spaces/:id/key/missing` + `…/key/share`), qui
partagent toujours la **version courante** avec l'enveloppe de la version courante (copie complète, PC109).

### 4.5 Coût pour une org de 1 000 membres ou plus

| Étape | Ordre de grandeur pour 1 000 destinataires |
|---|---|
| Scellés RSA-OAEP (clé publique) | ~1 000 opérations publiques WebCrypto, typiquement moins de 2 s sur un poste, plus sur mobile |
| Volume envoyé | ~700 Kio (2 requêtes de 500 copies) |
| Base | 1 000 lignes supprimées et 1 000 créées par clé renouvelée ; **aucune** croissance avec le nombre de rotations (une ligne par membre, plus un maillon de 85 caractères par version) |

Le retrait d'un membre de l'org marque toutes les clés qu'il détenait, mais la rotation paresseuse n'en
renouvelle que celles où quelqu'un écrit ensuite ; l'appareil qui expulse traite sa file en tâche de fond. Aucune
borne n'est calibrée pour les petites orgs : pages de 500, pas de plafond de destinataires autre que la
taille de la ressource.

**Interface** : jamais de rangée par membre. Pendant sa propre rotation, l'appareil montre une ligne de
progression (« Renouvellement de la clé · 640 / 1 000 ») dans le compositeur ou la barre de l'espace. Dans le
panneau d'information du salon ou de l'espace : « Clé renouvelée le <date> par <nom> (version n) ». Aucune
liste des destinataires.

### 4.6 Courses

| Course | Issue |
|---|---|
| Deux appareils écrivent en même temps dans un salon à renouveler | un seul bail (`updateMany` conditionné) ; l'autre reçoit `rotation_claimed`, attend l'évènement |
| L'appareil qui tient le bail se ferme | bail expiré après 120 s, repris par le suivant ; époque incrémentée, copies précédentes effacées |
| Ajout de membres pendant une rotation exigée | c'est une écriture : `409 key_rotation_required` ; l'appareil qui ajoute renouvelle d'abord |
| Retrait pendant la préparation | copie du retiré écartée au commit ; pas de nouvelle rotation |
| Commit tardif d'une époque perdue | `409 rotation_lost`, rien n'est écrit |
| Deux commits de la même version | impossible : bail unique et unicité `(kind, ref, version)` du maillon |
| Écriture avec la version `n − 1` juste après le commit | `409 key_rotated`, l'appareil recharge et rejoue |

## 5. Routes et formats (API)

### 5.1 Routes utilisateur (nouvelles)

| Route | Corps / réponse | Erreurs |
|---|---|---|
| `POST /api/e2ee/key-rotations/:kind/:ref/claim` | `{ manual?: true }` → `200 { rotationId, epoch, fromVersion, toVersion, claimExpiresAt, recipientCount }` | `403 forbidden`, `404 no_rotation`, `409 rotation_claimed { retryAfter }` |
| `GET /api/e2ee/key-rotations/:rotationId/recipients?cursor=` | `{ recipients: [{ userId, publicKey }], next }` | `409 rotation_lost` |
| `POST /api/e2ee/key-rotations/:rotationId/copies` | `{ epoch, copies }` → `201 { staged }` | `400 invalid_body`, `409 rotation_lost` |
| `POST /api/e2ee/key-rotations/:rotationId/commit` | `{ epoch, commitment, signature, chain }` → `200 { version }` | `400 invalid_body`, `400 rotation_incomplete`, `409 rotation_lost` |
| `GET /api/e2ee/key-chain/:kind/:ref?from=&limit=` | maillons de `from` (défaut : courante) vers le bas, `limit` 1 à 100 (100) → `{ links: [{ version, chain }], next }` | accès actuel et copie détenue, sinon `403 forbidden` |
| `GET /api/e2ee/key-rotations/pending?orgId=` | rotations exigées des ressources de l'org dont l'appelant détient la clé → `{ pending: [{ kind, ref, fromVersion }] }` (au plus 5 000), pour la file de l'appareil | — |

Limites : `claim` 30 / min / utilisateur ; `copies` 60 / min ; `key-chain` 120 / min. Toutes derrière
`banMiddleware`.

### 5.2 Routes et évènements existants modifiés

- Socket `get-thread-access` : accepte `{ threadId, v: 2 }` ; répond en plus `version`. **Sans `v: 2`**
  (ancien client) et `Thread.keyVersion ≥ 2` → `{ error, updateRequired: true }` au lieu de la clé (un ancien
  client épinglerait `K_n` comme version 1 et afficherait « clé remplacée »).
- `send-message`, `edit-message` : champ `keyVersion` (règle du §4.2) ; `Message.keyVersion` (nouveau, `Int?`)
  enregistré ; une modification rechiffre sous la version courante et met à jour `keyVersion`. Les lectures
  (`GET /api/messages/threads/:id`, canal du runtime) renvoient `keyVersion` (`null` = 1).
- Transferts du CDN : `keyVersion` d'un fichier de salon ou d'espace contrôlé par la même règle.
- `POST /api/threads/:id/members` et `addThreadMembers` : écriture (§4.2) ; les clés scellées le sont en version
  courante, avec l'enveloppe de la version courante (PC109 inchangé).
- `GET /api/spaces/:id/key?version=n` : copie de la version `n` si elle existe encore (versions anciennes sans
  maillon), sinon `404` ; sans `version`, comportement actuel (la plus récente).
- `POST /api/spaces/:id/key` (rotation ancienne manière, réservée à `SPACE_MANAGE`) : refusée pour une version
  ≥ 2 quand l'espace a déjà un maillon (`409 key_rotated`) ; les clients à jour n'utilisent que §5.1.
- Réinitialisation d'enveloppe `rt1` (03 §10.1, `POST …/threads/:id/key-envelope/reset`) : ne concerne que la
  version 1 ; sur un salon renouvelé → `409 key_rotated` (l'enveloppe `rt1` n'existe plus sur aucune copie).
  La règle PC110 (refus d'ajout par l'agent si l'enveloppe est réinitialisée et pas reposée) ne s'applique
  qu'en version 1.

### 5.3 Codes d'erreur ajoutés

| Code | HTTP | Sens |
|---|---|---|
| `key_rotation_required` | 409 | Une rotation est exigée : aucune écriture sous l'ancienne version |
| `key_rotated` | 409 | Version périmée ou absente alors que la ressource a été renouvelée |
| `no_rotation` | 404 | Aucune rotation exigée (et pas de demande manuelle autorisée) |
| `rotation_claimed` | 409 | Bail tenu par un autre appareil ; `retryAfter` en secondes |
| `rotation_lost` | 409 | Bail expiré ou époque dépassée |
| `rotation_incomplete` | 400 | Un membre actuel avec clé publique n'a pas de copie |
| `chain_invalid` | interne (app, runtime) | Maillon refusé ; jamais transmis à l'API |

## 6. Rétrocompatibilité

- **Lire l'ancien** : `ThreadKey` et `Message` sans version = 1 ; espaces à versions multiples sans maillon
  lisibles par copie ; enveloppe FC4 absente acceptée en TOFU **pour la version 1 seulement**.
- **Écrire le nouveau** : tout client à jour envoie `keyVersion`, et n'écrit que la version courante ; aucune
  rotation n'est faite par la route ancienne (§5.2).
- **Anciens clients** (D3) : dans une ressource jamais renouvelée, rien ne change. Dans une ressource renouvelée
  ou à renouveler, ils ne peuvent plus écrire (`409`) ni ouvrir le salon (`updateRequired`) ; l'API ne crée
  **aucune** rotation exigée tant que la version minimale de l'app n'a pas été relevée (bandeau de mise à jour
  existant, comme L15f pour `m3`) : interrupteur serveur `E2EE_KEY_ROTATION=on`, coupé par défaut.
- Messages `m2`/`m3` : **aucun changement de format** (la version voyage dans une colonne, pas dans l'`iv`).
  Une API qui ment sur `keyVersion` ne peut que rendre un message illisible (GCM échoue), jamais en faire lire un
  faux.
- **Message d'une version retirée écrit après une plus récente** : l'API refuse ces écritures ; si un lecteur
  en voit un (API compromise et ex-membre), l'app l'affiche avec l'avertissement « chiffré avec une ancienne clé
  du salon » : un message dont `keyVersion` est inférieur à celle d'un message **antérieur** de la même page.

## 7. Runtime (délégations, mode autonome)

- **Entrées** (03 §2, §5) : `thread` accepte `version ≥ 1` (au lieu de `1`). L'API n'accepte au dépôt que la
  version **courante** (la seule copie détenue). `GET …/current/missing` liste `(thread, id, version courante)`.
  Le filtre de l'app (`isDelegableInOrg`, `synco_app/src/services/aiRuntime/delegation.ts:234-241`) ne fige plus
  la version à `1`.
- **Après un commit** : un appareil en ligne du délégant ajoute l'entrée de la nouvelle version à sa délégation
  sur `thread:key-rotated` / `space:key-rotated` (synchro P11 en temps réel, 03 §7.2, mêmes regroupement et
  limites). Le runtime la reçoit par `delegation.entries_added`. Les entrées des anciennes versions restent
  jusqu'au prochain renouvellement de la délégation (elles sont de toute façon en lecture seule).
- **Historique** : nouvelle route du canal **S+A** `GET /api/runtime/v1/e2ee/key-chain/:kind/:ref?from=&limit=`
  (mêmes contrôles que les lectures 04 §4.3 : org de l'autorisation, accès actuel de l'utilisateur, entrée de la
  clé dans la délégation, sinon `out_of_scope` / `forbidden` / `key_not_delegated`). Le **superviseur** remonte la
  chaîne (crate `synco-e2ee`, fonction `open_key_chain_link`, vecteurs `chainCases`) à partir d'une clé
  **ouverte de la délégation de ce propriétaire** et remet au worker les versions dérivées dans une trame `0x02`
  (les versions y existent déjà, 06 §2 ; `crates/worker/src/keys.rs:58`). Cloisonnement inchangé (03 §9) : une
  clé dérivée appartient à la délégation qui a fourni `K_n`.
- **Écriture** : le worker envoie `keyVersion` = la plus haute version détenue (corps strict du canal,
  facultatif pour la lecture de l'ancien, obligatoire dès que `Thread.keyVersion ≥ 2`). Sur
  `409 key_rotation_required` ou `key_rotated` : résultat d'outil `key_unavailable { kind, ref, version? }` ; si
  l'utilisateur a demandé explicitement ce salon, la conversation passe en `awaiting_key` avec
  `awaitingKey { kind, ref, minVersion }` (04 §4.2, champ ajouté) et la notification push « Ouvrez Synco pour
  renouveler la clé du salon ». Réveil quand une entrée de version ≥ `minVersion` arrive.
- **Retrait fait par le runtime** (`remove_thread_members`, mode plan ou autonome) : l'API crée la rotation
  exigée comme pour un humain ; **le runtime ne renouvelle pas** (D2 = A) ; la prochaine écriture d'un appareil
  humain le fait. La limite écrite dans la description des outils de retrait (PC101) est remplacée par : « la
  clé du salon sera renouvelée par le prochain appareil d'un membre qui écrit ; d'ici là, personne ne peut
  écrire dans ce salon ».
- **Ajout de membres par le runtime** (L15-rt, PC109, PC110) : écriture (§4.2) ; refusé pendant une rotation
  exigée (`409 key_rotation_required`) ; il recopie l'enveloppe de la copie de l'utilisateur, qui est celle de la
  version courante.
- **Retiré qui avait une délégation** : ses entrées sont déjà supprimées (`removeEntriesForThread`,
  `removeEntriesForSpace`) ; aucun changement.

## 8. L00h — `CK` liée à l'org

### 8.1 Problème

L'enveloppe FC4 d'une `CK` signe `aiconv:<sessionId>` seul (03 §6.2) : elle ne dit pas dans quelle org est la
conversation. Une API malveillante peut donc lister, dans `…/current/missing` de l'org B, une conversation de
l'utilisateur dans l'org A : l'appareil ouvrirait sa `CK` et la déléguerait au runtime de B. Le registre local
`rt-conv:<user>:<org>` (`delegation.ts:246-276`, PC81) bouche ce trou en attendant.

### 8.2 Format

```
ctx v2 = "aiconv:" orgId ":" sessionId          (orgId et sessionId conformes à 00 §3.2, sans « : »)
commitment, octets signés : FC4 inchangé (keyPinning.ts:42-51, keyEnvelope.ts:28-30), version 1
```

`AiConversationKey.envelopeCtxVersion Int?` (nouveau) : `null` ou `1` = ancien contexte `aiconv:<sessionId>`,
`2` = contexte v2. Le type `KeyContext` (`aiconv:${string}`) couvre déjà les deux. Crate : fonction
`conversation_context_v2(org_id, session_id)` à côté de `conversation_context`
(`crates/synco-e2ee/src/keys.rs:26-30`), pour les vecteurs.

### 8.3 Règle du lecteur (filtre de délégation de l'app) — vecteurs `ckCases`

| `envelopeCtxVersion` servi | Contrôle | Verdict |
|---|---|---|
| `2` | enveloppe présente, `creatorId` = soi, engagement et signature vérifiés avec **sa propre** clé d'identité (`verifyWithSignKeys`, `trusted`) sur `aiconv:<org courante>:<sessionId>` | `bound` → délégable |
| `null` / `1` | enveloppe éventuelle vérifiée sur `aiconv:<sessionId>` (refus si fausse) **et** conversation dans le registre local | `legacy_registry` → délégable, puis mise à niveau (§8.4) |
| autre, ou un des contrôles échoue | — | `refused` (jamais ouverte pour la délégation) |

Une rétrogradation servie (`2` signé présenté comme `1`, ou l'inverse) échoue à la vérification : échec fermé.
L'épingle d'une `CK` v2 est posée sous le nouveau contexte ; à la mise à niveau, l'appareil vérifie d'abord
l'égalité avec l'épingle de l'ancien contexte.

### 8.4 Écriture et mise à niveau

- **Écrire le nouveau** : la bascule (03 §6.4) et la création d'une conversation runtime signent le contexte v2
  et déposent `envelopeCtxVersion: 2` ; l'API exige alors `commitment` et `signature` (`400 invalid_body`
  sinon). Sans `envelopeCtxVersion` (ancien client), dépôt accepté comme aujourd'hui (ancien contexte).
- **Mise à niveau** : `PUT /api/orgs/:orgId/ai/sessions/:sessionId/key/envelope { envelopeCtxVersion: 2,
  commitment, signature }`, propriétaire seulement, seulement si l'enveloppe enregistrée est ancienne ou absente
  (`409 envelope_exists` si déjà v2, réponse idempotente `200` pour les mêmes valeurs). L'appareil la fait dès
  qu'une ancienne `CK` passe le filtre `legacy_registry` (action de l'utilisateur dans l'org, comme
  aujourd'hui) ; `creatorId` reste posé par l'API.
- **Registre `rt-conv`** : n'est **plus écrit** (`registerRuntimeConversation` devient une lecture seule de
  compatibilité) ; il reste lu comme repli pour les anciennes `CK` non mises à niveau. Sa suppression est un lot
  ultérieur, quand l'API ne compte plus aucune `CK` sans `envelopeCtxVersion = 2` (requête de comptage à ajouter
  au dashboard admin, sans contenu).

### 8.5 Effet sur la délégation au runtime

Aucun changement de format côté runtime : l'AAD des entrées lie déjà la `CK` à l'org et à l'utilisateur
(03 §5), et le runtime ne vérifie pas l'enveloppe FC4 d'une `CK`. L'apport est **côté appareil** : la décision
de déléguer une `CK` repose sur une preuve signée par l'utilisateur, et plus sur un registre local qu'un
nouvel appareil n'a pas (aujourd'hui, un nouvel appareil ne délègue aucune conversation tant que l'utilisateur
ne l'a pas rouverte). L'API continue de refuser une entrée `conv` d'une conversation qui n'est pas celle de
l'utilisateur dans cette org (03 §10).

## 9. Modèle de données (amende 07)

```prisma
model ThreadKey {            // champs ajoutés
  version Int @default(1)   // version de la copie ; une seule ligne par (threadId, userId), unicité inchangée
}
model Thread {               // champ ajouté
  keyVersion Int @default(1)
}
model Message {              // champ ajouté
  keyVersion Int?           // null = 1
}
model AiConversationKey {    // champ ajouté (L00h)
  envelopeCtxVersion Int?   // null/1 = aiconv:<sessionId>, 2 = aiconv:<orgId>:<sessionId>
}

// Rotation exigée et bail (14 §4)
model E2eeKeyRotation {
  id             String    @id @default(uuid())
  kind           String    // thread | space
  ref            String
  orgId          String
  fromVersion    Int
  reason         String    // member_removed | space_removed | member_left | account_deleted | manual
  requiredAt     DateTime  @default(now())
  claimedBy      String?
  claimEpoch     Int       @default(0)
  claimExpiresAt DateTime?
  completedAt    DateTime?
  @@unique([kind, ref, fromVersion])
  @@index([orgId, completedAt])
}
model E2eeKeyRotationCopy {  // copies préparées, invisibles jusqu'au commit
  rotationId   String
  epoch        Int
  userId       String
  encryptedKey String @db.Text /// @encrypted
  @@id([rotationId, userId])
}
model E2eeKeyChainLink {     // maillon skc1, jamais remplacé
  kind      String
  ref       String
  version   Int
  chain     String
  createdBy String?
  createdAt DateTime @default(now())
  @@id([kind, ref, version])
}
```

Pas de `@relation` vers `Thread` / `WorkSpace` (les deux `kind` partagent la table) : la suppression d'un salon ou
d'un espace supprime ses lignes dans le même service (`threadsService`, `spacesService`), et la maintenance
purge les orphelins. Schéma appliqué par `prisma db push`. Catalogue RGPD (`synco_api/src/privacy/catalog.ts`) : `E2eeKeyRotation.claimedBy` et
`E2eeKeyChainLink.createdBy` sont des identifiants d'utilisateur, remplacés par `null` à la suppression du compte
(le maillon lui-même est gardé : sans lui, les membres restants perdent l'historique) ; les
`E2eeKeyRotationCopy` de l'utilisateur sont supprimées. Aucun journal dédié : la date et l'auteur de la
rotation sont dans le maillon (`createdBy` devient donc `String?`).

## 10. Invariants testables (amende 00 §4)

| Invariant | Test qui échoue sans la protection |
|---|---|
| Aucune écriture n'est acceptée sous l'ancienne version tant qu'une rotation est exigée | API : envoi de message, pièce jointe, ajout de membres, écriture du runtime → `409 key_rotation_required` |
| Un retrait crée la rotation exigée dans la même transaction | API : retrait de salon, d'espace, d'org, suppression de compte |
| Le commit refuse une rotation incomplète et écarte la copie d'un retiré | API : `commitCases` |
| Deux prétendants : un seul bail, l'autre `rotation_claimed` ; époque perdue → `rotation_lost` | API (base) |
| Un maillon ne s'ouvre que pour son contexte et sa version | app, crate : `chainCases` |
| Une version ≥ 2 sans enveloppe, ou signée par un non-membre, est refusée | app : lecteur de `get-thread-access` et de clé d'espace |
| Une clé dérivée par la chaîne qui contredit une épingle est refusée | app |
| Le runtime n'écrit jamais sous une version retirée, et dérive l'historique de la seule délégation du propriétaire | runtime : superviseur et worker |
| Une `CK` n'est déléguée que si son enveloppe v2, signée par soi, nomme l'org courante, ou si elle est ancienne et dans le registre | app : `ckCases` |
| Un ancien client ne reçoit jamais `K_n` comme version 1 | API : `get-thread-access` sans `v: 2` |

## 11. Décisions pour l'utilisateur (options recommandées appliquées d'ici là)

| # | Question | Options | Recommandation |
|---|---|---|---|
| D1 | Quand renouveler ? | A. Immédiatement, par le premier appareil en ligne d'un membre restant (bail) ; B. Paresseux seulement, à la prochaine écriture ; **C. Immédiat par l'appareil humain qui retire, paresseux sinon, écritures bloquées entre les deux** | **C** : même sécurité que A (rien n'est écrit sous l'ancienne clé), sans faire sceller 1 000 copies à un appareil qui n'écrit pas, et indépendant du serveur quand un humain retire |
| D2 | Le runtime renouvelle-t-il lui-même ? | **A. Non en v1** : écritures du runtime bloquées jusqu'au renouvellement par un appareil, notification au délégant ; B. Oui en mode autonome, enveloppe `rt1` sur la version `n` | **A** : B ajoute une enveloppe `rt1` sur des versions ≥ 2 (réinitialisation, repose, vérification par mandat), alors que le cas est rare et que l'utilisateur est prévenu |
| D3 | Anciennes versions de l'app | **A. Relever la version minimale avant d'activer la rotation** (interrupteur serveur), anciens clients bloqués en écriture et en lecture des salons renouvelés ; B. Activer tout de suite, anciens clients bloqués sans bandeau | **A** : même méthode que `m3` (L15f) |
| D4 | Départ de l'org : quelles clés ? | **A. Toutes celles qu'il détenait** (salons publics d'accueil compris), en paresseux ; B. Espaces et salons privés seulement, les salons publics de l'accueil restant sous l'ancienne clé | **A** : un salon public reste du contenu E2EE de l'org (03_securite §1) ; le coût est absorbé par la paresse (§4.5) |

## 12. Plan de réalisation : un lot de code combiné (L21c)

Un seul lot, trois dépôts, dans cet ordre (chaque étape commitée à part, tests écrits avec le code). Modèle :
Sonnet pour le code, revue Opus crypto à la fin (comme L00h prévu, `suivi.md`).

### 12.1 API (`synco_api`)

1. Schéma (§9), `prisma db push` ; interrupteur `E2EE_KEY_ROTATION` (défaut coupé).
2. Service `keyRotationService.ts` : création des rotations exigées appelée par `removeThreadMembers`,
   `revokeSpaceMembership`, `revokeOrgMembership`, la suppression de compte (dans leurs transactions) ; bail,
   préparation, commit (§4.3, §4.4), uniquement par le query builder (`updateMany` conditionné, aucune requête
   brute).
3. Routes §5.1 ; garde d'écriture §4.2 dans le service des messages (`messagesService.ts`, partagé socket et
   canal), les transferts du CDN, `addThreadMembers`, la route d'appel LiveKit.
4. `get-thread-access` (`v: 2`, `version`, `updateRequired`), `GET /api/spaces/:id/key?version=`,
   `Message.keyVersion` dans les lectures et le canal, route ancienne de rotation d'espace verrouillée, reset
   `rt1` sur salon renouvelé.
5. Délégations : `thread` version ≥ 1, `missing` en version courante, route du canal `GET /e2ee/key-chain/…`,
   `awaitingKey.minVersion`.
6. L00h : `envelopeCtxVersion` au dépôt de la `CK`, `PUT …/key/envelope`, comptage des `CK` anciennes.
7. Vecteurs `key-rotation.json` copiés dans `tests/vectors/` : `writeCases`, `commitCases` rejoués.

### 12.2 App (`synco_app`)

1. Primitives : `sealKeyChainLink` / `openKeyChainLink` (§3.2) dans `keyEnvelope.ts` ou un module voisin ;
   cache des clés dérivées enregistré dans `keyCaches.ts`.
2. Clés de salon versionnées : `get-thread-access` `v: 2`, épinglage à la version servie, choix de la clé par
   `keyVersion` (messages, pièces jointes, `fileKeys.ts`), remontée de chaîne ; règle §3.4 pour `n ≥ 2` ;
   avertissement « ancienne clé » (§6).
3. Rotation : service `keyRotation.ts` (bail, destinataires paginés, scellés, copies, commit), file locale de
   l'appareil qui retire (D1 = C), reprise sur `key_rotation_required` / `key_rotated`, attente sur
   `rotation_claimed` ; progression dans le compositeur et la barre d'espace, ligne d'information du panneau,
   sans rangée par membre ; aucun `alert` / `confirm`.
4. Espaces : rotation par le même service, lecture des anciennes versions (maillon, sinon `?version=`).
5. Runtime : `isDelegableInOrg` sans version figée, ajout de l'entrée sur `thread:key-rotated` /
   `space:key-rotated`.
6. L00h : signature v2 à la bascule et à la création, filtre §8.3, mise à niveau §8.4, registre en lecture
   seule.
7. Vecteurs : `chainCases`, `walk`, `envelopeCases`, `ckCases` rejoués par `bun test` ; `vue-tsc` via node.

### 12.3 Runtime (`synco_ai_runtime`)

1. Crate : `open_key_chain_link` (et `seal_…` pour les tests), `conversation_context_v2` ; vecteurs
   `chainCases`, `walk`, `conversationKey`.
2. Superviseur : remontée de chaîne par la route du canal, clés dérivées remises au worker, cloisonnement par
   délégation ; `need_key` avec `version` facultative.
3. Worker : `keyVersion` dans les écritures, déchiffrement par `keyVersion` des lectures, traitement de
   `key_rotation_required` / `key_rotated` (`key_unavailable`, `awaiting_key` avec `minVersion`).
4. `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`.

### 12.4 Critères d'acceptation

- Tous les vecteurs de `key-rotation.json` rejoués dans les trois dépôts, sans modification du fichier.
- Tests de base (Postgres) de l'API : chaque ligne du §10 côté API, dont deux prétendants concurrents et un
  retrait pendant la préparation.
- Test croisé app ↔ runtime : un salon renouvelé deux fois (v3), le runtime lit un message v1 par la chaîne et
  écrit en v3 ; une écriture v2 est refusée.
- Test de fumée : aucun maillon, aucune clé, aucune copie dans un journal (API, runtime).
- Recette manuelle (checklist du lot) : org de test de 1 000 membres (fixture), mesure du temps de rotation
  dans Firefox et sur mobile ; ancien client bloqué avec bandeau ; nouvel appareil qui délègue une conversation
  sans l'avoir rouverte (L00h).

### 12.5 Mutations attendues (chacune doit faire échouer au moins un test)

| Mutation | Test qui doit échouer |
|---|---|
| Garde d'écriture retirée de `messagesService` | écriture pendant une rotation exigée acceptée |
| Version absente de l'AAD du maillon (ou contexte) | `chainCases` « présenté comme v3 » / « pour un espace » |
| Contrôle de longueur du clair du maillon retiré | `chainCases` « clair de 31 octets » |
| Complétude du commit retirée | `commitCases` « membre oublié » |
| Copie d'un retiré non écartée au commit | `commitCases` « retiré pendant la préparation » |
| `updateMany` du bail sans condition d'expiration | test des deux prétendants |
| Rotation exigée non créée par `revokeOrgMembership` | test de départ de l'org |
| TOFU accepté pour une version ≥ 2 sans enveloppe | test du lecteur de clé de salon |
| Filtre `CK` sans l'org dans le contexte (ancien contexte accepté en v2) | `ckCases` « présentée dans une autre org » |
| Registre ignoré pour les anciennes `CK` (tout ancien accepté) | `ckCases` « ancienne valide, hors registre » |
| Superviseur qui dérive depuis la clé d'une autre délégation | test de cloisonnement du superviseur |
| `get-thread-access` qui sert `K_n` sans `v: 2` | test de l'ancien client |
