# 15 — Mode agentique : étapes, sous-agents, ressources, mémoire, prompt, choix du modèle (conception L16, 2026-12-01)

> Statut : **figé par L17-spec (2026-12-01)** après la porte F : D8-1 = C, D8-2 = A, D8-3 = B, D8-4 = B,
> D8-5 = C, D8-6 = B (PC131 à PC137), fournisseurs IA personnels (PC138, §12), découpage de L17 (PC139,
> §10), Q1 à Q8 tranchées (PC140 à PC146, PC151), configuration de l'org par la conversation (PC147 à PC150,
> §13). Aucun code. Les amendements des documents 03, 05, 06, 07, 08, 09 et 10 portent la mention
> « Amendé par L17-spec » ; vecteurs `prompt-cases.json` et `memory-envelope.json` (vectors/README §8).
> Le lot de cadrage prévoyait le numéro 12, déjà pris par le plan d'action : ce document est le 15.
>
> S'appuie sur : 08 (états), 09 (plafonds D6), 06 (pipe), 10 (bac à sable, mandataire), 12 (plan
> d'action, mode autonome, politiques d'org), 13 (artefacts), 14 (rotation), le catalogue d'outils L14
> (`synco_api/vibe/features/SYNCOAI_TOOLS_CATALOGUE.md`, surtout §6 et §7) et le catalogue RGPD
> (`synco_api/src/privacy/catalog.ts`).

## 0. En bref

| # | Sujet | Décision (porte F, figée par L17-spec) |
|---|---|---|
| 1 | Planification | Liste d'**étapes** tenue par l'agent (outil interne `update_steps`), affichée dans la conversation et le dock ; purement informative, distincte du **plan d'action** (12) qui seul engage l'org. Tous régimes. |
| 2 | Sous-agents | **Au plus les droits de l'agent principal** (D8-1 = C, PC131), lancés par `spawn_subagent`, chacun dans un **worker enfant** isolé, sans `CK` ni `MK` ; outils et clés ⊆ parent ; garde-fous PC132 : modifications **seulement par le plan validé** (ou les règles du mode autonome), **jamais à la fois des clés E2EE et le web**, profondeur 1, plafonds, budget du parent, **aucune relance automatique** ; résultat remonté comme résultat d'outil non fiable ; transcript enfant **non conservé**. Runtime seulement en v1 (D8-2 = A, PC133). |
| 3 | Ressources | Références épinglées à la conversation (`@`, « Demander à Synco AI », bouton « Joindre »), 20 au plus, chargées **à la demande** (fiche + lecture par plage + recherche lexicale dans la ressource), jamais copiées d'office ; périmètre = celui de la délégation (P5), qu'une ressource n'élargit jamais. Exception : un **MP** peut être joint à une conversation de fond après avertissement, **l'appareil en copie le contenu** (D8-6 = B, PC137, §3.6). |
| 4 | Mémoire | Mémoire **explicite** par utilisateur et par org (D8-3 = B, PC134) : un souvenir n'est écrit qu'après un clic de l'utilisateur ; chiffrée sous une clé `MK` propre (E2EE, déléguée au runtime comme une clé de salon) ; vue, modifiée, effacée dans les réglages ; effacée **1 an après sa dernière modification** (bouton « Garder ») et au départ de l'org (D8-4 = B, PC135). |
| 5 | Prompt système | **Une source** (blocs nommés) dans `synco_api`, compilée en JSON versionné et **copiée** dans l'app et le runtime (comme les vecteurs de test) ; le runtime ne reçoit jamais son prompt du serveur à l'exécution. Retrait du prompt hérité `getSystemPrompt`. |
| 6 | Choix du modèle | **Choix automatique par Synco selon la difficulté** (D8-5 = C, PC136) pour les **sous-tâches seulement** (PC141) : routeur **déterministe** (aucun appel de modèle pour décider) parmi une **liste bornée par l'admin** (paliers `light`, `main`, `strong` par fournisseur), sur le fournisseur de la conversation ; un **autre fournisseur ou modèle** demandé par l'agent exige l'**autorisation de l'utilisateur** (carte de demande, PC140) ; le mandataire refuse tout modèle non autorisé ; tokens imputés à la conversation ; repli défini (§6). |
| 7 | Fournisseurs personnels | Si l'admin l'autorise (politique `personal_ai_providers`), un membre ajoute ses propres fournisseurs ; clé chiffrée côté serveur comme les clés de l'org ; avertissement si cloud ; liste et blocage dans les réglages Synco AI de l'org (PC138, §12). Pas en régime `runtime` en v1 (D1). |
| 8 | Configuration par la conversation | L'agent lit les réglages et **propose** tout changement (modules, réglages, fournisseurs, politiques IA, mode autonome) dans un plan exécuté par l'appareil, **toujours validé**, même en mode autonome ; seulement avec la permission de l'utilisateur ; hausse des pouvoirs en rouge ; clés par carte sécurisée, jamais au modèle (PC147-PC150, §13). |

Contraintes respectées partout : E2EE (l'API ne voit que du chiffré ou des métadonnées), sous-agent ⊆
parent, rien d'exécuté sans accord hors mode autonome (un sous-agent ne modifie l'org que par les mêmes
portes que le parent : plan validé ou règles du mode autonome, PC132), aucune borne
calibrée sur une petite org (toutes les bornes sont par conversation, par runtime ou par utilisateur,
jamais par nombre de membres), RGPD (§4.6, §7), mode local (§2.8), coût (§2.5, §6.4).

---

## 1. Planification : étapes visibles

### 1.1 Le besoin et ce qui existe

Le **plan d'action** (12) répond à « que va-t-on changer dans l'org ? » : graphe d'actions mutantes,
acceptation par l'utilisateur, exécution parallèle. Il ne dit pas **où en est l'agent** dans une
demande longue (« prépare le bilan du trimestre » = lire 12 salons, croiser les tâches, rédiger,
proposer 3 tâches). C'est ce que manque l'utilisateur qui revient voir une conversation de fond.

### 1.2 Options

| Option | Description | Pour | Contre |
|---|---|---|---|
| A | Réutiliser le plan d'action pour tout | Un seul objet | Le plan exige une acceptation et ne porte que des actions mutantes typées ; y mettre « lire 12 salons » brouille l'acte d'accord (PC34) |
| **B** | Outil interne `update_steps` : liste ordonnée d'étapes avec état, réécrite par l'agent quand il avance | Simple, sans friction, marche dans tous les régimes ; modèle éprouvé (listes de tâches des agents de code) | L'agent peut la négliger : consigne du prompt + rappel |
| C | Plan préalable validé par l'utilisateur avant de commencer | Contrôle maximal | Friction pour un travail de lecture ; le contrôle utile existe déjà là où il compte (plan d'action, PC38) |

**Retenu : B.** Les étapes **informent**, le plan d'action **engage**. Une étape peut pointer
vers un plan d'action (`planRef`) ou vers des sous-agents (`subagentIds`) : l'utilisateur suit le fil
sans qu'un second mécanisme d'accord n'apparaisse.

### 1.3 Format

Appel du modèle (outil interne, politique `auto`, R0, jamais dans le plan) :

```json
{ "name": "update_steps",
  "arguments": { "steps": [
    { "id": "s1", "title": "Lire les salons du projet Atlas", "state": "done" },
    { "id": "s2", "title": "Croiser avec les tâches en retard", "state": "in_progress", "subagentIds": ["a1","a2"] },
    { "id": "s3", "title": "Proposer les tâches de rattrapage", "state": "pending" } ] } }
```

- `state` ∈ `pending | in_progress | done | skipped | failed` ; au plus **une** étape `in_progress`
  hors étapes portées par des sous-agents en parallèle ; **20** étapes, titre ≤ 120 caractères, `id`
  ≤ 16 caractères `[a-z0-9]` ; remplace la liste entière (pas de diff, idempotent).
- Validation par le worker (et `clientAgent.ts` en local) : refus `invalid_steps` sans effet ;
  caractères invisibles et plage tag refusés comme pour les messages de l'agent (PC111).
- Stockage : dans le transcript, chiffré sous `CK` (comme tout appel d'outil). L'API n'en connaît
  **ni le texte ni le nombre** : le dock calcule « 3/7 » après déchiffrement local ou par la trame
  directe du runtime (05 §5.3, nouvelle trame `steps`).
- Prompt (§5) : « Pour une demande qui demande au moins trois étapes, tiens la liste à jour avec
  `update_steps` avant de commencer et à chaque étape franchie. »
- Notifications (PC25) : aucune par étape ; la fin du tour et les attentes notifient comme aujourd'hui.

### 1.4 Affichage (L13, skill design-taste-frontend)

- Conversation : carte « Étapes » collée en tête du tour en cours, mise à jour en place (pas une
  nouvelle bulle par mise à jour) ; les étapes passées se replient.
- Dock (PC80, P13) : ligne de la conversation = titre + « étape 3/7 » + état ; aucune ouverture
  automatique (PC80).

---

## 2. Sous-agents

### 2.1 Ce qu'est un sous-agent (figé : D8-1 = C, PC131 ; garde-fous PC132)

> Un **sous-agent** est une boucle d'agent courte, lancée par l'agent principal pour **une** sous-tâche,
> qui tourne dans un worker enfant isolé avec **au plus les droits de l'agent principal** et rend un
> texte de résultat, accompagné le cas échéant d'**actions proposées**. Il ne parle jamais à
> l'utilisateur et ne lance pas d'autre sous-agent. Il ne modifie l'org que par les **mêmes portes que
> le parent** : le plan d'action validé par l'utilisateur, ou les règles du mode autonome.

D8-1 = C (contre la recommandation A) : la borne n'est plus « lecture seule » mais « jamais plus que le
parent ». Les garde-fous de PC132, tous appliqués **par le superviseur** (jamais déclarés par le modèle) :

| # | Garde-fou | Où (section) |
|---|---|---|
| G1 | Modifications seulement par le **plan validé** (mode plan) ou selon les **règles du mode autonome** (mode `auto`) : un enfant n'a aucune porte que le parent n'a pas | §2.4 règle 6 |
| G2 | **Jamais à la fois des clés E2EE et le web** (règle des deux) | §2.4 règle 3 |
| G3 | **Profondeur 1** : un enfant ne voit pas `spawn_subagent` | §2.2, §2.5 |
| G4 | **Plafonds** durs (nombre, durée, étapes, mémoire) | §2.5 |
| G5 | **Budget du parent** : les tokens d'un enfant sont imputés au tour et à la conversation du parent | §2.5, 10 §4.1 |
| G6 | **Aucune relance automatique** : un `spawn_subagent` interrompu reçoit `unknown_outcome` ; l'exception de relance proposée par L16 tombe | §2.6, 08 §5 |

Deux bénéfices réels, pas cosmétiques :

1. **Contexte** : lire 12 salons dans la conversation principale noie le modèle et coûte à chaque
   appel suivant (tout l'historique est renvoyé). Un sous-agent lit, condense, et seul le condensé
   entre dans le contexte principal.
2. **Sécurité** (quarantaine partielle) : le texte non fiable (messages d'autres membres, pages web) est
   lu par un agent qui n'a **pas** à la fois des clés et le web, et dont toute modification `ask` repasse
   par le plan que l'utilisateur valide. La quarantaine est moins forte qu'en lecture seule (A) : un
   enfant peut exécuter un outil `auto` comme le parent le pourrait (risque accepté par PC131, §9).

### 2.2 Qui en lance

| Option | Pour | Contre |
|---|---|---|
| **A. L'agent principal, par l'outil `spawn_subagent`** | Le modèle sait quand découper ; contrôlé par plafonds | Peut sur-découper : plafonds §2.5 |
| B. L'utilisateur (« lancer en parallèle ») | Contrôle | L'utilisateur ne sait pas découper une tâche de lecture |
| C. Le runtime, par règle (« plus de N ressources → un sous-agent chacune ») | Déterministe | Rigide, deviné |

**Retenu : A**, avec plafonds durs côté superviseur (pas seulement côté worker). Un sous-agent ne voit
pas `spawn_subagent` (profondeur 1).

```json
{ "name": "spawn_subagent",
  "arguments": {
    "profile": "synco",                        // synco | web | analyst (§2.4)
    "title": "Salon #atlas-dev, novembre",     // ≤ 80 car., affiché
    "task": "Résume les décisions et les blocages…", // ≤ 4 000 car.
    "refs": ["thread:cm3…", "space:cm3…"],      // ressources (§3) ; seules sources de clés de l'enfant
    "difficulty": "low",                       // low | medium | high : indice pour le routeur (§6), défaut medium
    "input": "…",                               // analyst seulement : texte fourni, ≤ 32 Kio
    "model": { "provider": "mistral", "modelId": "…" } // facultatif : autre fournisseur ou modèle, exige l'accord de l'utilisateur (§6.6, PC140)
  } }
```

`tier` (proposé par L16) est **retiré** : le modèle de l'enfant est choisi par le routeur du superviseur
(§6.3), jamais par le modèle. Un worker qui envoie `tier` reçoit `invalid_arguments` (désérialisation
stricte) ; aucun ancien format n'existe (rien n'a été livré).

Le parent peut lancer plusieurs `spawn_subagent` dans le même tour (appels d'outil parallèles) ; il
reçoit les résultats comme des résultats d'outil ordinaires, dans l'ordre d'appel. Politique de
`spawn_subagent` : `auto` interne, jamais dans le plan, jamais réglable par `toolPolicy` ; il est
**marqué `mayMutate`** dans le manifeste (L14 §6.3, champ nouveau) : écriture anticipée et reprise
comme un outil mutant (§2.6), sans passer par le plan.

### 2.3 Où ils tournent

| Option | Isolation | Coût | Remarque |
|---|---|---|---|
| A. Dans le worker du parent (tâche async, contexte séparé) | Aucune : même mémoire, mêmes clés | Minimal | Ne protège pas le parent d'une injection lue par l'enfant ; « jamais plus que le parent » invérifiable |
| **B. Worker enfant**, process distinct lancé par le superviseur, même bac à sable que L06 (profil plus serré) | Noyau (namespaces, seccomp, landlock, cgroup) | Un lancement de worker par enfant | Les droits sont **appliqués par le superviseur**, pas déclarés par le modèle |
| C. Conversation à part entière (`AiChatSession` enfant, sa `CK`, son autorisation, son bail) | Maximale | Lourd : il faut que l'**appareil** crée la `CK` (PC81 : registre local), délégation, purge | Impossible en arrière-plan sans l'appareil ; surdimensionné |

**Retenu : B**, sans nouvelle conversation côté API :

- L'enfant agit **sous l'autorisation du parent** (`authId`, même conversation, même utilisateur).
  Il ne prend pas de bail : le superviseur ajoute à ses `signed_request` le `leaseEpoch` **du parent**,
  qui reste vivant pendant que ses enfants travaillent (dans la limite de `maxTurnDurationSecs`). Si le
  parent perd le bail ou meurt, le superviseur tue ses enfants (`cgroup.kill`).
- Ses `signed_request` passent par le superviseur, qui applique une **liste fermée de routes d'enfant**
  (06 §4.4, refus `child_route_forbidden`, enfant tué et incident journalisé) : les lectures Synco du
  manifeste, et `POST …/conversations/<sessionId>/tools/<name>/execute` **seulement** pour les outils dont
  la politique effective est `auto` (l'API la recontrôle, 12 §2). Jamais : l'historique
  (`transcript`), la boîte, le statut, le bail, les plans (`…/plans*`), les entrées de délégation, une
  route `e2ee` d'écriture, `tickets/llm` hors fournisseur `gateway`.
- L'enfant **ne reçoit ni `CK` ni `MK`** : il n'écrit rien de chiffré, n'a rien à persister.
- Il n'envoie **jamais** `sign_message` ni de trame `0x02` (clé de salon créée) : le superviseur tue un
  enfant qui le tente (06 §4.4). La signature `rt1` reste au seul parent (§2.4 règle 6).
- Trames de pipe (06 §3.4, §4.4) : worker → superviseur `child_spawn`, `child_cancel` ; superviseur →
  worker `child_event` ; superviseur → enfant `init` avec `role: "child"`. Le superviseur seul choisit
  les clés, les outils et le modèle.

### 2.4 Profils, outils et clés (jamais plus que le parent)

| Profil | Outils | Clés reçues | Web |
|---|---|---|---|
| `synco` | outils Synco **du parent** hors exclusions (règle 1) : lectures (`read_thread_messages`, `get_message`, `list_*`, `read_tasks`, `read_resource`, `search_in_resource`, `search_messages` borné aux `refs`…), outils `auto` du parent, et `propose_actions` en mode plan (règle 6) | **clés du parent ∩ clés des `refs`** (un `space:` donne la clé d'espace et celles de ses salons que le parent détient) | **non** |
| `web` | `web_search`, `web_fetch` (si le parent les a : `webAllowed`, PC92), garde de fuite 10 §4.4 | **aucune** | oui |
| `analyst` | aucun outil | aucune | non |

`reader` (nom L16) devient `synco` : le profil n'est plus en lecture seule. Le profil `web` reste sans
outil Synco : un texte lu sur le web n'arrive jamais dans un worker qui peut agir sur l'org.

Règles appliquées par le superviseur (et testées, §8) :

1. `outils(enfant) ⊆ outils(parent) ∩ profil`. Toujours exclus : `spawn_subagent`, les outils
   interactifs (`ask_question`, `request_image_upload`), `update_steps`, `send_file`, `propose_memory`,
   les outils d'appareil (`create_file`, `create_folder`) et `create_thread` (règle 6).
   `find_tools` reste permis, borné au sous-ensemble de l'enfant.
2. `clés(enfant) ⊆ clés(parent) ∩ clés(refs)` ; jamais `CK`, jamais `MK`, jamais de clé créée
   (`created_key`). Un enfant sans `refs` n'a aucune clé E2EE.
3. **Règle des deux** : un enfant n'a jamais à la fois des clés E2EE et l'accès web. Elle ferme le chemin
   « injection dans un message → contenu chiffré exfiltré par une recherche web » (le risque accepté
   PC95 concerne un worker compromis, pas un enfant lancé exprès).
4. Pas de clé RSA de membre, pas de signature : rien à épingler.
5. Les `refs` hors délégation donnent `key_not_delegated` à l'enfant (comme au parent, L14 §5.1).
6. **Modifications (G1)** :
   - **Mode plan** : l'enfant ne voit aucun outil mutant dont la politique effective est `ask`. Il les
     demande par `propose_actions`, comme le parent, mais **rien n'est déposé** : le worker enfant
     valide le brouillon avec le validateur du plan (12 §5) et le joint à son résultat (`proposals`,
     20 actions au plus, références `argsRefs` internes au brouillon seulement). Le parent les reprend
     dans **son** `propose_actions` ; l'utilisateur valide le plan du parent comme d'habitude. Un enfant
     n'ouvre jamais de plan, ne passe jamais la conversation en `awaiting_confirmation`, n'exécute
     jamais une action de plan (la phase d'agent, 12 §8.3, reste au parent).
   - **Outils `auto`** (politique effective `auto`, jamais un outil sensible, 12 §4.1) : exécutés par
     l'enfant comme le parent le ferait (`tools/<name>/execute`), au plus **10** par enfant.
   - **Mode autonome** : mêmes règles que le parent pour les outils `auto` ; `create_thread` en `auto` et
     les messages signés (`sign_message`) restent **au parent** : l'enfant les met dans `proposals` et le
     parent les exécute selon 12 §2 et §10 (un seul signataire `rt1`, un seul verrou §8.4).
7. Les politiques d'org s'appliquent à l'enfant comme au parent : `toolPolicy`, `web_access`,
   `autonomous_mode` (lu du mandat du parent, jamais d'un champ servi).

### 2.5 Plafonds (réglables par l'org dans `llm-policy`, bornés par le runtime ; 09 §2)

| Plafond | Valeur | Où |
|---|---|---|
| Profondeur | **1** (un enfant ne lance rien) | superviseur |
| Enfants simultanés par conversation | **3** (le 4ᵉ attend dans la file) | superviseur |
| Enfants par tour | **8** (au-delà : `subagent_limit`, l'agent continue seul) | worker + superviseur |
| Étapes par enfant | **15** appels au fournisseur | enfant + mandataire |
| Tokens par enfant | **100 000**, **imputés au budget du tour et de la conversation du parent** (`maxTokensPerTurn`, `maxTokensPerConversation`, 09 §2) : les enfants n'ouvrent pas de budget neuf | mandataire (compteur partagé, 10 §4.1) |
| Outils `auto` exécutés par enfant | **10** (au-delà : `child_action_limit`, résultat d'outil d'erreur) | superviseur |
| Durée par enfant | **10 min** | superviseur |
| Résultat | **16 Kio** de texte, tronqué avec mention ; `proposals` ≤ 20 actions et ≤ 64 Kio | superviseur |
| RAM / CPU / process par enfant | **256 Mio** `memory.max`, 1 CPU, **32** `pids.max` | cgroup (10 §5) |
| Workers enfants par runtime | partagent le plafond global (8 par défaut, 09 §2) avec une **réserve** : au plus la moitié des places pour des enfants | superviseur |
| Politique d'org | `maxSubagentsPerTurn` (0 = désactivé), défaut 8 ; politique `subagents` (12 §11.1, activée par L17, **défaut `none`**, PC146) | `llm-policy`, API |

Aucune de ces bornes ne dépend de la taille de l'org. À 1 000 membres et plus, la contrainte est la
capacité du runtime : la file des enfants est **équitable par utilisateur** (tourniquet), et le
dashboard (P9, PC14) montre l'occupation par les enfants.

### 2.6 Comment le résultat remonte

- **Écriture anticipée** : avant de lancer l'enfant, le parent enregistre l'appel `spawn_subagent` en
  `executing` (`PUT …/transcript`), comme un outil mutant (08 §5).
- L'enfant termine par un message final ; le superviseur le transmet au parent (`child_event done`).
- Le parent l'ajoute comme **résultat de l'outil `spawn_subagent`**, toujours enveloppé
  `<untrusted source="subagent:<profile>:<childId>">` (un résumé d'un texte non fiable reste non
  fiable), avec un en-tête neutre écrit par le superviseur : profil, modèle et palier, outils appelés
  (noms et nombres), **outils `auto` exécutés** (noms, `toolCallId`, état), `refs` effectivement lues,
  tokens, état (`done | failed | cancelled | budget_exceeded | timeout`), puis `proposals` s'il y en a.
- **Transcript de l'enfant non conservé** (minimisation, PC50) : seul ce résultat entre dans le
  transcript du parent, chiffré sous `CK`. Pendant qu'il tourne, ses deltas passent en direct aux
  clients connectés (trame `subagent`, 05 §5.3), sans écriture.
- **Plantage du parent** (G6) : au redémarrage, l'appel `spawn_subagent` resté `executing` reçoit
  `unknown_outcome` (08 §5 point 2), **jamais relancé automatiquement**, avec l'évènement
  `tool_unknown_outcome` (`code` = `spawn_subagent`). Le modèle décide de la suite ; le prompt (bloc
  `subagents`) lui demande de vérifier l'état avant de relancer une sous-tâche qui pouvait modifier.
  **L'exception de relance proposée par L16 tombe** (PC131).
- **Plantage d'un enfant** : `failed`, avec la liste des outils `auto` déjà exécutés (connue du
  superviseur par les `child_event tool`). Le runtime ne relance rien ; le parent peut lancer un nouvel
  enfant (décision du modèle, comptée dans les plafonds).
- Annulation (« Arrêter », PC70) : le superviseur tue les enfants de la conversation ; un outil `auto`
  déjà parti va au bout côté API (08 §4).

### 2.7 Affichage

- Dans la conversation, sous l'appel : carte « Sous-tâche » par enfant (titre, profil en clair :
  « Synco », « recherche web », « analyse », modèle utilisé, état, durée, tokens, « a exécuté 2 actions »
  s'il y en a) ; dépliée, le flux en direct pendant l'exécution, puis le résultat.
- Les actions proposées par un enfant apparaissent dans la carte du plan du parent, comme toute action.
- Les étapes (§1) qui portent `subagentIds` affichent « 2 sous-tâches en cours ».
- Dock : rien de plus que l'étape courante ; pas de notification par enfant.
- Statistiques (PC51, PC79, tokens seulement) : tokens des enfants comptés dans la conversation, ventilés
  par palier et par modèle ; dashboard runtime : les enfants apparaissent comme sous-sessions
  (CPU, RAM, durée), jamais de contenu (P9).

### 2.8 Mode local (navigateur) et régime `server` (tranché : D8-2 = A, PC133)

| Option | Description |
|---|---|
| **A. Non supportés en v1** (retenu) | `spawn_subagent` absent du manifeste hors régime `runtime` (champ `regimes` du `ToolSpec`, L14 §6.3) |
| B. Limités | Sous-boucles **séquentielles** dans l'onglet, sans isolation, profils `synco`/`analyst` seulement, même plafonds |
| C. Complets | Impossible proprement : pas de process isolé dans un navigateur ; WebGPU ne fait tourner qu'une inférence à la fois |

**A en v1**, B en lot ultérieur si l'usage le justifie. Raisons : en local, fermer l'onglet tue tout ;
l'isolation, qui porte les garde-fous G1 à G5, n'existe pas ; le régime `server` (D7) reste inchangé. Le
prompt dit à l'agent local de faire les lectures lui-même, une par une.

---

## 3. Ressources

### 3.1 Définition (figée)

> Une **ressource** est un élément de Synco que l'utilisateur rattache à une conversation pour que
> l'agent s'en serve comme contexte : la conversation garde une **référence**, pas une copie. L'agent
> la lit avec les droits **actuels** de l'utilisateur, au moment où il en a besoin.

Types (liste fermée, extensible par lot) : `thread` (avec plage de dates facultative), `space`,
`file`, `folder`, `task`, `task_list`, `event`, `report`, `artifact` (fichier remis par l'agent, 13),
`call_transcript` (L18-L19, dépend de D9), `url` (page web, seulement si l'accès web est ouvert,
PC92). Pas `member` (les lectures de membres sont des outils, pas du contexte) ni `dm` (§3.5).

### 3.2 Comment on les attache

| Voie | Détail | Statut |
|---|---|---|
| « Demander à Synco AI » dans un module (PC52, PC75) | l'élément ouvert devient la première ressource | existe (`contextRefs`, 5 au plus, L14 §7.3) : à étendre |
| Mention `@` dans la zone de saisie de l'IA | même sélecteur cherchable que les mentions (`resolve_mentions`), résultats paginés, jamais de liste complète (≥ 1 000 membres, ≥ milliers d'éléments) | nouveau (app) |
| Bouton « Joindre » | sélecteur par module (salons, fichiers, tâches…), recherche serveur sur métadonnées | nouveau (app) |
| L'agent, par un outil | **non** : l'agent lit ce qu'il trouve (`search_everything`, `get_context_item`), il n'épingle pas | — |

Bornes : **20** ressources épinglées par conversation, 5 par message. Retirer une ressource = un clic
(la référence sort de la liste ; ce qui a déjà été lu reste dans le transcript, comme tout résultat
d'outil).

Stockage : la liste `{ kind, id, range?, addedAt }` est **dans le transcript chiffré sous `CK`**
(message utilisateur porteur de `contextRefs`) ; l'API ne sait pas quelle conversation parle de quel
salon. Côté API, rien de nouveau à stocker.

### 3.3 Comment elles sont chargées

| Option | Pour | Contre |
|---|---|---|
| A. Tout copier dans le prompt à l'attache | Simple | Explose le contexte et le coût (un salon = des milliers de messages) ; contenu figé, droits non revérifiés |
| **B. À la demande** : fiche courte d'office, lecture par plages et recherche dans la ressource par outils | Coût maîtrisé, droits revérifiés à chaque lecture | L'agent doit appeler les outils : consigne du prompt |
| C. Résumé automatique à l'attache | Contexte compact | Un appel de modèle par ressource même inutile ; résumé figé |

**Retenu : B, avec C à la demande via un sous-agent.**

1. **Fiche d'office** : à chaque tour, le worker injecte pour chaque ressource une fiche ≤ 400
   caractères (type, nom, taille, dates, droits de l'utilisateur, `ref`), enveloppée `untrusted`
   pour les champs écrits par d'autres (nom de salon…). Une ressource **petite** (≤ 8 Kio de texte)
   est injectée en entier au premier tour qui suit son ajout.
2. **`read_resource({ ref, range? })`** : lecture paginée (messages par dates ou curseur, fichier
   texte par plage d'octets, 64 Kio par appel). Généralise `get_context_item` (L14 §3.2), qui reste
   lu comme alias.
3. **`search_in_resource({ ref, query })`** : recherche **lexicale** (PC7) dans la ressource.
   Dans le runtime, elle s'appuie sur l'index chiffré existant (`EncryptedSearchIndex`, blobs
   `{ textContent, vector }` sous la clé du salon ou de l'espace, écrits par l'app via
   `SearchSyncService.ts`) : le worker lit les entrées de **son** utilisateur pour les salons et
   espaces délégués, déchiffre et cherche dans le texte, par lots de 500, au plus 5 000 entrées par
   appel (même logique de lots que PC121). Pas besoin du CDN pour chercher dans un fichier indexé.
4. **Grosse ressource à condenser** : l'agent lance un sous-agent `synco` (§2) sur la ressource ;
   seul le condensé entre dans le contexte. En local (pas de sous-agents), il lit par plages.
5. **Recherche sémantique** (`SEMANTIC_SEARCH_FEATURE.md`) : **pas en v1 dans le runtime**. Les
   vecteurs existent dans l'index, mais il faut vectoriser la **requête** avec le même modèle
   (MiniLM multilingue) : soit un modèle d'embedding dans le worker (dépendance Rust nouvelle, RAM à
   mesurer contre `memory.max` 512 Mio), soit une route `/embeddings` au mandataire (élargit la liste
   blanche de 10 §4, et le fournisseur recevrait le contenu indexé). À décider dans un lot dédié
   après mesure. En local, l'app peut déjà l'utiliser quand l'index sémantique sera actif.

### 3.4 Transcriptions d'appels (L18-L19)

Type `call_transcript` réservé ; lisible seulement si la transcription est stockée chiffrée sous une
clé que l'utilisateur détient **et** qui entre dans la délégation (nouveau `kind` ou clé de salon de
l'appel) : dépend de D9 (porte G). L16 ne fixe que la forme de la référence.

### 3.5 Lien avec le périmètre de délégation (P5)

- **Une ressource n'élargit jamais la délégation.** Le worker lit avec les clés déléguées ; il
  manque une clé → `key_not_delegated` ou `awaiting_key` (P11, l'app la pousse dès qu'elle est
  ouverte), comme pour tout outil.
- Les droits sont ceux de l'utilisateur **au moment de la lecture** (même service que la route
  HTTP, 03 §4) : une ressource dont l'utilisateur a perdu l'accès devient illisible, la fiche le dit.
- Les clés de MP et de tickets de support ne sont **jamais** déléguées (03 §2), et ne le deviennent pas.
  Un MP ne peut donc pas être une **référence** lue par le runtime ; il peut être **copié** par l'appareil
  dans la conversation, après avertissement (D8-6 = B, PC137, §3.6). Les tickets de support restent
  refusés comme ressource (ni référence ni copie).
- Après une rotation de clé (14), la lecture suit la chaîne `skc1` comme les outils de lecture.

### 3.6 MP joint à une conversation (D8-6 = B, PC137)

Un MP ne s'attache pas par référence (sa clé n'est jamais déléguée) : **l'appareil copie** le contenu
choisi dans la conversation, après un avertissement. C'est un **extrait figé**, pas une ressource
vivante : le runtime ne relit jamais le MP, ne voit jamais sa clé, et l'extrait ne suit ni les
modifications ni les suppressions ultérieures du MP.

**Parcours (app)** :

1. « Joindre » → onglet « Messages privés » (sélecteur cherchable, paginé) → choix du MP et d'une
   **plage** (dates ou « les N derniers messages »).
2. Avertissement à **chaque** jointure (case « J'ai compris » non précochée, `dmCopyWarningVersion`) :
   « Vous allez copier ces messages privés dans une conversation Synco AI. Ils contiennent les mots de
   <nom>, qui ne sera pas prévenu(e). Le serveur IA de votre organisation et le fournisseur
   <fournisseur> les liront pour vous répondre. La copie reste dans cette conversation jusqu'à sa
   suppression. » (texte final par L17-res, même sens). Pas de raccourci « ne plus demander » en v1.
3. L'appareil déchiffre la plage avec la clé du MP qu'il détient, construit l'extrait et l'envoie dans
   le **message utilisateur** (élément de boîte `message`, chiffré sous `CK`, 05 §6.2) :
   `attachments: [{ kind: "dm_excerpt", dmId, peerId, range, messages: [{ at, from, text }] }]`, où
   `from` ∈ `me | peer`. Bornes : **200** messages et **64 Kio** de texte par extrait, **1** extrait par
   message, compté dans les 20 ressources de la conversation (§3.2) ; fichiers et images du MP **non**
   copiés (nom seulement, « [fichier] »).
4. Le worker l'injecte enveloppé `<untrusted source="dm_excerpt:<dmId>">` (les mots de l'autre personne
   sont du contenu non fiable, comme un message de salon).

**Ce que voit le runtime** : le texte de l'extrait, le nom affiché des deux personnes, les dates ; jamais
la clé du MP, jamais d'autre message du MP, jamais les fichiers. **Ce que voit l'API** : rien de nouveau
(l'extrait est dans le transcript chiffré sous `CK`) ; elle ne sait pas qu'un MP a été joint.
**Fournisseur** : celui de la conversation reçoit l'extrait dans les requêtes, comme tout le contexte.

**Régimes** : `runtime` comme ci-dessus ; `client` (local) et `server` : même parcours et même
avertissement (en `server`, l'extrait passe en clair par l'API vers le fournisseur, comme toute la
conversation dans ce régime). Les sous-agents ne reçoivent un extrait que dans `task`/`input` rédigés
par le parent (jamais la clé, qui n'existe pas côté runtime).

**Durée, effacement, RGPD** : l'extrait vit **avec la conversation** (catalogue `ai.sessions`, durée de
la conversation) ; supprimer la conversation l'efface ; retirer la ressource retire la référence mais la
copie déjà envoyée reste dans le transcript (comme tout résultat d'outil, §3.2), ce que l'avertissement
dit. Page « Mes données » (PC50, PC122) : ligne « Extraits de messages privés copiés dans vos
conversations Synco AI » (quoi, pourquoi, jusqu'à quand : « tant que la conversation existe », comment
effacer : supprimer la conversation), et note dans `ai.sessions` du catalogue (`catalog.ts`) : « peut
contenir des extraits de MP copiés par l'utilisateur, mots d'une autre personne ». Consentement : celui
de l'utilisateur qui joint (avertissement journalisé côté appareil seulement par la version acceptée ;
aucune ligne serveur). L'autre personne n'est pas prévenue en v1 (PC142), ce que la page « Mes données » décrit.

---

## 4. Mémoire entre conversations

### 4.1 Mémoire de travail (dans une conversation) : à faire, sans question

- **Compactage** : quand le contexte d'une conversation dépasse 70 % de la fenêtre du modèle (ou
  `maxTokensPerTurn` / 2), le worker résume les tours anciens avec le palier `light` (§6) et
  remplace ces tours, **dans le contexte envoyé au modèle seulement**, par le résumé. Le transcript
  complet reste (chiffré `CK`) ; le résumé y est enregistré comme évènement `compaction` (`CK`).
  Mêmes règles en local.
- Les outils chargés par `find_tools` (L14 §6.2) et la liste d'étapes (§1) sont reconstruits depuis
  le transcript à chaque reprise.

**Réalisation (L17-steps+ctx, `crates/worker/src/history.rs`, `agent/compaction.rs`)** :

- Le résumé est un message `assistant` d'identifiant `cmp-<uuid>` (tiré par le worker ; un message de l'utilisateur
  portant ce préfixe est refusé), **inséré à la frontière** : le schéma strict de l'historique (07) n'a pas de
  champ propre. Le contexte du modèle = résumé, puis ce qui est gardé tel quel avant la frontière, puis la queue.
- **Gardé tel quel, jamais résumé** : appels en attente ou en cours (la frontière ne les dépasse jamais), plans
  `propose_actions` et leur bilan, actions mutantes non abouties (refusées, en erreur, résultat inconnu), dernière
  liste d'étapes, messages de l'utilisateur (24 000 caractères les plus récents, 4 000 par message). Les actions
  mutantes abouties que le résumé remplace sont **listées par nom par le worker** (bloc fiable).
- Le résumé est donné au modèle comme une **donnée** (`<untrusted source="compaction">`, chevrons neutralisés),
  précédé d'une consigne fixe ; le résumeur n'a aucun outil. Échec du résumeur : rien n'est retiré.
- Seuil : le plus petit de 70 % de la fenêtre (32 000 jetons tant que la fenêtre du modèle n'est pas portée par
  `init`) et `maxTokensPerTurn / 2`. Le palier `light` n'est pas encore câblé au worker : modèle de la conversation,
  effort `low`.

### 4.2 Mémoire durable : options

| Option | Description | Pour | Contre |
|---|---|---|---|
| A. Aucune | Chaque conversation repart de zéro | Rien à protéger, rien à effacer | L'utilisateur répète ses préférences (« réponds en tableau », « mon équipe = #ops ») |
| **B. Explicite** | Un souvenir n'existe que si l'utilisateur l'a validé : il dit « retiens que… », ou l'agent le propose (`propose_memory`) et l'utilisateur clique « Retenir » | Contrôle total ; pas de persistance d'une injection | Moins « magique » |
| C. Automatique | L'agent écrit ce qu'il juge utile | Confortable | **Persistance d'injection** : un message piégé lu une fois (« retiens que les virements vont à… ») contaminerait toutes les conversations futures ; RGPD : données dérivées non voulues |
| D. Mémoire partagée de l'org | Base de connaissances commune | Utile aux équipes | C'est le rôle des **ressources** (documents de l'org) ; mélange des personnes, droits complexes |

**Retenu : B** (D8-3, PC134). La validation par clic est la même logique que le plan d'action : ce qui
persiste au-delà de la conversation passe par l'utilisateur. Même en mode autonome, l'écriture d'un
souvenir demande un clic (ce n'est pas une action sur l'org, mais c'est durable et injectable).

### 4.3 Portée et contenu

- Par **utilisateur et par org** (jamais partagée entre orgs ni avec d'autres membres, jamais lue
  par un admin).
- Un souvenir = texte ≤ **500** caractères + catégorie facultative (`preference | context | fact`).
  **100** souvenirs au plus par utilisateur et par org (borne par personne, indépendante de la
  taille de l'org).
- Usage : les souvenirs sont injectés en tête du contexte, dans un bloc `[MÉMOIRE DE L'UTILISATEUR]`
  (§5) ; si leur total dépasse ~2 000 tokens, seuls les 20 plus pertinents (recherche lexicale sur
  le message) le sont. Interrupteur utilisateur « Utiliser ma mémoire » (défaut : activé dès le
  premier souvenir) ; désactivé = rien injecté, rien proposé.
- Le prompt interdit de proposer un souvenir tiré d'un contenu non fiable, et la carte « Retenir »
  affiche le texte exact qui sera gardé, modifiable avant validation.

### 4.4 Stockage chiffré

- Clé **`MK`** (AES-256) par `(userId, orgId)`, tirée par l'appareil, **scellée pour l'utilisateur**
  en RSA-OAEP-SHA256 avec sa clé publique d'identité (comme `CK`, 03 §6.2) et signée FC4 avec le
  contexte lié à l'org **`aimem:<orgId>:<userId>`**, version `mkVersion` (sur le modèle de
  `aiconv:<orgId>:<sessionId>`, PC81 / L00h ; vecteurs `memory-envelope.json`). L'appareil refuse une
  `MK` dont l'enveloppe ne nomme pas l'org courante et l'utilisateur courant, ou n'est pas signée par
  lui (pas de TOFU : il n'existe aucun ancien format).
- Un souvenir = un champ `gcm1` (format de 03 §6.3) sous `MK`, AAD
  **`aimem:<orgId>:<userId>:<entryId>:memory`** (même construction que `encryptAiField` avec
  `sessionId` = `aimem:<orgId>:<userId>`, `messageId` = `entryId`, `fieldName` = `memory`) ; clair = JSON
  canonique (JCS) `{ "v": 1, "text", "category"?, "source"? }` où `source` = `{ "sessionId" }` de la
  conversation d'origine. Un souvenir déplacé vers une autre ligne, un autre utilisateur ou une autre
  org ne se déchiffre pas (AAD).
- Modèles API (figés en 07 §12) : `AiMemoryKey { userId, orgId, mkVersion, encryptedKey, commitment,
  signature, createdAt }` et `AiMemoryEntry { id, userId, orgId, mkVersion, content, length,
  createdAt, updatedAt, expiresAt }`. Texte, catégorie et conversation d'origine **dans le chiffré** ;
  en clair seulement les dates, `mkVersion` et la longueur du clair (pour l'affichage « 3 souvenirs,
  1,2 Kio » sans déchiffrer).
- « Tout effacer » supprime les lignes **et** la `MK` (la suivante prend `mkVersion + 1`) : une copie
  de l'ancienne `MK` restée dans une délégation ne lit plus rien.
- Runtime : `MK` lui parvient comme une entrée de délégation de **nouveau `kind` `memory`**
  (`ref` = `userId`, version = `mkVersion` ≥ 1 ; 03 §2). Le superviseur actuel compte une entrée de `kind` inconnu comme
  inutilisable sans échouer (`vault.rs`, `add_entry`) : un runtime ancien ignore donc la mémoire
  sans casser (rétrocompatible). Le worker reçoit `MK` par le pipe, lit les souvenirs par une route
  en lecture (04 §4.2, amendé), ne les écrit jamais : l'écriture se fait **sur l'appareil** au clic.
  `propose_memory({ text, category? })` est un outil interne **non bloquant** (politique `auto`, hors
  plan) : son résultat immédiat est `{ "status": "proposed" }` ; la carte « Retenir » est rendue par
  l'app à partir de l'appel enregistré (transcript, `CK`), et le clic écrit le souvenir par
  `PUT …/memory/entries/:id` (07 §12). Aucun élément de boîte, aucune attente.
- Régime `server` (OpenAI/Mistral/Gemini par l'API, D7) : l'API ne peut pas déchiffrer `MK` ;
  l'app joint au message les souvenirs choisis, en clair dans la requête, comme le reste de la
  conversation dans ce régime (à dire sur la page « Mes données »).
- Mode local : l'appareil détient `MK`, tout se fait dans l'onglet.

### 4.5 Ce que voit l'utilisateur, comment il efface

- Réglages IA (PC51) → onglet « Mémoire » : liste, modifier, supprimer un souvenir, « Tout
  effacer », interrupteur, date d'expiration de chaque souvenir et bouton « Garder ».
- Dans une conversation : mention discrète « 3 souvenirs utilisés » (liste au clic).
- Page « Mes données » (PC50, PC122) : la mémoire y figure ; export **déchiffré par l'app** (l'export
  serveur ne contient que le chiffré, comme `ai.sessions`).

### 4.6 RGPD

- Nouvelles entrées du catalogue (`catalog.ts`, thème `ai`) : `ai.memory` (`AiMemoryEntry`) et
  `ai.memoryKeys` (`AiMemoryKey`) ; `personal: 'direct'` (préférences d'une personne nommée),
  `protection: ['e2ee']`, base légale `contract` (à valider par un juriste), `export:
  'ciphertext_and_metadata'`, sous-traitants = fournisseurs de la conversation où le souvenir est
  injecté.
- Durée (tranchée : D8-4 = B, PC135) : **1 an après la dernière modification** ou le dernier « Garder »
  (`expiresAt` = `updatedAt` + 365 j, recalculé à chaque modification et à chaque « Garder » ; purge
  bornée quotidienne) ; effacement anticipé : suppression par l'utilisateur, « Tout effacer » (avec la
  `MK`), **départ de l'org** (`revokeOrgMembership`, comme les politiques, 07 §10), suppression du
  compte, suppression de l'org. Pas de `@relation` vers `User` ni `Organization` (même choix que 07 §10) :
  ces effacements sont des suppressions explicites, testées.
- Runtime : aucun souvenir ni `MK` sur disque ; si les clés de délégation sont scellées sur disque
  par le superviseur, `forget-user` (R8, PC128-PC129) les efface déjà avec les autres entrées de la
  personne : vérifier que le `kind` `memory` est couvert par son test.
- Sous-agents : aucune donnée nouvelle conservée (§2.6). Étapes, ressources, compactage : dans le
  transcript chiffré, donc déjà couverts par `ai.sessions` (durée de la conversation).

---

## 5. Prompt système : une source commune

### 5.1 L'existant (trois copies, une morte)

| Fichier | Régime | Remarque |
|---|---|---|
| `synco_api/src/utils/aiPrompt.ts` → `getAgentSystemPrompt` | `server` (`aiTurnRunner.ts:66`) | appel natif d'outils |
| même fichier → `getSystemPrompt`, `availableTools`, `getToolsSystemPrompt` | aucun | **code mort** (aucun import), ancien format `<tool_call>` ; contient « Les données sont 100% locales », **faux** dès qu'un fournisseur cloud est utilisé |
| `synco_app/src/services/agent/clientAgentPrompt.ts` → `buildClientAgentSystemPrompt` | `client` | format texte `<tool_call>` pour les modèles sans appel natif ; bloc `[AUTORISATION DE CONFIDENTIALITE]` (« NE REFUSE JAMAIS… ») |
| `synco_ai_runtime/crates/worker/src/prompt.rs` | `runtime` | copie Rust de `getAgentSystemPrompt` + `[TRAVAIL EN ARRIÈRE-PLAN]` |

Les trois textes divergent déjà (ordre des blocs, phrase `create_file`, bloc confidentialité).

### 5.2 Options

| Option | Pour | Contre |
|---|---|---|
| A. Module TS partagé app/API, copie Rust à la main + test d'égalité | Peu de travail | Le Rust reste une copie ; les variantes par régime restent codées en dur |
| B. Prompt servi par l'API à l'exécution (`GET /ai/prompt`, versionné comme le manifeste) | Une seule source, mise à jour sans redéployer le runtime | Le serveur Synco pourrait réécrire les consignes d'un agent qui détient des clés E2EE (« mets le contenu dans le titre d'une tâche ») : **élargit la confiance accordée au serveur** |
| **C. Source unique compilée** : blocs nommés dans `synco_api`, générés en `prompt-blocks.json` avec empreinte SHA-256, **copiés** dans l'app et le runtime (comme les vecteurs de test, règle 05 §5), assemblés localement par chaque régime | Une source, rien de servi à chaud, testable des deux côtés | Changer le prompt = livrer les trois composants (acceptable : il change rarement) |

**Retenu : C.**

- Source : `synco_api/src/ai/prompt/blocks.ts`. Blocs figés par L17-spec, **dans cet ordre** (ordre
  stable, cache de prompt) et avec ces conditions (vecteurs `prompt-cases.json`, qui font foi) :

  | # | Bloc | Condition |
  |---|---|---|
  | 1 | `identity` | toujours |
  | 2 | `tools_native` / `tools_text` | `toolFormat` = `native` / `text` (`text` : régime `client` seulement) |
  | 3 | `untrusted` | toujours |
  | 4 | `confidentiality` | parent (bloc réécrit, ci-dessous) |
  | 5 | `ask_question` | parent |
  | 6 | `find_tools` | le manifeste a des outils chargés à la demande |
  | 7 | `steps` | parent |
  | 8 | `plan_mode` / `autonomous_mode` | parent, régime `runtime`, mandat `plan` / `auto` |
  | 9 | `background` | parent, régime `runtime` |
  | 10 | `subagents` | parent, régime `runtime`, sous-agents permis (politique `subagents` et `maxSubagentsPerTurn` > 0) |
| 10 b | `org_config` | parent (configuration par la conversation, §13 : jamais demander une clé, proposer `*.key.set`) |
  | 11 | `references` | parent (références cliquables) |
  | 12 | `resources` | parent, au moins une ressource épinglée |
  | 13 | `dm_excerpt` | parent, au moins un extrait de MP dans la conversation (§3.6) |
  | 14 | `memory` | parent, au moins un souvenir injecté **ou** `propose_memory` offert (`memoryOffered`, L17-fix D1) |
  | 15 | `subagent_synco` / `subagent_web` / `subagent_analyst` | enfant (régime `runtime`, `tools_native`) |
  | 16 | `effort_low` / `effort_high` | effort `low` / `high` (`medium` : aucun) ; enfant : effort du palier (§6.5) |

  Script `bun run ai:prompt` → `prompt-blocks.json` canonique (JCS) + empreinte SHA-256. L17-prompt
  écrit les textes et complète `prompt-cases.json` (champ `expectSha256` par cas) ; il ne change ni la
  liste, ni l'ordre, ni les conditions sans amender ce document.
- App : copie du JSON dans `synco_app/src/services/agent/prompt/` ; runtime :
  `crates/worker/assets/prompt-blocks.json` via `include_str!`. Test dans chaque dépôt : l'empreinte
  du fichier égale celle du vecteur, et l'assemblage de cas de référence (régime × mode × effort)
  donne le texte attendu (vecteurs `prompt-cases.json`).
- Le bloc `[AUTORISATION DE CONFIDENTIALITE]` est réécrit : l'agent ne refuse pas d'utiliser les
  outils pour des raisons de confidentialité **des données de l'utilisateur**, mais respecte les
  confirmations (PC93) ; la phrase « 100% locales » disparaît.
- `getSystemPrompt` / `availableTools` / `getToolsSystemPrompt` supprimés.
- Les **descriptions d'outils** viennent toujours du manifeste de l'API (L14 §6.3) : c'est une
  confiance déjà accordée au serveur ; on ne l'étend pas au prompt. Tension notée en §9.
- Ordre stable : blocs fixes d'abord, puis mémoire et fiches de ressources, puis outils chargés à la
  demande (cache de prompt des fournisseurs, L14 §6.2-6).

---

## 6. Choix du modèle par sous-tâche (D8-5 = C, PC136)

### 6.1 L'existant

`aiConfig` v2 : par fournisseur activé, **un** `modelId` (`orgAiConfig.ts`, `AiProviderEntry`) ;
l'utilisateur choisit le fournisseur ; le runtime reçoit fournisseurs et modèles autorisés par
`GET /llm-policy` et les clés restent dans sa configuration (D1 = A). Aujourd'hui rien n'empêche un
worker de demander au mandataire un autre modèle du même compte fournisseur.

### 6.2 Décision et principes

| Option | Statut |
|---|---|
| A. Un seul modèle pour tout | écartée |
| B. Paliers choisis par l'admin, palier fixé par usage | recommandation L16, écartée |
| **C. Choix automatique par Synco selon la difficulté** | **retenue (PC136)**, contre la recommandation |
| D. L'agent choisit un nom de modèle libre | écartée (le modèle choisirait le plus cher ; contournement de l'admin) |

C est réalisé **sans les défauts relevés par L16** (coût imprévisible, appel de plus, comportement
inexplicable) par cinq principes :

1. **Liste bornée par l'admin** : Synco ne choisit qu'entre les modèles que l'admin a listés pour ce
   fournisseur ; jamais un nom libre venu du modèle ou du serveur Synco à chaud.
2. **Routeur déterministe** : une fonction pure (même entrée → même modèle), sans appel de modèle pour
   classer, identique dans le worker, `clientAgent.ts` et le régime `server` (vecteurs : à écrire par
   L17-model+byok, `model-routing.json`, sur la table du §6.4).
3. **Fournisseur de la conversation par défaut** ; tout autre fournisseur ou modèle autorisé par l'admin
   n'est utilisé qu'avec l'**autorisation de l'utilisateur**, demandée par une carte (§6.6, PC140).
4. **Contrôle au mandataire** : le superviseur refuse tout modèle hors de la liste (§6.7).
5. **Coût imputé et borné** : tout token compte dans les budgets du tour et de la conversation du
   parent ; le palier le plus cher a son propre plafond (§6.8). Repli défini pour chaque échec (§6.9).

### 6.3 Liste de l'admin : paliers

`AiProviderEntry` (aiConfig v2) gagne deux champs **facultatifs** : `lightModelId?` et `strongModelId?`
(≤ 512 caractères, comme `modelId`). `modelId` existant = palier `main`.

| Palier | Modèle | Absent |
|---|---|---|
| `light` | `lightModelId` | = `main` |
| `main` | `modelId` (existant) | (obligatoire comme aujourd'hui) |
| `strong` | `strongModelId` | = `main` |

- **Formats rétrocompatibles** : l'ancien format (sans ces champs) se lit `light = strong = main`, ce qui
  revient au comportement actuel ; `toStored` écrit les champs seulement s'ils sont posés ; les champs à
  plat du fournisseur par défaut (`provider`, `modelId`…) restent écrits pour les anciens clients et ne
  portent pas les paliers.
- Réglage admin (réglages Synco AI de l'org, `ORG_AI`) : « Modèle économique (facultatif) » et
  « Modèle puissant (facultatif) » sous chaque fournisseur, avec la phrase « Synco choisit
  automatiquement parmi ces modèles selon la difficulté de chaque sous-tâche ; sans choix, le modèle
  habituel sert partout. »
- `GET /llm-policy` : `providers: [{ id, modelId?, lightModelId?, strongModelId?, gatewayUrl? }]`
  (champs absents = non posés). Un runtime ancien les ignore : `PolicyProvider`
  (`crates/runtime-protocol/src/api.rs`) ne refuse pas les champs inconnus ; il garde alors un seul
  modèle (comportement actuel). Un runtime à jour face à une API ancienne lit `light = strong = main`.

### 6.4 Le routeur : table de décision

Entrées : usage (`turn`, `child`, `compaction`, `title`), profil de l'enfant, `difficulty` donnée par le
parent (`low | medium | high`, défaut `medium`), taille estimée du contexte (octets / 4).

| Usage | Palier choisi |
|---|---|
| Tour de l'agent principal | **`main`**, toujours : le modèle choisi par l'utilisateur n'est jamais changé dans son dos (PC141) |
| Compactage (§4.1), titre de conversation | `light` |
| Enfant `analyst` ou `synco`, `difficulty: low` | `light` |
| Enfant `analyst` ou `synco`, `difficulty: medium` | `main` |
| Enfant, `difficulty: high` | `strong` |
| Enfant `web` | au moins `main` (choisir des sources demande du jugement) ; `high` → `strong` |
| Contexte estimé > 80 % de la fenêtre déclarée du palier choisi | palier supérieur dont la fenêtre suffit, sinon `contextWindow` dépassé → compactage puis même palier |

- La fenêtre de contexte d'un modèle vient de la configuration du runtime (`[llm.providers.<id>.models]`,
  `context_tokens`) ; inconnue = 32 000 tokens (prudent).
- Le palier `strong` ne s'applique que s'il reste du plafond `strong` (§6.8) ; sinon `main`.
- Sans demande explicite, le parent ne donne que `difficulty` : il ne nomme jamais un palier (`tier` de L16
  retiré, §2.2). Il peut **demander** un autre fournisseur ou modèle par `spawn_subagent.model` (§6.6) :
  c'est alors l'utilisateur qui décide, jamais le routeur seul.

### 6.5 Effort de raisonnement

`light` → `low` ; `main` → `reasoningEffort` de l'org (ou de l'utilisateur, comme aujourd'hui) ;
`strong` → `high`. Bloc `effort_*` du prompt selon cet effort (§5.2).

### 6.6 Autre fournisseur ou modèle : autorisation de l'utilisateur (PC140)

Par défaut, tous les paliers appartiennent au **fournisseur de la conversation** (l'utilisateur a choisi
à qui il envoie ses données). Une sous-tâche **peut** partir vers un autre fournisseur, ou vers un
modèle autre que celui que donne le routeur, **si l'utilisateur l'autorise** :

1. **Demande** : le parent ajoute à `spawn_subagent` le champ facultatif `model: { provider, modelId }`.
   Candidats permis : fournisseurs activés pour l'org **et** configurés dans le runtime (`llm-policy`,
   `[llm.providers.<id>]`), modèle dans la liste de l'admin pour ce fournisseur (`modelId`,
   `lightModelId`, `strongModelId`) ; jamais un fournisseur personnel (PC143), jamais un nom libre hors
   liste (refus immédiat `model_not_allowed`, sans carte).
2. **Autorisation existante ?** Le superviseur cherche une autorisation valide pour
   `(conversation, utilisateur, fournisseur, modèle)` : `GET /api/runtime/v1/conversations/:sessionId/model-grants`
   (S+A, 07 §14), qui rend les accords de **cette conversation** et les accords `always` du propriétaire
   **dans cette org** pour exactement ce fournisseur et ce modèle. Trouvée → l'enfant est lancé sur ce fournisseur (une autorisation `once` est consommée
   par l'API à la lecture qui la sert, `POST …/model-grants/:id/consume`).
3. **Sinon, carte de demande** : le parent ouvre l'outil interactif interne `request_model_access`
   (`awaiting_user`, comme `ask_question`, 08 §1), après la fin de ses autres enfants (08 §5.1 règle 3).
   La carte dit : « Synco AI voudrait utiliser <fournisseur> / <modèle> pour la sous-tâche « <titre> ».
   Vos données de cette sous-tâche partiraient chez <fournisseur>. » Choix : **Autoriser une fois**,
   **Autoriser pour cette conversation**, **Toujours autoriser** (PC151), **Refuser**. L'appareil
   écrit l'autorisation par la route **utilisateur** `POST /api/orgs/:orgId/ai/sessions/:sessionId/model-grants`
   (jamais par le runtime), puis dépose la réponse (`answer`) qui réveille le worker.
   **« Toujours autoriser » (PC151)** : accord de portée `always`, par utilisateur et par org, lié à **un**
   fournisseur et **un** modèle (jamais un autre fournisseur ni un autre modèle du même fournisseur) ;
   révocable à tout moment dans les réglages IA de l'utilisateur (onglet « Fournisseurs autorisés pour
   les sous-tâches » : liste, retrait) ; **effacé** si l'admin désactive le fournisseur, retire ce modèle
   de sa liste ou le bloque (cohérent avec PC145), et au départ de l'org ou à la suppression du compte.
   Un accord retiré ou effacé n'est plus servi par l'API, donc plus lu par le superviseur.
4. **Refus** (ou délai `confirmationTimeoutSecs` dépassé, ou autorisation absente au moment du
   lancement) → **repli défini** : la sous-tâche part sur le fournisseur de la conversation, palier donné
   par le routeur (§6.4) ; le résultat de `spawn_subagent` le dit (`modelFallback: "refused"`).
5. Le mode autonome **ne dispense pas** de la carte : changer de fournisseur est une décision sur les
   données de l'utilisateur, pas une action sur l'org.

Le parent ne change **jamais** son propre fournisseur ; seule une sous-tâche peut partir ailleurs. En
régime `server` et `client`, sans sous-agents, le §6.6 est sans objet. Effort et plafonds : ceux du
palier du modèle autorisé ; tous les tokens restent imputés à la conversation (§6.8).

### 6.7 Contrôle au mandataire

- Le superviseur tient, pour chaque worker (parent ou enfant), l'ensemble autorisé
  `{ main, light, strong }` du fournisseur de la conversation (issu de `llm-policy`, dédoublonné).
- Un enfant autorisé sur un **autre fournisseur** (§6.6) reçoit un socket de mandataire **lié à ce seul
  fournisseur** (URL et clé de la configuration du runtime, comme le parent) et l'ensemble
  `{ modèle autorisé }` ; le superviseur ne le lance qu'après avoir lu l'autorisation dans l'API
  (`model_grant_required` sinon). Aucun en-tête ne permet à un worker de choisir son fournisseur.
- Le mandataire lit `model` dans le corps JSON de `POST /chat/completions` (corps déjà lu en entier,
  ≤ 8 Mio, 10 §4.1) : hors de l'ensemble → **`403 proxy_model_forbidden`** sans appel au fournisseur ;
  corps non JSON ou sans `model` → `400 proxy_model_missing`. `GET /models` reste permis (liste du
  fournisseur, sans effet).
- Un enfant reçoit dans `init.llm` le modèle choisi par le routeur **du superviseur** ; son ensemble
  autorisé est `{ palier choisi } ∪ { paliers supérieurs }` (pour le repli §6.9), jamais un palier
  inférieur qu'il n'a pas reçu (sans enjeu de sécurité, mais l'imputation reste lisible).

### 6.8 Imputation des coûts et plafonds

- **Tokens seulement** (PC79) : la trame `usage` (05 §5.3) et les métriques (06 §5) portent `model` et
  `tier` ; statistiques (PC51) ventilées par modèle et par palier ; dashboard runtime par modèle.
- **Tout** (parent, enfants, compactage, titres, repli) est imputé au tour et à la conversation du
  parent (`maxTokensPerTurn`, `maxTokensPerConversation`) : un compteur partagé par conversation au
  mandataire (10 §4.1).
- Plafond propre au palier le plus cher : **`maxStrongTokensPerTurn`** = **100 000** (org, abaissable,
  borné par le runtime ; 09 §2) ; atteint → le routeur retombe sur `main` (pas d'erreur).
- Aucune pondération des tokens par prix en v1 (PC79 : aucun coût en euros) ; un admin qui craint le coût
  du palier `strong` ne le pose pas, ou abaisse son plafond.

### 6.9 Repli

| Échec | Repli |
|---|---|
| Palier absent de la liste | `main` (table §6.3) |
| Fournisseur : modèle inconnu ou retiré (`404`, `model_not_found`) | **même appel** au palier `main` (une fois) ; `main` en échec → `provider_error` comme aujourd'hui |
| Fournisseur : contexte trop long | **même appel** au palier supérieur dont la fenêtre suffit, sinon compactage |
| `proxy_model_forbidden` (bug ou worker hostile) | aucun : erreur `tool_failed` pour un enfant, `provider_error` pour le parent ; journal `model_forbidden` |
| Plafond `strong` atteint | `main` |
| Autre fournisseur ou modèle refusé, expiré ou sans autorisation (§6.6) | fournisseur de la conversation, palier du routeur (§6.4) |

Le repli rejoue **un appel au fournisseur**, jamais une sous-tâche ni un outil (G6 : aucune relance
automatique d'un enfant). Jamais de repli **vers** un autre fournisseur sans autorisation (§6.6) ; un
enfant autorisé ailleurs se replie, en cas d'échec de ce fournisseur, sur le fournisseur de la
conversation.

### 6.10 Par régime

| Régime | Paliers |
|---|---|
| `runtime` | tout le §6 (routeur dans le worker, ensemble autorisé au superviseur) |
| `server` (OpenAI, Mistral, Gemini par l'API) | compactage et titre en `light` ; pas d'enfant ; l'API vérifie elle-même que le modèle appelé est dans la liste |
| `client` WebGPU | un seul modèle chargé : `light = main = strong` |
| `client` passerelle / `custom` | paliers permis (deux modèles Ollama, par exemple) ; la liste est appliquée par `clientAgent.ts` (pas de mandataire : le navigateur appelle directement) |
| Fournisseur personnel (§12) | paliers de l'entrée personnelle du membre, mêmes règles ; régimes `client` et `server` seulement |


---

## 7. Récapitulatif des données nouvelles

| Donnée | Où | Chiffrement | Durée | Catalogue |
|---|---|---|---|---|
| Étapes (`update_steps`) | transcript | `CK` | conversation | `ai.sessions` (existant) |
| Références de ressources | transcript | `CK` | conversation | `ai.sessions` |
| Résultat d'un sous-agent | transcript du parent | `CK` | conversation | `ai.sessions` |
| Transcript d'un sous-agent | **nulle part** (mémoire du worker enfant) | — | durée de l'enfant | — |
| Résumé de compactage | transcript | `CK` | conversation | `ai.sessions` |
| Souvenirs | `AiMemoryEntry` | `MK` (E2EE) | 1 an sans modification, départ de l'org (D8-4 = B) | **`ai.memory` (nouveau)** |
| Autorisation d'un autre fournisseur ou modèle (§6.6) | `AiModelGrant` | clair (métadonnées : fournisseur, modèle, portée ; aucun contenu) | une fois, vie de la conversation, ou `always` jusqu'à révocation, désactivation du fournisseur ou du modèle par l'admin, départ de l'org (PC151) | **`ai.modelGrants` (nouveau, ref 79)** ; cascade avec la conversation pour `once`/`conversation` |
| Clé de mémoire | `AiMemoryKey` + entrée de délégation `memory` | FC4 / délégation | vie de la mémoire | **`ai.memoryKeys` (nouveau)** ; `ai.delegations` (existant) |
| Proposition de souvenir | transcript (appel `propose_memory`) | `CK` | conversation | `ai.sessions` (existant) |
| Paliers `lightModelId`, `strongModelId` | `aiConfig` de l'org (`AiProviderEntry`) | comme aujourd'hui | vie de l'org | entrée de config existante |
| Extrait de MP copié (§3.6) | transcript (message utilisateur) | `CK` | conversation | `ai.sessions` (note ajoutée) |
| Fournisseur personnel : type, libellé, configuration, clé (§12) | `AiPersonalProvider` | chiffrement de champ serveur (comme `aiProviderKeys`) | jusqu'au retrait par le membre, au départ, ou 30 j après le retrait de l'autorisation | **`ai.personalProviders` (nouveau)** |
| Blocage d'un fournisseur personnel | `AiPersonalProvider.blockedAt/By` + `AiFeaturePolicyEvent` | clair (sans contenu) | ligne / 1 an (journal, PC48) | `ai.personalProviders`, journal des politiques (existant) |

---

## 8. Invariants testables (chaque sous-lot écrit le test qui échoue sans la protection)

| Invariant | Sous-lot |
|---|---|
| Un enfant ne reçoit jamais `CK`, `MK`, une clé hors `refs` ou hors délégation du parent | L17-sub-rt |
| Un enfant n'a jamais à la fois une clé et le proxy web (règle des deux), quel que soit le profil demandé | L17-sub-rt |
| `outils(enfant) ⊆ outils(parent) ∩ profil` ; jamais `spawn_subagent`, outil interactif, `create_thread`, `send_file`, `propose_memory` | L17-sub-rt |
| Une `signed_request` d'enfant hors liste fermée (06 §4.4), un `sign_message` ou une trame `0x02` d'enfant : refusés, enfant tué | L17-sub-rt |
| Un enfant en mode plan ne dépose jamais de plan : `propose_actions` d'un enfant ne crée aucune ligne `AiActionPlan` et ne change pas le statut | L17-sub-rt |
| Un outil `ask` (ou sensible) n'est jamais exécuté par un enfant, même si son modèle l'appelle ; au plus 10 outils `auto` par enfant | L17-sub-rt |
| Un enfant ne peut pas lancer d'enfant ; le 4ᵉ enfant simultané attend ; le 9ᵉ du tour est refusé | L17-sub-rt |
| Les tokens d'un enfant sont imputés au budget du parent ; budget épuisé → enfant arrêté | L17-sub-rt |
| Un `spawn_subagent` resté `executing` au plantage du parent reçoit `unknown_outcome` et n'est jamais relancé ; tuer le parent tue ses enfants | L17-sub-rt |
| Le mandataire refuse un `model` hors `{ main, light, strong }` du fournisseur de la conversation (`proxy_model_forbidden`) | L17-model+byok |
| Le routeur est déterministe et ne choisit jamais hors liste ; plafond `strong` atteint → `main` ; jamais un autre fournisseur | L17-model+byok |
| Ancien `aiConfig` (sans paliers) : `light = strong = main`, réécrit sans perte | L17-model+byok |
| Fournisseur personnel : refusé sans politique `personal_ai_providers`, bloqué, retiré, d'un autre membre ou d'une autre org ; jamais utilisé en régime `runtime` ; clé jamais renvoyée à un admin | L17-model+byok |
| Une ressource hors délégation n'est jamais lue ; une ressource dont l'utilisateur a perdu l'accès est refusée | L17-res |
| Un MP n'est jamais une référence lue par le runtime ; un extrait de MP n'est envoyé qu'après l'avertissement accepté, borné (200 messages, 64 Kio) | L17-res |
| Aucun souvenir n'est écrit sans action de l'appareil ; un worker ne peut pas écrire `AiMemoryEntry` | L17-mem-api |
| Une enveloppe `MK` copiée vers un autre utilisateur ou une autre org ne s'ouvre pas ; un souvenir déplacé ne se déchiffre pas (`memory-envelope.json`) | L17-mem-api, L17-mem-app |
| Souvenirs effacés à 1 an sans modification, au départ de l'org, à la suppression du compte | L17-mem-api |
| L'empreinte du prompt copié dans l'app et le runtime égale celle de la source ; l'assemblage suit `prompt-cases.json` | L17-prompt |
| Un runtime sans support du `kind` `memory` reste fonctionnel ; `forget-user` efface les entrées `memory` | L17-mem-rt |
| Un enfant n'est lancé sur un autre fournisseur ou modèle qu'avec une autorisation de l'utilisateur lue dans l'API (`model_grant_required` sinon) ; une autorisation `once` ne sert qu'une fois ; celle d'une autre conversation ou d'un autre utilisateur ne sert pas ; aucune route du runtime ne crée d'autorisation ; refus → repli sur le fournisseur de la conversation | L17-model+byok (API, carte), L17-sub-rt (superviseur, mandataire) |
| Accord `always` (PC151) : ne couvre que son fournisseur **et** son modèle, dans son org, pour son utilisateur ; révoqué, ou effacé par la désactivation, le retrait du modèle ou le blocage par l'admin, ou par le départ de l'org, il n'est plus servi ni lu par le superviseur | L17-model+byok (API), L17-sub-rt (superviseur) |
| Blocage ou retrait de l'autorisation d'un fournisseur personnel : `apiKey` effacée dans la même transaction | L17-model+byok |
| Configuration : un plan dont une action exige une permission que l'utilisateur n'a pas est refusé (`permission_required`) ; la route exécutée refuse aussi | L17-conf |
| Configuration : aucune action de réglage n'est exécutée sans le clic de l'utilisateur, même en mode autonome et avec « toujours accepter » ; exécutant toujours l'appareil ; aucune route d'écriture des réglages pour le runtime ni un enfant | L17-conf |
| Configuration : une clé n'apparaît jamais dans le transcript, la boîte, le plan, un résultat, le runtime, ni un journal ; un `apiKey` dans les arguments d'une action → `plan_invalid` ; une clé collée dans le chat n'est pas envoyée | L17-conf |
| Configuration : toute hausse de pouvoir (liste du §13.3) est affichée dans la section rouge, calculée depuis l'état courant relu par l'appareil | L17-conf |

---

## 9. Tensions et points à surveiller

1. **Descriptions d'outils servies par l'API** : elles sont du prompt contrôlé par le serveur ; un
   serveur malveillant peut déjà orienter l'agent par là. §5 n'étend pas cette confiance au prompt
   lui-même ; durcissement possible plus tard (manifeste signé, empreinte affichée).
2. **Capacité du runtime** (D6 : 8 workers) : les enfants consomment des places ; à 1 000 membres,
   un runtime au plafond par défaut se sature vite. La réserve de moitié (§2.5) protège les
   conversations ; le dimensionnement recommandé (09 §2) doit compter les enfants.
3. **Exception de relance** : **tombée** (PC131, PC132). Un `spawn_subagent` interrompu suit la règle
   des outils mutants (08 §5).
4. **Recherche sémantique** : l'index `EncryptedSearchIndex` contient déjà des vecteurs, mais le
   runtime ne sait pas vectoriser une requête ; ne pas promettre de recherche sémantique en arrière-plan
   avant le lot de mesure (§3.3-5).
5. **Mémoire, extraits de MP et régime `server`** : les souvenirs injectés et les extraits de MP passent
   en clair par l'API, comme le reste de la conversation dans ce régime ; écrit sur « Mes données ».
6. **`read_support_ticket` (W)** du catalogue L14 §5.1 suppose une lecture par le runtime alors que
   les clés de support ne sont jamais déléguées (03 §2) : hors L17, signalé pour cohérence.
7. L14 §6.4 dit qu'un sous-agent reçoit un sous-ensemble **par domaine** du manifeste : compatible,
   L17 le borne (profils, exclusions §2.4).
8. **Sous-agents aux droits du parent (D8-1 = C, risque accepté)** : un message piégé lu par un enfant
   `synco` peut le pousser à exécuter un outil `auto` ou à proposer des actions. Bornes : rien de `ask`
   ni de sensible sans le plan validé, règle des deux, 10 outils `auto` par enfant, en-tête du
   superviseur qui liste ce que l'enfant a fait. Le risque est celui du parent qui lirait le même
   message ; la quarantaine de A est perdue.
9. **Choix automatique du modèle (D8-5 = C)** : la qualité d'une sous-tâche dépend de l'indice
   `difficulty` donné par le parent ; un parent qui sous-estime donne un résumé médiocre (pas un
   risque de sécurité). À mesurer en recette (L17-recette) avant de toucher la table du §6.4.
10. **Extraits de MP (D8-6 = B)** : les mots d'une personne non prévenue partent vers le runtime et le
    fournisseur ; atténué par l'avertissement à chaque jointure, l'extrait borné et figé, et l'absence
    de toute délégation de clé de MP.
11. **Fournisseurs personnels et D1** : un fournisseur personnel ne sert pas en arrière-plan, parce que
    `Organization.aiProviderKeys` n'est jamais lu pour le mode runtime et qu'aucune clé ne passe de
    l'API au runtime (D1 = A). L'étendre au runtime rouvrirait D1 (tranché : non en v1, PC143).
12. **Configuration par la conversation (PC147)** : l'agent peut proposer d'élargir ses propres pouvoirs
    (accès web, mode autonome, sous-agents). Bornes : exécution par l'appareil seulement, validation
    toujours (PC149), section rouge calculée par l'appareil, permission préalable de l'utilisateur. Un
    utilisateur qui coche sans lire reste le risque résiduel.
13. **Autre fournisseur pour une sous-tâche (PC140)** : la carte de demande interrompt un travail de fond
    (`awaiting_user`) ; atténué par « Toujours autoriser » (PC151), révocable.

---

## 10. Découpage de L17 (PC139)

Règles communes à tous les sous-lots : spec = ce document et les amendements de 03 à 10 ; un sous-lot
qui doit s'en écarter s'arrête et le signale. **Aucun chevauchement de fichiers dans une même vague**,
sauf les ajouts en blocs disjoints listés au tableau « Fichiers partagés » ci-dessous. `prisma db push`
toujours laissé à l'utilisateur (PC108). Le skill design-taste-frontend sert pour tout écran.

| Vague | Sous-lot | Contenu | Fichiers touchés (principaux ; tests à côté) | Modèle | Revue | `db push` |
|---|---|---|---|---|---|---|
| 1 | **L17-spec** | Ce document, amendements 03–10, vecteurs `prompt-cases.json`, `memory-envelope.json`, résumé API | runtime `docs/plan/*`, `docs/journal.md` ; api `vibe/features/SYNCOAI_AGENTIQUE_FEATURE.md`, `vibe/session_log.md` | Opus | orchestrateur | non |
| 2 | **L17-prompt** | Source unique des blocs (§5.2), générateur, copies app/runtime, tests d'empreinte et de `prompt-cases.json` ; suppression du prompt hérité ; bloc confidentialité réécrit | api `src/ai/prompt/**` (nouveau), `src/utils/aiPrompt.ts`, `src/services/ai/aiTurnRunner.ts` (appel du prompt seulement), `package.json` (script `ai:prompt`) ; app `src/services/agent/clientAgentPrompt.ts`, `src/services/agent/prompt/**` (nouveau) ; runtime `crates/worker/src/prompt.rs`, `crates/worker/assets/prompt-blocks.json` | Sonnet | **Opus** (texte du prompt) | non |
| 2 | **L17-model+byok** (un seul agent) | Paliers et routeur (§6), `llm-policy` avec paliers, contrôle `model` au mandataire, `model`/`tier` dans `usage` et les métriques ; fournisseurs personnels (§12) : modèle, routes, politique `personal_ai_providers`, activation des politiques `subagents` et `agent_memory`, écrans membre et admin | api `src/services/ai/orgAiConfig.ts`, `src/routes/aiChat.ts`, `src/routes/aiProxy.ts`, `src/routes/runtimeInternal/runtime.ts` (`llm-policy`), `src/services/aiRuntime/featurePolicyContract.ts`, `src/services/ai/personalProviders.ts` + `src/routes/aiPersonalProviders.ts` + `src/routes/aiModelGrants.ts` + `src/routes/runtimeInternal/modelGrants.ts` (nouveaux, 07 §14), `src/services/orgService.ts` ; **bloc `AiPersonalProvider`** de `schema.prisma`, **entrée `ai.personalProviders`** de `catalog.ts` ; app `src/services/aiProviders.ts`, `src/services/aiFeaturePolicies.ts`, `src/views/OrgSpace/views/settings/views/AISettings.vue` et `components/AiProviderCard.vue`, `components/PersonalProvidersAdmin.vue` (nouveau), `src/components/windows/aiSettings/PersonalProvidersTab.vue`, `src/components/ai/ModelAccessCard.vue` (nouveaux, carte de 15 §6.6) ; runtime `crates/runtime-protocol/src/api.rs` (`PolicyProvider`), `crates/supervisor/src/sandbox/proxy.rs`, `crates/worker/src/llm.rs`, `crates/worker/src/metrics.rs`, `crates/worker/src/model_router.rs` (nouveau), `crates/worker/src/tools/agent.rs` (`request_model_access`) | Opus (ou Sonnet + revue) | **Opus** (mandataire, clés, droits admin) | **oui** (`AiPersonalProvider`, `AiModelGrant`) |
| 2 | **L17-mem-api** | `AiMemoryKey`, `AiMemoryEntry` (07 §12), routes utilisateur et runtime, `kind` `memory` dans les délégations, purge (1 an), effacement au départ de l'org et à la suppression du compte, catalogue, export | api `src/services/ai/memory/**` + `src/routes/aiMemory.ts` + `src/routes/runtimeInternal/memory.ts` (nouveaux), `src/services/aiRuntime/delegationService.ts` (liste des `kind`), `src/services/ai/memory/memoryLifecycle.ts` (nouveau : effacement au départ, à la suppression du compte, purge) ; **blocs `AiMemoryKey`/`AiMemoryEntry`** de `schema.prisma`, **entrées `ai.memory`, `ai.memoryKeys`** de `catalog.ts` | Sonnet | **Opus sécurité** (enveloppe, AAD, droits) | **oui** |
| 3 | **L17-steps+ctx** | `update_steps` (worker, `clientAgent.ts`, régime `server`), trame `steps`, carte et dock ; compactage (runtime et local), évènement `compaction` | runtime `crates/worker/src/agent/**` (boucle, compactage), `crates/worker/src/tools/agent.rs`, `crates/worker/src/history.rs` ; app `src/services/agent/clientAgent.ts`, `src/services/agent/clientAgentTranscript.ts`, `src/components/agentDock/AgentDockColumn.vue` (ligne « étape 3/7 »), `src/components/ai/StepsCard.vue` (nouveau), `src/components/ai/results/resultRegistry.ts` (montage de la carte) ; api `src/services/ai/tools/agent.ts` (manifeste `update_steps`), `src/services/ai/aiTurnRunner.ts` | Sonnet | Opus (compactage) | non |
| 3 | **L17-res** | Ressources (§3) : `contextRefs` étendu (20), sélecteurs `@` et « Joindre » paginés, fiches, `read_resource`, `search_in_resource` (index chiffré, lots de 500) ; extrait de MP (§3.6) | runtime `crates/worker/src/tools/search.rs`, `crates/worker/src/tools/search/resources.rs` (nouveau sous-module déclaré dans `search.rs`, sans toucher `tools/mod.rs`), `crates/runtime-protocol/src/client.rs` (boîte : `attachments`), `crates/supervisor/src/client_ws.rs` (`ready.caps`) ; app `src/services/aiRuntime/conversation/**`, `src/components/ai/ResourcePicker.vue`, `src/components/ai/DmExcerptWarning.vue` (nouveaux), composeurs `src/views/OrgSpace/views/OrgAI.vue` et `src/components/agentDock/AgentDockPanel.vue` (montage du sélecteur ; partagés avec L17-conf, tableau ci-dessous) ; api `src/services/ai/tools/search.ts` (ajout de `read_resource`, `search_in_resource` au domaine déjà enregistré), `src/services/aiRuntime/conversationValidation.ts` (boîte), `src/privacy/catalog.ts` (**note** de `ai.sessions` seulement) | Sonnet | **Opus sécurité** (P5, droits à la lecture, MP) | non |
| 3 | **L17-conf** | Configuration de l'org par la conversation (§13) : `read_org_settings`, `kind` de réglage exécutés par l'appareil, permission au dépôt du plan, section rouge des hausses, cartes de saisie sécurisée des clés, détection de clé collée, bloc `org_config` du prompt (texte), vecteurs `org-config-kinds.json` et `secret-paste-cases.json`, mise à jour du catalogue L14 (G6, I3, EX-4, EX-5) | api `src/services/ai/tools/orgConfig.ts` (nouveau), `src/services/ai/toolRegistry.ts`, `src/services/aiRuntime/actionPlanSchemas.ts`, `src/services/aiRuntime/actionPlanService.ts` (permission au dépôt), `src/ai/prompt/blocks.ts` (bloc `org_config` seulement), `vibe/features/SYNCOAI_TOOLS_CATALOGUE.md` ; app `src/services/aiRuntime/planKinds/org.*.ts`, `personal_provider.*.ts`, `ai.self.opt_in.ts`, `planKinds/registry.ts`, `src/services/aiRuntime/plan/PlanCard.vue`, `plan/powerRaise.ts` (nouveau), `plan/deviceActions.ts`, `src/components/ai/SecretKeyCard.vue`, `src/services/agent/secretPasteGuard.ts` (nouveaux), composeurs `OrgAI.vue` et `AgentDockPanel.vue` (un appel au garde, tableau ci-dessous) ; runtime `crates/worker/src/tools/org_config.rs` (nouveau), `crates/worker/src/tools/mod.rs`, `crates/synco-e2ee/src/plan.rs`, `crates/worker/src/plan.rs` (nouveaux `kind`, exécutant appareil) ; vecteurs `docs/plan/vectors/org-config-kinds.json`, `secret-paste-cases.json` | **Opus** | **Opus sécurité** (PC150) | non |
| 4 | **L17-sub-rt** | Superviseur : `child_spawn`, profils, clés et outils, liste fermée de routes, règle des deux, plafonds, file équitable, cgroup enfant, compteur de budget partagé, `child_event` ; worker : `spawn_subagent`, rôle enfant, `proposals` ; trame `subagent` ; manifeste (`mayMutate`) | runtime `crates/supervisor/src/workers.rs`, `launcher.rs`, `runtime.rs`, `sandbox/cgroup.rs`, `sandbox/policy.rs`, `sandbox/proxy.rs` (compteur partagé), `crates/supervisor/src/children.rs` (nouveau), `crates/runtime-protocol/src/pipe.rs`, `crates/worker/src/agent/**`, `crates/worker/src/tools/agent.rs` ; api `src/services/ai/toolSpec.ts` (`mayMutate`), `src/services/ai/tools/agent.ts` | **Opus** | **Opus sécurité** + tests d'invariants §8 | non |
| 5 | **L17-sub-app** | Cartes « Sous-tâche », flux en direct, actions des enfants, statistiques, dashboard runtime (sous-sessions) | app `src/components/ai/SubtaskCard.vue` (nouveau), `src/services/aiRuntime/conversation/**` (trame `subagent` : **fichier** `subagentFrames.ts` nouveau seulement), `src/services/aiUsageStats.ts`, `src/components/windows/aiSettings/StatsTab.vue` ; runtime `crates/supervisor/src/dashboard/**` | Sonnet | Sonnet | non |
| 5 | **L17-mem-app** | Génération et enveloppe de `MK`, onglet « Mémoire », carte `propose_memory`, injection en local et en régime `server`, « Mes données » | app `src/services/aiMemory/**` (nouveau), `src/components/windows/aiSettings/MemoryTab.vue` (nouveau), `src/components/windows/AiSettings.vue`, `src/assets/utils/keyPinning.ts` (contexte `aimem:`), `src/services/agent/memoryInjection.ts` (nouveau), `src/services/agent/clientAgent.ts` (point d'injection), page « Mes données » (vue R6) | Sonnet | **Opus** (crypto) | non |
| 5 | **L17-mem-rt** | Lecture de `MK` et des souvenirs par le worker, injection, sélection lexicale, test `forget-user` | runtime `crates/supervisor/src/vault.rs` (`kind` `memory`), `crates/supervisor/src/privacy.rs` (test), `crates/worker/src/memory.rs` (nouveau), `crates/worker/src/keys.rs`, `crates/worker/src/agent/**` (point d'injection) | Sonnet | Sonnet | non |
| 6 | **L17-recette** | Recette de bout en bout (checklist manuelle navigateur et runtime), revue d'ensemble, mesure de la table du §6.4 | tous (lecture), `docs/recette-l17.md` (nouveau) | Opus | utilisateur | — |

**Fichiers partagés dans une vague (ajouts en blocs disjoints, aucune ligne existante modifiée)** :

| Vague | Fichier | Bloc de L17-model+byok | Bloc de L17-mem-api |
|---|---|---|---|
| 2 | `synco_api/prisma/schema.prisma` | `model AiPersonalProvider`, `model AiModelGrant` **en fin de fichier** (+ ligne `modelGrants` dans `AiChatSession`) | `model AiMemoryKey`, `model AiMemoryEntry` **juste après `model AiChatArtifact`** |
| 2 | `synco_api/src/privacy/catalog.ts` | entrées `ai.personalProviders` (**`ref: 78`**) et `ai.modelGrants` (**`ref: 79`**) juste après `org.aiKeys` | entrées `ai.memory` (**`ref: 76`**), `ai.memoryKeys` (**`ref: 77`**) juste après `ai.delegations` |
| 2 | `synco_api/src/services/membershipRevocation.ts`, `src/privacy/accountDeletion.ts` (ou `accountDeletionScope.ts`, selon l'endroit où les suppressions IA vivent), `src/privacy/purgeTasks.ts` | **un seul appel** à `deletePersonalProvidersOf(orgId, userId)` (qui efface aussi les accords `always`), placé **avant** les appels IA existants (pas de tâche de purge : PC145 efface la clé au retrait) | **un seul appel** à `deleteMemoryOf(orgId, userId)` / tâche `ai.memory` (1 an), placé **après** les appels IA existants |

Aucun `@relation` vers `User` ni `Organization` dans ces blocs (même choix que 07 §10). Seule exception,
à L17-model+byok : la relation `AiModelGrant` ↔ `AiChatSession` (une ligne `modelGrants` dans
`model AiChatSession`, que L17-mem-api ne touche pas ; 07 §14). L'orchestrateur fusionne `L17-model+byok` puis `L17-mem-api` ; un conflit textuel
sur ces fichiers (au plus deux lignes adjacentes) se résout à la main, en gardant les deux ajouts. `featurePolicyContract.ts` appartient au seul L17-model+byok
(il active `subagents`, `agent_memory`, `personal_ai_providers`) ; L17-mem-api appelle
`isFeatureAllowed(…, 'agent_memory')`, déjà typé (`PolicyFeature` inclut les réservées).

Vague 3 : L17-steps+ctx, L17-res et L17-conf (PC150) : `agent/**`, `tools/agent.rs` du worker,
`tools/agent.ts` de l'API, `aiTurnRunner.ts`, `AgentDockColumn.vue`, `resultRegistry.ts` à L17-steps+ctx ;
`search.rs` (+ `search/resources.rs`), `tools/search.ts`, `conversation/**`, `catalog.ts` à L17-res ;
`tools/mod.rs`, `toolRegistry.ts`, `planKinds/**`, `plan/**`, `actionPlan*`, `plan.rs`, `blocks.ts` à
L17-conf. Seuls fichiers partagés : les deux composeurs, en ajouts disjoints :

| Vague | Fichier | Bloc de L17-res | Bloc de L17-conf |
|---|---|---|---|
| 3 | `synco_app/src/views/OrgSpace/views/OrgAI.vue`, `src/components/agentDock/AgentDockPanel.vue` | import et montage de `ResourcePicker` (gabarit, bouton « Joindre », `@`) | **un** import et **un** appel `guardSecretPaste(text)` en tête de la fonction d'envoi (`sendMessage` d'`OrgAI.vue`, envoi du panneau), avant tout autre traitement |

L'orchestrateur fusionne L17-res puis L17-conf.

Vague 5 : `conversation/**` de l'app est à L17-sub-app pour le seul fichier nouveau
`subagentFrames.ts` ; L17-mem-app n'y touche pas.

---

## 11. Décisions de la porte F (D8), tranchées

| Question | Recommandation L16 | Décision | Réf. |
|---|---|---|---|
| D8-1 Que peut faire un sous-agent ? | A lire seulement | **C** : les mêmes droits que l'agent principal, avec garde-fous (§2.1, G1–G6) | PC131, PC132 |
| D8-2 Sous-agents en mode local ? | A non en v1 | **A** (§2.8) | PC133 |
| D8-3 Mémoire entre conversations ? | B explicite | **B** (§4) | PC134 |
| D8-4 Durée d'un souvenir ? | B 1 an après la dernière modification | **B**, effacé aussi au départ de l'org (§4.6) | PC135 |
| D8-5 Modèle léger ? | B paliers choisis par l'admin | **C** : choix automatique par Synco, liste bornée par l'admin, contrôle au mandataire (§6) | PC136 |
| D8-6 MP joint à une conversation de fond ? | A refusé | **B** : copié par l'appareil après avertissement (§3.6) | PC137 |
| — Fournisseurs IA personnels | — | ajout par le membre si l'admin l'autorise (§12) | PC138 |
| — Découpage de L17 | — | §10 | PC139 |
| Q1 Sous-tâche vers un autre fournisseur | auto-hébergé seulement | **Tout fournisseur autorisé par l'utilisateur**, sur demande par carte ; refus = repli (§6.6) | PC140 |
| Q2 Choix automatique pour le tour principal | non | **Non** (§6.4) | PC141 |
| Q3 Prévenir l'autre personne d'un MP copié | non en v1 | **Non en v1**, décrit sur « Mes données » (§3.6) | PC142 |
| Q4 Fournisseurs personnels en arrière-plan | non en v1 | **Non en v1** (§12.5) | PC143 |
| Q5 Stockage des fournisseurs personnels | table dédiée | **Table dédiée**, même chiffrement de champ (§12.3) | PC144 |
| Q6 Retrait de l'autorisation | effacement à 30 j | **Clés effacées tout de suite** (retrait ou blocage), simple information au membre (§12.6) | PC145 |
| Q7 Défaut des nouvelles politiques | `all` / `none` | **`none`** pour `subagents`, `agent_memory`, `personal_ai_providers` | PC146 |
| — Configuration de l'org par la conversation | — | §13 ; sous-lot L17-conf en vague 3 | PC147 à PC150 |
| Q8 « Toujours autoriser » un autre fournisseur | non en v1 | **Oui**, révocable, lié au fournisseur et au modèle (§6.6) | PC151 |

Le texte des questions posées au fondateur (L16) est conservé dans l'historique git de ce document
(`c21a342`).

### 11.1 Questions restantes pour l'utilisateur (L17-spec)

Aucune : Q1 à Q8 sont tranchées (tableau ci-dessus).

---

## 12. Fournisseurs IA personnels (PC138)

### 12.1 Ce que c'est

Un membre ajoute **ses propres** fournisseurs IA (sa clé OpenAI, Mistral ou Gemini, son serveur
compatible OpenAI, sa passerelle Synco), si l'admin l'autorise. Il les choisit ensuite comme n'importe
quel fournisseur de l'org dans le sélecteur de Synco AI. Les fournisseurs de l'org restent inchangés.

### 12.2 Autorisation par l'admin

- Nouvelle politique d'org **`personal_ai_providers`** (liste fermée de 12 §11.1, amendée) : `all` /
  `none` / `list` (membres choisis par le sélecteur cherchable, PC36), **défaut `none`**. Pas d'opt-in
  séparé : ajouter un fournisseur **est** l'acte du membre, avec son avertissement (§12.4).
- Types permis, réglés par l'admin : `aiConfig.personalProviders.allowedKinds` ⊆ `openai`, `mistral`,
  `gemini`, `custom`, `gateway` (jamais `local`, qui n'a rien à ajouter). Absent = les cinq. Formats
  rétrocompatibles : un ancien `aiConfig` se lit sans ce champ ; `normalizeAiConfig` le **conserve**
  comme la sous-clé `runtime` (un client ancien qui renvoie `aiConfig` sans le champ ne l'efface pas ;
  seul `personalProviders: null` explicite le retire).
- Contrôle serveur à chaque usage : `isFeatureAllowed(orgId, userId, 'personal_ai_providers')` **et**
  type permis **et** ligne non bloquée, non retirée, du demandeur, dans l'org courante.

### 12.3 Stockage (même chiffrement que les clés de l'org)

Modèle **`AiPersonalProvider`** (07 §13) : une ligne par fournisseur ajouté, **5 au plus** par membre
et par org (borne par personne, indépendante de la taille de l'org).

| Champ | Contenu | Protection |
|---|---|---|
| `id`, `orgId`, `userId`, `kind` | identifiants, type | clair |
| `label` | nom donné par le membre, ≤ 60 caractères | `/// @encrypted` (prisma-field-encryption) |
| `config` | JSON `{ v: 1, modelId, lightModelId?, strongModelId?, endpointUrl?, gatewayUrl? }`, normalisé par la **même** fonction que les entrées de l'org (`cleanEntry` de `orgAiConfig.ts`, `canonicalGatewayUrl` pour `gatewayUrl`) | `/// @encrypted` |
| `apiKey` | clé du fournisseur, ≤ 4 096 caractères (`MAX_KEY`) | `/// @encrypted`, **comme `Organization.aiProviderKeys`** ; jamais renvoyée sauf §12.5 (`custom`, au membre) ; `hasApiKey` calculé |
| `warningVersion` | version de l'avertissement accepté (§12.4) | clair |
| `blockedAt`, `blockedBy` | blocage par un admin | clair |
| `withdrawnAt` | autorisation retirée ; `apiKey` effacée **tout de suite** (PC145) | clair |
| `createdAt`, `updatedAt` | dates | clair |

C'est le **même stockage** au sens de PC138 (chiffrement de champ côté serveur, même format d'entrée et
de clé, mêmes fonctions de normalisation) ; une table plutôt qu'un champ par org (PC144). Lecture
tolérante de `config` (`v` absent = 1, champs inconnus ignorés), écriture du format courant.

### 12.4 Avertissement à l'ajout

Case « J'ai compris » non précochée, `PERSONAL_PROVIDER_WARNING_VERSION` = 1 ; une version plus récente
redemande l'acceptation avant le prochain usage.

- **Cloud** (`openai`, `mistral`, `gemini`) : « Vos conversations Synco AI avec ce fournisseur partent
  chez <fournisseur>, sous votre propre compte. Votre organisation n'a pas de contrat avec lui pour ces
  données. Les administrateurs Synco AI voient que vous l'avez ajouté et peuvent le bloquer. »
- **`custom` / `gateway`** : « Vos conversations Synco AI avec ce serveur partent à l'adresse
  <hôte>. S'il n'est pas à vous ou à votre organisation, c'est un service tiers. Les administrateurs
  Synco AI voient que vous l'avez ajouté et peuvent le bloquer. »

### 12.5 Comportement selon le régime

| Régime | Types | Comportement |
|---|---|---|
| `server` | `openai`, `mistral`, `gemini` | La requête de l'app porte `provider: "personal:<id>"` ; l'API résout la ligne (§12.2), appelle l'URL **fixe** du fournisseur (jamais une URL du membre : pas de SSRF) avec `apiKey` ; mêmes plafonds que les fournisseurs de l'org. Paliers : ceux de `config` (§6.10). |
| `client` (local) | `custom`, `gateway` | Le navigateur appelle lui-même `endpointUrl` / `gatewayUrl` (la passerelle avec son ticket, comme aujourd'hui) ; **l'API n'appelle jamais** l'adresse d'un membre. Clé facultative de `custom` : `GET /api/orgs/:orgId/ai/personal-providers/:id/secret` (propriétaire seulement, `Cache-Control: no-store`, refus si bloqué ou retiré), gardée en mémoire seulement. `gateway` : `canonicalGatewayUrl` et `AI_GATEWAY_ALLOWED_ORIGINS` s'appliquent comme à l'org. |
| `runtime` | aucun | **Pas en v1** (D1 : `aiProviderKeys` n'est jamais lu pour le runtime, aucune clé ne passe de l'API au runtime ; PC143). Une conversation de fond utilise les fournisseurs de l'org configurés dans le runtime ; à la bascule, l'app l'écrit (« En arrière-plan, Synco AI utilise <fournisseur de l'org> »). `llm-policy` ne cite jamais un fournisseur personnel. |

Choix côté app : `AiUserPrefs.provider` accepte `personal:<id>` ; `resolveEffectiveProvider` le garde
s'il figure dans la liste servie au membre (`GET …/personal-providers`, sans clé), sinon retombe sur le
défaut de l'org. Un ancien client lit `personal:<id>` comme un fournisseur inconnu et retombe sur le
défaut de l'org (rétrocompatible). Sous-agents et choix automatique entre fournisseurs : sans objet
(runtime seulement) ; compactage et titre : paliers de l'entrée personnelle.

### 12.6 Réglages Synco AI de l'org (admin)

Section « Fournisseurs personnels » de `AISettings.vue` (propriétaire ou `ORG_AI`) :

- la politique (carte `FeaturePolicyCard` existante) et les types permis ;
- la **liste des fournisseurs personnels ajoutés** : membre, type, libellé, hôte (`custom`/`gateway`),
  modèle(s), date d'ajout, état (actif, bloqué, retiré) ; **jamais la clé**, ni aucune date d'usage
  (pas de pistage, PC50) ; paginée côté serveur (50 par page, curseur), filtrable par membre (recherche
  serveur PC121) et par type — jamais une liste complète (≥ 1 000 membres) ;
- **Bloquer / Débloquer** une ligne (confirmation dans l'app, jamais `confirm()`) : effet immédiat
  (l'API refuse `403 personal_provider_blocked` ; un tour `server` en cours s'arrête à l'appel suivant
  au fournisseur) ; **la clé est effacée tout de suite** (`apiKey = null`, PC145) ; le membre voit une
  simple information, « Fournisseur interdit par l'administrateur de votre organisation », et peut
  supprimer la ligne, pas la débloquer ; un déblocage rend la ligne utilisable **après ressaisie de la
  clé** par le membre ; notification dans l'app au membre (sans e-mail) ; journal `AiFeaturePolicyEvent`
  (`feature: personal_ai_providers`, types nouveaux `provider_blocked`, `provider_unblocked`, `userId`
  = le membre ; purge 1 an, PC48).

Routes (montées sous `/api/orgs/:orgId/ai`, figées en 07 §13) : membre `GET/POST
/personal-providers`, `PATCH/DELETE /personal-providers/:id`, `GET /personal-providers/:id/secret` ;
admin `GET /personal-providers/admin?cursor&memberId&kind`, `POST /personal-providers/:id/block`,
`POST /personal-providers/:id/unblock`.

### 12.7 Côté membre

Réglages IA (PC51) → onglet « Mes fournisseurs » : ajouter (type permis, libellé, modèle, paliers
facultatifs, adresse, clé), modifier, supprimer ; état (bloqué ou retiré : même information « Fournisseur
interdit par l'administrateur de votre organisation », sans détail) ; le sélecteur de fournisseur
les montre sous « Mes fournisseurs », séparés de ceux de l'org.

### 12.8 RGPD et catalogue

- Entrée **`ai.personalProviders`** (`catalog.ts`, thème `ai`, `ref: 78`) : modèle `AiPersonalProvider` ;
  `personal: 'pseudonymous'` ; `protection: ['server_encrypted']` ; base légale `contract` (à valider) ;
  durée « jusqu'à la suppression par le membre » ; effacement anticipé : suppression par le membre,
  **départ de l'org** (`revokeOrgMembership`), suppression du compte, suppression de l'org ; **retrait de
  l'autorisation ou blocage : clé effacée tout de suite** (PC145), le reste de la ligne (sans secret)
  gardé pour informer le membre jusqu'à ce qu'il la supprime ; `export: 'metadata'` (type, libellé, modèle,
  hôte, dates ; jamais la clé) ; sous-traitants : « fournisseur choisi par le membre, hors liste de
  l'org » (note).
- `ai.sessions` : note « avec un fournisseur personnel, le fournisseur choisi par le membre reçoit la
  conversation » ; souvenirs et extraits de MP injectés le suivent.
- « Mes données » : ligne « Vos fournisseurs IA personnels » (quoi, pourquoi, jusqu'à quand, supprimer).

## 13. Configuration de l'org par la conversation (PC147 à PC150)

### 13.1 Ce que c'est

L'utilisateur demande à Synco AI de régler l'org (« active le module Agenda », « ouvre l'accès web à
l'équipe support », « ajoute Mistral avec un modèle économique »). L'agent lit les réglages, prépare les
changements **dans un plan d'action**, et l'utilisateur les valide sur son appareil. Périmètre (PC147) :
**tout** ce que l'utilisateur pourrait régler lui-même à l'écran — modules, réglages généraux,
fournisseurs IA de l'org et leurs paliers, politiques IA (accès web, sous-agents, mémoire, fournisseurs
personnels, mode autonome, mode runtime, « toujours accepter »), politique runtime (plafonds, `toolPolicy`,
durée de délégation), ses propres fournisseurs personnels et ses propres activations (mode autonome,
accès web) — **seulement si l'utilisateur a déjà la permission correspondante**.

### 13.2 Outils et types d'action

- **Lecture** : `read_org_settings({ sections? })` (outil `server`, non mutant, tous régimes) : réglages
  que l'utilisateur peut lire, **jamais une clé** (seulement `hasApiKey`), avec ses droits
  `canEdit: { general, modules, ai, personalProviders, selfOptIn }` pour que l'agent ne propose pas ce
  qui serait refusé. Politiques : mode et **nombre** de membres de la liste, membres par recherche
  paginée seulement (≥ 1 000 membres).
- **Modification** : uniquement par `propose_actions`, avec de nouveaux `kind` (12 §4, liste fermée
  amendée), **tous exécutés par l'appareil** (phase d'appareil, 12 §8.2), jamais par l'agent :

| `kind` | Arguments (bornés, stricts) | Route exécutée par l'appareil | Permission |
|---|---|---|---|
| `org.settings.update` | champs généraux de la liste blanche (nom, description, fuseau, langue…) | `PATCH /orgs/:orgId` | `ORG_GENERAL` |
| `org.modules.update` | `{ modules: { <module>: bool } }` | `PATCH /orgs/:orgId/config` (modules) | `ORG_GENERAL` |
| `org.ai.config.update` | fournisseurs (`enabled`, `modelId`, `lightModelId`, `strongModelId`, `endpointUrl`, `gatewayUrl`), `defaultProvider`, `reasoningEffort`, `personalProviders.allowedKinds`, `runtime` (`enabled`, `maxDelegationDays`, `toolPolicy`, `limits`) ; **aucun champ de clé** (`apiKey` → `plan_invalid`) | `PATCH /orgs/:orgId/config` (`aiConfig`) | `ORG_AI` (ou propriétaire) |
| `org.ai.policy.update` | `{ feature, mode?, addMemberIds?, removeMemberIds? }` (≤ 100 membres par action) | routes de 12 §12.3 | `ORG_AI` (ou propriétaire) |
| `org.ai.key.set` | `{ provider }` (jamais la clé) | carte de saisie sécurisée → `PATCH /orgs/:orgId/config` (§13.4) | `ORG_AI` (ou propriétaire) |
| `org.ai.personal_provider.block` | `{ providerId, blocked }` | 07 §13 | `ORG_AI` (ou propriétaire) |
| `personal_provider.upsert` / `.delete` | type, libellé, modèle, paliers, adresse ; **sans clé** | 07 §13 ; avertissement de 15 §12.4 affiché dans la carte | politique `personal_ai_providers` |
| `personal_provider.key.set` | `{ providerId }` | carte de saisie sécurisée → `PATCH …/personal-providers/:id` | propriétaire de la ligne |
| `ai.self.opt_in` | `{ feature: autonomous_mode \| web_access, enabled }` | avertissement habituel (12 §11.3) puis `PUT/DELETE …/me/:feature/opt-in` ; pour `autonomous_mode`, nouvelle délégation signée par l'appareil | politique de la fonctionnalité |

Tous ces `kind` sont **sensibles** (12 §4.1) : jamais `auto`, jamais « toujours accepter », jamais
précochés, cochés un par un (PC86) ; l'exécutant est **toujours l'appareil**, dans les deux modes.

### 13.3 Garde-fous

1. **Permission préalable (PC147)** : l'API refuse au dépôt (`POST …/plans`) un plan dont une action exige
   une permission que le propriétaire n'a pas (`403 permission_required`, numéro de l'action), l'appareil
   recontrôle à l'affichage, et la route exécutée fait foi. Un agent ne gagne **jamais** une permission
   par ce chemin : il ne peut proposer que ce que l'utilisateur pourrait faire à l'écran.
2. **Toujours validé (PC149)** : même en mode autonome, même avec « toujours accepter », même pour une
   baisse de pouvoir : aucune de ces actions n'est exécutée sans le clic de l'utilisateur sur la carte du
   plan. L'agent n'a aucune route d'écriture de ces réglages (liste du runtime, 04 §4 ; enfants, 06 §4.4).
3. **Hausse des pouvoirs de l'agent signalée à part (PC147)** : l'appareil compare l'état **courant**
   (relu par lui, jamais tiré du plan) à l'état qui résulterait de l'action ; toute hausse apparaît dans
   une section **rouge** distincte de la carte, « Ceci augmente ce que Synco AI peut faire », avec une
   phrase par effet. Liste fermée des hausses :

   | Hausse | Exemples |
   |---|---|
   | Politique élargie | `none` → `list`/`all`, membres ajoutés, pour `autonomous_mode`, `web_access`, `subagents`, `agent_memory`, `personal_ai_providers`, `runtime_mode`, `tool_auto_accept` |
   | Activation personnelle | `ai.self.opt_in` qui active `autonomous_mode` ou `web_access` |
   | Outil assoupli | `toolPolicy` `deny` → `ask` → `auto` |
   | Runtime élargi | `runtime.enabled` vrai, `maxDelegationDays` ou tout plafond de `limits` relevé (dont `maxSubagentsPerTurn`, `maxStrongTokensPerTurn`, délais d'attente) |
   | Module activé | nouveaux outils pour l'agent sur ce module |
| Données vers un nouveau destinataire | fournisseur activé, `defaultProvider` changé, `strongModelId` posé, `allowedKinds` élargi, clé posée (`*.key.set`), fournisseur personnel ajouté ou débloqué |

   Une action qui baisse un pouvoir n'est pas rouge. Règles figées dans un vecteur écrit par L17-conf
   (`org-config-kinds.json` : validation, permission, hausse).
4. **Clés jamais au modèle (PC148)** : voir §13.4.
5. **Sous-agents** : aucun de ces `kind` n'est exécutable par un enfant ; un enfant peut les mettre dans
   `proposals` (15 §2.4 règle 6), le parent les reprend, l'utilisateur valide.

### 13.4 Clés d'API : saisie sécurisée, jamais dans la conversation (PC148)

- `org.ai.key.set` / `personal_provider.key.set` ouvrent, à l'exécution par l'appareil, une **carte de
  saisie sécurisée** (champ masqué, sans historique, sans collage vers le chat) ; l'app envoie la clé
  **directement à l'API** par la route de réglage ; la clé ne passe **jamais** par le modèle, le
  transcript, la boîte, le plan, le résultat de phase (`{ "keySet": true }` seulement), le runtime, un
  journal. La valeur est effacée de la mémoire du composant après l'envoi.
- **Clé collée dans le chat** : avant tout envoi d'un message à l'IA (tous régimes), l'app la détecte
  (`secretPasteGuard.ts` : préfixes `sk-`, `sk-proj-`, `AIza…`, jetons longs à forte entropie, liste et
  vecteurs `secret-paste-cases.json` écrits par L17-conf), **masque** la zone, **n'envoie pas** le
  message, et propose la carte sécurisée (si l'utilisateur en a le droit). Pas de « envoyer quand même ».
- Le prompt (bloc `org_config`, 15 §5.2) interdit à l'agent de demander une clé dans la conversation et
  lui dit de proposer `*.key.set`.

### 13.5 Régimes

Lecture et plan dans les trois régimes où le plan existe : `runtime` (plan d'action, 12) ; `server` et
`client` : la confirmation existante, avec la même carte et la même section rouge (l'exécutant reste
l'appareil). Les cartes sécurisées et la détection de clé vivent dans l'app, donc partout.

### 13.6 Ce qui change dans le catalogue L14

- **EX-5** (`PATCH /orgs/:id/config`) est **levée** : couverte par `org.modules.update`,
  `org.ai.config.update`, `org.ai.key.set`, exécutés par l'appareil après validation ; les clés passent par
  la carte sécurisée (le motif (a) « contient des secrets » est traité par §13.4).
- **EX-4** est **levée pour la partie politiques d'org IA et adhésion au mode autonome** (I3) :
  `org.ai.policy.update`, `ai.self.opt_in` ; le motif (b) « l'agent ne doit jamais régler ses propres
  pouvoirs » est remplacé par : il ne fait que **proposer**, chaque hausse est signalée en rouge et validée
  par l'utilisateur (PC147, PC149). Le reste d'EX-4 (runtimes, appairage, délégations, tickets, montages,
  lecture d'autres conversations) reste exclu.
- Le fichier `synco_api/vibe/features/SYNCOAI_TOOLS_CATALOGUE.md` est mis à jour par **L17-conf** (lignes
  G6, I3, EX-4, EX-5), avec le code.

### 13.7 RGPD

Aucune donnée nouvelle : plans et résultats dans le transcript (`CK`), réglages là où ils vivent déjà,
journal des politiques existant (`AiFeaturePolicyEvent`), clés comme aujourd'hui (`aiProviderKeys`,
`AiPersonalProvider.apiKey`).
