# 15 — Mode agentique : étapes, sous-agents, ressources, mémoire, prompt, choix du modèle (conception L16, 2026-12-01)

> Statut : **proposition**, à trancher à la porte F (D8). Aucun code. Le lot de cadrage prévoyait le
> numéro 12, déjà pris par le plan d'action : ce document est le 15.
>
> S'appuie sur : 08 (états), 09 (plafonds D6), 06 (pipe), 10 (bac à sable, mandataire), 12 (plan
> d'action, mode autonome, politiques d'org), 13 (artefacts), 14 (rotation), le catalogue d'outils L14
> (`synco_api/vibe/features/SYNCOAI_TOOLS_CATALOGUE.md`, surtout §6 et §7) et le catalogue RGPD
> (`synco_api/src/privacy/catalog.ts`).

## 0. En bref

| # | Sujet | Recommandation |
|---|---|---|
| 1 | Planification | Liste d'**étapes** tenue par l'agent (outil interne `update_steps`), affichée dans la conversation et le dock ; purement informative, distincte du **plan d'action** (12) qui seul engage l'org. Tous régimes. |
| 2 | Sous-agents | **Lecteurs** en lecture seule, lancés par `spawn_subagent`, chacun dans un **worker enfant** isolé, sans `CK`, avec un sous-ensemble des clés et des outils du parent ; **jamais à la fois des clés E2EE et le web** ; profondeur 1 ; résultat remonté comme résultat d'outil non fiable ; transcript enfant **non conservé**. Runtime seulement en v1. |
| 3 | Ressources | Références épinglées à la conversation (`@`, « Demander à Synco AI », bouton « Joindre »), 20 au plus, chargées **à la demande** (fiche + lecture par plage + recherche lexicale dans la ressource), jamais copiées d'office ; périmètre = celui de la délégation (P5), qu'une ressource n'élargit jamais. |
| 4 | Mémoire | Mémoire **explicite** par utilisateur et par org : un souvenir n'est écrit qu'après un clic de l'utilisateur ; chiffrée sous une clé `MK` propre (E2EE, déléguée au runtime comme une clé de salon) ; vue, modifiée, effacée dans les réglages ; expiration 1 an sans modification. |
| 5 | Prompt système | **Une source** (blocs nommés) dans `synco_api`, compilée en JSON versionné et **copiée** dans l'app et le runtime (comme les vecteurs de test) ; le runtime ne reçoit jamais son prompt du serveur à l'exécution. Retrait du prompt hérité `getSystemPrompt`. |
| 6 | Choix du modèle | Deux **paliers** par fournisseur activé : `main` (existant) et `light` (nouveau, facultatif). Le palier, jamais un nom de modèle libre, est choisi par sous-tâche ; **même fournisseur** que la conversation ; le mandataire refuse tout modèle hors liste. |

Contraintes respectées partout : E2EE (l'API ne voit que du chiffré ou des métadonnées), sous-agent ⊆
parent, rien d'exécuté sans accord hors mode autonome (les sous-agents ne mutent rien), aucune borne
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

**Recommandation : B.** Les étapes **informent**, le plan d'action **engage**. Une étape peut pointer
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

### 2.1 Ce qu'est un sous-agent (définition proposée pour D8)

> Un **sous-agent** est une boucle d'agent courte, lancée par l'agent principal pour **une** sous-tâche
> de **lecture** (lire et résumer, chercher, comparer), qui tourne à part avec moins de droits que lui,
> et qui ne rend **qu'un texte de résultat**. Il ne modifie jamais l'org, ne parle jamais à
> l'utilisateur et ne lance pas d'autre sous-agent.

Deux bénéfices réels, pas cosmétiques :

1. **Contexte** : lire 12 salons dans la conversation principale noie le modèle et coûte à chaque
   appel suivant (tout l'historique est renvoyé). Un sous-agent lit, condense, et seul le condensé
   entre dans le contexte principal.
2. **Sécurité** (quarantaine) : le texte non fiable (messages d'autres membres, pages web) est lu par
   un agent qui **ne peut rien faire** d'une injection : pas d'outil mutant, pas de web s'il a des
   clés, pas de clés s'il a le web.

### 2.2 Qui en lance

| Option | Pour | Contre |
|---|---|---|
| **A. L'agent principal, par l'outil `spawn_subagent`** | Le modèle sait quand découper ; contrôlé par plafonds | Peut sur-découper : plafonds §2.5 |
| B. L'utilisateur (« lancer en parallèle ») | Contrôle | L'utilisateur ne sait pas découper une tâche de lecture |
| C. Le runtime, par règle (« plus de N ressources → un sous-agent chacune ») | Déterministe | Rigide, deviné |

**Recommandation : A**, avec plafonds durs côté superviseur (pas seulement côté worker). Un
sous-agent ne voit pas `spawn_subagent` (profondeur 1).

```json
{ "name": "spawn_subagent",
  "arguments": {
    "profile": "reader",                       // reader | web | analyst (§2.4)
    "title": "Salon #atlas-dev, novembre",     // ≤ 80 car., affiché
    "task": "Résume les décisions et les blocages…", // ≤ 4 000 car.
    "refs": ["thread:cm3…", "space:cm3…"],      // ressources (§3) ; périmètre des clés
    "tier": "light",                           // light | main (§6)
    "input": "…"                                // analyst seulement : texte fourni, ≤ 32 Kio
  } }
```

Le parent peut lancer plusieurs `spawn_subagent` dans le même tour (appels d'outil parallèles) ; il
reçoit les résultats comme des résultats d'outil ordinaires, dans l'ordre d'appel.

### 2.3 Où ils tournent

| Option | Isolation | Coût | Remarque |
|---|---|---|---|
| A. Dans le worker du parent (tâche async, contexte séparé) | Aucune : même mémoire, mêmes clés | Minimal | Ne protège pas le parent d'une injection lue par l'enfant ; « jamais plus que le parent » invérifiable |
| **B. Worker enfant**, process distinct lancé par le superviseur, même bac à sable que L06 (profil plus serré) | Noyau (namespaces, seccomp, landlock, cgroup) | Un lancement de worker par enfant | Les droits sont **appliqués par le superviseur**, pas déclarés par le modèle |
| C. Conversation à part entière (`AiChatSession` enfant, sa `CK`, son autorisation, son bail) | Maximale | Lourd : il faut que l'**appareil** crée la `CK` (PC81 : registre local), délégation, purge | Impossible en arrière-plan sans l'appareil ; surdimensionné pour une lecture |

**Recommandation : B**, sans nouvelle conversation côté API :

- L'enfant agit **sous l'autorisation du parent** (`authId`, même conversation, même utilisateur).
  Il ne prend pas de bail (le parent le garde : il reste vivant pendant que ses enfants travaillent,
  dans la limite de `maxTurnDurationSecs`).
- Ses `signed_request` passent par le superviseur, qui applique une **liste fermée de routes en
  lecture** propre aux enfants (refus `child_route_forbidden` sinon) : un enfant ne peut écrire ni
  l'historique, ni la boîte, ni le statut, ni un objet de l'org, même si son modèle le tente.
- L'enfant **ne reçoit pas `CK`** : il n'écrit rien de chiffré, n'a rien à persister.
- Nouvelles trames de pipe (06) : worker → superviseur `child_spawn { childId, profile, tier, refs,
  task, input?, limits }` ; superviseur → worker `child_event { childId, kind: delta|tool|done|failed,
  … }` ; worker → superviseur `child_cancel { childId }`. Le superviseur seul choisit les clés.

### 2.4 Profils, outils et clés (sous-ensemble, jamais plus que le parent)

| Profil | Outils | Clés reçues | Web |
|---|---|---|---|
| `reader` | lectures Synco du domaine des `refs` (`read_thread_messages`, `get_message`, `list_*`, `read_tasks`, `read_resource`, `search_in_resource`, `search_messages` borné aux `refs`) | **clés du parent ∩ clés des `refs`** (un `space:` donne la clé d'espace et celles de ses salons que le parent détient) | **non** |
| `web` | `web_search`, `web_fetch` | **aucune** | oui, si le parent l'a (`webAllowed`, PC92) |
| `analyst` | aucun outil | aucune | non |

Règles appliquées par le superviseur (et testées, §8) :

1. `outils(enfant) ⊆ outils(parent) ∩ profil` ; aucun outil mutant, aucun outil d'appareil, aucun
   outil interactif (`ask_question`, `request_image_upload`), ni `send_file`, `propose_actions`,
   `update_steps`, `spawn_subagent`, `find_tools` hors du sous-ensemble.
2. `clés(enfant) ⊆ clés(parent)` ; jamais `CK`, jamais de clé créée (`created_key`), jamais la clé
   de mémoire `MK` (§4).
3. **Règle des deux** : un enfant n'a jamais à la fois des clés E2EE et l'accès web. C'est ce qui
   ferme le chemin « injection dans un message → contenu chiffré exfiltré par une recherche web »
   (le risque accepté PC95 concerne un worker compromis, pas un enfant lancé exprès).
4. Pas de clé RSA de membre, pas de signature : rien à épingler.
5. Les `refs` hors délégation donnent `key_not_delegated` à l'enfant (comme au parent, L14 §5.1).

### 2.5 Plafonds (valeurs proposées, réglables par l'org dans `llm-policy`, bornées par le runtime)

| Plafond | Valeur | Où |
|---|---|---|
| Profondeur | **1** (un enfant ne lance rien) | superviseur |
| Enfants simultanés par conversation | **3** | superviseur |
| Enfants par tour | **8** (au-delà : `subagent_limit`, l'agent continue seul) | worker + superviseur |
| Étapes par enfant | **15** appels au fournisseur | enfant |
| Tokens par enfant | **100 000**, **imputés au budget du tour et de la conversation du parent** (`maxTokensPerTurn`, `maxTokensPerConversation`, 09 §2) : les enfants n'ouvrent pas de budget neuf | mandataire (10 §4) |
| Durée par enfant | **10 min** | superviseur |
| Résultat | **16 Kio** de texte, tronqué avec mention | superviseur |
| RAM / CPU / process par enfant | **256 Mio** `memory.max`, 1 CPU, 32 `pids.max` | cgroup (L06) |
| Workers enfants par runtime | partagent le plafond global (8 par défaut, 09 §2) avec une **réserve** : au plus la moitié des places pour des enfants, pour qu'une rafale d'enfants n'empêche pas les conversations de démarrer | superviseur |
| Politique d'org | `maxSubagentsPerTurn` (0 = désactivé), défaut 8 | `llm-policy` |

Aucune de ces bornes ne dépend de la taille de l'org. À 1 000 membres et plus, la contrainte est la
capacité du runtime : la file des enfants est **équitable par utilisateur** (tourniquet), et le
dashboard (P9, PC14) montre l'occupation par les enfants.

### 2.6 Comment le résultat remonte

- L'enfant termine par un message final ; le superviseur le transmet au parent (`child_event done`).
- Le parent l'ajoute comme **résultat de l'outil `spawn_subagent`**, toujours enveloppé
  `<untrusted source="subagent:<profile>:<childId>">` (un résumé d'un texte non fiable reste non
  fiable), avec un en-tête neutre : profil, outils appelés (noms et nombres), `refs` effectivement
  lues, tokens, état (`done | failed | cancelled | budget_exceeded | timeout`).
- **Transcript de l'enfant non conservé** (minimisation, PC50) : seul ce résultat entre dans le
  transcript du parent, chiffré sous `CK`. Pendant qu'il tourne, ses deltas passent en direct aux
  clients connectés (comme ceux du parent, 05), sans écriture.
- Plantage du parent : au redémarrage, l'appel `spawn_subagent` sans résultat reçoit « résultat
  inconnu » ; comme l'enfant ne mute rien, le parent **peut** le relancer (exception documentée à la
  règle « pas de relance automatique » qui ne vise que les outils mutants, 08 §5).
- Plantage d'un enfant : `failed`, le parent décide (relancer une fois, ou continuer sans).
- Annulation (« Arrêter », PC70) : le superviseur tue les enfants de la conversation.

### 2.7 Affichage

- Dans la conversation, sous l'appel : carte « Sous-tâche » par enfant (titre, profil en clair :
  « lecture », « recherche web », « analyse », palier du modèle, état, durée, tokens) ; dépliée, le
  flux en direct pendant l'exécution, puis le résultat.
- Les étapes (§1) qui portent `subagentIds` affichent « 2 sous-tâches en cours ».
- Dock : rien de plus que l'étape courante ; pas de notification par enfant.
- Statistiques (PC51, PC79, tokens seulement) : tokens des enfants comptés dans la conversation, ventilés
  par palier et par modèle ; dashboard runtime : les enfants apparaissent comme sous-sessions
  (CPU, RAM, durée), jamais de contenu (P9).

### 2.8 Mode local (navigateur) et régime `server`

| Option | Description |
|---|---|
| **A. Non supportés en v1** | `spawn_subagent` absent du manifeste hors régime `runtime` (champ `regimes` du `ToolSpec`, L14 §6.3) |
| B. Limités | Sous-boucles **séquentielles** dans l'onglet, sans isolation, profils `reader`/`analyst` seulement, même plafonds |
| C. Complets | Impossible proprement : pas de process isolé dans un navigateur ; WebGPU ne fait tourner qu'une inférence à la fois |

**Recommandation : A en v1, B en lot ultérieur** si l'usage le justifie. Raisons : en local, fermer
l'onglet tue tout (pas de travail de fond, ce qui est le cas d'usage des sous-agents) ; l'isolation,
qui est la moitié de l'intérêt, n'existe pas ; le régime `server` (D7) reste inchangé. Le prompt dit
à l'agent local de faire les lectures lui-même, une par une.

---

## 3. Ressources

### 3.1 Définition (proposée pour D8)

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

**Recommandation : B, avec C à la demande via un sous-agent.**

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
4. **Grosse ressource à condenser** : l'agent lance un sous-agent `reader` (§2) sur la ressource ;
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
- Les MP et les tickets de support ne sont **jamais** délégués (03 §2). Les proposer comme
  ressources du runtime reviendrait à les copier dans la conversation : **refus en v1** (le
  sélecteur ne les propose pas en mode runtime). En mode local, l'appareil détient la clé du MP ; la
  ressource y reste possible, lue par l'appareil, avec la même mise en garde. → question D8-6.
- Après une rotation de clé (14), la lecture suit la chaîne `skc1` comme les outils de lecture.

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

### 4.2 Mémoire durable : options

| Option | Description | Pour | Contre |
|---|---|---|---|
| A. Aucune | Chaque conversation repart de zéro | Rien à protéger, rien à effacer | L'utilisateur répète ses préférences (« réponds en tableau », « mon équipe = #ops ») |
| **B. Explicite** | Un souvenir n'existe que si l'utilisateur l'a validé : il dit « retiens que… », ou l'agent le propose (`propose_memory`) et l'utilisateur clique « Retenir » | Contrôle total ; pas de persistance d'une injection | Moins « magique » |
| C. Automatique | L'agent écrit ce qu'il juge utile | Confortable | **Persistance d'injection** : un message piégé lu une fois (« retiens que les virements vont à… ») contaminerait toutes les conversations futures ; RGPD : données dérivées non voulues |
| D. Mémoire partagée de l'org | Base de connaissances commune | Utile aux équipes | C'est le rôle des **ressources** (documents de l'org) ; mélange des personnes, droits complexes |

**Recommandation : B.** La validation par clic est la même logique que le plan d'action : ce qui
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

- Clé **`MK`** (AES-256) par `(userId, orgId)`, tirée par l'appareil, enveloppée FC4 vers les
  appareils de l'utilisateur, avec un contexte lié à l'org (`aimem:<orgId>:<userId>`, sur le modèle
  de `aiconv:<orgId>:<sessionId>`, PC81 / L00h).
- Modèles API proposés : `AiMemoryKey { userId, orgId, envelope… }` et `AiMemoryEntry { id, userId,
  orgId, ciphertext, iv, createdAt, updatedAt, expiresAt }`. Texte, catégorie et conversation
  d'origine **dans le chiffré** ; en clair seulement les dates et la longueur.
- Runtime : `MK` lui parvient comme une entrée de délégation de **nouveau `kind` `memory`**
  (`ref` = `userId`, version ≥ 1). Le superviseur actuel compte une entrée de `kind` inconnu comme
  inutilisable sans échouer (`vault.rs`, `add_entry`) : un runtime ancien ignore donc la mémoire
  sans casser (rétrocompatible). Le worker reçoit `MK` par le pipe, lit les souvenirs par une route
  en lecture, ne les écrit jamais : l'écriture se fait **sur l'appareil** au clic (la carte
  `propose_memory` est un élément de boîte de réception, comme un plan).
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
- Durée proposée : **1 an après la dernière modification** ou le dernier « Garder » (purge bornée
  quotidienne), effacement anticipé : suppression par l'utilisateur, **départ de l'org**, suppression
  du compte, suppression de l'org (cascade). → question D8-4.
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

**Recommandation : C.**

- Source : `synco_api/src/ai/prompt/blocks.ts` (blocs `identity`, `tools_native`, `tools_text`,
  `ask_question`, `untrusted`, `find_tools`, `steps`, `plan_mode`, `autonomous_mode`, `background`,
  `references`, `resources`, `memory`, `subagent_<profile>`, `effort_low`, `effort_high`), chaque bloc
  avec ses conditions (`regimes`, `toolFormat`, `mode`). Script `bun run ai:prompt` → JSON canonique +
  empreinte.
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

## 6. Choix du modèle par sous-tâche

### 6.1 L'existant

`aiConfig` v2 : par fournisseur activé, **un** `modelId` (`orgAiConfig.ts`, `AiProviderEntry`) ;
l'utilisateur choisit le fournisseur ; le runtime reçoit fournisseurs et modèles autorisés par
`GET /llm-policy` et les clés restent dans sa configuration (D1 = A).

### 6.2 Options

| Option | Pour | Contre |
|---|---|---|
| A. Un seul modèle pour tout | Rien à faire | Sous-agents et compactage au prix du gros modèle |
| **B. Paliers** `main` / `light` par fournisseur, choisis par sous-tâche | Coût divisé sur les lectures ; prévisible ; l'admin garde la main | Un réglage de plus pour l'admin (facultatif) |
| C. Routeur automatique (classifieur) | « Magique » | Coût et comportement imprévisibles, un appel de plus, difficile à expliquer |
| D. L'agent choisit un nom de modèle libre | Souple | Le modèle choisirait le plus cher ; contournement des choix de l'admin |

**Recommandation : B.**

- `AiProviderEntry.lightModelId?` (nouveau, facultatif) ; lecture de l'ancien format sans le champ
  (palier `light` = `main`), écriture du nouveau (règle de rétrocompatibilité).
- Usages du palier `light` par défaut : sous-agents `reader` et `analyst`, compactage (§4.1), titre de
  conversation s'il est généré. `main` : agent principal, sous-agent `web` (choisir les sources demande du jugement),
  et tout `spawn_subagent` avec `tier: "main"` (permis, compté dans les plafonds).
- **Même fournisseur** que la conversation : l'utilisateur a choisi à qui il envoie ses données ;
  un sous-agent ne l'envoie pas ailleurs (RGPD, sous-traitant attendu).
- Mode local WebGPU : un seul modèle chargé à la fois → `light` = `main`. Passerelle (Ollama) :
  `lightModelId` possible (deux modèles Ollama).
- **Mandataire** (10 §4) : vérifier que `model` dans le corps de `POST /chat/completions` est l'un des
  modèles autorisés pour ce fournisseur (`main` ou `light` de `llm-policy`) ; sinon `proxy_model_forbidden`.
  Aujourd'hui rien n'empêche un worker de demander un autre modèle du même compte fournisseur.

### 6.3 Effort de raisonnement

`reasoningEffort` de l'org s'applique au palier `main` ; le palier `light` tourne en `low`.

### 6.4 Coût

Tokens seulement (PC79) ; ventilation par palier et par modèle dans les statistiques (PC51) ; le
plafond de la conversation (2 M tokens) couvre parent + enfants + compactage.

---

## 7. Récapitulatif des données nouvelles

| Donnée | Où | Chiffrement | Durée | Catalogue |
|---|---|---|---|---|
| Étapes (`update_steps`) | transcript | `CK` | conversation | `ai.sessions` (existant) |
| Références de ressources | transcript | `CK` | conversation | `ai.sessions` |
| Résultat d'un sous-agent | transcript du parent | `CK` | conversation | `ai.sessions` |
| Transcript d'un sous-agent | **nulle part** (mémoire du worker enfant) | — | durée de l'enfant | — |
| Résumé de compactage | transcript | `CK` | conversation | `ai.sessions` |
| Souvenirs | `AiMemoryEntry` | `MK` (E2EE) | 1 an sans modification (D8-4) | **`ai.memory` (nouveau)** |
| Clé de mémoire | `AiMemoryKey` + entrée de délégation `memory` | FC4 / délégation | vie de la mémoire | **`ai.memoryKeys` (nouveau)** ; `ai.delegations` (existant) |
| Proposition de souvenir en attente | `AiChatInboxItem` | `CK` | comme la boîte | `ai.inbox` (existant) |
| `lightModelId` | `aiConfig` de l'org | comme aujourd'hui | vie de l'org | entrée de config existante |

---

## 8. Invariants testables (chaque sous-lot écrit le test qui échoue sans la protection)

| Invariant | Sous-lot |
|---|---|
| Un enfant ne reçoit jamais `CK`, `MK`, une clé hors `refs` ou hors délégation du parent | L17-sub-rt |
| Un enfant n'a jamais à la fois une clé et le proxy web | L17-sub-rt |
| Une `signed_request` d'enfant hors liste de lecture est refusée par le superviseur | L17-sub-rt |
| Un enfant ne peut pas lancer d'enfant ; le 4ᵉ enfant simultané attend ; le 9ᵉ du tour est refusé | L17-sub-rt |
| Les tokens d'un enfant sont imputés au budget du parent ; budget épuisé → enfant arrêté | L17-sub-rt |
| Le mandataire refuse un `model` hors `main`/`light` autorisés | L17-model |
| Une ressource hors délégation n'est jamais lue ; une ressource dont l'utilisateur a perdu l'accès est refusée | L17-res |
| Aucun souvenir n'est écrit sans action de l'appareil ; un worker ne peut pas écrire `AiMemoryEntry` | L17-mem-api |
| Une enveloppe `MK` copiée vers un autre utilisateur ou une autre org ne s'ouvre pas | L17-mem-api / app |
| L'empreinte du prompt copié dans l'app et le runtime égale celle de la source | L17-prompt |
| Un runtime sans support du `kind` `memory` reste fonctionnel | L17-mem-rt |

---

## 9. Tensions et points à surveiller

1. **Descriptions d'outils servies par l'API** : elles sont du prompt contrôlé par le serveur ; un
   serveur malveillant peut déjà orienter l'agent par là. §5 n'étend pas cette confiance au prompt
   lui-même ; durcissement possible plus tard (manifeste signé, empreinte affichée).
2. **Capacité du runtime** (D6 : 8 workers) : les enfants consomment des places ; à 1 000 membres,
   un runtime au plafond par défaut se sature vite. La réserve de moitié (§2.5) protège les
   conversations ; le dimensionnement recommandé (09 §2) doit compter les enfants.
3. **Exception de relance** (§2.6) : relancer un `spawn_subagent` interrompu contredit en apparence 08
   §5 ; elle ne vaut que parce que l'enfant est en lecture seule. Si D8-1 retient B ou C, l'exception
   tombe.
4. **Recherche sémantique** : l'index `EncryptedSearchIndex` contient déjà des vecteurs, mais le
   runtime ne sait pas vectoriser une requête ; ne pas promettre de recherche sémantique en arrière-plan
   avant le lot de mesure (§3.3-5).
5. **Mémoire et régime `server`** : les souvenirs injectés passent en clair par l'API, comme le reste
   de la conversation dans ce régime ; à écrire sur la page « Mes données ».
6. **`read_support_ticket` (W)** du catalogue L14 §5.1 suppose une lecture par le runtime alors que
   les clés de support ne sont jamais déléguées (03 §2) : hors L16, signalé pour cohérence.
7. L14 §6.4 dit qu'un sous-agent reçoit un sous-ensemble **par domaine** du manifeste : compatible,
   L16 le resserre (lecture seule, profils).

---

## 10. Découpage proposé de L17

| Sous-lot | Contenu | Dépôts | Dépend de | Modèle | Revue |
|---|---|---|---|---|---|
| **L17-spec** | Figer après la porte F : amendements de 05 (trames `steps`, `subagent`), 06 (trames `child_*`), 08 (états enfants), 09 (plafonds §2.5), 10 (contrôle `model`, profil cgroup enfant), 03 (`kind` `memory`), 07 (modèles mémoire) ; vecteurs `prompt-cases.json`, `memory-envelope.json` | runtime (docs), api (vibe) | porte F | Opus | orchestrateur |
| **L17-prompt** | Source unique des blocs, générateur, copies app/runtime, tests d'empreinte et de cas ; suppression du prompt hérité ; réécriture du bloc confidentialité | api, app, runtime | L17-spec | Sonnet | Opus (texte du prompt) |
| **L17-model** | `lightModelId` (aiConfig, lecture ancien format), `llm-policy` avec paliers, contrôle `model` au mandataire, palier dans les statistiques, réglage admin | api, runtime, app | L17-spec | Sonnet | Opus (mandataire) |
| **L17-steps** | Outil `update_steps` (worker, `clientAgent.ts`, régime `server`), trame `steps`, carte et dock | runtime, app, api (manifeste) | L17-prompt | Sonnet (+ design-taste-frontend pour l'UI) | Sonnet |
| **L17-ctx** | Compactage du contexte (runtime et local), évènement `compaction` | runtime, app | L17-model | Sonnet | Opus |
| **L17-res** | Ressources : `contextRefs` étendu (20), sélecteur `@` et « Joindre » paginés, fiches, `read_resource`, `search_in_resource` (index chiffré, lots de 500), refus des MP en runtime | api, app, runtime | L17-prompt | Sonnet | **Opus sécurité** (périmètre P5, droits à la lecture) |
| **L17-sub-rt** | Superviseur : `child_spawn`, profils, sous-ensembles de clés et d'outils, liste de routes en lecture, règle des deux, plafonds, file équitable, cgroup enfant, imputation au budget ; worker : `spawn_subagent`, mode enfant, relance | runtime | L17-model, L17-res | **Opus** | **Opus sécurité** + tests d'invariants §8 |
| **L17-sub-app** | Cartes « Sous-tâche », flux en direct, statistiques, dashboard runtime (sous-sessions) | app, runtime (dashboard) | L17-sub-rt (trames figées) | Sonnet (+ design-taste-frontend) | Sonnet |
| **L17-mem-api** | `AiMemoryKey`, `AiMemoryEntry`, routes, `kind` `memory` dans les délégations, purge (1 an, départ d'org), catalogue `ai.memory` / `ai.memoryKeys`, export | api | L17-spec | Sonnet | **Opus sécurité** (enveloppe, AAD, droits) |
| **L17-mem-app** | Génération et enveloppe de `MK`, onglet « Mémoire », carte `propose_memory`, injection en local et en régime `server`, « Mes données » | app | L17-mem-api | Sonnet (+ design-taste-frontend) | Opus (crypto) |
| **L17-mem-rt** | Lecture de `MK` et des souvenirs par le worker, injection, sélection lexicale, test `forget-user` | runtime | L17-mem-api | Sonnet | Sonnet |
| **L17-recette** | Recette de bout en bout (checklist manuelle navigateur et runtime), revue d'ensemble | tous | tous | Opus | utilisateur |

Parallélisme : `L17-prompt` et `L17-model` puis `L17-mem-api` peuvent partir ensemble après
`L17-spec` ; `L17-steps`, `L17-ctx`, `L17-res` ensuite ; `L17-sub-rt` en dernier côté runtime.
Chaque sous-lot : `prisma db push` laissé à l'utilisateur (PC108) quand le schéma change.

---

## 11. Décisions pour la porte F (D8)

Questions posées au fondateur, chacune avec la recommandation.

**D8-1. Que peut faire un sous-agent ?**
Un sous-agent est un assistant secondaire que Synco AI lance pour lire ou chercher en parallèle.
- A. **Lire seulement** (lire des salons, des fichiers, chercher sur le web) et rendre un résumé ;
  toute modification reste proposée par l'agent principal dans le plan que vous validez.
- B. Lire, et préparer des actions que l'agent principal ajoute à son plan.
- C. Les mêmes droits que l'agent principal.
→ **Recommandé : A.** Plus simple à comprendre, et un message piégé lu par un sous-agent ne peut
rien déclencher.

**D8-2. Les sous-agents en mode local (dans le navigateur) ?**
- A. **Non en v1** : seulement avec le serveur IA de l'organisation ; en local, l'agent lit lui-même,
  une chose après l'autre.
- B. Une version simplifiée en local, sous-tâches l'une après l'autre, sans isolation.
→ **Recommandé : A**, B plus tard si le besoin apparaît.

**D8-3. Synco AI doit-il se souvenir de vous d'une conversation à l'autre ?**
- A. Non, chaque conversation repart de zéro.
- B. **Oui, mais seulement ce que vous validez** : vous dites « retiens que… » ou l'agent propose
  et vous cliquez « Retenir » ; tout est visible et effaçable dans vos réglages, chiffré de bout en bout.
- C. Oui, automatiquement, comme certaines IA grand public.
→ **Recommandé : B.** C ouvre la porte à un message piégé qui s'installerait durablement.

**D8-4. Combien de temps garder un souvenir ?**
- A. Tant que vous ne l'effacez pas.
- B. **1 an après sa dernière modification**, avec un bouton « Garder » pour le prolonger ;
  effacé aussi si vous quittez l'organisation.
- C. 6 mois, même règle.
→ **Recommandé : B** (principe RGPD : effacer dès que ce n'est plus utile).

**D8-5. Un modèle « léger » pour les petites sous-tâches ?**
- A. Un seul modèle pour tout.
- B. **L'admin peut choisir, pour chaque fournisseur, un modèle léger et moins cher**, utilisé pour
  les lectures et les résumés ; sans choix, le modèle habituel sert partout. Jamais un autre
  fournisseur que celui de la conversation.
- C. Un choix automatique par Synco selon la difficulté.
→ **Recommandé : B.**

**D8-6. Joindre à une conversation de fond un message privé (MP) ?**
Le serveur IA de l'organisation n'a jamais accès à vos MP.
- A. **Refusé** en arrière-plan ; possible seulement en conversation locale.
- B. Permis : votre appareil copie le contenu du MP dans la conversation, après un avertissement.
→ **Recommandé : A.** Un MP contient les mots d'une autre personne, qui n'a pas consenti à ce qu'un
serveur les lise.
