# Recette manuelle de L17 (mode agentique)

À dérouler **à la main**, dans Firefox, avec un **vrai runtime** appairé (installation : [`recette-porte-c.md`](recette-porte-c.md)).
Chaque ligne : ce qu'on fait, puis **→** ce qu'on doit voir. Cocher, et noter tout écart à côté.
Spécification : [`plan/15-agentique.md`](plan/15-agentique.md). Revue d'ensemble : entrée « L17-recette » de [`journal.md`](journal.md).

Date : ______  Runtime (commit) : ______  API : ______  App : ______  Fournisseurs testés : ______

## 0. Préparation

- [ ] Org de test : un admin **A**, un membre **B**. Runtime appairé, A et B lui ont délégué leurs clés.
- [ ] Deux fournisseurs de l'org activés et configurés dans le runtime (`[llm.providers.*]`), par exemple OpenAI et Mistral.
- [ ] Réglages Synco AI de l'org → sous le fournisseur principal, remplir « Modèle économique » et « Modèle puissant ». → Enregistré ; à la relecture, les deux champs sont là.
- [ ] Ouvrir un second onglet sur le journal du runtime : `podman logs -f synco-ai-runtime 2>&1 | grep -E 'compacted|compaction_failed|child_|model_forbidden'`.
- [ ] **Politiques fermées par défaut** : Paramètres → Sécurité Synco AI. → « Fournisseurs IA privés » est sur « Personne ». Aucune carte « Sous-agents » ni « Mémoire » n'existe (défaut D2 de la revue).
- [ ] Sans rien ouvrir : dans une conversation de fond, demander « lance une sous-tâche pour résumer #général ». → L'agent ne lance rien (l'outil n'existe pas pour lui) et le fait sans erreur.
- [ ] Ouvrir les politiques par la conversation (contournement de D2) : demander à Synco AI « ouvre les sous-agents et la mémoire à tous les membres ». → Une carte de plan avec une **section rouge** « Ceci augmente ce que Synco AI peut faire » ; rien n'est fait avant le clic ; après validation, la politique est ouverte (vérifier dans le journal des politiques).

## 1. Prompt et modèles

- [ ] Conversation de fond, effort « bas » puis « haut » dans les réglages IA. → Les réponses changent de style (courtes / raisonnées). Aucune phrase « données 100 % locales ».
- [ ] Demander une sous-tâche de difficulté évidente (« résume ce court texte : … »). → La carte « Sous-tâche » affiche le **modèle économique**.
- [ ] Demander une analyse longue et difficile. → La carte affiche le **modèle puissant** (ou le principal si aucun n'est posé).
- [ ] Le tour principal garde toujours le modèle choisi par l'utilisateur, jamais un autre palier.

## 2. Étapes et compactage

- [ ] Demander un travail en plusieurs étapes (« lis 3 salons, croise avec les tâches en retard, propose un plan »). → Carte « Étapes » en tête du tour, mise à jour en place ; le dock affiche « étape n/m ».
- [ ] Prolonger la conversation jusqu'au compactage (longs messages collés, environ 30 000 mots au total). → Journal : `compacted`. La conversation continue ; l'agent se souvient de la demande initiale ; aucun résumé n'apparaît comme une réponse de l'assistant.
- [ ] Après le compactage, demander « quelles actions as-tu déjà faites ? ». → Il ne cite que des actions réellement faites.
- [ ] Recharger la page, reprendre. → Même contexte, pas de nouveau compactage tout de suite.

## 3. Ressources et extrait de MP (conversation de fond)

- [ ] Bouton « Joindre » → un salon, un fichier texte, une tâche. → Trois puces ; l'agent répond sur leur contenu en les lisant (`read_resource`, `search_in_resource` visibles dans les étapes d'outil).
- [ ] Joindre un salon dont B n'est pas membre, depuis le compte B. → Impossible à choisir, ou lecture refusée et dite comme telle ; aucun contenu inventé.
- [ ] Retirer l'accès de B à un salon déjà joint, puis redemander. → Lecture refusée.
- [ ] Joindre 20 ressources sur plusieurs messages, puis une 21ᵉ. → Refus « 20 au plus », même après rechargement de la page.
- [ ] « Joindre » → Messages privés → choisir une plage. → Avertissement avec case non cochée qui nomme l'autre personne et le fournisseur ; sans la case, rien ne part.
- [ ] Après l'envoi, demander « résume cet échange ». → Réponse correcte ; l'agent ne prétend pas connaître le reste du MP.
- [ ] **Compactage avec pièces jointes** (défaut D5) : joindre 3 ressources tôt, puis forcer un compactage (§2), puis demander de relire la 1ʳᵉ ressource. → Attendu : il la retrouve. Noter s'il l'a oubliée.

## 4. Mémoire

- [ ] Réglages IA → onglet « Mémoire » → ajouter « Réponds-moi en tableaux ». → Souvenir listé avec sa date d'expiration (dans 1 an).
- [ ] **MK écrite par l'app, lue par le worker** : nouvelle conversation **de fond**, demander une comparaison. → Réponse en tableau ; mention « 1 souvenir utilisé ».
- [ ] Demander « retiens que mon équipe est #ops ». → Attendu : une carte « Retenir » (outil `propose_memory`, ajouté par L17-fix) ; cliquer écrit le souvenir, ne pas cliquer n'écrit rien. Vérifier aussi que, mémoire éteinte ou politique fermée, l'agent n'appelle pas l'outil.
- [ ] Éteindre « Utiliser ma mémoire ». Attendre 1 minute, nouvelle conversation de fond. → Plus de tableau imposé, aucune mention de souvenir.
- [ ] **Régime server avec mémoire** : rallumer, conversation **non** de fond avec OpenAI/Mistral/Gemini. → Réponse en tableau ; recharger la conversation : le bloc mémoire n'apparaît nulle part dans l'historique.
- [ ] « Tout effacer ». → Liste vide ; la conversation suivante n'utilise plus rien.
- [ ] B quitte l'org puis y revient. → Sa mémoire de cette org est vide, et il peut en créer une nouvelle.
- [ ] Fermer la politique Mémoire (par la conversation). → L'onglet le dit ; le runtime n'injecte plus rien.

## 5. Sous-agents (vrai enfant, vrai superviseur)

- [ ] Demander « résume #général et #projet en parallèle avec des sous-tâches ». → Deux cartes « Sous-tâche » (profil Synco, modèle, état, durée, tokens), flux en direct dépliable ; journal `child_started` ×2.
- [ ] Pendant qu'elles tournent : dashboard du runtime. → Sous-sessions visibles (CPU, RAM, durée), aucun contenu.
- [ ] Une sous-tâche qui propose une modification (« prépare les tâches de rattrapage »). → Les actions apparaissent dans **la carte du plan du parent** ; rien n'est créé avant validation.
- [ ] Sous-tâche web (accès web ouvert et activé), avec un nom de salon dans la tâche. → Refus « fais cette recherche toi-même » ; sans donnée de l'org, la recherche passe.
- [ ] « Arrêter » pendant une sous-tâche. → Tout s'arrête ; la carte passe « annulée ».
- [ ] Tuer le runtime (`podman kill`) pendant une sous-tâche, puis redémarrer. → La sous-tâche est marquée « résultat inconnu », **jamais relancée seule**.
- [ ] Demander 10 sous-tâches dans un tour. → Au plus 8 ; l'agent continue seul pour le reste.

## 6. Carte d'accord (autre fournisseur) et repli

- [ ] Demander « fais cette sous-tâche avec Mistral, modèle <modèle de la liste> ». → Carte « Synco AI voudrait utiliser Mistral / … » avec 4 choix.
- [ ] « Autoriser une fois ». → La sous-tâche tourne sur Mistral (carte « Sous-tâche ») ; une 2ᵉ demande identique redemande l'accord.
- [ ] « Refuser ». → La sous-tâche tourne sur le fournisseur de la conversation ; le résultat le dit.
- [ ] « Toujours autoriser », puis Réglages IA → « Fournisseurs autorisés pour les sous-tâches » → retirer. → Une nouvelle demande rouvre la carte.
- [ ] Demander un modèle hors de la liste de l'admin. → Refus immédiat, pas de carte.
- [ ] Demander un **fournisseur personnel** pour une sous-tâche. → Refus, pas de carte (PC143).

## 7. Fournisseurs personnels

- [ ] Ouvrir la politique « Fournisseurs IA privés » à B. B ajoute sa clé OpenAI. → Avertissement à cocher ; la clé n'est jamais réaffichée.
- [ ] B l'utilise dans une conversation **non** de fond. → Fonctionne. Bascule en fond. → Message « En arrière-plan, Synco AI utilise <fournisseur de l'org> ».
- [ ] A bloque la ligne de B. → B voit « Fournisseur interdit par l'administrateur… » ; la clé est effacée (la débloquer redemande la clé).

## 8. Configuration par la conversation

- [ ] Demander « active le module Agenda ». → Plan validé par clic, exécuté par l'app, même en mode autonome avec « toujours accepter ».
- [ ] Coller une clé `sk-…` dans le chat. → Message bloqué, zone masquée, proposition de carte sécurisée.
- [ ] Depuis B (sans droit ORG_AI) : « ajoute Mistral ». → Refus `permission_required`, rien ne change.

## 9. Captures en page complète

- [ ] Firefox, 1440 px puis 400 px (Ctrl+Maj+M), thème clair puis sombre : conversation OrgAI avec carte Étapes, deux cartes Sous-tâche, carte d'accord et mention de souvenirs. → Rien ne déborde ; textes lisibles.
- [ ] Même chose pour le **dock** ouvert, avec une conversation « étape n/m ».

## 10. Mesure de la table de routage (§6.4)

But : vérifier que le choix automatique du modèle donne de bons résultats sans coûter trop. Sur le même fournisseur, avec les trois modèles posés.

1. Préparer 6 sous-tâches : 2 faciles (résumer un court message, extraire des dates), 2 moyennes (résumer un salon d'une semaine, croiser deux listes), 2 difficiles (analyser un long document, comparer trois propositions).
2. Pour chacune, demander à l'agent de la confier à une sous-tâche. Noter dans le tableau : la difficulté donnée par l'agent (visible dans l'appel `spawn_subagent`), le modèle de la carte, les tokens, la durée, et la qualité (1 mauvais, 2 correct, 3 bon).
3. Refaire les 2 faciles en demandant « difficulté moyenne » : comparer qualité et tokens.

| Sous-tâche | Difficulté donnée | Modèle | Tokens | Durée | Qualité |
|---|---|---|---|---|---|
| | | | | | |

Lecture : une note 1 avec le modèle économique → la table est trop optimiste pour ce cas ; des notes 3 partout avec beaucoup de tokens au modèle puissant → elle est trop prudente. Ne changer la table du §6.4 qu'avec ces chiffres. Remarque : le plafond de tokens du modèle puissant n'est pas appliqué aujourd'hui (défaut D4) ; le compactage utilise le modèle principal, pas l'économique.
