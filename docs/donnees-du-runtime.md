# Données du runtime (RGPD)

Public : l'administrateur d'un Synco AI Runtime **auto-hébergé**. Spécification : C2 §2.7 (ligne 72, `ext.runtime`) et §12.

**Qui est responsable ?** L'organisation qui héberge le runtime. Elle choisit la machine, les sauvegardes et la durée de
conservation ; Synco n'a aucun accès à ce disque. Elle répond donc aux demandes d'accès et d'effacement pour ce qui y est
gardé [À VALIDER PAR UN JURISTE]. La commande `privacy forget-user` (ci-dessous) en est l'outil.

## Ce qui est gardé, où, combien de temps

Tout est dans le répertoire d'état (`state_dir` de la configuration), droits `0600`. Aucun texte de conversation, aucun
fichier, aucune clé de salon, aucune clé privée d'utilisateur n'y figure : seulement des identifiants et des compteurs.

| Fichier | Contenu lié à une personne | Durée | Effacé par `forget-user` |
|---|---|---|---|
| `dashboard/history-AAAA-MM-JJ.jsonl` | une ligne par exécution : `userId`, conversation, fournisseur, modèle, compteurs (jetons, coût, ressources), états | `dashboard.retention_days` (défaut 90 j, max 3650), purge automatique à l'ouverture | oui, lignes de la personne |
| `authorizations.json` | conversation → (`userId`, `authId`) | tant que la conversation est autorisée ; vidé au désappairage | oui |
| `user-pins.json` | clé **publique** de signature épinglée de la personne (TOFU) | indéfinie | oui |
| `member-rsa-pins.json` | empreintes (SHA-256) de la clé publique de chiffrement de la personne (RSA, ou ML-KEM-1024 pour un compte v5), par org : épingles actives, **archivées** (inactives depuis 180 j), clé refusée en attente | indéfinie ; plafond par org | oui, actives et archivées, toutes orgs |
| `created_threads.json` (scellé HMAC) | salon créé → (`userId`, délégation) | jusqu'au désappairage ; plafond 10 000 | oui |
| `envelope_repairs.json` (scellé HMAC) | réparation en attente : salon, `userId`, délégation | 30 j au plus ; vidé au désappairage | oui |
| `*.rejected` | copie d'un fichier scellé refusé (altéré, autre org) | jusqu'à suppression à la main | oui, fichier entier s'il cite la personne (altéré, non réécrivable) ; les autres sont gardés |

**En mémoire seulement** (jamais sur disque, perdu à l'arrêt) : délégations et clés de salon ouvertes, tickets, alertes du
dashboard. À la révocation d'une délégation, le runtime efface déjà les clés de sa mémoire.

**Hors du runtime** : les sauvegardes du répertoire d'état, les journaux du système (`journald`, redirections) et le
fournisseur LLM choisi par l'org. Ils suivent leur propre rotation ; l'org doit les traiter (une sauvegarde faite avant
l'effacement contient encore les données). Les journaux du runtime ne portent que des codes et des identifiants.

## Effacer les données d'une personne

```sh
synco-ai-runtime [--config <fichier>] privacy forget-user <userId> --dry-run   # simulation
synco-ai-runtime [--config <fichier>] privacy forget-user <userId>             # effacement
```

- `<userId>` : l'identifiant Synco de la personne (celui qui figure dans l'historique du dashboard).
- `--dry-run` : montre ce qui serait effacé, par fichier, en **nombres** seulement (jamais de contenu), sans rien écrire.
  Elle fonctionne aussi quand le superviseur tourne (lecture seule).
- **Le superviseur doit être arrêté** pour l'effacement réel. Il tient un verrou exclusif (`state.lock`) pendant toute sa
  vie ; la commande le prend aussi et refuse sinon (« le superviseur tourne »). Raison : le superviseur n'a pas d'interface
  d'administration locale, et réécrire ses fichiers pendant qu'il tourne perdrait des données (il réécrit tout l'état).
  Procédure : arrêter le service, lancer la commande, redémarrer.
- Chaque fichier est réécrit de façon atomique (fichier temporaire, `fsync`, renommage) ; les fichiers scellés gardent un
  MAC valide (la commande descelle les clés, comme `pair` : phrase de passe ou `systemd-creds`). Un fichier scellé altéré
  n'est **pas** modifié et est signalé.
- **Idempotente** : la relancer ne change rien ; un identifiant inconnu n'efface rien et le dit.
- Journal : une ligne `privacy_forget_user` avec l'identifiant demandé et des nombres. Rien d'autre.

### Conséquence : les épingles (TOFU)

Effacer `user-pins.json` et `member-rsa-pins.json` retire la **mémoire** de la clé de la personne. Au prochain contact,
la clé servie par l'API est épinglée de nouveau, sans comparaison avec l'ancienne : un changement de clé survenu entre
l'effacement et ce contact ne serait pas détecté (même limite que le tout premier contact). La commande l'affiche quand
elle efface des épingles. À faire seulement quand la personne a quitté l'org ou l'a demandé ; sinon, préférer attendre.

### Ce que la commande ne fait pas

- Elle n'efface pas les sauvegardes ni les journaux système.
- Elle ne supprime pas le compte côté Synco : c'est le rôle de l'API (suppression de compte).
- Elle ne touche pas aux conversations : leur contenu est chez Synco (chiffré de bout en bout), pas dans le runtime.
