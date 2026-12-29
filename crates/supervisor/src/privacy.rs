//! `privacy forget-user <userId>` : efface les données d'une personne gardées par le runtime
//! (RGPD, spécification C2 §2.7 et §12 ; docs/donnees-du-runtime.md).
//!
//! Inventaire des données **par utilisateur** que le runtime persiste dans son répertoire d'état :
//!
//! | fichier | contenu lié à la personne | effacement |
//! |---|---|---|
//! | `dashboard/history-*.jsonl` | une ligne par exécution (`userId`, conversation, compteurs) | lignes retirées |
//! | `authorizations.json` | conversation → (`userId`, `authId`) | entrées retirées |
//! | `user-pins.json` | clé de signature épinglée (publique) | épingle retirée |
//! | `member-rsa-pins.json` | empreintes des clés de chiffrement épinglées (RSA ou ML-KEM), actives et archivées, par org | épingles retirées |
//! | `created_threads.json` (scellé) | salon → (`userId`, délégation) | entrées retirées |
//! | `envelope_repairs.json` (scellé) | réparations en attente (salon, `userId`, délégation) | entrées retirées |
//!
//! Le reste (délégations, clés de salon) n'existe qu'en mémoire du superviseur et des workers.
//!
//! Sûreté : le superviseur tient `state.lock` ([`crate::state_lock`]) ; l'outil le prend aussi et
//! **refuse** de réécrire tant que le superviseur tourne (il n'a pas d'interface d'administration
//! locale ; réécrire dessous perdrait des données). Chaque fichier est réécrit par écriture
//! atomique ([`crate::seal::write_atomic`]) ; les fichiers scellés gardent un MAC valide. Un fichier
//! scellé altéré n'est pas touché. Idempotent. `dry_run` : lecture seule, aucun contenu rendu.

use std::path::Path;

use runtime_protocol::ids::is_identifier;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::created_threads::{CREATED_THREADS_FILE, CreatedThread};
use crate::dashboard::history::{HISTORY_DIR, parse_file_name};
use crate::error::{Error, Result};
use crate::keys::RuntimeKeys;
use crate::member_pins::MemberPinStore;
use crate::pins::PinStore;
use crate::repair_queue::{REPAIRS_FILE, Stored};
use crate::sealed_file::{Loaded, MacKey, SealedFile};
use crate::state::AuthStore;

use std::collections::BTreeMap;

/// Ce qui a été (ou serait) effacé : des **nombres** seulement, jamais de contenu.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Report {
    /// Lecture seule : rien n'a été écrit.
    pub dry_run: bool,
    /// Lignes d'historique des exécutions.
    pub history_runs: usize,
    /// Lignes d'historique illisibles mais citant l'identifiant (retirées par prudence).
    pub history_unreadable: usize,
    /// Fichiers d'historique concernés.
    pub history_files: usize,
    /// Entrées de `authorizations.json`.
    pub authorizations: usize,
    /// Épingle de clé de signature (`user-pins.json`).
    pub sign_pins: usize,
    /// Épingles RSA actives.
    pub rsa_pins_active: usize,
    /// Épingles RSA archivées.
    pub rsa_pins_archived: usize,
    /// Salons du registre des salons créés.
    pub created_threads: usize,
    /// Réparations d'enveloppe en attente.
    pub repairs: usize,
    /// Fichiers scellés altérés, laissés tels quels.
    pub tampered: Vec<&'static str>,
    /// Fichiers `*.rejected` (mis de côté, altérés) qui citent la personne : effacés en entier.
    pub rejected_files: Vec<String>,
}

impl Report {
    /// Total des éléments effacés (ou à effacer).
    #[must_use]
    pub fn total(&self) -> usize {
        [
            self.history_runs,
            self.history_unreadable,
            self.authorizations,
            self.sign_pins,
            self.rsa_pins_active,
            self.rsa_pins_archived,
            self.created_threads,
            self.repairs,
            self.rejected_files.len(),
        ]
        .iter()
        .fold(0usize, |a, b| a.saturating_add(*b))
    }

    /// Texte du rapport (nombres et noms de fichiers seulement).
    #[must_use]
    pub fn lines(&self, user_id: &str) -> Vec<String> {
        let verb = if self.dry_run { "serait effacé" } else { "effacé" };
        let mut v = vec![if self.dry_run {
            format!("Simulation (--dry-run) pour {user_id} : rien n'est écrit.")
        } else {
            format!("Effacement des données de {user_id}.")
        }];
        let mut row = |label: &str, n: usize| v.push(format!("  {label:<46} {n} {verb}"));
        row("dashboard/history-*.jsonl : exécutions", self.history_runs);
        row("dashboard/history-*.jsonl : lignes illisibles", self.history_unreadable);
        row("authorizations.json : autorisations", self.authorizations);
        row("user-pins.json : épingle de clé de signature", self.sign_pins);
        row("member-rsa-pins.json : épingles actives", self.rsa_pins_active);
        row("member-rsa-pins.json : épingles archivées", self.rsa_pins_archived);
        row("created_threads.json : salons créés", self.created_threads);
        row("envelope_repairs.json : réparations en attente", self.repairs);
        v.push(format!("  Fichiers d'historique concernés : {}", self.history_files));
        for f in &self.tampered {
            v.push(format!("  ATTENTION : {f} est altéré (MAC invalide) : laissé tel quel."));
        }
        for f in &self.rejected_files {
            v.push(format!("  {f} (fichier refusé, altéré, citant cette personne) : fichier entier {verb}."));
        }
        if self.sign_pins.saturating_add(self.rsa_pins_active).saturating_add(self.rsa_pins_archived) > 0 {
            v.push("  Conséquence : sans épingle, la vérification TOFU repart de zéro pour cette personne. La clé servie par l'API sera de nouveau épinglée au prochain contact, sans comparaison avec l'ancienne : un changement de clé survenu entre-temps ne sera pas détecté.".into());
        }
        if self.total() == 0 {
            v.push("  Rien à effacer pour cet identifiant (déjà fait, ou jamais vu).".into());
        }
        v
    }
}

/// Valide l'identifiant demandé (même alphabet que les identifiants de l'API).
pub fn validate_user_id(user_id: &str) -> Result<()> {
    if is_identifier(user_id) { Ok(()) } else { Err(Error::Config("identifiant d'utilisateur invalide".into())) }
}

/// Des fichiers scellés existent : il faut desceller les clés pour les réécrire.
#[must_use]
pub fn needs_keys(state_dir: &Path) -> bool {
    state_dir.join(CREATED_THREADS_FILE).exists() || state_dir.join(REPAIRS_FILE).exists()
}

/// Efface (ou, en `dry_run`, compte) les données de `user_id`. `keys` : requis seulement si un fichier
/// scellé existe ([`needs_keys`]).
pub fn forget_user(state_dir: &Path, keys: Option<&RuntimeKeys>, user_id: &str, dry_run: bool) -> Result<Report> {
    validate_user_id(user_id)?;
    if !state_dir.is_dir() {
        return Err(Error::Io("répertoire d'état introuvable".into()));
    }
    // Écriture : exclusive, refusée tant que le superviseur tourne. Simulation : lecture seule.
    let _lock = if dry_run {
        None
    } else {
        Some(crate::state_lock::try_acquire(state_dir)?.ok_or_else(|| {
            Error::Config(
                "le superviseur tourne (state.lock tenu) : l'arrêter, lancer la commande, puis le redémarrer. Réécrire ses fichiers pendant qu'il tourne perdrait des données.".into(),
            )
        })?)
    };
    let mut r = Report { dry_run, ..Report::default() };

    scrub_history(&state_dir.join(HISTORY_DIR), user_id, dry_run, &mut r)?;

    let auths = AuthStore::open(state_dir)?;
    let mut auths = auths;
    r.authorizations = if dry_run { auths.count_user(user_id) } else { auths.forget_user(user_id)? };

    let mut pins = PinStore::open(state_dir)?;
    r.sign_pins =
        if dry_run { usize::from(pins.get(user_id).is_some()) } else { usize::from(pins.forget_user(user_id)?) };

    let mut member = MemberPinStore::open(state_dir)?;
    let (a, b) = if dry_run {
        member.user_footprint(user_id)
    } else {
        let c = member.forget_user(user_id);
        member.flush()?;
        c
    };
    r.rsa_pins_active = a;
    r.rsa_pins_archived = b;

    for name in [CREATED_THREADS_FILE, REPAIRS_FILE] {
        if !state_dir.join(name).exists() {
            continue;
        }
        let keys = keys.ok_or_else(|| Error::KeyStore(format!("clés requises pour {name}")))?;
        let outcome = if name == CREATED_THREADS_FILE {
            scrub_sealed::<BTreeMap<String, CreatedThread>>(state_dir, name, keys, dry_run, |m| {
                let before = m.len();
                m.retain(|_, t| t.user_id != user_id);
                before.saturating_sub(m.len())
            })?
        } else {
            scrub_sealed::<Vec<Stored>>(state_dir, name, keys, dry_run, |v| {
                let before = v.len();
                v.retain(|s| s.user_id != user_id);
                before.saturating_sub(v.len())
            })?
        };
        match (name == CREATED_THREADS_FILE, outcome) {
            (_, None) => {
                r.tampered.push(if name == CREATED_THREADS_FILE { CREATED_THREADS_FILE } else { REPAIRS_FILE })
            }
            (true, Some(n)) => r.created_threads = n,
            (false, Some(n)) => r.repairs = n,
        }
    }

    // Fichiers mis de côté (altérés, non réécriture propre possible) : effacés en entier s'ils citent la personne.
    if let Ok(rd) = std::fs::read_dir(state_dir) {
        let mut names: Vec<String> = rd
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| n.ends_with(".rejected"))
            .filter(|n| std::fs::read(state_dir.join(n)).is_ok_and(|b| contains(&b, user_id.as_bytes())))
            .collect();
        names.sort();
        if !dry_run {
            for n in &names {
                std::fs::remove_file(state_dir.join(n)).map_err(|e| Error::Io(format!("{n} : {}", e.kind())))?;
            }
        }
        r.rejected_files = names;
    }
    Ok(r)
}

/// Réécrit un fichier scellé sans les entrées de la personne. `None` : fichier altéré, non touché.
fn scrub_sealed<T: Serialize + DeserializeOwned>(
    state_dir: &Path,
    name: &str,
    keys: &RuntimeKeys,
    dry_run: bool,
    remove: impl FnOnce(&mut T) -> usize,
) -> Result<Option<usize>> {
    let mut file = SealedFile::new(state_dir, name, MacKey::derive(keys, name)?);
    match file.load::<T>()? {
        Loaded::Absent => Ok(Some(0)),
        Loaded::Tampered => Ok(None),
        Loaded::Sealed(mut value) => {
            let n = remove(&mut value);
            if n > 0 && !dry_run {
                file.mark_dirty();
                file.flush(&value)?;
            }
            Ok(Some(n))
        }
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// Retire des fichiers `history-*.jsonl` les lignes de la personne (réécriture atomique ; un fichier
/// vidé est supprimé). Une ligne illisible qui cite l'identifiant est retirée aussi.
fn scrub_history(dir: &Path, user_id: &str, dry_run: bool, r: &mut Report) -> Result<()> {
    let Ok(rd) = std::fs::read_dir(dir) else { return Ok(()) };
    let mut files: Vec<_> =
        rd.flatten().filter(|e| e.file_name().to_str().and_then(parse_file_name).is_some()).map(|e| e.path()).collect();
    files.sort();
    for path in files {
        let bytes = std::fs::read(&path).map_err(|e| Error::Io(format!("historique : {}", e.kind())))?;
        let mut kept: Vec<u8> = Vec::with_capacity(bytes.len());
        let (mut runs, mut unreadable) = (0usize, 0usize);
        for line in bytes.split(|b| *b == b'\n') {
            if line.is_empty() {
                continue;
            }
            match serde_json::from_slice::<serde_json::Value>(line) {
                Ok(v) if v.get("userId").and_then(|u| u.as_str()) == Some(user_id) => {
                    runs = runs.saturating_add(1);
                    continue;
                }
                Err(_) if contains(line, user_id.as_bytes()) => {
                    unreadable = unreadable.saturating_add(1);
                    continue;
                }
                _ => {}
            }
            kept.extend_from_slice(line);
            kept.push(b'\n');
        }
        let dropped = runs.saturating_add(unreadable);
        if dropped == 0 {
            continue;
        }
        r.history_runs = r.history_runs.saturating_add(runs);
        r.history_unreadable = r.history_unreadable.saturating_add(unreadable);
        r.history_files = r.history_files.saturating_add(1);
        if dry_run {
            continue;
        }
        if kept.is_empty() {
            std::fs::remove_file(&path).map_err(|e| Error::Io(format!("historique : {}", e.kind())))?;
        } else {
            crate::seal::write_atomic(&path, &kept)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::created_threads::CreatedThreadStore;
    use crate::repair_queue::{Repair, RepairQueue};

    const DAY: &str = "history-2025-11-21.jsonl";

    fn run_line(user: &str, run: &str) -> String {
        format!(
            "{{\"v\":1,\"runId\":\"{run}\",\"sessionId\":\"s-{run}\",\"userId\":\"{user}\",\"provider\":\"p\",\"model\":\"m\",\"started\":1,\"updated\":1}}\n"
        )
    }

    /// Répertoire d'état avec les six magasins, remplis pour `u1` et `u2`.
    fn setup(keys: &RuntimeKeys) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path();
        std::fs::create_dir(p.join(HISTORY_DIR)).unwrap();
        let hist = format!("{}{}{}", run_line("u1", "r1"), run_line("u2", "r2"), run_line("u1", "r3"));
        std::fs::write(p.join(HISTORY_DIR).join(DAY), hist).unwrap();
        // Un jour où seule u1 apparaît : le fichier doit disparaître.
        std::fs::write(p.join(HISTORY_DIR).join("history-2025-11-22.jsonl"), run_line("u1", "r4")).unwrap();
        // Ligne illisible citant u1.
        let mut f = std::fs::OpenOptions::new().append(true).open(p.join(HISTORY_DIR).join(DAY)).unwrap();
        std::io::Write::write_all(&mut f, b"{coupe \"userId\":\"u1\n").unwrap();
        std::fs::write(
            p.join("authorizations.json"),
            r#"{"s1":{"userId":"u1","authId":"a1"},"s2":{"userId":"u2","authId":"a2"}}"#,
        )
        .unwrap();
        std::fs::write(
            p.join("user-pins.json"),
            r#"{"v":1,"users":{"u1":{"signKey":"k1","firstSeen":1},"u2":{"signKey":"k2","firstSeen":1}}}"#,
        )
        .unwrap();
        std::fs::write(
            p.join("member-rsa-pins.json"),
            r#"{"v":2,"orgs":{"o1":{"u1":{"fingerprint":"f1","thumbprint":"t1","firstSeen":1},"u2":{"fingerprint":"f2","thumbprint":"t2","firstSeen":1}},"o2":{"u1":{"fingerprint":"f3","thumbprint":"t3","firstSeen":1}}},"archive":{"o3":{"u1":{"fingerprint":"f4","firstSeen":1,"lastSeen":2}}}}"#,
        )
        .unwrap();
        let mut ct = CreatedThreadStore::open(p, keys).unwrap();
        ct.bind_org("org");
        assert!(ct.record("t1", "u1", "d1") && ct.record("t2", "u2", "d2"));
        ct.flush().unwrap();
        let mut rq = RepairQueue::open(p, keys).unwrap();
        rq.bind_org("org");
        let _ = rq.push(Repair { thread_id: "t1".into(), user_id: "u1".into(), delegation_id: "d1".into() }, 1);
        let _ = rq.push(Repair { thread_id: "t2".into(), user_id: "u2".into(), delegation_id: "d2".into() }, 1);
        rq.flush().unwrap();
        dir
    }

    /// Instantané de tous les fichiers du répertoire d'état (nom → contenu).
    fn snapshot(dir: &Path) -> BTreeMap<String, Vec<u8>> {
        let mut m = BTreeMap::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(d).unwrap().flatten() {
                if e.path().is_dir() {
                    stack.push(e.path());
                } else if e.file_name() != crate::state_lock::LOCK_FILE {
                    m.insert(e.path().display().to_string(), std::fs::read(e.path()).unwrap());
                }
            }
        }
        m
    }

    fn residue(dir: &Path, keys: &RuntimeKeys, user: &str) -> usize {
        let r = forget_user(dir, Some(keys), user, true).unwrap();
        r.total()
    }

    #[test]
    fn effacement_complet_et_autres_utilisateurs_intacts() {
        let keys = crate::keys::generate().unwrap();
        let dir = setup(&keys);
        let r = forget_user(dir.path(), Some(&keys), "u1", false).unwrap();
        assert_eq!((r.history_runs, r.history_unreadable, r.history_files), (3, 1, 2));
        assert_eq!((r.authorizations, r.sign_pins, r.rsa_pins_active, r.rsa_pins_archived), (1, 1, 2, 1));
        assert_eq!((r.created_threads, r.repairs), (1, 1));
        assert!(r.tampered.is_empty());
        assert_eq!(residue(dir.path(), &keys, "u1"), 0, "plus rien pour u1");
        assert!(!dir.path().join(HISTORY_DIR).join("history-2025-11-22.jsonl").exists(), "fichier vidé supprimé");
        // u2 : tout est là, et les magasins se rouvrent (MAC valide).
        assert_eq!(residue(dir.path(), &keys, "u2"), 1 + 1 + 1 + 1 + 1 + 1);
        assert_eq!(CreatedThreadStore::open(dir.path(), &keys).unwrap().get("t2").unwrap().user_id, "u2");
        assert!(CreatedThreadStore::open(dir.path(), &keys).unwrap().get("t1").is_none());
        let text = std::fs::read_to_string(dir.path().join(HISTORY_DIR).join(DAY)).unwrap();
        assert_eq!(text, run_line("u2", "r2"));
        let mp = MemberPinStore::open(dir.path()).unwrap();
        assert!(mp.get("o1", "u2").is_some() && mp.get("o2", "u1").is_none() && !mp.is_archived("o1", "u1"));
        assert!(PinStore::open(dir.path()).unwrap().get("u2").is_some());
    }

    #[test]
    fn dry_run_sans_effet_et_sans_contenu() {
        let keys = crate::keys::generate().unwrap();
        let dir = setup(&keys);
        let before = snapshot(dir.path());
        let r = forget_user(dir.path(), Some(&keys), "u1", true).unwrap();
        assert!(r.dry_run && r.total() == 11);
        assert_eq!(snapshot(dir.path()), before, "aucun fichier modifié, créé ni supprimé");
        let text = r.lines("u1").join("\n");
        assert!(!text.contains("s-r1") && !text.contains("f1") && !text.contains("k1") && !text.contains("d1"));
        assert!(text.contains("serait effacé") && text.contains("TOFU"));
    }

    #[test]
    fn idempotent() {
        let keys = crate::keys::generate().unwrap();
        let dir = setup(&keys);
        forget_user(dir.path(), Some(&keys), "u1", false).unwrap();
        let after_first = snapshot(dir.path());
        let again = forget_user(dir.path(), Some(&keys), "u1", false).unwrap();
        assert_eq!(again.total(), 0);
        assert_eq!(snapshot(dir.path()), after_first);
        assert!(again.lines("u1").join("\n").contains("Rien à effacer"));
        // Identifiant inconnu : sans effet non plus.
        assert_eq!(forget_user(dir.path(), Some(&keys), "inconnu", false).unwrap().total(), 0);
        assert_eq!(snapshot(dir.path()), after_first);
    }

    #[test]
    fn superviseur_en_marche_refus_sans_ecriture() {
        let keys = crate::keys::generate().unwrap();
        let dir = setup(&keys);
        let held = crate::state_lock::try_acquire(dir.path()).unwrap().unwrap();
        let before = snapshot(dir.path());
        let err = forget_user(dir.path(), Some(&keys), "u1", false).unwrap_err();
        assert!(err.to_string().contains("superviseur tourne"), "{err}");
        assert_eq!(snapshot(dir.path()), before, "rien d'écrit");
        // La simulation, en lecture seule, reste possible.
        assert!(forget_user(dir.path(), Some(&keys), "u1", true).unwrap().total() > 0);
        drop(held);
        assert!(forget_user(dir.path(), Some(&keys), "u1", false).unwrap().total() > 0, "arrêté : l'effacement passe");
    }

    #[test]
    fn fichier_scelle_altere_non_touche_et_identifiant_invalide() {
        let keys = crate::keys::generate().unwrap();
        let dir = setup(&keys);
        let path = dir.path().join(CREATED_THREADS_FILE);
        let text = std::fs::read_to_string(&path).unwrap().replace("\"mac\":\"", "\"mac\":\"AAAA");
        std::fs::write(&path, &text).unwrap();
        let r = forget_user(dir.path(), Some(&keys), "u1", false).unwrap();
        assert_eq!(r.tampered, vec![CREATED_THREADS_FILE]);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text, "fichier altéré laissé tel quel");
        assert!(forget_user(dir.path(), Some(&keys), "../x", false).is_err());
        assert!(forget_user(dir.path(), Some(&keys), "", false).is_err());
    }

    #[test]
    fn fichiers_scelles_sans_cles_refuses() {
        let keys = crate::keys::generate().unwrap();
        let dir = setup(&keys);
        assert!(needs_keys(dir.path()));
        assert!(forget_user(dir.path(), None, "u1", false).is_err());
    }

    #[test]
    fn rejected_citant_la_personne_efface_les_autres_gardes() {
        let keys = crate::keys::generate().unwrap();
        let dir = setup(&keys);
        let mine = dir.path().join("created_threads.rejected");
        let other = dir.path().join("envelope_repairs.rejected");
        std::fs::write(&mine, r#"{"t1":{"userId":"u1"}}"#).unwrap();
        std::fs::write(&other, r#"{"t2":{"userId":"u2"}}"#).unwrap();
        let before = snapshot(dir.path());
        let r = forget_user(dir.path(), Some(&keys), "u1", true).unwrap();
        assert_eq!(r.rejected_files, vec!["created_threads.rejected".to_owned()]);
        assert_eq!(snapshot(dir.path()), before, "dry-run : rien d'effacé");
        let r = forget_user(dir.path(), Some(&keys), "u1", false).unwrap();
        assert_eq!(r.rejected_files.len(), 1);
        assert!(!mine.exists() && other.exists());
        assert!(r.lines("u1").join("\n").contains("created_threads.rejected"));
        assert!(forget_user(dir.path(), Some(&keys), "u1", false).unwrap().rejected_files.is_empty());
    }

    /// L17-mem-rt (15 §4.6) : la mémoire de l'agent ne laisse **aucune trace sur disque** : une entrée de
    /// délégation `memory` (`MK`) n'existe qu'en mémoire (coffre), donc ni le répertoire d'état ni ce que
    /// `forget-user` réécrit ne contiennent `MK` (en octets, hexadécimal ou base64) ; l'effacement de la personne
    /// ne dépend d'aucun fichier de souvenir. Le coffre, lui, efface `MK` avec la délégation de la personne
    /// (révocation, départ de l'org). Échoue si `MK` était écrite dans un des fichiers d'état.
    #[test]
    fn la_cle_de_memoire_ne_touche_jamais_le_disque_et_part_avec_la_delegation() {
        use crate::vault::{OpenDelegation, Vault};
        use runtime_protocol::pipe::KeyKind;
        use synco_e2ee::delegation::{
            self, DelegationContext, DelegationKey, EntryKind, RuntimeKexSecret, RuntimeSelf, Scope,
        };
        use synco_e2ee::ec::EcSigningKey;
        use synco_e2ee::pq::KemSecret;
        use synco_e2ee::{OsRandom, SymmetricKey};

        let mk = [0x6d_u8; 32];
        let keys = crate::keys::generate().unwrap();
        let dir = setup(&keys);
        let kex = KemSecret::generate(&mut OsRandom).unwrap();
        let fpr = "ab".repeat(32);
        let me = RuntimeSelf {
            runtime_id: "rt1",
            org_id: "org1",
            fpr_hex: &fpr,
            kex: RuntimeKexSecret::MlKem(&kex),
            max_lifetime_secs: 86_400,
        };
        let ctx = DelegationContext {
            user_id: "u1".into(),
            org_id: "org1".into(),
            runtime_id: "rt1".into(),
            delegation_id: "d1".into(),
            scope: Scope::Org,
            iat: 1_000,
            exp: 2_000,
        };
        let user = EcSigningKey::generate(&mut OsRandom).unwrap();
        let dk = DelegationKey::generate(&mut OsRandom).unwrap();
        let wrap = delegation::seal_delegation_v2(&ctx, kex.public_key(), &dk, &mut OsRandom).unwrap();
        let sig = delegation::sign_mandate(&user, &ctx, &fpr, &wrap).unwrap();
        let ct =
            delegation::seal_entry(&dk, &ctx, EntryKind::Memory, "u1", 1, &SymmetricKey::from_bytes(mk), &mut OsRandom)
                .unwrap();
        let mut d = OpenDelegation::accept(&me, 1_100, ctx, &user.public_key().unwrap(), &wrap, &sig).unwrap();
        assert!(d.add_entry("memory", "u1", 1, &ct).is_some());
        let mut vault = Vault::default();
        vault.install(d);
        assert!(vault.get("u1").unwrap().key_ids().iter().any(|k| k.kind == KeyKind::Memory));

        let needles: Vec<Vec<u8>> =
            vec![mk.to_vec(), "6d".repeat(32).into_bytes(), synco_e2ee::encoding::b64(&mk).into_bytes()];
        let leaks = |dir: &Path| snapshot(dir).values().filter(|b| needles.iter().any(|n| contains(b, n))).count();
        assert_eq!(leaks(dir.path()), 0, "MK sur disque avant l'effacement");
        let before = residue(dir.path(), &keys, "u1");
        assert!(before > 0);
        forget_user(dir.path(), Some(&keys), "u1", false).unwrap();
        assert_eq!(leaks(dir.path()), 0, "MK sur disque après l'effacement");
        assert_eq!(residue(dir.path(), &keys, "u1"), 0);
        // La délégation de la personne retirée (révocation) emporte `MK`.
        assert!(vault.remove_user("u1"));
        assert!(vault.keys_for_conversation("u1", "s", 1_100).is_none());
    }
}
