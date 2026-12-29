//! Délégations ouvertes, **en mémoire uniquement** (docs/plan/03 §9) : `DK` et clés de l'org dans
//! des types effacés à la libération (`synco-e2ee`), jamais sur disque ni dans un journal.
//!
//! Cloisonnement strict par utilisateur : chaque utilisateur a sa délégation et ses clés ; une
//! clé reçue dans la délégation de A ne sert **jamais** à une conversation de B, même si B a la même
//! clé de salon ([`Vault::keys_for_conversation`] ne lit que la délégation du propriétaire).
//!
//! Effacement : à `exp` ([`Vault::expire`]), à la révocation, au remplacement (une nouvelle
//! délégation du même utilisateur remplace l'ancienne), au désappairage ([`Vault::clear`]).

use std::collections::{BTreeMap, HashMap};

use runtime_protocol::pipe::{KeyEntry, KeyKind};
use synco_e2ee::SymmetricKey;
use synco_e2ee::delegation::{
    self, DelegationContext, DelegationKey, EntryKind, MandateMode, RuntimeSelf, ServedMandate, VerifiedMandate,
};
use synco_e2ee::identity_key::VerifyIdentity;
use zeroize::Zeroizing;

/// Nombre de maillons remontés au plus pour une demande (une page de l'API, 14 §5.1).
pub const MAX_CHAIN_STEPS: u64 = 100;

/// Pages de maillons lues au plus pour une demande de version ancienne.
pub const CHAIN_PAGES: usize = 5;

/// Identité d'une clé de l'org dans une délégation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct KeyId {
    /// Type.
    pub kind: KeyKind,
    /// Référence.
    pub reference: String,
    /// Version.
    pub version: u64,
}

/// Délégation ouverte d'un utilisateur.
pub struct OpenDelegation {
    ctx: DelegationContext,
    dk: DelegationKey,
    /// Mandat **vérifié** (v1 lu comme `plan`) : seule source du mode, jamais le champ servi.
    mandate: VerifiedMandate,
    keys: BTreeMap<KeyId, SymmetricKey>,
    cursor: Option<String>,
    entries_rejected: u64,
}

impl core::fmt::Debug for OpenDelegation {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OpenDelegation")
            .field("delegation_id", &self.ctx.delegation_id)
            .field("user_id", &self.ctx.user_id)
            .field("exp", &self.ctx.exp)
            .field("keys", &self.keys.len())
            .finish_non_exhaustive()
    }
}

impl OpenDelegation {
    /// Mandat vérifié (03 §4) puis enveloppe de tête ouverte (03 §3), **exclusivement** par
    /// `synco_e2ee::delegation::accept_delegation`, avec la seule clé de signature épinglée courante
    /// de l'utilisateur (`pins::TrustedKey`) — jamais une clé précédente.
    pub fn accept(
        me: &RuntimeSelf<'_>,
        now: u64,
        ctx: DelegationContext,
        user_sign_key: &(impl VerifyIdentity + ?Sized),
        wrap: &str,
        mandate_signature: &str,
    ) -> Result<Self, synco_e2ee::Error> {
        Self::accept_versioned(me, now, ctx, user_sign_key, wrap, mandate_signature, &ServedMandate::default())
    }

    /// [`Self::accept`] pour un mandat v1 ou v2 (03 §4.1, `accept_delegation_versioned`) : les champs
    /// servis (`mandateVersion`, `mode`, `ownerRsaSpkiHex`) ne servent qu'à reconstruire les octets
    /// signés ; le mode retenu est celui du mandat dont la signature est vérifiée.
    pub fn accept_versioned(
        me: &RuntimeSelf<'_>,
        now: u64,
        ctx: DelegationContext,
        user_sign_key: &(impl VerifyIdentity + ?Sized),
        wrap: &str,
        mandate_signature: &str,
        served: &ServedMandate<'_>,
    ) -> Result<Self, synco_e2ee::Error> {
        let (dk, mandate) =
            delegation::accept_delegation_versioned(me, now, &ctx, user_sign_key, wrap, mandate_signature, served)?;
        Ok(Self { ctx, dk, mandate, keys: BTreeMap::new(), cursor: None, entries_rejected: 0 })
    }

    /// Mandat vérifié.
    #[must_use]
    pub const fn mandate(&self) -> &VerifiedMandate {
        &self.mandate
    }

    /// Mode effectif (12 §10.3) : `auto` seulement pour un mandat **v2** `auto` **et** si la
    /// configuration l'autorise (`autonomy.allowed`) ; sinon `plan`.
    #[must_use]
    pub fn effective_mode(&self, autonomy_allowed: bool) -> MandateMode {
        if autonomy_allowed && self.mandate.version.carries_mode() && self.mandate.mode == MandateMode::Auto {
            MandateMode::Auto
        } else {
            MandateMode::Plan
        }
    }

    /// Ouvre une entrée (03 §5 : AAD recalculée depuis la délégation, `kind` en liste fermée) et la
    /// garde. Une entrée refusée est comptée (métrique sans détail), jamais fatale.
    pub fn add_entry(&mut self, kind: &str, reference: &str, version: u64, ciphertext: &str) -> Option<KeyId> {
        let opened = delegation::open_entry(&self.dk, &self.ctx, kind, reference, version, ciphertext);
        let parsed = match EntryKind::parse(kind) {
            Ok(EntryKind::Thread) => Some(KeyKind::Thread),
            Ok(EntryKind::Space) => Some(KeyKind::Space),
            Ok(EntryKind::Conv) => Some(KeyKind::Conv),
            // `MK` : `ref` = `userId` du délégant, `mkVersion` ≥ 1 (03 §2). Tout autre `ref` est inutilisable.
            Ok(EntryKind::Memory) if reference == self.ctx.user_id && version >= 1 => Some(KeyKind::Memory),
            _ => None,
        };
        match (opened, parsed) {
            (Ok(key), Some(kind)) => {
                let id = KeyId { kind, reference: reference.to_owned(), version };
                // Une seconde entrée ne remplace jamais silencieusement une clé différente déjà
                // ouverte pour la même identité : la première est gardée, le rejet est compté.
                match self.keys.get(&id) {
                    Some(existing) if existing != &key => {
                        self.entries_rejected = self.entries_rejected.saturating_add(1);
                        None
                    }
                    Some(_) => Some(id),
                    None => {
                        self.keys.insert(id.clone(), key);
                        Some(id)
                    }
                }
            }
            _ => {
                self.entries_rejected = self.entries_rejected.saturating_add(1);
                None
            }
        }
    }

    /// Mémorise le curseur de la dernière entrée lue.
    pub fn set_cursor(&mut self, cursor: Option<String>) {
        if cursor.is_some() {
            self.cursor = cursor;
        }
    }

    /// Curseur.
    #[must_use]
    pub fn cursor(&self) -> Option<&str> {
        self.cursor.as_deref()
    }

    /// `delegationId`.
    #[must_use]
    pub fn delegation_id(&self) -> &str {
        &self.ctx.delegation_id
    }

    /// Utilisateur.
    #[must_use]
    pub fn user_id(&self) -> &str {
        &self.ctx.user_id
    }

    /// Expiration.
    #[must_use]
    pub const fn exp(&self) -> u64 {
        self.ctx.exp
    }

    /// Entrées refusées.
    #[must_use]
    pub const fn entries_rejected(&self) -> u64 {
        self.entries_rejected
    }

    /// Nombre de clés.
    #[must_use]
    pub fn key_count(&self) -> usize {
        self.keys.len()
    }

    /// Chiffre sous `DK` l'entrée d'une clé de salon créée par le runtime (03 §10), version 1.
    pub fn seal_created_thread_entry(&self, thread_id: &str, key: &SymmetricKey) -> Result<String, synco_e2ee::Error> {
        delegation::seal_entry(&self.dk, &self.ctx, EntryKind::Thread, thread_id, 1, key, &mut synco_e2ee::OsRandom)
    }

    /// Clé de salon détenue (entrée `thread` de cette délégation), version donnée.
    #[must_use]
    pub fn thread_key(&self, thread_id: &str, version: u64) -> Option<&SymmetricKey> {
        self.keys.get(&KeyId { kind: KeyKind::Thread, reference: thread_id.to_owned(), version })
    }

    /// Toutes les versions détenues de la clé d'un salon, de la plus récente à la plus ancienne
    /// (`sign_message` relit le message à signer).
    #[must_use]
    pub fn thread_keys(&self, thread_id: &str) -> Vec<&SymmetricKey> {
        self.keys
            .iter()
            .rev()
            .filter(|(id, _)| id.kind == KeyKind::Thread && id.reference == thread_id)
            .map(|(_, k)| k)
            .collect()
    }

    /// Clé `conv` d'une conversation (sel du texte d'un message autonome, `sign_message`).
    #[must_use]
    pub fn conv_key(&self, session_id: &str) -> Option<&SymmetricKey> {
        self.keys.iter().find(|(id, _)| id.kind == KeyKind::Conv && id.reference == session_id).map(|(_, k)| k)
    }

    /// Identités des clés détenues.
    #[must_use]
    pub fn key_ids(&self) -> Vec<KeyId> {
        self.keys.keys().cloned().collect()
    }
}

/// Toutes les délégations ouvertes, une par utilisateur.
#[derive(Debug, Default)]
pub struct Vault {
    by_user: HashMap<String, OpenDelegation>,
}

fn to_entry(id: &KeyId, key: &SymmetricKey) -> Option<KeyEntry> {
    Some(KeyEntry {
        kind: id.kind,
        reference: id.reference.clone(),
        version: u32::try_from(id.version).ok()?,
        key: Zeroizing::new(key.as_bytes().to_vec()),
    })
}

impl Vault {
    /// Installe la délégation d'un utilisateur ; l'ancienne (remplacée) est effacée.
    /// Renvoie les identités des clés de l'ancienne délégation.
    pub fn install(&mut self, delegation: OpenDelegation) -> Vec<KeyId> {
        let user = delegation.ctx.user_id.clone();
        self.by_user.insert(user, delegation).map(|old| old.key_ids()).unwrap_or_default()
    }

    /// Délégation d'un utilisateur.
    #[must_use]
    pub fn get(&self, user_id: &str) -> Option<&OpenDelegation> {
        self.by_user.get(user_id)
    }

    /// Délégation (mutable) par identifiant.
    pub fn by_delegation_mut(&mut self, delegation_id: &str) -> Option<&mut OpenDelegation> {
        self.by_user.values_mut().find(|d| d.ctx.delegation_id == delegation_id)
    }

    /// Épingle de la clé de chiffrement du propriétaire (RSA ou ML-KEM) signée dans son mandat v2 ou v3
    /// courant (12 §10.3, PC46, D41) ; `None` pour un mandat v1 ou sans délégation ouverte.
    #[must_use]
    pub fn owner_pin(&self, user_id: &str, now: u64) -> Option<&str> {
        self.by_user.get(user_id).filter(|d| d.ctx.exp > now)?.mandate.owner_enc_key_fp.as_deref()
    }

    /// Retire (efface) la délégation d'un utilisateur.
    pub fn remove_user(&mut self, user_id: &str) -> bool {
        self.by_user.remove(user_id).is_some()
    }

    /// Retire (efface) une délégation par identifiant ; renvoie son utilisateur.
    pub fn remove_delegation(&mut self, delegation_id: &str) -> Option<String> {
        let user = self.by_user.iter().find(|(_, d)| d.ctx.delegation_id == delegation_id).map(|(u, _)| u.clone())?;
        self.by_user.remove(&user);
        Some(user)
    }

    /// Efface des clés d'une délégation (`delegation.entries_removed`) ; renvoie l'utilisateur.
    pub fn remove_entries(&mut self, delegation_id: &str, ids: &[KeyId]) -> Option<String> {
        let d = self.by_delegation_mut(delegation_id)?;
        for id in ids {
            d.keys.remove(id);
        }
        Some(d.ctx.user_id.clone())
    }

    /// Efface les délégations expirées (`exp ≤ now`, double verrou côté runtime) ; renvoie leurs
    /// utilisateurs.
    pub fn expire(&mut self, now: u64) -> Vec<String> {
        let expired: Vec<String> =
            self.by_user.iter().filter(|(_, d)| d.ctx.exp <= now).map(|(u, _)| u.clone()).collect();
        for u in &expired {
            self.by_user.remove(u);
        }
        expired
    }

    /// Désappairage : tout effacer.
    pub fn clear(&mut self) {
        self.by_user.clear();
    }

    /// Utilisateurs ayant une délégation ouverte.
    #[must_use]
    pub fn users(&self) -> Vec<String> {
        self.by_user.keys().cloned().collect()
    }

    /// Clés à transmettre au worker d'une conversation (06 §2, 03 §9) : uniquement depuis la
    /// délégation de **son propriétaire**, la `conv` de **cette** conversation (obligatoire), puis
    /// les clés `thread` et `space`. Jamais `DK`, jamais la `conv` d'une autre conversation.
    /// `None` si le propriétaire n'a pas de délégation ouverte ou si la `conv` manque.
    #[must_use]
    pub fn keys_for_conversation(&self, owner_id: &str, session_id: &str, now: u64) -> Option<Vec<KeyEntry>> {
        let d = self.by_user.get(owner_id).filter(|d| d.ctx.exp > now)?;
        let conv = d.keys.iter().find(|(id, _)| id.kind == KeyKind::Conv && id.reference == session_id)?;
        let mut out = vec![to_entry(conv.0, conv.1)?];
        out.extend(
            d.keys
                .iter()
                .filter(|(id, _)| matches!(id.kind, KeyKind::Thread | KeyKind::Space))
                .filter_map(|(id, k)| to_entry(id, k)),
        );
        // `MK` du propriétaire (15 §4.4) : la version courante seulement, au worker parent seulement.
        out.extend(
            d.keys
                .iter()
                .filter(|(id, _)| id.kind == KeyKind::Memory && id.reference == owner_id)
                .max_by_key(|(id, _)| id.version)
                .and_then(|(id, k)| to_entry(id, k)),
        );
        Some(out)
    }

    /// Clés précises d'un utilisateur (synchro P11 vers un worker en cours), sans `conv`.
    #[must_use]
    pub fn org_keys(&self, owner_id: &str, ids: &[KeyId], now: u64) -> Vec<KeyEntry> {
        let Some(d) = self.by_user.get(owner_id).filter(|d| d.ctx.exp > now) else { return vec![] };
        ids.iter()
            .filter(|id| matches!(id.kind, KeyKind::Thread | KeyKind::Space | KeyKind::Memory))
            .filter_map(|id| d.keys.get(id).and_then(|k| to_entry(id, k)))
            .collect()
    }

    /// Version la plus récente de la clé `(kind, ref)` détenue par la délégation du propriétaire.
    #[must_use]
    pub fn highest_version(&self, owner_id: &str, kind: KeyKind, reference: &str, now: u64) -> Option<u64> {
        let d = self.by_user.get(owner_id).filter(|d| d.ctx.exp > now)?;
        d.keys.keys().filter(|id| id.kind == kind && id.reference == reference).map(|id| id.version).max()
    }

    /// Versions anciennes de `(kind, ref)` dérivées par la chaîne `skc1` (14 §3.3, §7), de la plus
    /// récente à `target`. Le point de départ est la clé **la plus récente de la délégation du
    /// propriétaire** : une clé d'une autre délégation ne sert jamais (cloisonnement, 03 §9). `links` :
    /// maillons servis `(version, chain)`. Vide au moindre échec : maillon manquant ou invalide, ou clé
    /// dérivée qui contredit une version déjà détenue (chaîne contraire à la délégation).
    #[must_use]
    pub fn derive_chain(
        &self,
        owner_id: &str,
        kind: KeyKind,
        reference: &str,
        links: &[(u64, String)],
        target: u64,
        now: u64,
    ) -> Vec<KeyEntry> {
        let Some(d) = self.by_user.get(owner_id).filter(|d| d.ctx.exp > now) else { return vec![] };
        let ctx = match kind {
            KeyKind::Thread => synco_e2ee::keys::thread_context(reference),
            KeyKind::Space => synco_e2ee::keys::space_context(reference),
            _ => return vec![],
        };
        let Some(top) = self.highest_version(owner_id, kind, reference, now) else { return vec![] };
        let Some(mut current) = d.keys.get(&KeyId { kind, reference: reference.to_owned(), version: top }).cloned()
        else {
            return vec![];
        };
        if target < 1 || target >= top || top.saturating_sub(target) > MAX_CHAIN_STEPS {
            return vec![];
        }
        let mut out = Vec::new();
        let mut version = top;
        while version > target {
            let Some((_, chain)) = links.iter().find(|(v, _)| *v == version) else { return vec![] };
            let Ok(previous) = synco_e2ee::keys::open_key_chain_link(&current, &ctx, version, chain) else {
                return vec![];
            };
            version = version.saturating_sub(1);
            let id = KeyId { kind, reference: reference.to_owned(), version };
            if d.keys.get(&id).is_some_and(|held| held != &previous) {
                return vec![];
            }
            let Some(entry) = to_entry(&id, &previous) else { return vec![] };
            out.push(entry);
            current = previous;
        }
        out
    }

    /// La délégation du propriétaire contient-elle la `conv` de cette conversation ?
    #[must_use]
    pub fn has_conversation_key(&self, owner_id: &str, session_id: &str, now: u64) -> bool {
        self.by_user
            .get(owner_id)
            .filter(|d| d.ctx.exp > now)
            .is_some_and(|d| d.keys.keys().any(|id| id.kind == KeyKind::Conv && id.reference == session_id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use synco_e2ee::OsRandom;
    use synco_e2ee::delegation::RuntimeKexSecret;
    use synco_e2ee::delegation::Scope;
    use synco_e2ee::ec::EcSigningKey;
    use synco_e2ee::pq::KemSecret;

    pub(crate) struct Fixture {
        pub kex: KemSecret,
        pub fpr: String,
    }

    fn ctx(user: &str, delegation_id: &str, iat: u64, exp: u64) -> DelegationContext {
        DelegationContext {
            user_id: user.into(),
            org_id: "org1".into(),
            runtime_id: "7d3f2c1e-8a4b-4c6d-9e0f-1a2b3c4d5e6f".into(),
            delegation_id: delegation_id.into(),
            scope: Scope::Org,
            iat,
            exp,
        }
    }

    fn me<'a>(f: &'a Fixture) -> RuntimeSelf<'a> {
        RuntimeSelf {
            runtime_id: "7d3f2c1e-8a4b-4c6d-9e0f-1a2b3c4d5e6f",
            org_id: "org1",
            fpr_hex: &f.fpr,
            kex: RuntimeKexSecret::MlKem(&f.kex),
            max_lifetime_secs: 30 * 86_400,
        }
    }

    fn delegate(
        f: &Fixture,
        user_key: &EcSigningKey,
        c: &DelegationContext,
        entries: &[(&str, &str, [u8; 32])],
    ) -> (String, String, Vec<(String, String, String)>) {
        let dk = DelegationKey::generate(&mut OsRandom).unwrap();
        let wrap = delegation::seal_delegation_v2(c, f.kex.public_key(), &dk, &mut OsRandom).unwrap();
        let sig = delegation::sign_mandate(user_key, c, &f.fpr, &wrap).unwrap();
        let entries = entries
            .iter()
            .map(|(kind, r, k)| {
                let ct = delegation::seal_entry(
                    &dk,
                    c,
                    EntryKind::parse(kind).unwrap(),
                    r,
                    1,
                    &SymmetricKey::from_bytes(*k),
                    &mut OsRandom,
                )
                .unwrap();
                ((*kind).to_owned(), (*r).to_owned(), ct)
            })
            .collect();
        (wrap, sig, entries)
    }

    fn fixture() -> Fixture {
        Fixture { kex: KemSecret::generate(&mut OsRandom).unwrap(), fpr: "ab".repeat(32) }
    }

    #[test]
    fn cloisonnement_par_utilisateur() {
        let f = fixture();
        let (ka, kb) = (EcSigningKey::generate(&mut OsRandom).unwrap(), EcSigningKey::generate(&mut OsRandom).unwrap());
        let mut vault = Vault::default();
        for (user, key, conv, thread_key) in [("a", &ka, "convA", [1u8; 32]), ("b", &kb, "convB", [2u8; 32])] {
            let c = ctx(user, &format!("d{user}"), 1_000, 1_000 + 86_400);
            let (wrap, sig, entries) = delegate(&f, key, &c, &[("conv", conv, [9; 32]), ("thread", "t1", thread_key)]);
            let mut d = OpenDelegation::accept(&me(&f), 1_100, c, &key.public_key().unwrap(), &wrap, &sig).unwrap();
            for (kind, r, ct) in entries {
                assert!(d.add_entry(&kind, &r, 1, &ct).is_some());
            }
            vault.install(d);
        }
        // Le worker de la conversation de A ne reçoit que la clé de salon de A.
        let keys_a = vault.keys_for_conversation("a", "convA", 1_100).unwrap();
        assert!(keys_a.iter().any(|k| k.kind == KeyKind::Thread && k.key.as_slice() == [1u8; 32]));
        assert!(!keys_a.iter().any(|k| k.key.as_slice() == [2u8; 32]), "clé de B jamais donnée pour A");
        // A ne peut pas obtenir la conversation de B, ni B celle de A.
        assert!(vault.keys_for_conversation("a", "convB", 1_100).is_none());
        assert!(vault.keys_for_conversation("b", "convA", 1_100).is_none());
        assert!(vault.keys_for_conversation("inconnu", "convA", 1_100).is_none());
        // Délégation expirée mais pas encore purgée : aucune clé n'est remise (double verrou).
        assert!(vault.keys_for_conversation("a", "convA", 1_000 + 86_400).is_none());
        assert!(!vault.has_conversation_key("a", "convA", 1_000 + 86_400));
        assert!(vault.org_keys("a", &vault.get("a").unwrap().key_ids(), 1_000 + 86_400).is_empty());
    }

    struct Fixed(u8);
    impl synco_e2ee::RandomSource for Fixed {
        fn fill(&mut self, dest: &mut [u8]) -> synco_e2ee::Result<()> {
            dest.fill(self.0);
            Ok(())
        }
    }

    /// Délégation de `user` portant `t1` en version 3 (clé `top`).
    fn with_thread_v3(f: &Fixture, user: &str, top: [u8; 32]) -> OpenDelegation {
        let key = EcSigningKey::generate(&mut OsRandom).unwrap();
        let c = ctx(user, &format!("d{user}"), 1_000, 1_000 + 86_400);
        let (wrap, sig, _) = delegate(f, &key, &c, &[]);
        let mut d = OpenDelegation::accept(&me(f), 1_100, c, &key.public_key().unwrap(), &wrap, &sig).unwrap();
        d.keys
            .insert(KeyId { kind: KeyKind::Thread, reference: "t1".into(), version: 3 }, SymmetricKey::from_bytes(top));
        d
    }

    fn link(top: [u8; 32], below: [u8; 32], version: u64, thread: &str) -> (u64, String) {
        let chain = synco_e2ee::keys::seal_key_chain_link(
            &SymmetricKey::from_bytes(top),
            &SymmetricKey::from_bytes(below),
            &format!("thread:{thread}"),
            version,
            &mut Fixed(9),
        )
        .unwrap();
        (version, chain)
    }

    #[test]
    fn chaine_derivee_de_la_seule_delegation_du_proprietaire() {
        let f = fixture();
        let (k1, k2, k3) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        let mut vault = Vault::default();
        vault.install(with_thread_v3(&f, "a", k3));
        // Autre utilisateur, même salon, AUTRE clé v3 : sa délégation ne sert jamais à A, ni A à lui.
        vault.install(with_thread_v3(&f, "b", [7; 32]));
        let links = vec![link(k3, k2, 3, "t1"), link(k2, k1, 2, "t1")];
        let derived = vault.derive_chain("a", KeyKind::Thread, "t1", &links, 1, 1_100);
        let got: Vec<(u32, [u8; 32])> =
            derived.iter().map(|e| (e.version, e.key.as_slice().try_into().unwrap())).collect();
        assert_eq!(got, vec![(2, k2), (1, k1)]);
        // Les maillons de A ne s'ouvrent pas depuis la clé de B : rien n'est dérivé.
        assert!(vault.derive_chain("b", KeyKind::Thread, "t1", &links, 1, 1_100).is_empty());
        // Propriétaire inconnu, délégation expirée, version déjà courante ou hors chaîne : rien.
        assert!(vault.derive_chain("inconnu", KeyKind::Thread, "t1", &links, 1, 1_100).is_empty());
        assert!(vault.derive_chain("a", KeyKind::Thread, "t1", &links, 1, 1_000 + 86_400).is_empty());
        assert!(vault.derive_chain("a", KeyKind::Thread, "t1", &links, 3, 1_100).is_empty());
        assert!(vault.derive_chain("a", KeyKind::Thread, "t1", &links, 0, 1_100).is_empty());
        // Un maillon manquant ou d'un autre salon interrompt tout.
        assert!(vault.derive_chain("a", KeyKind::Thread, "t1", &links[..1], 1, 1_100).is_empty());
        let foreign = vec![link(k3, k2, 3, "t9"), link(k2, k1, 2, "t1")];
        assert!(vault.derive_chain("a", KeyKind::Thread, "t1", &foreign, 1, 1_100).is_empty());
        assert_eq!(vault.highest_version("a", KeyKind::Thread, "t1", 1_100), Some(3));
    }

    #[test]
    fn chaine_qui_contredit_une_version_detenue_est_refusee() {
        let f = fixture();
        let mut d = with_thread_v3(&f, "a", [3; 32]);
        d.keys.insert(
            KeyId { kind: KeyKind::Thread, reference: "t1".into(), version: 2 },
            SymmetricKey::from_bytes([0xee; 32]),
        );
        let mut vault = Vault::default();
        vault.install(d);
        let links = vec![link([3; 32], [2; 32], 3, "t1"), link([2; 32], [1; 32], 2, "t1")];
        assert!(vault.derive_chain("a", KeyKind::Thread, "t1", &links, 1, 1_100).is_empty());
    }

    #[test]
    fn entree_d_une_cle_creee_par_le_runtime() {
        let f = fixture();
        let user = EcSigningKey::generate(&mut OsRandom).unwrap();
        let c = ctx("a", "d1", 1_000, 1_000 + 86_400);
        let (wrap, sig, _) = delegate(&f, &user, &c, &[]);
        let mut d = OpenDelegation::accept(&me(&f), 1_100, c, &user.public_key().unwrap(), &wrap, &sig).unwrap();
        let key = SymmetricKey::from_bytes([7; 32]);
        let ct = d.seal_created_thread_entry("tNew", &key).unwrap();
        // L'entrée s'ouvre comme une entrée déposée par le client (même AAD, même DK)…
        let id = d.add_entry("thread", "tNew", 1, &ct).unwrap();
        assert_eq!(id.reference, "tNew");
        // … et pas sous une autre référence ou version.
        assert!(d.add_entry("thread", "tAutre", 1, &ct).is_none());
        assert!(d.add_entry("thread", "tNew", 2, &ct).is_none());
        // Une seconde entrée pour la même identité avec une AUTRE clé n'écrase pas la première.
        let rejected = d.entries_rejected();
        let other = d.seal_created_thread_entry("tNew", &SymmetricKey::from_bytes([8; 32])).unwrap();
        assert!(d.add_entry("thread", "tNew", 1, &other).is_none());
        assert_eq!(d.entries_rejected(), rejected + 1);
        assert!(d.add_entry("thread", "tNew", 1, &ct).is_some(), "la même clé reste acceptée");
        let mut v = Vault::default();
        v.install(d);
        let k = v.org_keys("a", &[KeyId { kind: KeyKind::Thread, reference: "tNew".into(), version: 1 }], 1_100);
        assert_eq!(k[0].key.as_slice(), &[7; 32], "la première clé est gardée");
    }

    #[test]
    fn aad_ou_mandat_qui_ne_correspond_pas_refuses() {
        let f = fixture();
        let user = EcSigningKey::generate(&mut OsRandom).unwrap();
        let c = ctx("a", "d1", 1_000, 1_000 + 86_400);
        let (wrap, sig, entries) = delegate(&f, &user, &c, &[("thread", "t1", [1; 32])]);
        let pk = user.public_key().unwrap();
        // AAD de l'enveloppe : autre utilisateur, autre délégation, autre expiration.
        for bad in [
            DelegationContext { user_id: "b".into(), ..c.clone() },
            DelegationContext { delegation_id: "d2".into(), ..c.clone() },
            DelegationContext { exp: c.exp + 1, ..c.clone() },
            DelegationContext { org_id: "org2".into(), ..c.clone() },
        ] {
            assert!(OpenDelegation::accept(&me(&f), 1_100, bad, &pk, &wrap, &sig).is_err());
        }
        // Mandat signé par une autre clé que celle épinglée.
        let other = EcSigningKey::generate(&mut OsRandom).unwrap().public_key().unwrap();
        assert!(OpenDelegation::accept(&me(&f), 1_100, c.clone(), &other, &wrap, &sig).is_err());
        // Expirée ou trop longue.
        assert!(OpenDelegation::accept(&me(&f), c.exp, c.clone(), &pk, &wrap, &sig).is_err());
        let mut d = OpenDelegation::accept(&me(&f), 1_100, c, &pk, &wrap, &sig).unwrap();
        // Entrées : métadonnées changées, kind hors liste.
        let (_, _, ct) = &entries[0];
        assert!(d.add_entry("thread", "t2", 1, ct).is_none());
        assert!(d.add_entry("thread", "t1", 2, ct).is_none());
        assert!(d.add_entry("dm", "t1", 1, ct).is_none());
        assert!(d.add_entry("space", "t1", 1, ct).is_none());
        assert_eq!(d.entries_rejected(), 4);
        assert!(d.add_entry("thread", "t1", 1, ct).is_some());
    }

    /// Une clé retirée par une transition d'identité ne signe plus de mandat neuf (03 §4).
    #[test]
    fn mandat_neuf_signe_par_une_cle_retiree_refuse() {
        use crate::pins::PinStore;
        use synco_e2ee::identity::sign_identity_transition;
        let f = fixture();
        let (k1, k2) = (EcSigningKey::generate(&mut OsRandom).unwrap(), EcSigningKey::generate(&mut OsRandom).unwrap());
        let jwk = |k: &EcSigningKey| k.public_key().unwrap().to_canonical();
        let mut pins = PinStore::in_memory();
        pins.check_or_pin("a", Some(&jwk(&k1)), &[], 1).unwrap();
        let t = sign_identity_transition(&k1, "a", 0, r#"{"kty":"RSA","n":"AQAB","e":"AQAB"}"#, &jwk(&k2)).unwrap();
        let trusted = pins.check_or_pin("a", Some(&jwk(&k2)), &[t], 2).unwrap();
        let c = ctx("a", "d1", 1_000, 1_000 + 86_400);
        // Mandat neuf signé par k1 (retirée) : refusé.
        let (wrap, sig, _) = delegate(&f, &k1, &c, &[]);
        assert!(OpenDelegation::accept(&me(&f), 1_100, c.clone(), &trusted.0, &wrap, &sig).is_err());
        // Signé par k2 (courante) : accepté.
        let (wrap, sig, _) = delegate(&f, &k2, &c, &[]);
        assert!(OpenDelegation::accept(&me(&f), 1_100, c, &trusted.0, &wrap, &sig).is_ok());
    }

    #[test]
    fn expiration_remplacement_effacement() {
        let f = fixture();
        let user = EcSigningKey::generate(&mut OsRandom).unwrap();
        let pk = user.public_key().unwrap();
        let mut vault = Vault::default();
        let c1 = ctx("a", "d1", 1_000, 5_000);
        let (w, s, _) = delegate(&f, &user, &c1, &[]);
        vault.install(OpenDelegation::accept(&me(&f), 1_100, c1, &pk, &w, &s).unwrap());
        let c2 = ctx("a", "d2", 1_000, 9_000);
        let (w, s, _) = delegate(&f, &user, &c2, &[]);
        vault.install(OpenDelegation::accept(&me(&f), 1_100, c2, &pk, &w, &s).unwrap());
        assert_eq!(vault.get("a").unwrap().delegation_id(), "d2", "remplacée");
        assert!(vault.by_delegation_mut("d1").is_none());
        assert!(vault.expire(8_999).is_empty());
        assert_eq!(vault.expire(9_000), vec!["a".to_owned()]);
        assert!(vault.get("a").is_none());
    }

    /// `MK` (15 §4.4) : la `ref` est le `userId` du délégant ; seule la version courante va au worker parent ;
    /// jamais à la conversation d'un autre utilisateur.
    #[test]
    fn cle_de_memoire_du_delegant_seulement_version_courante() {
        let f = fixture();
        let user = EcSigningKey::generate(&mut OsRandom).unwrap();
        let c = ctx("a", "d1", 1_000, 1_000 + 86_400);
        let (wrap, sig, entries) = delegate(
            &f,
            &user,
            &c,
            &[("conv", "convA", [9; 32]), ("memory", "a", [0x6d; 32]), ("memory", "b", [0x6e; 32])],
        );
        let mut d =
            OpenDelegation::accept(&me(&f), 1_100, c.clone(), &user.public_key().unwrap(), &wrap, &sig).unwrap();
        for (kind, r, ct) in &entries {
            let id = d.add_entry(kind, r, 1, ct);
            // `ref` d'un autre utilisateur : entrée inutilisable, comptée, jamais gardée.
            assert_eq!(id.is_some(), r != "b", "{kind}:{r}");
        }
        assert_eq!(d.entries_rejected(), 1);
        let mut vault = Vault::default();
        vault.install(d);
        let keys = vault.keys_for_conversation("a", "convA", 1_100).unwrap();
        let mem: Vec<_> = keys.iter().filter(|k| k.kind == KeyKind::Memory).collect();
        assert_eq!(mem.len(), 1);
        assert_eq!((mem[0].reference.as_str(), mem[0].version, mem[0].key.as_slice()), ("a", 1, &[0x6d; 32][..]));
        // Pas de `MK` pour un utilisateur sans entrée `memory`.
        let c2 = ctx("c", "d2", 1_000, 1_000 + 86_400);
        let (w, s, e) = delegate(&f, &user, &c2, &[("conv", "convC", [8; 32])]);
        let mut d2 = OpenDelegation::accept(&me(&f), 1_100, c2, &user.public_key().unwrap(), &w, &s).unwrap();
        for (kind, r, ct) in &e {
            assert!(d2.add_entry(kind, r, 1, ct).is_some());
        }
        vault.install(d2);
        let k2 = vault.keys_for_conversation("c", "convC", 1_100).unwrap();
        assert!(!k2.iter().any(|k| k.kind == KeyKind::Memory));
        assert!(!k2.iter().any(|k| k.key.as_slice() == [0x6d; 32]), "MK de A jamais donnée à C");
        // Synchro vers un worker en cours : `MK` ajoutée ou retirée suit comme thread et space.
        let id = KeyId { kind: KeyKind::Memory, reference: "a".into(), version: 1 };
        assert_eq!(vault.org_keys("a", &[id], 1_100).len(), 1);
    }
}
