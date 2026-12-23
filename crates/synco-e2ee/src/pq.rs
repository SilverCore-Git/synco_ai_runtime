//! E2EE v5 (P0) : scellé ML-KEM-1024 `pq1`, formats de clé AKP et signatures ML-DSA.
//!
//! Pendant Rust de `synco_app/src/assets/utils/pqKem.ts` et `pqSig.ts`, octet pour octet
//! (spécification `synco_pq_scellement_ml-kem.md` §3, §5, §6, décisions D5, D16, D17, D22 à D25) :
//!
//! ```text
//! pq1:<base64 standard( kem_ct (1 568 o) ‖ iv (12 o) ‖ gcm_ct (n + 16 o) )>
//! k   = HKDF-SHA-256(ikm = secret ML-KEM, salt = 32 octets nuls, info = "synco-pq-seal-v1|ML-KEM-1024")
//! AAD = "synco-pq-seal-v1|<contexte>|v<version>"
//! ```
//!
//! Clés publiques : `{"alg":"ML-KEM-1024"|"ML-DSA-87"|"ML-DSA-44","kty":"AKP","pub":"<base64url>"}`
//! (RFC 9964), forme canonique dans cet ordre, sans espaces, sans membre `priv`.
//!
//! Signatures : ML-DSA pur, « hedged » (aléa de 32 octets tiré de la [`RandomSource`]), avec une chaîne
//! de contexte FIPS 204 obligatoire, le domaine `synco-e5-…`. La vérification rend `Ok(false)` pour
//! une signature fausse ou d'un autre domaine, et une erreur seulement pour une clé ou un domaine
//! mal formés. Rien de ce module n'est encore branché (P0).

use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, MlDsa44, MlDsa87, MlDsaParams, Signature, VerifyingKey,
};
use ml_kem::{Decapsulate as _, DecapsulationKey, EncapsulationKey, MlKem1024};
use serde_json::Value;
use zeroize::{Zeroize as _, Zeroizing};

use crate::encoding::{MAX_SAFE_INTEGER, b64, b64u, from_b64, from_b64u};
use crate::error::{Error, Result};
use crate::identity::rsa_canonical_json;
use crate::primitives::{IV_LENGTH, TAG_LENGTH, hkdf32, open, seal};
use crate::rng::RandomSource;

/// Préfixe d'un scellé `pq1`.
pub const PQ_SEAL_PREFIX: &str = "pq1:";
/// Algorithme ML-KEM des clés de chiffrement v5.
pub const ML_KEM_1024: &str = "ML-KEM-1024";
/// Type de clé JOSE des clés post-quantiques (RFC 9964, D22).
pub const AKP: &str = "AKP";
/// Longueur d'une graine ML-KEM (`d ‖ z`).
pub const KEM_SEED_LENGTH: usize = 64;
/// Longueur d'une clé publique ML-KEM-1024.
pub const KEM_PUBLIC_KEY_LENGTH: usize = 1568;
/// Longueur d'un chiffré ML-KEM-1024.
pub const KEM_CIPHERTEXT_LENGTH: usize = 1568;
/// Longueur d'une graine ML-DSA (ξ).
pub const SIGN_SEED_LENGTH: usize = 32;

const SEAL_INFO: &[u8] = b"synco-pq-seal-v1|ML-KEM-1024";
const SEAL_AAD_PREFIX: &str = "synco-pq-seal-v1";
const DOMAIN_PREFIX: &str = "synco-e5-";

// ---------------------------------------------------------------------------------------------
// Clés publiques
// ---------------------------------------------------------------------------------------------

/// Type d'une clé publique de chiffrement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncryptionKeyKind {
    /// RSA-OAEP (identités v4 et antérieures).
    Rsa,
    /// ML-KEM-1024 (identités v5).
    MlKem1024,
}

/// Niveau ML-DSA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqSignAlg {
    /// ML-DSA-87 : clé de signature d'identité (D16).
    MlDsa87,
    /// ML-DSA-44 : clé de signature de messages d'un appareil (D17).
    MlDsa44,
}

impl PqSignAlg {
    /// Nom JOSE (`alg`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlDsa87 => "ML-DSA-87",
            Self::MlDsa44 => "ML-DSA-44",
        }
    }

    /// Longueur de la clé publique.
    #[must_use]
    pub const fn public_key_length(self) -> usize {
        match self {
            Self::MlDsa87 => 2592,
            Self::MlDsa44 => 1312,
        }
    }

    /// Longueur d'une signature.
    #[must_use]
    pub const fn signature_length(self) -> usize {
        match self {
            Self::MlDsa87 => 4627,
            Self::MlDsa44 => 2420,
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        match name {
            "ML-DSA-87" => Some(Self::MlDsa87),
            "ML-DSA-44" => Some(Self::MlDsa44),
            _ => None,
        }
    }
}

/// Type d'une clé publique de signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignKeyKind {
    /// ECDSA P-256 (identités v4 et antérieures).
    EcdsaP256,
    /// ML-DSA (v5).
    MlDsa(PqSignAlg),
}

fn parse_object(jwk: &str) -> Result<serde_json::Map<String, Value>> {
    match serde_json::from_str::<Value>(jwk).map_err(|_| Error::InvalidKey)? {
        Value::Object(map) => Ok(map),
        _ => Err(Error::InvalidKey),
    }
}

fn str_member<'a>(map: &'a serde_json::Map<String, Value>, key: &str) -> Option<&'a str> {
    map.get(key).and_then(Value::as_str)
}

/// Type d'une clé publique de chiffrement ; [`Error::InvalidKey`] si ni RSA ni ML-KEM-1024.
pub fn encryption_key_kind(jwk: &str) -> Result<EncryptionKeyKind> {
    let map = parse_object(jwk)?;
    match (str_member(&map, "kty"), str_member(&map, "alg")) {
        (Some("RSA"), _) => Ok(EncryptionKeyKind::Rsa),
        (Some(AKP), Some(ML_KEM_1024)) => Ok(EncryptionKeyKind::MlKem1024),
        _ => Err(Error::InvalidKey),
    }
}

/// Membre `pub` d'une clé AKP de l'algorithme `alg`, décodé et de longueur `len`.
fn akp_pub(map: &serde_json::Map<String, Value>, alg: &str, len: usize) -> Result<Vec<u8>> {
    if str_member(map, "kty") != Some(AKP) || str_member(map, "alg") != Some(alg) || map.contains_key("priv") {
        return Err(Error::InvalidKey);
    }
    let pub_bytes = from_b64u(str_member(map, "pub").ok_or(Error::InvalidKey)?).map_err(|_| Error::InvalidKey)?;
    if pub_bytes.len() != len {
        return Err(Error::InvalidKey);
    }
    Ok(pub_bytes)
}

fn akp_json(alg: &str, pub_bytes: &[u8]) -> String {
    format!(r#"{{"alg":"{alg}","kty":"AKP","pub":"{}"}}"#, b64u(pub_bytes))
}

/// Octets d'une clé publique ML-KEM-1024 (forme contrôlée ; le contrôle de modulus est fait au scellé).
pub fn kem_public_key_bytes(jwk: &str) -> Result<Vec<u8>> {
    akp_pub(&parse_object(jwk)?, ML_KEM_1024, KEM_PUBLIC_KEY_LENGTH)
}

/// Forme canonique d'une clé publique de chiffrement (§3.3) : RFC 7638 pour RSA (comme
/// [`rsa_canonical_json`]), `{"alg","kty","pub"}` pour ML-KEM-1024.
pub fn canonical_encryption_key(jwk: &str) -> Result<String> {
    match encryption_key_kind(jwk)? {
        EncryptionKeyKind::Rsa => rsa_canonical_json(jwk),
        EncryptionKeyKind::MlKem1024 => Ok(akp_json(ML_KEM_1024, &kem_public_key_bytes(jwk)?)),
    }
}

/// Type d'une clé publique de signature ; [`Error::InvalidKey`] si ni ECDSA P-256 ni ML-DSA-87/44.
pub fn sign_key_kind(jwk: &str) -> Result<SignKeyKind> {
    let map = parse_object(jwk)?;
    match (str_member(&map, "kty"), str_member(&map, "crv"), str_member(&map, "alg")) {
        (Some("EC"), Some("P-256"), _) => Ok(SignKeyKind::EcdsaP256),
        (Some(AKP), _, Some(alg)) => PqSignAlg::from_name(alg).map(SignKeyKind::MlDsa).ok_or(Error::InvalidKey),
        _ => Err(Error::InvalidKey),
    }
}

/// Niveau et octets d'une clé publique ML-DSA ; `expected` impose le niveau.
pub fn pq_sign_public_key(jwk: &str, expected: Option<PqSignAlg>) -> Result<(PqSignAlg, Vec<u8>)> {
    let map = parse_object(jwk)?;
    let alg = str_member(&map, "alg").and_then(PqSignAlg::from_name).ok_or(Error::InvalidKey)?;
    if expected.is_some_and(|e| e != alg) {
        return Err(Error::InvalidKey);
    }
    Ok((alg, akp_pub(&map, alg.name(), alg.public_key_length())?))
}

/// Forme canonique d'une clé publique ML-DSA.
pub fn canonical_pq_sign_key(jwk: &str) -> Result<String> {
    let (alg, pub_bytes) = pq_sign_public_key(jwk, None)?;
    Ok(akp_json(alg.name(), &pub_bytes))
}

// ---------------------------------------------------------------------------------------------
// Scellé pq1
// ---------------------------------------------------------------------------------------------

/// AAD liant le scellé à (contexte, version), D5. Contexte `<type>:<id>` sans `|`.
pub fn seal_aad(ctx: &str, version: u64) -> Result<String> {
    let (kind, id) = ctx.split_once(':').ok_or(Error::InvalidInput)?;
    if kind.is_empty()
        || !kind.bytes().all(|b| b.is_ascii_lowercase())
        || id.is_empty()
        || id.contains('|')
        || version > MAX_SAFE_INTEGER
    {
        return Err(Error::InvalidInput);
    }
    Ok(format!("{SEAL_AAD_PREFIX}|{ctx}|v{version}"))
}

fn encapsulation_key(jwk: &str) -> Result<EncapsulationKey<MlKem1024>> {
    let bytes = kem_public_key_bytes(jwk)?;
    let key = bytes.as_slice().try_into().map_err(|_| Error::InvalidKey)?;
    EncapsulationKey::<MlKem1024>::new(key).map_err(|_| Error::InvalidKey)
}

/// Octets bruts `kem_ct ‖ iv ‖ gcm_ct`. L'aléa d'encapsulation (32 octets) puis l'IV (12 octets)
/// sont tirés de `rng`, dans cet ordre (comme noble côté app).
pub fn seal_to_bytes(
    public_key: &str,
    raw: &[u8],
    ctx: &str,
    version: u64,
    rng: &mut impl RandomSource,
) -> Result<Vec<u8>> {
    let aad = seal_aad(ctx, version)?;
    let ek = encapsulation_key(public_key)?;
    let mut m = Zeroizing::new([0u8; 32]);
    rng.fill(m.as_mut())?;
    let (ct, mut shared) = ek.encapsulate_deterministic(&(*m).into());
    let key = hkdf32(&shared, &[0u8; 32], SEAL_INFO);
    shared.zeroize();
    let key = key?;
    let blob = seal(&key, aad.as_bytes(), raw, rng)?;
    let mut out = Vec::with_capacity(KEM_CIPHERTEXT_LENGTH.saturating_add(blob.len()));
    out.extend_from_slice(&ct);
    out.extend_from_slice(&blob);
    Ok(out)
}

/// Scelle `raw` pour le détenteur de `public_key` (ML-KEM-1024), lié à (ctx, version).
pub fn seal_to(public_key: &str, raw: &[u8], ctx: &str, version: u64, rng: &mut impl RandomSource) -> Result<String> {
    Ok(format!("{PQ_SEAL_PREFIX}{}", b64(&seal_to_bytes(public_key, raw, ctx, version, rng)?)))
}

/// `true` si `sealed` porte le préfixe `pq1:`.
#[must_use]
pub fn is_pq_sealed(sealed: &str) -> bool {
    sealed.starts_with(PQ_SEAL_PREFIX)
}

fn decapsulation_key(seed: &[u8]) -> Result<DecapsulationKey<MlKem1024>> {
    let seed: [u8; KEM_SEED_LENGTH] = seed.try_into().map_err(|_| Error::InvalidKey)?;
    let seed = Zeroizing::new(seed);
    Ok(DecapsulationKey::<MlKem1024>::from_seed((*seed).into()))
}

/// Clé publique canonique recalculée depuis la graine ML-KEM (64 octets).
pub fn kem_public_key_from_seed(seed: &[u8]) -> Result<String> {
    let dk = decapsulation_key(seed)?;
    let ek = ml_kem::KeyExport::to_bytes(dk.encapsulation_key());
    Ok(akp_json(ML_KEM_1024, &ek))
}

/// Ouvre des octets `kem_ct ‖ iv ‖ gcm_ct` avec la graine ; [`Error::PqSealUnusable`] en cas d'échec.
pub fn open_bytes_with_seed(bytes: &[u8], seed: &[u8], ctx: &str, version: u64) -> Result<Zeroizing<Vec<u8>>> {
    let aad = seal_aad(ctx, version)?;
    if bytes.len() < KEM_CIPHERTEXT_LENGTH.saturating_add(IV_LENGTH).saturating_add(TAG_LENGTH) {
        return Err(Error::PqSealUnusable);
    }
    let (kem_ct, blob) = bytes.split_at_checked(KEM_CIPHERTEXT_LENGTH).ok_or(Error::PqSealUnusable)?;
    let ct = kem_ct.try_into().map_err(|_| Error::PqSealUnusable)?;
    let dk = decapsulation_key(seed)?;
    // Chiffré altéré : rejet implicite (FIPS 203), clé fausse, puis échec GCM.
    let mut shared = dk.decapsulate(ct);
    let key = hkdf32(&shared, &[0u8; 32], SEAL_INFO);
    shared.zeroize();
    let key = key?;
    open(&key, aad.as_bytes(), blob).ok_or(Error::PqSealUnusable)
}

/// Ouvre un scellé `pq1:` avec la graine ML-KEM.
pub fn open_with_seed(sealed: &str, seed: &[u8], ctx: &str, version: u64) -> Result<Zeroizing<Vec<u8>>> {
    let body = sealed.strip_prefix(PQ_SEAL_PREFIX).ok_or(Error::PqSealUnusable)?;
    let bytes = from_b64(body).map_err(|_| Error::PqSealUnusable)?;
    open_bytes_with_seed(&bytes, seed, ctx, version)
}

// ---------------------------------------------------------------------------------------------
// Signatures ML-DSA
// ---------------------------------------------------------------------------------------------

/// Domaine de signature → contexte FIPS 204 (`synco-e5-[a-z0-9][a-z0-9.-]*`, ≤ 255 octets).
pub fn sign_domain(domain: &str) -> Result<&[u8]> {
    let rest = domain.strip_prefix(DOMAIN_PREFIX).ok_or(Error::InvalidInput)?;
    let mut chars = rest.bytes();
    let first_ok = chars.next().is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    let rest_ok = chars.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-');
    if !first_ok || !rest_ok || domain.len() > 255 {
        return Err(Error::InvalidInput);
    }
    Ok(domain.as_bytes())
}

fn verify_with<P: MlDsaParams>(pub_bytes: &[u8], signature: &[u8], message: &[u8], ctx: &[u8]) -> bool {
    let (Ok(vk), Ok(sig)) = (EncodedVerifyingKey::<P>::try_from(pub_bytes), EncodedSignature::<P>::try_from(signature))
    else {
        return false;
    };
    let Some(sig) = Signature::<P>::decode(&sig) else {
        return false;
    };
    VerifyingKey::<P>::decode(&vk).verify_with_context(message, ctx, &sig)
}

/// Vérifie une signature ML-DSA pour `domain`. `Ok(false)` pour une signature fausse, de mauvaise
/// longueur ou d'un autre domaine ; erreur pour une clé ou un domaine mal formés.
pub fn pq_verify(
    public_key: &str,
    signature: &[u8],
    message: &[u8],
    domain: &str,
    expected: Option<PqSignAlg>,
) -> Result<bool> {
    let (alg, pub_bytes) = pq_sign_public_key(public_key, expected)?;
    let ctx = sign_domain(domain)?;
    if signature.len() != alg.signature_length() {
        return Ok(false);
    }
    Ok(match alg {
        PqSignAlg::MlDsa87 => verify_with::<MlDsa87>(&pub_bytes, signature, message, ctx),
        PqSignAlg::MlDsa44 => verify_with::<MlDsa44>(&pub_bytes, signature, message, ctx),
    })
}

fn sign_seed(seed: &[u8]) -> Result<Zeroizing<[u8; SIGN_SEED_LENGTH]>> {
    let seed: [u8; SIGN_SEED_LENGTH] = seed.try_into().map_err(|_| Error::InvalidKey)?;
    Ok(Zeroizing::new(seed))
}

fn public_from_seed<P: MlDsaParams>(seed: &[u8; SIGN_SEED_LENGTH]) -> Vec<u8> {
    ExpandedSigningKey::<P>::from_seed(&(*seed).into()).verifying_key().encode().to_vec()
}

/// Clé publique canonique ML-DSA recalculée depuis la graine ξ (32 octets).
pub fn pq_sign_public_key_from_seed(alg: PqSignAlg, seed: &[u8]) -> Result<String> {
    let seed = sign_seed(seed)?;
    let pub_bytes = match alg {
        PqSignAlg::MlDsa87 => public_from_seed::<MlDsa87>(&seed),
        PqSignAlg::MlDsa44 => public_from_seed::<MlDsa44>(&seed),
    };
    Ok(akp_json(alg.name(), &pub_bytes))
}

fn sign_with<P: MlDsaParams>(
    seed: &[u8; SIGN_SEED_LENGTH],
    message: &[u8],
    ctx: &[u8],
    rnd: &[u8; 32],
) -> Result<Vec<u8>> {
    // ML-DSA.Sign (FIPS 204, algorithme 2) : M' = 0 ‖ |ctx| ‖ ctx ‖ M, puis Sign_internal(M', rnd).
    let ctx_len = u8::try_from(ctx.len()).map_err(|_| Error::InvalidInput)?;
    let sk = ExpandedSigningKey::<P>::from_seed(&(*seed).into());
    Ok(sk.sign_internal(&[&[0u8, ctx_len], ctx, message], &(*rnd).into()).encode().to_vec())
}

/// Signature « hedged » (D24) de `message` pour `domain` (D25) ; aléa de 32 octets tiré de `rng`.
pub fn pq_sign(
    alg: PqSignAlg,
    seed: &[u8],
    message: &[u8],
    domain: &str,
    rng: &mut impl RandomSource,
) -> Result<Vec<u8>> {
    let seed = sign_seed(seed)?;
    let ctx = sign_domain(domain)?;
    let mut rnd = Zeroizing::new([0u8; 32]);
    rng.fill(rnd.as_mut())?;
    match alg {
        PqSignAlg::MlDsa87 => sign_with::<MlDsa87>(&seed, message, ctx, &rnd),
        PqSignAlg::MlDsa44 => sign_with::<MlDsa44>(&seed, message, ctx, &rnd),
    }
}

// ---------------------------------------------------------------------------------------------
// Encapsulation brute et clés secrètes du runtime (P3, D37, D39, D40)
// ---------------------------------------------------------------------------------------------

/// Encapsulation ML-KEM-1024 vers `public_key` : chiffré (1 568 octets) et secret partagé (32 octets).
/// L'aléa d'encapsulation (32 octets) est tiré de `rng` (comme noble côté app).
pub fn kem_encapsulate(public_key: &str, rng: &mut impl RandomSource) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>)> {
    let ek = encapsulation_key(public_key)?;
    let mut m = Zeroizing::new([0u8; 32]);
    rng.fill(m.as_mut())?;
    let (ct, mut shared) = ek.encapsulate_deterministic(&(*m).into());
    let mut ss = Zeroizing::new([0u8; 32]);
    ss.copy_from_slice(&shared);
    shared.zeroize();
    Ok((ct.to_vec(), ss))
}

/// Décapsulation avec la graine ML-KEM (64 octets). Un chiffré altéré donne un secret faux (rejet
/// implicite, FIPS 203) : c'est le contrôle suivant (GCM, HMAC) qui échoue.
pub fn kem_decapsulate(seed: &[u8], ct: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let ct = ct.try_into().map_err(|_| Error::InvalidInput)?;
    let dk = decapsulation_key(seed)?;
    let mut shared = dk.decapsulate(ct);
    let mut ss = Zeroizing::new([0u8; 32]);
    ss.copy_from_slice(&shared);
    shared.zeroize();
    Ok(ss)
}

/// Clé secrète ML-KEM-1024 (graine de 64 octets) et sa clé publique canonique ; effacée à la libération.
pub struct KemSecret {
    seed: Zeroizing<[u8; KEM_SEED_LENGTH]>,
    public: String,
}

impl core::fmt::Debug for KemSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KemSecret").field("public", &self.public).finish_non_exhaustive()
    }
}

impl KemSecret {
    /// Depuis une graine de 64 octets.
    pub fn from_seed(seed: &[u8]) -> Result<Self> {
        let seed: [u8; KEM_SEED_LENGTH] = seed.try_into().map_err(|_| Error::InvalidKey)?;
        let seed = Zeroizing::new(seed);
        let public = kem_public_key_from_seed(seed.as_ref())?;
        Ok(Self { seed, public })
    }

    /// Tire une graine.
    pub fn generate(rng: &mut impl RandomSource) -> Result<Self> {
        let mut seed = Zeroizing::new([0u8; KEM_SEED_LENGTH]);
        rng.fill(seed.as_mut())?;
        Self::from_seed(seed.as_ref())
    }

    /// Graine (à ne jamais journaliser).
    #[must_use]
    pub fn seed(&self) -> &[u8; KEM_SEED_LENGTH] {
        &self.seed
    }

    /// Clé publique AKP canonique.
    #[must_use]
    pub fn public_key(&self) -> &str {
        &self.public
    }

    /// Décapsule `ct` (voir [`kem_decapsulate`]).
    pub fn decapsulate(&self, ct: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        kem_decapsulate(self.seed.as_ref(), ct)
    }
}

/// Clé secrète ML-DSA (graine ξ de 32 octets) et sa clé publique canonique ; effacée à la libération.
pub struct PqSigningKey {
    alg: PqSignAlg,
    seed: Zeroizing<[u8; SIGN_SEED_LENGTH]>,
    public: String,
}

impl core::fmt::Debug for PqSigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PqSigningKey").field("alg", &self.alg).field("public", &self.public).finish_non_exhaustive()
    }
}

impl PqSigningKey {
    /// Depuis une graine de 32 octets.
    pub fn from_seed(alg: PqSignAlg, seed: &[u8]) -> Result<Self> {
        let seed = sign_seed(seed)?;
        let public = pq_sign_public_key_from_seed(alg, seed.as_ref())?;
        Ok(Self { alg, seed, public })
    }

    /// Tire une graine.
    pub fn generate(alg: PqSignAlg, rng: &mut impl RandomSource) -> Result<Self> {
        let mut seed = Zeroizing::new([0u8; SIGN_SEED_LENGTH]);
        rng.fill(seed.as_mut())?;
        Self::from_seed(alg, seed.as_ref())
    }

    /// Niveau ML-DSA.
    #[must_use]
    pub const fn alg(&self) -> PqSignAlg {
        self.alg
    }

    /// Graine (à ne jamais journaliser).
    #[must_use]
    pub fn seed(&self) -> &[u8; SIGN_SEED_LENGTH] {
        &self.seed
    }

    /// Clé publique AKP canonique.
    #[must_use]
    pub fn public_key(&self) -> &str {
        &self.public
    }

    /// Signature « hedged » pour `domain` (voir [`pq_sign`]).
    pub fn sign(&self, message: &[u8], domain: &str, rng: &mut impl RandomSource) -> Result<Vec<u8>> {
        pq_sign(self.alg, self.seed.as_ref(), message, domain, rng)
    }
}
