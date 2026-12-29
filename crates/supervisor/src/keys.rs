//! Clés du runtime (docs/plan/01 §1 ; E2EE v5, D37) : `sig` (Ed25519, canal interne), `kex`
//! (ML-KEM-1024, délégations `srd2`), `csk` (ML-DSA-87, défi, enveloppes `rt1`, messages `m3`), et
//! `runtimeId`.
//!
//! Le superviseur est le **seul** détenteur de ces clés privées (mesure 7) ; elles ne sont écrites
//! sur disque que scellées ([`crate::seal`], mesure 8). Un coffre `SRK1` (clés `kex` / `csk` EC) est
//! encore lu : [`RuntimeKeys::upgrade_v1`] garde `runtimeId` et `sig` et **remplace** `kex` et `csk`
//! (pas de double jeu de clés) ; le runtime doit alors être réappairé.

use core::fmt;

use ed25519_dalek::SigningKey;
use runtime_protocol::ids::{is_uuid, uuid_v4_from_bytes};
use synco_e2ee::pq::{KemSecret, PqSignAlg, PqSigningKey};
use synco_e2ee::runtime_cert::{self, RuntimePublicKeys};
use synco_e2ee::{OsRandom, RandomSource};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

/// Étiquette du format binaire des clés privées (avant scellement), v2 (D37).
const SECRET_MAGIC: &[u8; 4] = b"SRK2";
/// Format v1 : `kex` / `csk` EC, lu seulement pour la mise à niveau.
const SECRET_MAGIC_V1: &[u8; 4] = b"SRK1";
const KEX_SEED: usize = synco_e2ee::pq::KEM_SEED_LENGTH;
const CSK_SEED: usize = synco_e2ee::pq::SIGN_SEED_LENGTH;

/// Les trois paires de clés et l'identifiant du runtime.
pub struct RuntimeKeys {
    runtime_id: String,
    sig: SigningKey,
    kex: KemSecret,
    csk: PqSigningKey,
    public: RuntimePublicKeys,
    fpr: [u8; 32],
    fpr_hex: String,
    upgraded_from_v1: bool,
}

impl fmt::Debug for RuntimeKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuntimeKeys")
            .field("runtime_id", &self.runtime_id)
            .field("fpr", &self.fpr_hex)
            .finish_non_exhaustive()
    }
}

/// `runtimeId`, graine `sig` et reste d'un coffre.
type SecretHead<'a> = (String, Zeroizing<[u8; 32]>, &'a [u8]);

/// `runtimeId` et graine `sig` d'un coffre (communs à SRK1 et SRK2), puis le reste.
fn read_head<'a>(bytes: &'a [u8], magic: &[u8; 4]) -> Result<SecretHead<'a>> {
    let bad = || Error::KeyStore("clés déscellées illisibles".into());
    let rest = bytes.strip_prefix(magic.as_slice()).ok_or_else(bad)?;
    let (len, rest) = rest.split_first().ok_or_else(bad)?;
    let (id, rest) = rest.split_at_checked(usize::from(*len)).ok_or_else(bad)?;
    let (seed, rest) = rest.split_at_checked(32).ok_or_else(bad)?;
    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(seed.try_into().map_err(|_| bad())?);
    let runtime_id = core::str::from_utf8(id).map_err(|_| bad())?.to_owned();
    Ok((runtime_id, seed, rest))
}

impl RuntimeKeys {
    /// Premier démarrage : tire `runtimeId` et les trois paires.
    pub fn generate(rng: &mut impl RandomSource) -> Result<Self> {
        let mut id = [0u8; 16];
        rng.fill(&mut id)?;
        let mut seed = Zeroizing::new([0u8; 32]);
        rng.fill(seed.as_mut())?;
        Self::assemble(
            uuid_v4_from_bytes(id),
            SigningKey::from_bytes(&seed),
            KemSecret::generate(rng)?,
            PqSigningKey::generate(PqSignAlg::MlDsa87, rng)?,
        )
    }

    fn assemble(runtime_id: String, sig: SigningKey, kex: KemSecret, csk: PqSigningKey) -> Result<Self> {
        if !is_uuid(&runtime_id) {
            return Err(Error::KeyStore("runtimeId invalide".into()));
        }
        let public = RuntimePublicKeys::new_v2(sig.verifying_key().to_bytes(), kex.public_key(), csk.public_key())?;
        let fpr = runtime_cert::fingerprint(&runtime_id, &public)?;
        let fpr_hex = synco_e2ee::encoding::hex(&fpr);
        Ok(Self { runtime_id, sig, kex, csk, public, fpr, fpr_hex, upgraded_from_v1: false })
    }

    /// Format binaire des clés privées, à sceller immédiatement (D37) :
    /// `"SRK2" ‖ len(runtimeId) (u8) ‖ runtimeId ‖ graine sig (32) ‖ graine kex (64) ‖ graine csk (32)`.
    #[must_use]
    pub fn to_secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(180));
        out.extend_from_slice(SECRET_MAGIC);
        // `runtimeId` est un UUID (36 octets) : tient dans un u8.
        out.push(u8::try_from(self.runtime_id.len()).unwrap_or(0));
        out.extend_from_slice(self.runtime_id.as_bytes());
        out.extend_from_slice(Zeroizing::new(self.sig.to_bytes()).as_ref());
        out.extend_from_slice(self.kex.seed());
        out.extend_from_slice(self.csk.seed());
        out
    }

    /// Relit le format de [`Self::to_secret_bytes`] (`SRK2` seulement ; un `SRK1` passe par
    /// [`Self::upgrade_v1`]).
    pub fn from_secret_bytes(bytes: &[u8]) -> Result<Self> {
        let bad = || Error::KeyStore("clés déscellées illisibles".into());
        let (runtime_id, seed, rest) = read_head(bytes, SECRET_MAGIC)?;
        let (kex, csk) = rest.split_at_checked(KEX_SEED).ok_or_else(bad)?;
        if csk.len() != CSK_SEED {
            return Err(bad());
        }
        Self::assemble(
            runtime_id,
            SigningKey::from_bytes(&seed),
            KemSecret::from_seed(kex).map_err(|_| bad())?,
            PqSigningKey::from_seed(PqSignAlg::MlDsa87, csk).map_err(|_| bad())?,
        )
    }

    /// Coffre au format v1 (`SRK1`) ?
    #[must_use]
    pub fn is_v1_secret(bytes: &[u8]) -> bool {
        bytes.starts_with(SECRET_MAGIC_V1)
    }

    /// Mise à niveau d'un coffre `SRK1` (D37) : `runtimeId` et `sig` gardés, `kex` et `csk`
    /// **remplacées** par des clés ML-KEM-1024 / ML-DSA-87 neuves. L'appelant réécrit le coffre ;
    /// l'empreinte change, le runtime doit être réappairé.
    pub fn upgrade_v1(bytes: &[u8], rng: &mut impl RandomSource) -> Result<Self> {
        let bad = || Error::KeyStore("clés déscellées illisibles".into());
        let (runtime_id, seed, rest) = read_head(bytes, SECRET_MAGIC_V1)?;
        // Scalaires kex et csk EC (32 + 32) : contrôlés pour la forme, puis abandonnés.
        if rest.len() != 64 {
            return Err(bad());
        }
        let mut keys = Self::assemble(
            runtime_id,
            SigningKey::from_bytes(&seed),
            KemSecret::generate(rng)?,
            PqSigningKey::generate(PqSignAlg::MlDsa87, rng)?,
        )?;
        keys.upgraded_from_v1 = true;
        Ok(keys)
    }

    /// Clés issues, à ce démarrage, de la mise à niveau d'un coffre `SRK1` (réappairage à annoncer).
    #[must_use]
    pub const fn upgraded_from_v1(&self) -> bool {
        self.upgraded_from_v1
    }

    /// `runtimeId`.
    #[must_use]
    pub fn runtime_id(&self) -> &str {
        &self.runtime_id
    }

    /// Clé Ed25519 `sig` (signature des requêtes internes).
    #[must_use]
    pub const fn sig(&self) -> &SigningKey {
        &self.sig
    }

    /// Clé ML-KEM-1024 `kex` (ouverture des délégations `srd2`, défi).
    #[must_use]
    pub const fn kex(&self) -> &KemSecret {
        &self.kex
    }

    /// Clé ML-DSA-87 `csk` (défi, enveloppes `rt1`, messages `m3`).
    #[must_use]
    pub const fn csk(&self) -> &PqSigningKey {
        &self.csk
    }

    /// Clés publiques.
    #[must_use]
    pub const fn public(&self) -> &RuntimePublicKeys {
        &self.public
    }

    /// Empreinte `fprHex` (01 §2.1, `synco-rt-fpr-v2`).
    #[must_use]
    pub fn fingerprint_hex(&self) -> &str {
        &self.fpr_hex
    }

    /// Empreinte groupée par 4 en majuscules (affichage).
    #[must_use]
    pub fn fingerprint_display(&self) -> String {
        runtime_cert::display_fingerprint(&self.fpr_hex).unwrap_or_default()
    }

    /// Code d'appairage (01 §2.2).
    #[must_use]
    pub fn pairing_code(&self) -> String {
        runtime_cert::pairing_code(&self.fpr)
    }

    /// Fiche publique `GET /v1/identity` (01 §4), `v: 2` (D37).
    #[must_use]
    pub fn identity_json(&self, url: &str, org_id: Option<&str>) -> serde_json::Value {
        let jwk = |k: String| serde_json::from_str::<serde_json::Value>(&k).unwrap_or(serde_json::Value::Null);
        serde_json::json!({
            "v": 2,
            "runtimeId": self.runtime_id,
            "url": url,
            "keys": {
                "sig": self.public.sig_b64u(),
                "kex": jwk(self.public.kex.canonical()),
                "csk": jwk(self.public.csk.canonical()),
            },
            "fingerprint": self.fpr_hex,
            "orgId": org_id,
            "software": { "name": "synco-ai-runtime", "version": env!("CARGO_PKG_VERSION") },
        })
    }
}

/// Clés tirées avec le générateur du système.
pub fn generate() -> Result<RuntimeKeys> {
    RuntimeKeys::generate(&mut OsRandom)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aller_retour_secret() {
        let k = generate().unwrap();
        let bytes = k.to_secret_bytes();
        assert!(bytes.starts_with(b"SRK2") && bytes.len() == 4 + 1 + 36 + 32 + 64 + 32);
        let back = RuntimeKeys::from_secret_bytes(&bytes).unwrap();
        assert_eq!(back.runtime_id(), k.runtime_id());
        assert_eq!(back.fingerprint_hex(), k.fingerprint_hex());
        assert!(!back.upgraded_from_v1());
        assert!(RuntimeKeys::from_secret_bytes(&bytes[..bytes.len() - 1]).is_err());
        assert!(!format!("{k:?}").contains("sig"), "Debug sans clé privée");
        assert_eq!(k.pairing_code().len(), 34);
        let id = k.identity_json("https://runtime.example.com", None);
        assert_eq!(id["v"], 2);
        assert_eq!(id["orgId"], serde_json::Value::Null);
        assert_eq!(id["fingerprint"], k.fingerprint_hex());
        assert_eq!(id["keys"]["kex"]["alg"], "ML-KEM-1024");
        assert_eq!(id["keys"]["csk"]["alg"], "ML-DSA-87");
    }

    #[test]
    fn mise_a_niveau_srk1() {
        let id = "7d3f2c1e-8a4b-4c6d-9e0f-1a2b3c4d5e6f";
        let mut v1 = b"SRK1".to_vec();
        v1.push(36);
        v1.extend_from_slice(id.as_bytes());
        v1.extend_from_slice(&[7; 32]);
        v1.extend_from_slice(&[0x24; 32]);
        v1.extend_from_slice(&[0x35; 32]);
        assert!(RuntimeKeys::is_v1_secret(&v1));
        assert!(RuntimeKeys::from_secret_bytes(&v1).is_err(), "SRK1 jamais lu comme SRK2");
        let up = RuntimeKeys::upgrade_v1(&v1, &mut OsRandom).unwrap();
        assert!(up.upgraded_from_v1());
        assert_eq!(up.runtime_id(), id);
        assert_eq!(up.sig().to_bytes(), [7; 32], "sig gardée");
        // Réécrit en SRK2 et relu tel quel.
        let again = RuntimeKeys::from_secret_bytes(&up.to_secret_bytes()).unwrap();
        assert_eq!(again.fingerprint_hex(), up.fingerprint_hex());
        // Deux mises à niveau tirent des clés différentes (aucune dérivation des scalaires EC).
        let other = RuntimeKeys::upgrade_v1(&v1, &mut OsRandom).unwrap();
        assert_ne!(other.fingerprint_hex(), up.fingerprint_hex());
        assert!(RuntimeKeys::upgrade_v1(&v1[..v1.len() - 1], &mut OsRandom).is_err());
    }
}
