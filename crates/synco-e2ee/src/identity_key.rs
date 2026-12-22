//! E2EE v5 (spéc D22, D29) : clés d'identité des deux générations et signatures de l'identité.
//!
//! - Identité v4 : chiffrement RSA, signature ECDSA P-256.
//! - Identité v5 : chiffrement ML-KEM-1024, signature ML-DSA-87.
//!
//! La forme de la clé de signature choisit l'algorithme : ECDSA P-256 (P1363, sans domaine) ou
//! ML-DSA-87 avec le domaine FIPS 204 de la famille d'objets signés (registre D29). Les octets
//! signés ne changent pas. Mêmes règles que synco_api (`src/utils/identitySig.ts`) et synco_app.

use crate::ec::EcPublicKey;
use crate::error::{Error, Result};
use crate::identity::ec_canonical_json;
use crate::pq::{
    EncryptionKeyKind, PqSignAlg, canonical_encryption_key, canonical_pq_sign_key, encryption_key_kind, pq_verify,
};

/// Famille d'objets signés par l'identité (registre D29).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityFamily {
    /// Enveloppes FC4 `synco-key-envelope-v1`.
    KeyEnvelope,
    /// Certificats d'appareil `synco-e4-device-cert`.
    DeviceCert,
    /// Transitions d'identité `synco-e4-identity-transition`.
    IdentityTransition,
    /// Preuves d'action V4A1 `synco-e4-proof`.
    ActionProof,
    /// Déclarations de texte `synco-text-decl-v1` (`td1`).
    TextDecl,
    /// Clé d'équipe SAV `synco-support-staff-key-v1`.
    SupportStaffKey,
    /// Mandats de délégation.
    RtMandate,
    /// Certificat du runtime (P3).
    RtCert,
    /// Entrées déléguées (P3).
    RtEntry,
    /// Certificats de clé de messages `mkc1` (D26).
    MsgKeyCert,
}

impl IdentityFamily {
    /// Domaine FIPS 204 de la famille.
    #[must_use]
    pub const fn domain(self) -> &'static str {
        match self {
            Self::KeyEnvelope => "synco-e5-key-envelope",
            Self::DeviceCert => "synco-e5-device-cert",
            Self::IdentityTransition => "synco-e5-identity-transition",
            Self::ActionProof => "synco-e5-action-proof",
            Self::TextDecl => "synco-e5-text-decl",
            Self::SupportStaffKey => "synco-e5-support-staff-key",
            Self::RtMandate => "synco-e5-rt-mandate",
            Self::RtCert => "synco-e5-rt-cert",
            Self::RtEntry => "synco-e5-rt-entry",
            Self::MsgKeyCert => "synco-e5-msgkey-cert",
        }
    }
}

/// Génération d'une clé d'identité ou d'appareil.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Generation {
    /// RSA / ECDSA P-256 / ECDH P-256.
    V4,
    /// ML-KEM-1024 / ML-DSA-87.
    V5,
}

/// Clé publique de signature d'une identité, sous sa forme canonique.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentitySignKey {
    /// ECDSA P-256 : `{"crv","kty","x","y"}` (le point n'est validé qu'à la vérification).
    Ec(String),
    /// ML-DSA-87 : `{"alg","kty","pub"}`.
    MlDsa87(String),
}

impl IdentitySignKey {
    /// Lit une clé de signature d'identité (EC P-256 ou ML-DSA-87) ; [`Error::InvalidKey`] sinon,
    /// ML-DSA-44 compris (clé de messages, jamais une identité).
    pub fn from_jwk(jwk: &str) -> Result<Self> {
        if let Ok(ec) = ec_canonical_json(jwk) {
            return Ok(Self::Ec(ec));
        }
        crate::pq::pq_sign_public_key(jwk, Some(PqSignAlg::MlDsa87))?;
        Ok(Self::MlDsa87(canonical_pq_sign_key(jwk)?))
    }

    /// Forme canonique (celle qui entre dans les octets signés).
    #[must_use]
    pub fn canonical(&self) -> &str {
        match self {
            Self::Ec(s) | Self::MlDsa87(s) => s,
        }
    }

    /// Génération de la clé.
    #[must_use]
    pub const fn generation(&self) -> Generation {
        match self {
            Self::Ec(_) => Generation::V4,
            Self::MlDsa87(_) => Generation::V5,
        }
    }

    /// Vérifie `signature` sur `message` : ECDSA P-256 (P1363), ou ML-DSA-87 avec le domaine de
    /// `family`. `false` pour toute clé ou signature inexploitable.
    #[must_use]
    pub fn verify(&self, family: IdentityFamily, message: &[u8], signature: &[u8]) -> bool {
        match self {
            Self::Ec(jwk) => EcPublicKey::from_jwk(jwk).is_ok_and(|k| k.verify(message, signature)),
            Self::MlDsa87(jwk) => {
                pq_verify(jwk, signature, message, family.domain(), Some(PqSignAlg::MlDsa87)).unwrap_or(false)
            }
        }
    }
}

/// Clé de chiffrement d'identité canonique (§3.3) et sa génération.
pub fn canonical_encryption_key_gen(jwk: &str) -> Result<(String, Generation)> {
    let generation = match encryption_key_kind(jwk)? {
        EncryptionKeyKind::Rsa => Generation::V4,
        EncryptionKeyKind::MlKem1024 => Generation::V5,
    };
    Ok((canonical_encryption_key(jwk)?, generation))
}

/// Clé d'appareil telle qu'elle entre dans le certificat d'appareil : EC P-256 dans l'ordre
/// historique `{"kty","crv","x","y"}` (synco_app `e2eeV4.ts`), ou ML-KEM-1024 canonique (D15).
pub fn canonical_device_key(jwk: &str) -> Result<(String, Generation)> {
    if let Ok(ec) = EcPublicKey::from_jwk(jwk) {
        return Ok((ec.to_legacy_json(), Generation::V4));
    }
    match encryption_key_kind(jwk)? {
        EncryptionKeyKind::MlKem1024 => Ok((canonical_encryption_key(jwk)?, Generation::V5)),
        EncryptionKeyKind::Rsa => Err(Error::InvalidKey),
    }
}

/// Vérifieur d'une signature d'identité : clé EC seule (v4, sans domaine) ou [`IdentitySignKey`].
pub trait VerifyIdentity {
    /// Vérifie `signature` sur `message` pour la famille `family`.
    fn verify_identity(&self, family: IdentityFamily, message: &[u8], signature: &[u8]) -> bool;
}

impl VerifyIdentity for EcPublicKey {
    fn verify_identity(&self, _family: IdentityFamily, message: &[u8], signature: &[u8]) -> bool {
        self.verify(message, signature)
    }
}

impl VerifyIdentity for IdentitySignKey {
    fn verify_identity(&self, family: IdentityFamily, message: &[u8], signature: &[u8]) -> bool {
        self.verify(family, message, signature)
    }
}
