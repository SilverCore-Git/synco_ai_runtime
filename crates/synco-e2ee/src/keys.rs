//! Enveloppes FC4 des clés distribuées (salon, espace, DM, IA) : commitment et signature
//! (`keyPinning.ts:42-51`, `keyEnvelope.ts:28-46`), et enveloppe `rt1` des clés créées par le
//! runtime (docs/plan/03-delegation.md §10).

use crate::ec::{EcPublicKey, EcSigningKey};
use crate::encoding::{b64, check_id, check_uint, from_b64};
use crate::error::{Error, Result};
use crate::identity_key::{IdentityFamily, VerifyIdentity};
use crate::pq::{PqSignAlg, PqSigningKey};
use crate::primitives::{self, sha256};
use crate::rng::RandomSource;
use crate::secret::SymmetricKey;
use crate::secret::subtle_ct::ct_eq;

/// Préfixe du `creatorId` d'une clé créée par le runtime.
pub const RT1_CREATOR_PREFIX: &str = "rt1:";

/// Contexte `thread:<threadId>`.
#[must_use]
pub fn thread_context(thread_id: &str) -> String {
    format!("thread:{thread_id}")
}

/// Contexte `space:<workspaceId>`.
#[must_use]
pub fn space_context(workspace_id: &str) -> String {
    format!("space:{workspace_id}")
}

/// Contexte `aiconv:<sessionId>` de la clé de conversation `CK` (03 §6.2).
#[must_use]
pub fn conversation_context(session_id: &str) -> String {
    format!("aiconv:{session_id}")
}

/// Contexte v2 `aiconv:<orgId>:<sessionId>` de la `CK` liée à l'org (14 §8.2). Les deux
/// identifiants sont contrôlés (00 §3.2 : pas de `:`, donc aucune ambiguïté).
pub fn conversation_context_v2(org_id: &str, session_id: &str) -> Result<String> {
    check_id(org_id)?;
    check_id(session_id)?;
    Ok(format!("aiconv:{org_id}:{session_id}"))
}

/// Contexte `aimem:<orgId>:<userId>` de la clé de mémoire `MK` (15 §4.4, `memory-envelope.json`).
pub fn memory_context(org_id: &str, user_id: &str) -> Result<String> {
    check_id(org_id)?;
    check_id(user_id)?;
    Ok(format!("aimem:{org_id}:{user_id}"))
}

/// `keyCommitment` : `b64(SHA-256(utf8("synco-key-commit-v1|" ctx "|" version "|") ‖ clé))`.
#[must_use]
pub fn key_commitment(raw_key: &[u8], ctx: &str, version: u64) -> String {
    let mut buf = zeroize::Zeroizing::new(format!("synco-key-commit-v1|{ctx}|{version}|").into_bytes());
    buf.extend_from_slice(raw_key);
    b64(&sha256(&buf))
}

fn check_commitment(raw_key: &[u8], ctx: &str, version: u64, commitment: &str) -> Result<()> {
    if ct_eq(key_commitment(raw_key, ctx, version).as_bytes(), commitment.as_bytes()) {
        Ok(())
    } else {
        Err(Error::KeyCommitmentMismatch)
    }
}

/// Commitment et signature d'une enveloppe de clé.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyEnvelopeSignature {
    /// Commitment `b64`.
    pub commitment: String,
    /// Signature `b64` P1363.
    pub signature: String,
}

/// Octets signés FC4 : `synco-key-envelope-v1|ctx|version|commitment`.
#[must_use]
pub fn key_envelope_bytes(ctx: &str, version: u64, commitment: &str) -> String {
    format!("synco-key-envelope-v1|{ctx}|{version}|{commitment}")
}

/// `signKeyEnvelope` avec la clé de signature d'identité du créateur.
#[must_use]
pub fn sign_key_envelope(sign_key: &EcSigningKey, raw_key: &[u8], ctx: &str, version: u64) -> KeyEnvelopeSignature {
    let commitment = key_commitment(raw_key, ctx, version);
    let signature = b64(&sign_key.sign(key_envelope_bytes(ctx, version, &commitment).as_bytes()));
    KeyEnvelopeSignature { commitment, signature }
}

/// `verifyKeyEnvelope` : commitment puis signature par la clé (déjà épinglée) du créateur :
/// ECDSA P-256, ou ML-DSA-87 avec le domaine `synco-e5-key-envelope` pour une identité v5 (D29).
pub fn verify_key_envelope<K: VerifyIdentity + ?Sized>(
    raw_key: &[u8],
    ctx: &str,
    version: u64,
    envelope: &KeyEnvelopeSignature,
    creator_sign_key: &K,
) -> Result<()> {
    check_commitment(raw_key, ctx, version, &envelope.commitment)?;
    let sig = from_b64(&envelope.signature).map_err(|_| Error::KeyBadSignature)?;
    let bytes = key_envelope_bytes(ctx, version, &envelope.commitment);
    if creator_sign_key.verify_identity(IdentityFamily::KeyEnvelope, bytes.as_bytes(), &sig) {
        Ok(())
    } else {
        Err(Error::KeyBadSignature)
    }
}

// ---------------------------------------------------------------------------
// rt1 : clés créées par le runtime (03 §10)
// ---------------------------------------------------------------------------

/// `creatorId` d'une clé créée par le runtime : `rt1:<delegationId>`.
pub fn rt1_creator_id(delegation_id: &str) -> Result<String> {
    check_id(delegation_id)?;
    Ok(format!("{RT1_CREATOR_PREFIX}{delegation_id}"))
}

/// `delegationId` d'un `creatorId` `rt1:…`, ou `None` pour un créateur ordinaire.
#[must_use]
pub fn parse_rt1_creator(creator_id: &str) -> Option<&str> {
    creator_id.strip_prefix(RT1_CREATOR_PREFIX).filter(|id| crate::encoding::is_valid_id(id))
}

/// Contexte accepté pour une clé créée par le runtime : `thread:<id>` ou `space:<id>`.
fn check_rt1_context(ctx: &str) -> Result<()> {
    let id = ctx.strip_prefix("thread:").or_else(|| ctx.strip_prefix("space:")).ok_or(Error::InvalidInput)?;
    check_id(id)
}

/// Octets signés : `synco-key-envelope-rt-v1|ctx|version|commitment|delegationId`.
pub fn rt1_envelope_bytes(ctx: &str, version: u64, commitment: &str, delegation_id: &str) -> Result<String> {
    check_rt1_context(ctx)?;
    check_uint(version)?;
    check_id(delegation_id)?;
    Ok(format!("synco-key-envelope-rt-v1|{ctx}|{version}|{commitment}|{delegation_id}"))
}

/// Signe l'enveloppe `rt1` d'une clé créée par le runtime avec sa clé `csk`.
pub fn sign_rt1_envelope(
    csk: &EcSigningKey,
    raw_key: &[u8],
    ctx: &str,
    version: u64,
    delegation_id: &str,
) -> Result<KeyEnvelopeSignature> {
    let commitment = key_commitment(raw_key, ctx, version);
    let bytes = rt1_envelope_bytes(ctx, version, &commitment, delegation_id)?;
    Ok(KeyEnvelopeSignature { commitment, signature: b64(&csk.sign(bytes.as_bytes())) })
}

/// Signe l'enveloppe `rt1` avec la `csk` ML-DSA-87 d'un runtime v2 (D42, domaine
/// `synco-e5-rt-entry`) ; octets signés inchangés.
pub fn sign_rt1_envelope_pq(
    csk: &PqSigningKey,
    raw_key: &[u8],
    ctx: &str,
    version: u64,
    delegation_id: &str,
    rng: &mut impl RandomSource,
) -> Result<KeyEnvelopeSignature> {
    if csk.alg() != PqSignAlg::MlDsa87 {
        return Err(Error::InvalidKey);
    }
    let commitment = key_commitment(raw_key, ctx, version);
    let bytes = rt1_envelope_bytes(ctx, version, &commitment, delegation_id)?;
    let signature = b64(&csk.sign(bytes.as_bytes(), IdentityFamily::RtEntry.domain(), rng)?);
    Ok(KeyEnvelopeSignature { commitment, signature })
}

/// Clé publique `csk` d'un runtime, vue par la vérification d'une enveloppe `rt1` : ECDSA P1363
/// (v1, sans domaine) ou ML-DSA-87 au domaine `synco-e5-rt-entry` (v2, D42).
pub trait VerifyRuntimeEntry {
    /// Vérifie `signature` sur `message`.
    fn verify_rt_entry(&self, message: &[u8], signature: &[u8]) -> bool;
}

impl VerifyRuntimeEntry for EcPublicKey {
    fn verify_rt_entry(&self, message: &[u8], signature: &[u8]) -> bool {
        self.verify(message, signature)
    }
}

impl VerifyRuntimeEntry for crate::runtime_cert::RuntimeCsk {
    fn verify_rt_entry(&self, message: &[u8], signature: &[u8]) -> bool {
        self.verify(message, signature, IdentityFamily::RtEntry.domain())
    }
}

/// Vérifie l'enveloppe `rt1` (03 §10 étape 5) avec la `csk` du certificat (l'algorithme suit son
/// type, D42). Le mandat de la délégation se vérifie à part ([`crate::delegation::verify_mandate`]).
pub fn verify_rt1_envelope(
    csk_public: &(impl VerifyRuntimeEntry + ?Sized),
    raw_key: &[u8],
    ctx: &str,
    version: u64,
    delegation_id: &str,
    envelope: &KeyEnvelopeSignature,
) -> Result<()> {
    let bytes =
        rt1_envelope_bytes(ctx, version, &envelope.commitment, delegation_id).map_err(|_| Error::KeyBadSignature)?;
    check_commitment(raw_key, ctx, version, &envelope.commitment)?;
    let sig = from_b64(&envelope.signature).map_err(|_| Error::KeyBadSignature)?;
    if csk_public.verify_rt_entry(bytes.as_bytes(), &sig) { Ok(()) } else { Err(Error::KeyBadSignature) }
}

// ---------------------------------------------------------------------------
// Maillon de chaîne de clés `skc1` (14 §3.2)
// ---------------------------------------------------------------------------

/// Préfixe d'un maillon de chaîne.
pub const CHAIN_PREFIX: &str = "skc1.";
/// Longueur exacte d'un maillon encodé : préfixe (5) + b64u(iv 12 ‖ clair 32 ‖ tag 16) = 80.
pub const CHAIN_LENGTH: usize = 85;
/// Longueur du clair d'un maillon : une clé de 32 octets.
const CHAIN_PLAIN_LENGTH: usize = 32;

/// AAD d'un maillon : `synco-key-chain-v1|ctx|n`. Lie le maillon à son contexte et à sa version.
fn chain_aad(ctx: &str, version: u64) -> Result<String> {
    if version < 2 {
        return Err(Error::ChainInvalid);
    }
    check_uint(version).map_err(|_| Error::ChainInvalid)?;
    let id = ctx.strip_prefix("thread:").or_else(|| ctx.strip_prefix("space:")).ok_or(Error::ChainInvalid)?;
    check_id(id).map_err(|_| Error::ChainInvalid)?;
    Ok(format!("synco-key-chain-v1|{ctx}|{version}"))
}

/// Scelle `K_{n-1}` sous `K_n` : `skc1.` + b64u(iv ‖ AES-256-GCM). `version` = `n` ≥ 2.
pub fn seal_key_chain_link(
    key_n: &SymmetricKey,
    previous_key: &SymmetricKey,
    ctx: &str,
    version: u64,
    rng: &mut impl RandomSource,
) -> Result<String> {
    let aad = chain_aad(ctx, version)?;
    let blob = primitives::seal(key_n.as_bytes(), aad.as_bytes(), previous_key.as_bytes(), rng)?;
    Ok(format!("{CHAIN_PREFIX}{}", crate::encoding::b64u(&blob)))
}

/// Ouvre le maillon de la version `n` avec `K_n` et rend `K_{n-1}`. Tout refus est
/// [`Error::ChainInvalid`] : préfixe, longueur exacte, `b64u` strict, `n ≥ 2`, GCM (clé, contexte,
/// version), clair de 32 octets exactement.
pub fn open_key_chain_link(key_n: &SymmetricKey, ctx: &str, version: u64, chain: &str) -> Result<SymmetricKey> {
    let aad = chain_aad(ctx, version)?;
    // Longueur exacte (85) contrôlée explicitement (revue L21c) ; le clair de 32 octets l'est aussi après GCM (défense
    // en profondeur : chacun des deux contrôles refuse seul tout maillon d'une autre longueur).
    if chain.len() != CHAIN_LENGTH {
        return Err(Error::ChainInvalid);
    }
    let body = chain.strip_prefix(CHAIN_PREFIX).ok_or(Error::ChainInvalid)?;
    let blob = crate::encoding::from_b64u(body).map_err(|_| Error::ChainInvalid)?;
    let plain = primitives::open(key_n.as_bytes(), aad.as_bytes(), &blob).ok_or(Error::ChainInvalid)?;
    if plain.len() != CHAIN_PLAIN_LENGTH {
        return Err(Error::ChainInvalid);
    }
    SymmetricKey::from_slice(&plain).map_err(|_| Error::ChainInvalid)
}
