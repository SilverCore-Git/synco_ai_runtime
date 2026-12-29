//! E2EE v5 (P3) : vecteurs Rust → TS du runtime v2 (D37 à D44). synco_app et synco_api les
//! rejouent : empreinte et code d'appairage, certificat v2 (admin v4 et v5), défi v2, `srd2`,
//! mandat v3 (compte v4 et v5), `rt1` et message `m3` signés par la `csk` ML-DSA-87.
//!
//! ```text
//! cargo run -q -p synco-e2ee --example emit_runtime_v2_vectors > <synco_app>/scripts/e2ee-vectors/runtime-v2-from-rust.json
//! ```
//!
//! Sortie entièrement déterministe : aléa dérivé d'un compteur (vecteurs uniquement).

use std::io::Write as _;

use serde_json::{Value, json};
use synco_e2ee::RandomSource;
use synco_e2ee::delegation::{self, DelegationContext, DelegationKey, MandateMode, Scope};
use synco_e2ee::ec::EcSigningKey;
use synco_e2ee::encoding::{b64, b64u, hex};
use synco_e2ee::keys;
use synco_e2ee::message::{RT_MESSAGE_DOMAIN, thread_signed_v3};
use synco_e2ee::pq::{KemSecret, PqSignAlg, PqSigningKey};
use synco_e2ee::primitives::sha256;
use synco_e2ee::runtime_cert::{
    self, ChallengePurpose, ChallengeRequestV2, RuntimeCertificate, RuntimePublicKeys, UrlPolicy,
};

/// Aléa déterministe : SHA-256(étiquette ‖ compteur), bloc après bloc.
struct Det(u64);

impl RandomSource for Det {
    fn fill(&mut self, dest: &mut [u8]) -> synco_e2ee::Result<()> {
        for chunk in dest.chunks_mut(32) {
            self.0 = self.0.wrapping_add(1);
            let block = sha256(format!("synco-rt-v2-vectors|{}", self.0).as_bytes());
            chunk.copy_from_slice(block.get(..chunk.len()).unwrap_or_default());
        }
        Ok(())
    }
}

fn jwk(s: &str) -> Result<Value, serde_json::Error> {
    serde_json::from_str(s)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut rng = Det(0);
    let runtime_id = "7d3f2c1e-8a4b-4c6d-9e0f-1a2b3c4d5e6f";
    let org_id = "cm3orgrust0000000000000001";
    let user_id = "66666666-7777-4888-9999-aaaaaaaaaaaa";

    // Clés du runtime (D37).
    let kex_seed = [0x24u8; 64];
    let csk_seed = [0x35u8; 32];
    let kex = KemSecret::from_seed(&kex_seed)?;
    let csk = PqSigningKey::from_seed(PqSignAlg::MlDsa87, &csk_seed)?;
    let keys = RuntimePublicKeys::new_v2([0x45; 32], kex.public_key(), csk.public_key())?;
    let fpr = runtime_cert::fingerprint(runtime_id, &keys)?;
    let fpr_hex = hex(&fpr);
    let keys_json = json!({ "sig": keys.sig_b64u(), "kex": jwk(kex.public_key())?, "csk": jwk(csk.public_key())? });

    // Certificat v2 (D38) : admin v5 (ML-DSA-87) et admin v4 (ECDSA).
    let cert = RuntimeCertificate {
        org_id: org_id.into(),
        runtime_id: runtime_id.into(),
        url: "https://rust-runtime.example.com/synco".into(),
        keys: keys.clone(),
        admin_id: "11111111-2222-4333-8444-555555555555".into(),
        issued_at: 1_795_000_000,
        serial: 2,
    };
    let admin_v5 = PqSigningKey::from_seed(PqSignAlg::MlDsa87, &[0x51; 32])?;
    let admin_v4 = EcSigningKey::from_scalar(&[0x52; 32])?;
    let cert_sig_v5 = cert.sign_pq(&admin_v5, UrlPolicy::Production, &mut rng)?;
    let cert_sig_v4 = cert.sign(&admin_v4, UrlPolicy::Production)?;

    // Défi v2 (D39).
    let (request, ss) =
        ChallengeRequestV2::new(ChallengePurpose::Delegate, org_id, user_id, kex.public_key(), &mut rng)?;
    let response = runtime_cert::respond_challenge_v2(&request, runtime_id, &fpr_hex, &kex, &csk, &mut rng)?;

    // srd2 (D40) et mandats v3 (D41).
    let ctx = DelegationContext {
        user_id: user_id.into(),
        org_id: org_id.into(),
        runtime_id: runtime_id.into(),
        delegation_id: "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d".into(),
        scope: Scope::Org,
        iat: 1_795_000_000,
        exp: 1_795_604_800,
    };
    let dk = DelegationKey::from_bytes([0x89; 32]);
    let wrap = delegation::seal_delegation_v2(&ctx, kex.public_key(), &dk, &mut rng)?;
    let owner_kem = KemSecret::from_seed(&[0x61; 64])?;
    let owner_fp = delegation::owner_ml_kem_fp(owner_kem.public_key())?;
    let user_v5 = PqSigningKey::from_seed(PqSignAlg::MlDsa87, &[0x62; 32])?;
    let user_v4 = EcSigningKey::from_scalar(&[0x63; 32])?;
    let wrap_hash = delegation::wrap_hash(&wrap);
    let mandate_bytes = ctx.mandate_bytes_v3(&fpr_hex, &wrap_hash, &owner_fp, MandateMode::Auto)?;
    let mandate_v5 =
        delegation::sign_mandate_v3_pq(&user_v5, &ctx, &fpr_hex, &wrap, &owner_fp, MandateMode::Auto, &mut rng)?;
    let mandate_v4 = delegation::sign_mandate_v3(&user_v4, &ctx, &fpr_hex, &wrap, &owner_fp, MandateMode::Auto)?;

    // rt1 (D42) et message m3 rt1: (D44).
    let thread_key = [0x5a; 32];
    let rt1_ctx = "thread:cm3threadrust000000000009";
    let rt1 = keys::sign_rt1_envelope_pq(&csk, &thread_key, rt1_ctx, 1, &ctx.delegation_id, &mut rng)?;
    let author = format!("rt1:{}", ctx.delegation_id);
    let m3_bytes = thread_signed_v3(
        "cm3threadrust000000000009",
        user_id,
        "cm3clientmsg0000000000001",
        &author,
        "AAAAAAAAAAAAAAAA",
        "Y2hpZmZyw6k=",
        0,
        Some("td1:e30.c2ln"),
    );
    let m3_sig = csk.sign(m3_bytes.as_bytes(), RT_MESSAGE_DOMAIN, &mut rng)?;

    let out = json!({
        "description": "Runtime v2 (E2EE v5, P3, D37-D44) produit par synco-e2ee (examples/emit_runtime_v2_vectors.rs).",
        "runtime": {
            "runtimeId": runtime_id, "keys": keys_json, "kexSeedHex": hex(&kex_seed), "cskSeedHex": hex(&csk_seed),
            "fprInput": runtime_cert::fingerprint_input(runtime_id, &keys)?, "fprHex": fpr_hex,
            "display": runtime_cert::display_fingerprint(&fpr_hex)?, "code": runtime_cert::pairing_code(&fpr),
        },
        "certificate": {
            "orgId": cert.org_id, "url": cert.url, "adminId": cert.admin_id, "issuedAt": cert.issued_at,
            "serial": cert.serial, "certBytes": cert.cert_bytes(UrlPolicy::Production)?,
            "adminV5": { "publicSignKey": jwk(admin_v5.public_key())?, "signature": cert_sig_v5 },
            "adminV4": { "publicSignKey": jwk(&admin_v4.public_key()?.to_canonical())?, "signature": cert_sig_v4 },
        },
        "challenge": {
            "requestJson": request.to_json(), "sharedHex": hex(ss.as_ref()),
            "transcript": request.transcript(runtime_id, &fpr_hex)?,
            "mac": response.mac_b64u(), "sig": response.sig_b64u(),
        },
        "delegation": {
            "context": {
                "userId": ctx.user_id, "orgId": ctx.org_id, "runtimeId": ctx.runtime_id,
                "delegationId": ctx.delegation_id, "scope": "org", "iat": ctx.iat, "exp": ctx.exp,
            },
            "wrapContext": ctx.wrap_context_v2(kex.public_key())?, "wrap": wrap, "dkHex": hex(dk.as_bytes()),
            "wrapHash": wrap_hash,
        },
        "mandate": {
            "ownerEncKey": jwk(owner_kem.public_key())?, "ownerEncKeyFp": owner_fp, "mode": "auto",
            "mandateBytes": mandate_bytes,
            "userV5": { "publicSignKey": jwk(user_v5.public_key())?, "signature": mandate_v5 },
            "userV4": { "publicSignKey": jwk(&user_v4.public_key()?.to_canonical())?, "signature": mandate_v4 },
        },
        "rt1": {
            "ctx": rt1_ctx, "version": 1, "keyHex": hex(&thread_key), "delegationId": ctx.delegation_id,
            "bytes": keys::rt1_envelope_bytes(rt1_ctx, 1, &rt1.commitment, &ctx.delegation_id)?,
            "commitment": rt1.commitment, "signature": rt1.signature,
        },
        "message": { "domain": RT_MESSAGE_DOMAIN, "signedBytes": m3_bytes, "signature": b64(&m3_sig) },
        "ciphertextB64uLength": b64u(&request.client_ct).len(),
    });
    let mut stdout = std::io::stdout().lock();
    serde_json::to_writer_pretty(&mut stdout, &out)?;
    stdout.write_all(b"\n")?;
    Ok(())
}
