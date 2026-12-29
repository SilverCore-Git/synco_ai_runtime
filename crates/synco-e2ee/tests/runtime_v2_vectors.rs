//! E2EE v5 (P3) : rejoue `tests/vectors/runtime-v2-from-rust.json` (examples/emit_runtime_v2_vectors.rs),
//! le fichier livré à synco_app et synco_api : il doit rester cohérent avec le code.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests : un échec doit être bruyant"
)]

use serde_json::Value;
use synco_e2ee::delegation::{self, DelegationContext, Scope, ServedMandate};
use synco_e2ee::encoding::{from_b64, from_hex, hex};
use synco_e2ee::identity_key::{IdentityFamily, IdentitySignKey};
use synco_e2ee::keys::{self, KeyEnvelopeSignature};
use synco_e2ee::pq::KemSecret;
use synco_e2ee::runtime_cert::{
    self, ChallengeRequestV2, RuntimeCertificate, RuntimeCsk, RuntimePublicKeys, UrlPolicy,
};

fn load() -> Value {
    serde_json::from_str(include_str!("vectors/runtime-v2-from-rust.json")).unwrap()
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_else(|| panic!("{k}"))
}

#[test]
fn rejoue_les_vecteurs_du_runtime_v2() {
    let v = load();
    let r = &v["runtime"];
    let runtime_id = s(r, "runtimeId");
    let kex = KemSecret::from_seed(&from_hex(s(r, "kexSeedHex")).unwrap()).unwrap();
    let keys = RuntimePublicKeys::new_v2(
        synco_e2ee::encoding::from_b64u_array::<32>(s(&r["keys"], "sig")).unwrap(),
        &r["keys"]["kex"].to_string(),
        &r["keys"]["csk"].to_string(),
    )
    .unwrap();
    assert_eq!(runtime_cert::fingerprint_input(runtime_id, &keys).unwrap(), s(r, "fprInput"));
    let fpr = runtime_cert::fingerprint(runtime_id, &keys).unwrap();
    assert_eq!(hex(&fpr), s(r, "fprHex"));
    assert_eq!(runtime_cert::pairing_code(&fpr), s(r, "code"));

    let c = &v["certificate"];
    let cert = RuntimeCertificate {
        org_id: s(c, "orgId").into(),
        runtime_id: runtime_id.into(),
        url: s(c, "url").into(),
        keys: keys.clone(),
        admin_id: s(c, "adminId").into(),
        issued_at: c["issuedAt"].as_u64().unwrap(),
        serial: c["serial"].as_u64().unwrap(),
    };
    assert_eq!(cert.cert_bytes(UrlPolicy::Production).unwrap(), s(c, "certBytes"));
    for admin in ["adminV5", "adminV4"] {
        let k = IdentitySignKey::from_jwk(&c[admin]["publicSignKey"].to_string()).unwrap();
        cert.verify(&k, s(&c[admin], "signature"), UrlPolicy::Production).unwrap();
    }

    let ch = &v["challenge"];
    let request = ChallengeRequestV2::from_json(&ch["requestJson"].to_string()).unwrap();
    assert_eq!(request.transcript(runtime_id, s(r, "fprHex")).unwrap(), s(ch, "transcript"));
    let ss = kex.decapsulate(&request.client_ct).unwrap();
    assert_eq!(hex(ss.as_ref()), s(ch, "sharedHex"));
    runtime_cert::verify_challenge_response_v2(
        &request,
        runtime_id,
        s(r, "fprHex"),
        &ss,
        &keys,
        s(ch, "mac"),
        s(ch, "sig"),
    )
    .unwrap();

    let d = &v["delegation"];
    let x = &d["context"];
    let ctx = DelegationContext {
        user_id: s(x, "userId").into(),
        org_id: s(x, "orgId").into(),
        runtime_id: s(x, "runtimeId").into(),
        delegation_id: s(x, "delegationId").into(),
        scope: Scope::Org,
        iat: x["iat"].as_u64().unwrap(),
        exp: x["exp"].as_u64().unwrap(),
    };
    assert_eq!(ctx.wrap_context_v2(kex.public_key()).unwrap(), s(d, "wrapContext"));
    let dk = delegation::open_delegation_v2(&ctx, &kex, s(d, "wrap")).unwrap();
    assert_eq!(hex(dk.as_bytes()), s(d, "dkHex"));
    assert_eq!(delegation::wrap_hash(s(d, "wrap")), s(d, "wrapHash"));

    let m = &v["mandate"];
    assert_eq!(delegation::owner_ml_kem_fp(&m["ownerEncKey"].to_string()).unwrap(), s(m, "ownerEncKeyFp"));
    let fp = s(m, "ownerEncKeyFp");
    let served =
        ServedMandate { version: Some(3), mode: Some("auto"), owner_rsa_spki_hex: None, owner_enc_key_fp: Some(fp) };
    assert_eq!(
        ctx.mandate_bytes_v3(s(r, "fprHex"), s(d, "wrapHash"), fp, delegation::MandateMode::Auto).unwrap(),
        s(m, "mandateBytes")
    );
    for user in ["userV5", "userV4"] {
        let k = IdentitySignKey::from_jwk(&m[user]["publicSignKey"].to_string()).unwrap();
        delegation::verify_mandate_versioned_offline_from_wrap_hash(
            &k,
            &ctx,
            s(r, "fprHex"),
            s(d, "wrapHash"),
            s(&m[user], "signature"),
            &served,
        )
        .unwrap();
    }

    let t = &v["rt1"];
    let csk = RuntimeCsk::ml_dsa87(&r["keys"]["csk"].to_string()).unwrap();
    let env = KeyEnvelopeSignature { commitment: s(t, "commitment").into(), signature: s(t, "signature").into() };
    keys::verify_rt1_envelope(&csk, &from_hex(s(t, "keyHex")).unwrap(), s(t, "ctx"), 1, s(t, "delegationId"), &env)
        .unwrap();

    let msg = &v["message"];
    let sig = from_b64(s(msg, "signature")).unwrap();
    assert!(csk.verify(s(msg, "signedBytes").as_bytes(), &sig, s(msg, "domain")));
    assert!(!csk.verify(s(msg, "signedBytes").as_bytes(), &sig, IdentityFamily::RtEntry.domain()));
}
