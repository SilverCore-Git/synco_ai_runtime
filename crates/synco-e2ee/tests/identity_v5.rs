//! E2EE v5 (P1, D29) : identités ML-DSA-87 dans la chaîne d'identité, les certificats
//! d'appareil, les enveloppes FC4 et les déclarations `td1`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests : un échec doit être bruyant"
)]

use serde_json::{Map, Value};
use synco_e2ee::OsRandom;
use synco_e2ee::device::{device_cert_bytes_jwk, verify_device_certificate_any};
use synco_e2ee::ec::{EcPublicKey, EcSigningKey};
use synco_e2ee::encoding::b64;
use synco_e2ee::identity::{IdentityTransition, follow_identity_chain, identity_chain_path, identity_transition_bytes};
use synco_e2ee::identity_key::{
    Generation, IdentityFamily, IdentitySignKey, canonical_device_key, canonical_encryption_key_gen,
};
use synco_e2ee::keys::{KeyEnvelopeSignature, key_commitment, key_envelope_bytes, verify_key_envelope};
use synco_e2ee::message::{DeclarationKind, TextDeclaration, declaration_signed_bytes, format_td, parse_td};
use synco_e2ee::pq::{PqSignAlg, kem_public_key_from_seed, pq_sign, pq_sign_public_key_from_seed};

const USER: &str = "cm3user0000000000000000001";
const RSA_PUB: &str = r#"{"kty":"RSA","n":"abc","e":"AQAB"}"#;

struct V5 {
    seed: [u8; 32],
    sign: String,
    kem: String,
}

fn v5(fill: u8) -> V5 {
    let seed = [fill; 32];
    V5 {
        seed,
        sign: pq_sign_public_key_from_seed(PqSignAlg::MlDsa87, &seed).unwrap(),
        kem: kem_public_key_from_seed(&[fill; 64]).unwrap(),
    }
}

fn ml_dsa_87(seed: &[u8; 32], family: IdentityFamily, msg: &str) -> Vec<u8> {
    pq_sign(PqSignAlg::MlDsa87, seed, msg.as_bytes(), family.domain(), &mut OsRandom).unwrap()
}

fn ec_canon(sk: &EcSigningKey) -> String {
    sk.public_key().unwrap().to_canonical()
}

/// Maillon signé par une clé EC (v4, sans domaine).
fn link_ec(old: &EcSigningKey, seq: u64, new_pub: &str, new_sign: &str) -> IdentityTransition {
    let (new_pub, _) = canonical_encryption_key_gen(new_pub).unwrap();
    let new_sign = IdentitySignKey::from_jwk(new_sign).unwrap().canonical().to_owned();
    let old_sign = ec_canon(old);
    let sig = old.sign(identity_transition_bytes(USER, seq, &old_sign, &new_pub, &new_sign).as_bytes());
    IdentityTransition {
        seq,
        old_public_sign_key: old_sign,
        new_public_key: new_pub,
        new_public_sign_key: new_sign,
        signature: b64(&sig),
    }
}

/// Maillon signé par une identité ML-DSA-87 (domaine `synco-e5-identity-transition`).
fn link_v5(old: &V5, seq: u64, new_pub: &str, new_sign: &str) -> IdentityTransition {
    let (new_pub, _) = canonical_encryption_key_gen(new_pub).unwrap();
    let new_sign = IdentitySignKey::from_jwk(new_sign).unwrap().canonical().to_owned();
    let bytes = identity_transition_bytes(USER, seq, &old.sign, &new_pub, &new_sign);
    IdentityTransition {
        seq,
        old_public_sign_key: old.sign.clone(),
        new_public_key: new_pub,
        new_public_sign_key: new_sign,
        signature: b64(&ml_dsa_87(&old.seed, IdentityFamily::IdentityTransition, &bytes)),
    }
}

#[test]
fn cles_d_identite_des_deux_generations() {
    let ec = EcSigningKey::from_scalar(&[0x41; 32]).unwrap();
    let k = IdentitySignKey::from_jwk(&ec_canon(&ec)).unwrap();
    assert_eq!(k.generation(), Generation::V4);
    let a = v5(1);
    let k = IdentitySignKey::from_jwk(&a.sign).unwrap();
    assert_eq!(k.generation(), Generation::V5);
    assert_eq!(k.canonical(), a.sign);
    // Une clé de messages ML-DSA-44 n'est jamais une identité.
    let ml44 = pq_sign_public_key_from_seed(PqSignAlg::MlDsa44, &[1; 32]).unwrap();
    assert!(IdentitySignKey::from_jwk(&ml44).is_err());
    assert!(IdentitySignKey::from_jwk(RSA_PUB).is_err());
    assert_eq!(canonical_encryption_key_gen(&a.kem).unwrap().1, Generation::V5);
    assert_eq!(canonical_encryption_key_gen(RSA_PUB).unwrap().1, Generation::V4);
}

#[test]
fn signature_ml_dsa_87_liee_au_domaine_de_la_famille() {
    let a = v5(2);
    let k = IdentitySignKey::from_jwk(&a.sign).unwrap();
    let sig = ml_dsa_87(&a.seed, IdentityFamily::DeviceCert, "m");
    assert_eq!(sig.len(), 4_627);
    assert!(k.verify(IdentityFamily::DeviceCert, b"m", &sig));
    assert!(!k.verify(IdentityFamily::KeyEnvelope, b"m", &sig), "autre famille, autre domaine");
    assert!(!k.verify(IdentityFamily::DeviceCert, b"n", &sig));
    assert!(!IdentitySignKey::from_jwk(&v5(3).sign).unwrap().verify(IdentityFamily::DeviceCert, b"m", &sig));
}

#[test]
fn chaine_v4_vers_v5_puis_v5_vers_v5() {
    let ec = EcSigningKey::from_scalar(&[0x42; 32]).unwrap();
    let a = v5(4);
    let b = v5(5);
    let chain = [link_ec(&ec, 1, &a.kem, &a.sign), link_v5(&a, 2, &b.kem, &b.sign)];
    let path = identity_chain_path(USER, &ec_canon(&ec), &chain).unwrap();
    assert_eq!(path.len(), 2);
    assert_eq!(path[0].public_sign_key, a.sign);
    let end = follow_identity_chain(USER, &ec_canon(&ec), &chain).unwrap().unwrap();
    assert_eq!((end.public_key, end.public_sign_key), (b.kem.clone(), b.sign.clone()));
    // Depuis une épingle v5 : seul le maillon qui en part compte.
    let end = follow_identity_chain(USER, &a.sign, &chain).unwrap().unwrap();
    assert_eq!(end.public_sign_key, b.sign);
}

#[test]
fn maillon_v5_sans_le_bon_domaine_refuse() {
    let a = v5(6);
    let b = v5(7);
    let mut t = link_v5(&a, 1, &b.kem, &b.sign);
    let bytes = identity_transition_bytes(USER, 1, &a.sign, &t.new_public_key, &t.new_public_sign_key);
    t.signature = b64(&ml_dsa_87(&a.seed, IdentityFamily::KeyEnvelope, &bytes));
    assert!(identity_chain_path(USER, &a.sign, &[t]).unwrap().is_empty());
}

#[test]
fn pas_de_retour_en_v4_ni_de_paire_mixte() {
    let a = v5(8);
    let ec = EcSigningKey::from_scalar(&[0x43; 32]).unwrap();
    // v5 → v4 : refusé même correctement signé.
    let down = link_v5(&a, 1, RSA_PUB, &ec_canon(&ec));
    assert!(identity_chain_path(USER, &a.sign, &[down]).unwrap().is_empty());
    // Paires mixtes : ML-KEM + EC, RSA + ML-DSA-87.
    let old = EcSigningKey::from_scalar(&[0x44; 32]).unwrap();
    let mixed1 = link_ec(&old, 1, &a.kem, &ec_canon(&ec));
    let mixed2 = link_ec(&old, 1, RSA_PUB, &a.sign);
    assert!(identity_chain_path(USER, &ec_canon(&old), &[mixed1, mixed2]).unwrap().is_empty());
}

#[test]
fn certificat_d_appareil_v5() {
    let a = v5(9);
    let id = IdentitySignKey::from_jwk(&a.sign).unwrap();
    let device = kem_public_key_from_seed(&[0x99; 64]).unwrap();
    let bytes = device_cert_bytes_jwk(USER, "dev1", "web", &device).unwrap();
    assert_eq!(bytes, format!("synco-e4-device-cert|{USER}|dev1|web|{device}"));
    let cert = b64(&ml_dsa_87(&a.seed, IdentityFamily::DeviceCert, &bytes));
    verify_device_certificate_any(&id, &cert, USER, "dev1", "web", &device).unwrap();
    assert!(verify_device_certificate_any(&id, &cert, USER, "dev2", "web", &device).is_err());
    // Une identité v5 ne certifie pas une clé d'appareil EC, et inversement.
    let ec_dev = EcSigningKey::from_scalar(&[0x45; 32]).unwrap().public_key().unwrap();
    let ec_jwk = ec_dev.to_legacy_json();
    assert_eq!(canonical_device_key(&ec_jwk).unwrap().1, Generation::V4);
    let ec_bytes = device_cert_bytes_jwk(USER, "dev1", "web", &ec_jwk).unwrap();
    let cert = b64(&ml_dsa_87(&a.seed, IdentityFamily::DeviceCert, &ec_bytes));
    assert!(verify_device_certificate_any(&id, &cert, USER, "dev1", "web", &ec_jwk).is_err());
    let ec_id = EcSigningKey::from_scalar(&[0x46; 32]).unwrap();
    let ec_identity = IdentitySignKey::from_jwk(&ec_canon(&ec_id)).unwrap();
    let cert = b64(&ec_id.sign(ec_bytes.as_bytes()));
    verify_device_certificate_any(&ec_identity, &cert, USER, "dev1", "web", &ec_jwk).unwrap();
    let cert = b64(&ec_id.sign(bytes.as_bytes()));
    assert!(verify_device_certificate_any(&ec_identity, &cert, USER, "dev1", "web", &device).is_err());
}

#[test]
fn enveloppe_fc4_signee_par_une_identite_v5() {
    let a = v5(10);
    let id = IdentitySignKey::from_jwk(&a.sign).unwrap();
    let raw = [7u8; 32];
    let ctx = "thread:cm3thread0000000000000001";
    let commitment = key_commitment(&raw, ctx, 3);
    let bytes = key_envelope_bytes(ctx, 3, &commitment);
    let env = KeyEnvelopeSignature {
        commitment: commitment.clone(),
        signature: b64(&ml_dsa_87(&a.seed, IdentityFamily::KeyEnvelope, &bytes)),
    };
    verify_key_envelope(&raw, ctx, 3, &env, &id).unwrap();
    assert!(verify_key_envelope(&raw, ctx, 4, &env, &id).is_err());
    let wrong =
        KeyEnvelopeSignature { commitment, signature: b64(&ml_dsa_87(&a.seed, IdentityFamily::DeviceCert, &bytes)) };
    assert!(verify_key_envelope(&raw, ctx, 3, &wrong, &id).is_err());
    // Le chemin v4 (clé EC seule) reste inchangé.
    let ec = EcSigningKey::from_scalar(&[0x47; 32]).unwrap();
    let env = synco_e2ee::keys::sign_key_envelope(&ec, &raw, ctx, 3);
    let ec_pub: EcPublicKey = ec.public_key().unwrap();
    verify_key_envelope(&raw, ctx, 3, &env, &ec_pub).unwrap();
}

#[test]
fn declaration_td1_a_signature_ml_dsa_87() {
    let mut target = Map::new();
    target.insert("threadId".into(), Value::String("cm3thread0000000000000001".into()));
    let d = TextDeclaration {
        org_id: "cm3org00000000000000000001".into(),
        user_id: USER.into(),
        plan_id: "0b8f7a6e-1c2d-4e5f-8a9b-0c1d2e3f4a5b".into(),
        n: 1,
        kind: DeclarationKind::Send,
        target,
        args_refs: None,
        text_commit: "ab".repeat(32),
    };
    let a = v5(11);
    let signed = declaration_signed_bytes(&d).unwrap();
    let sig = ml_dsa_87(&a.seed, IdentityFamily::TextDecl, &signed);
    let seg = format_td(&d, &sig).unwrap();
    assert!(seg.len() <= synco_e2ee::message::MAX_TD_LENGTH);
    let parsed = parse_td(&seg).unwrap();
    assert_eq!(parsed.signature.len(), 4_627);
    assert_eq!(parsed.declaration, d);
    let id = IdentitySignKey::from_jwk(&a.sign).unwrap();
    assert!(id.verify(
        IdentityFamily::TextDecl,
        declaration_signed_bytes(&parsed.declaration).unwrap().as_bytes(),
        &parsed.signature
    ));
    assert!(format_td(&d, &[0u8; 100]).is_err(), "longueur de signature inconnue");
}

#[test]
fn enveloppe_d_appareil_pq1() {
    use synco_e2ee::device::{device_envelope_context, open_device_envelope_pq};
    let seed = [0x6b; 64];
    let device = kem_public_key_from_seed(&seed).unwrap();
    let ak = [0x2a; 32];
    assert_eq!(device_envelope_context(USER, "dev1"), format!("device:{USER}:dev1"));
    let env = synco_e2ee::pq::seal_to(&device, &ak, &device_envelope_context(USER, "dev1"), 0, &mut OsRandom).unwrap();
    assert!(env.starts_with("pq1:"));
    let opened = open_device_envelope_pq(&seed, &env, USER, "dev1").unwrap();
    assert_eq!(opened.as_bytes(), &ak);
    // Lié à l'utilisateur et à l'appareil ; autre graine refusée ; ancienne forme ECDH refusée.
    for (s, u, d) in [(&seed, USER, "dev2"), (&seed, "autre", "dev1"), (&[0x6c; 64], USER, "dev1")] {
        assert_eq!(open_device_envelope_pq(s, &env, u, d).unwrap_err(), synco_e2ee::Error::EnvelopeUnusable, "{u} {d}");
    }
    assert!(open_device_envelope_pq(&seed, "eph.blob", USER, "dev1").is_err());
}
