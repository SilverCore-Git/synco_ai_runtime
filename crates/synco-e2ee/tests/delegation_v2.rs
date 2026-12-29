//! E2EE v5 (P3) : enveloppe de délégation `srd2` (D40), mandat v3 (D41) et `rt1` signé ML-DSA-87 (D42).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::string_slice,
    reason = "tests : un échec doit être bruyant ; chaînes base64 ASCII"
)]

use synco_e2ee::delegation::{
    self, DelegationContext, DelegationKey, MandateMode, MandateVersion, Rt1Verdict, RuntimeKexSecret, RuntimeSelf,
    Scope, ServedMandate,
};
use synco_e2ee::ec::{EcSigningKey, EcdhSecret};
use synco_e2ee::encoding::{b64u, from_b64u};
use synco_e2ee::identity_key::IdentitySignKey;
use synco_e2ee::keys;
use synco_e2ee::pq::{KemSecret, PqSignAlg, PqSigningKey};
use synco_e2ee::runtime_cert::{self, RuntimeCsk, RuntimePublicKeys};
use synco_e2ee::{Error, OsRandom};

const RT: &str = "6f1c0d2e-3a4b-4c5d-8e6f-708192a3b4c5";
const NOW: u64 = 1_795_000_100;

fn ctx() -> DelegationContext {
    DelegationContext {
        user_id: "u1".into(),
        org_id: "org1".into(),
        runtime_id: RT.into(),
        delegation_id: "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d".into(),
        scope: Scope::Org,
        iat: 1_795_000_000,
        exp: 1_795_604_800,
    }
}

struct Rt {
    kex: KemSecret,
    csk: PqSigningKey,
    keys: RuntimePublicKeys,
    fpr: String,
}

fn rt() -> Rt {
    let kex = KemSecret::from_seed(&[0x24; 64]).unwrap();
    let csk = PqSigningKey::from_seed(PqSignAlg::MlDsa87, &[0x35; 32]).unwrap();
    let keys = RuntimePublicKeys::new_v2([0x45; 32], kex.public_key(), csk.public_key()).unwrap();
    let fpr = runtime_cert::fingerprint_hex(RT, &keys).unwrap();
    Rt { kex, csk, keys, fpr }
}

fn me(r: &Rt) -> RuntimeSelf<'_> {
    RuntimeSelf {
        runtime_id: RT,
        org_id: "org1",
        fpr_hex: &r.fpr,
        kex: RuntimeKexSecret::MlKem(&r.kex),
        max_lifetime_secs: 7 * 86_400,
    }
}

#[test]
fn srd2_aller_retour_et_liaisons() {
    let r = rt();
    let c = ctx();
    let dk = DelegationKey::from_bytes([0x89; 32]);
    let wrap = delegation::seal_delegation_v2(&c, r.kex.public_key(), &dk, &mut OsRandom).unwrap();
    let parts: Vec<&str> = wrap.split('.').collect();
    assert_eq!(parts[0], "srd2");
    assert_eq!(from_b64u(parts[1]).unwrap().len(), 1568);
    assert_eq!(from_b64u(parts[2]).unwrap().len(), 12 + 32 + 16);
    assert_eq!(delegation::open_delegation_v2(&c, &r.kex, &wrap).unwrap(), dk);
    let ctx_str = c.wrap_context_v2(r.kex.public_key()).unwrap();
    assert_eq!(
        ctx_str,
        format!(
            "synco-rt-delegation-v2|u1|org1|{RT}|a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d|org|1795000000|1795604800|{}",
            r.kex.public_key()
        )
    );

    // Contexte lié : autre délégation, autre runtime (autre kex) → refus.
    let other_ctx = DelegationContext { delegation_id: "b1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d".into(), ..ctx() };
    assert_eq!(delegation::open_delegation_v2(&other_ctx, &r.kex, &wrap).unwrap_err(), Error::DelegationUnusable);
    let other_kex = KemSecret::from_seed(&[0x99; 64]).unwrap();
    assert_eq!(delegation::open_delegation_v2(&c, &other_kex, &wrap).unwrap_err(), Error::DelegationUnusable);

    // Altérations du chiffré ML-KEM ou du blob.
    let mut ct = from_b64u(parts[1]).unwrap();
    ct[5] ^= 1;
    let bad = format!("srd2.{}.{}", b64u(&ct), parts[2]);
    assert!(delegation::open_delegation_v2(&c, &r.kex, &bad).is_err());
    let mut blob = from_b64u(parts[2]).unwrap();
    blob[20] ^= 1;
    let bad = format!("srd2.{}.{}", parts[1], b64u(&blob));
    assert!(delegation::open_delegation_v2(&c, &r.kex, &bad).is_err());
    for bad in ["srd1.x.y", "srd2.x", "srd2.a.b.c", &format!("srd2.{}.{}", b64u(&[0; 32]), parts[2])] {
        assert!(delegation::open_delegation_v2(&c, &r.kex, bad).is_err(), "{bad}");
    }

    // Génération croisée : une kex ML-KEM n'ouvre pas srd1, une kex EC n'ouvre pas srd2.
    let ec = EcdhSecret::from_scalar(&[0x24; 32]).unwrap();
    let srd1 = delegation::seal_delegation(&c, &ec.public_key().unwrap(), &dk, &mut OsRandom).unwrap();
    assert!(delegation::open_delegation_any(&c, RuntimeKexSecret::MlKem(&r.kex), &srd1).is_err());
    assert!(delegation::open_delegation_any(&c, RuntimeKexSecret::Ec(&ec), &wrap).is_err());
    assert_eq!(delegation::open_delegation_any(&c, RuntimeKexSecret::MlKem(&r.kex), &wrap).unwrap(), dk);
}

#[test]
fn mandat_v3_compte_v5_ml_dsa() {
    let r = rt();
    let c = ctx();
    let dk = DelegationKey::from_bytes([0x89; 32]);
    let wrap = delegation::seal_delegation_v2(&c, r.kex.public_key(), &dk, &mut OsRandom).unwrap();
    let owner_kem = KemSecret::from_seed(&[0x11; 64]).unwrap();
    let owner_fp = delegation::owner_ml_kem_fp(owner_kem.public_key()).unwrap();
    assert_eq!(owner_fp.len(), 64);
    let user = PqSigningKey::from_seed(PqSignAlg::MlDsa87, &[0x22; 32]).unwrap();
    let user_pub = IdentitySignKey::from_jwk(user.public_key()).unwrap();

    let bytes = c.mandate_bytes_v3(&r.fpr, &delegation::wrap_hash(&wrap), &owner_fp, MandateMode::Auto).unwrap();
    assert!(bytes.starts_with("synco-rt-mandate-v3|u1|org1|"));
    assert!(bytes.ends_with(&format!("|{owner_fp}|auto")));

    let sig =
        delegation::sign_mandate_v3_pq(&user, &c, &r.fpr, &wrap, &owner_fp, MandateMode::Auto, &mut OsRandom).unwrap();
    let served = ServedMandate {
        version: Some(3),
        mode: Some("auto"),
        owner_rsa_spki_hex: None,
        owner_enc_key_fp: Some(&owner_fp),
    };
    let (got, m) = delegation::accept_delegation_versioned(&me(&r), NOW, &c, &user_pub, &wrap, &sig, &served).unwrap();
    assert_eq!(got, dk);
    assert_eq!((m.version, m.mode), (MandateVersion::V3, MandateMode::Auto));
    assert_eq!(m.owner_enc_key_fp.as_deref(), Some(owner_fp.as_str()));

    // Champs servis altérés : mode, empreinte, version → refus.
    let plan = ServedMandate { mode: Some("plan"), ..served };
    let other_fp = "0".repeat(64);
    let fp = ServedMandate { owner_enc_key_fp: Some(&other_fp), ..served };
    let v2 = ServedMandate { version: Some(2), owner_rsa_spki_hex: Some(&owner_fp), ..served };
    let none = ServedMandate { owner_enc_key_fp: None, ..served };
    for s in [plan, fp, v2, none] {
        assert!(
            delegation::accept_delegation_versioned(&me(&r), NOW, &c, &user_pub, &wrap, &sig, &s).is_err(),
            "{s:?}"
        );
    }
    // Signature d'un autre domaine (même clé) refusée.
    let other_domain =
        synco_e2ee::encoding::b64(&user.sign(bytes.as_bytes(), "synco-e5-rt-cert", &mut OsRandom).unwrap());
    assert!(
        delegation::accept_delegation_versioned(&me(&r), NOW, &c, &user_pub, &wrap, &other_domain, &served).is_err()
    );
    // Une autre enveloppe (même mandat) : le hash ne correspond plus.
    let forged = delegation::seal_delegation_v2(&c, r.kex.public_key(), &dk, &mut OsRandom).unwrap();
    assert!(delegation::accept_delegation_versioned(&me(&r), NOW, &c, &user_pub, &forged, &sig, &served).is_err());
    // ML-DSA-44 refusée à la signature.
    let k44 = PqSigningKey::from_seed(PqSignAlg::MlDsa44, &[1; 32]).unwrap();
    assert_eq!(
        delegation::sign_mandate_v3_pq(&k44, &c, &r.fpr, &wrap, &owner_fp, MandateMode::Auto, &mut OsRandom)
            .unwrap_err(),
        Error::InvalidKey
    );
}

#[test]
fn mandat_v3_compte_v4_ecdsa() {
    let r = rt();
    let c = ctx();
    let dk = DelegationKey::from_bytes([0x89; 32]);
    let wrap = delegation::seal_delegation_v2(&c, r.kex.public_key(), &dk, &mut OsRandom).unwrap();
    let owner_fp = "ab".repeat(32);
    let user = EcSigningKey::from_scalar(&[0x33; 32]).unwrap();
    let sig = delegation::sign_mandate_v3(&user, &c, &r.fpr, &wrap, &owner_fp, MandateMode::Plan).unwrap();
    let served = ServedMandate {
        version: Some(3),
        mode: Some("plan"),
        owner_rsa_spki_hex: None,
        owner_enc_key_fp: Some(&owner_fp),
    };
    let user_pub = user.public_key().unwrap();
    let (_, m) = delegation::accept_delegation_versioned(&me(&r), NOW, &c, &user_pub, &wrap, &sig, &served).unwrap();
    assert_eq!((m.version, m.mode), (MandateVersion::V3, MandateMode::Plan));
    // La même identité vue comme IdentitySignKey (JWK) vérifie aussi.
    let as_identity = IdentitySignKey::from_jwk(&user_pub.to_canonical()).unwrap();
    delegation::accept_delegation_versioned(&me(&r), NOW, &c, &as_identity, &wrap, &sig, &served).unwrap();
}

#[test]
fn rt1_signe_par_csk_ml_dsa() {
    let r = rt();
    let raw = [0x5a; 32];
    let id = "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d";
    let env = keys::sign_rt1_envelope_pq(&r.csk, &raw, "thread:t1", 1, id, &mut OsRandom).unwrap();
    keys::verify_rt1_envelope(&r.keys.csk, &raw, "thread:t1", 1, id, &env).unwrap();
    let csk = RuntimeCsk::ml_dsa87(r.csk.public_key()).unwrap();
    keys::verify_rt1_envelope(&csk, &raw, "thread:t1", 1, id, &env).unwrap();
    assert_eq!(keys::verify_rt1_envelope(&csk, &raw, "thread:t1", 1, "d2", &env).unwrap_err(), Error::KeyBadSignature);
    assert!(keys::verify_rt1_envelope(&csk, &[0; 32], "thread:t1", 1, id, &env).is_err());
    // Une signature d'un autre domaine (défi) ne passe pas pour une rt1.
    let bytes = keys::rt1_envelope_bytes("thread:t1", 1, &env.commitment, id).unwrap();
    let wrong = keys::KeyEnvelopeSignature {
        commitment: env.commitment.clone(),
        signature: synco_e2ee::encoding::b64(
            &r.csk.sign(bytes.as_bytes(), runtime_cert::CHALLENGE_DOMAIN_V2, &mut OsRandom).unwrap(),
        ),
    };
    assert!(keys::verify_rt1_envelope(&csk, &raw, "thread:t1", 1, id, &wrong).is_err());
    // Contexte non délégable refusé à la signature.
    assert!(keys::sign_rt1_envelope_pq(&r.csk, &raw, "dm:t1", 1, id, &mut OsRandom).is_err());
}

#[test]
fn verdict_rt1_v3() {
    let auto =
        delegation::VerifiedMandate { version: MandateVersion::V3, mode: MandateMode::Auto, owner_enc_key_fp: None };
    let plan = delegation::VerifiedMandate { mode: MandateMode::Plan, ..auto.clone() };
    assert_eq!(delegation::rt1_verdict(Some(&auto), true, true), Rt1Verdict::Verified);
    assert_eq!(delegation::rt1_verdict(Some(&auto), false, true), Rt1Verdict::Rejected);
    assert_eq!(delegation::rt1_verdict(Some(&plan), true, true), Rt1Verdict::Rejected);
    assert!(
        MandateVersion::V3.carries_mode() && MandateVersion::V2.carries_mode() && !MandateVersion::V1.carries_mode()
    );
}
