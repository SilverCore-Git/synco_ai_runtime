//! E2EE v5 (P3) : clés du runtime v2 (D37), certificat v2 (D38) et défi v2 (D39).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests : un échec doit être bruyant"
)]

use synco_e2ee::ec::{EcSigningKey, EcdhSecret};
use synco_e2ee::encoding::b64u;
use synco_e2ee::identity_key::IdentitySignKey;
use synco_e2ee::pq::{KemSecret, PqSignAlg, PqSigningKey};
use synco_e2ee::runtime_cert::{
    self, ChallengePurpose, ChallengeRequestV2, RuntimeCertificate, RuntimeKeyGeneration, RuntimePublicKeys,
    SignedRuntimeCertificate, UrlPolicy,
};
use synco_e2ee::{Error, OsRandom};

const RT: &str = "6f1c0d2e-3a4b-4c5d-8e6f-708192a3b4c5";

struct V2 {
    kex: KemSecret,
    csk: PqSigningKey,
    keys: RuntimePublicKeys,
}

fn v2() -> V2 {
    let kex = KemSecret::from_seed(&[0x24; 64]).unwrap();
    let csk = PqSigningKey::from_seed(PqSignAlg::MlDsa87, &[0x35; 32]).unwrap();
    let keys = RuntimePublicKeys::new_v2([0x45; 32], kex.public_key(), csk.public_key()).unwrap();
    V2 { kex, csk, keys }
}

fn cert(keys: &RuntimePublicKeys) -> RuntimeCertificate {
    RuntimeCertificate {
        org_id: "org1".into(),
        runtime_id: RT.into(),
        url: "https://rt.example.com".into(),
        keys: keys.clone(),
        admin_id: "admin1".into(),
        issued_at: 1_766_000_000,
        serial: 2,
    }
}

#[test]
fn generation_et_empreinte_v2() {
    let f = v2();
    assert_eq!(f.keys.generation().unwrap(), RuntimeKeyGeneration::V2);
    let input = runtime_cert::fingerprint_input(RT, &f.keys).unwrap();
    assert!(input.starts_with(&format!("synco-rt-fpr-v2|{RT}|{}|{{\"alg\":\"ML-KEM-1024\"", b64u(&[0x45; 32]))));
    assert!(input.ends_with(&format!("|{}", f.csk.public_key())));
    // Clés v1 : étiquette v1 inchangée.
    let kex = EcdhSecret::from_scalar(&[0x24; 32]).unwrap();
    let csk = EcSigningKey::from_scalar(&[0x35; 32]).unwrap();
    let v1 = RuntimePublicKeys::new([0x45; 32], kex.public_key().unwrap(), csk.public_key().unwrap());
    assert!(runtime_cert::fingerprint_input(RT, &v1).unwrap().starts_with("synco-rt-fpr-v1|"));
    // Clés mêlées ou de mauvais niveau refusées.
    assert_eq!(
        RuntimePublicKeys::new_v2([0; 32], f.csk.public_key(), f.kex.public_key()).unwrap_err(),
        Error::InvalidKey
    );
    let csk44 = PqSigningKey::from_seed(PqSignAlg::MlDsa44, &[1; 32]).unwrap();
    assert!(RuntimePublicKeys::new_v2([0; 32], f.kex.public_key(), csk44.public_key()).is_err());
}

#[test]
fn certificat_v2_signe_par_admin_v5_et_v4() {
    let f = v2();
    let c = cert(&f.keys);
    let bytes = c.cert_bytes(UrlPolicy::Production).unwrap();
    assert!(bytes.starts_with("synco-rt-cert-v2|org1|"));
    assert_eq!(c.version().unwrap(), 2);

    let admin = PqSigningKey::from_seed(PqSignAlg::MlDsa87, &[9; 32]).unwrap();
    let admin_pub = IdentitySignKey::from_jwk(admin.public_key()).unwrap();
    let sig = c.sign_pq(&admin, UrlPolicy::Production, &mut OsRandom).unwrap();
    c.verify(&admin_pub, &sig, UrlPolicy::Production).unwrap();
    let other = cert(&f.keys);
    let other = RuntimeCertificate { serial: 3, ..other };
    assert_eq!(other.verify(&admin_pub, &sig, UrlPolicy::Production).unwrap_err(), Error::CertBadSignature);

    let ec_admin = EcSigningKey::from_scalar(&[7; 32]).unwrap();
    let ec_sig = c.sign(&ec_admin, UrlPolicy::Production).unwrap();
    c.verify(&ec_admin.public_key().unwrap(), &ec_sig, UrlPolicy::Production).unwrap();

    // Forme stockée : v = 2, lue ; v = 1 pour des clés v2 refusé.
    let kex: serde_json::Value = serde_json::from_str(f.kex.public_key()).unwrap();
    let csk: serde_json::Value = serde_json::from_str(f.csk.public_key()).unwrap();
    let mut stored = serde_json::json!({
        "v": 2, "orgId": "org1", "runtimeId": RT, "url": "https://rt.example.com",
        "keys": { "sig": f.keys.sig_b64u(), "kex": kex, "csk": csk },
        "adminId": "admin1", "issuedAt": 1_766_000_000u64, "serial": 2, "signature": sig,
    });
    let read = SignedRuntimeCertificate::from_json(&stored.to_string(), UrlPolicy::Production).unwrap();
    assert_eq!(read.certificate, c);
    read.certificate.verify(&admin_pub, &read.signature, UrlPolicy::Production).unwrap();
    stored["v"] = 1.into();
    assert_eq!(
        SignedRuntimeCertificate::from_json(&stored.to_string(), UrlPolicy::Production).unwrap_err(),
        Error::CertInvalid
    );
}

#[test]
fn defi_v2_aller_retour() {
    let f = v2();
    let fpr = runtime_cert::fingerprint_hex(RT, &f.keys).unwrap();
    let (req, ss) =
        ChallengeRequestV2::new(ChallengePurpose::Delegate, "org1", "u1", f.kex.public_key(), &mut OsRandom).unwrap();
    // Transport JSON aller-retour.
    let json = req.to_json().to_string();
    assert_eq!(runtime_cert::challenge_version(&json).unwrap(), 2);
    let received = ChallengeRequestV2::from_json(&json).unwrap();
    assert_eq!(received, req);
    let transcript = received.transcript(RT, &fpr).unwrap();
    assert!(transcript.starts_with(&format!("synco-rt-challenge-v2|delegate|{RT}|org1|u1|")));
    assert!(transcript.ends_with(&format!("|{fpr}")));

    let r = runtime_cert::respond_challenge_v2(&received, RT, &fpr, &f.kex, &f.csk, &mut OsRandom).unwrap();
    assert_eq!(r.sig.len(), PqSignAlg::MlDsa87.signature_length());
    runtime_cert::verify_challenge_response_v2(&req, RT, &fpr, &ss, &f.keys, &r.mac_b64u(), &r.sig_b64u()).unwrap();

    let fail = |ss: &[u8; 32], mac: &str, sig: &str, fpr: &str| {
        runtime_cert::verify_challenge_response_v2(&req, RT, fpr, ss, &f.keys, mac, sig).unwrap_err()
    };
    // Mauvais secret (kex non détenue), mac ou signature altérés, autre empreinte.
    assert_eq!(fail(&[0; 32], &r.mac_b64u(), &r.sig_b64u(), &fpr), Error::ChallengeFailed);
    let mut sig = r.sig.clone();
    sig[10] ^= 1;
    assert_eq!(fail(&ss, &r.mac_b64u(), &b64u(&sig), &fpr), Error::ChallengeFailed);
    let mut mac = r.mac;
    mac[0] ^= 1;
    assert_eq!(fail(&ss, &b64u(&mac), &r.sig_b64u(), &fpr), Error::ChallengeFailed);
    assert_eq!(fail(&ss, &r.mac_b64u(), &r.sig_b64u(), &"0".repeat(64)), Error::ChallengeFailed);

    // Un autre runtime (autre kex) ne sait pas répondre : son mac ne vérifie pas.
    let other = KemSecret::from_seed(&[0x99; 64]).unwrap();
    let r2 = runtime_cert::respond_challenge_v2(&received, RT, &fpr, &other, &f.csk, &mut OsRandom).unwrap();
    assert_eq!(fail(&ss, &r2.mac_b64u(), &r2.sig_b64u(), &fpr), Error::ChallengeFailed);
}

#[test]
fn defi_v2_formes_refusees() {
    let f = v2();
    let (req, _) =
        ChallengeRequestV2::new(ChallengePurpose::Pair, "org1", "u1", f.kex.public_key(), &mut OsRandom).unwrap();
    let base = req.to_json();
    let mut cases = Vec::new();
    let mut v1 = base.clone();
    v1["v"] = 1.into();
    cases.push(v1);
    let mut short = base.clone();
    short["clientCt"] = b64u(&[0; 32]).into();
    cases.push(short);
    let mut extra = base.clone();
    extra["clientEph"] = "x".into();
    cases.push(extra);
    let mut purpose = base;
    purpose["purpose"] = "other".into();
    cases.push(purpose);
    for c in cases {
        assert_eq!(ChallengeRequestV2::from_json(&c.to_string()).unwrap_err(), Error::ChallengeInvalid, "{c}");
    }
    // Un csk ML-DSA-44 ne répond pas.
    let csk44 = PqSigningKey::from_seed(PqSignAlg::MlDsa44, &[1; 32]).unwrap();
    let fpr = runtime_cert::fingerprint_hex(RT, &f.keys).unwrap();
    assert!(runtime_cert::respond_challenge_v2(&req, RT, &fpr, &f.kex, &csk44, &mut OsRandom).is_err());
}
