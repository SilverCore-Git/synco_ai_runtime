//! E2EE v5 (P0) : tests unitaires du module `pq` (scellé `pq1`, clés AKP, signatures ML-DSA).
//! Les vecteurs NIST sont dans `pq_acvp.rs`, les fixtures croisées avec l'app dans `pq_cross.rs`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::string_slice,
    reason = "tests : un échec doit être bruyant ; chaînes base64 ASCII"
)]

use synco_e2ee::encoding::{b64, b64u, from_b64};
use synco_e2ee::pq::{
    self, EncryptionKeyKind, PqSignAlg, SignKeyKind, canonical_encryption_key, canonical_pq_sign_key,
    encryption_key_kind, kem_public_key_from_seed, open_with_seed, pq_sign, pq_sign_public_key_from_seed, pq_verify,
    seal_aad, seal_to, sign_domain, sign_key_kind,
};
use synco_e2ee::{Error, OsRandom};

fn seed64(fill: u8) -> [u8; 64] {
    [fill; 64]
}

fn flip(sealed: &str, at: usize) -> String {
    let mut bytes = from_b64(sealed.strip_prefix("pq1:").unwrap()).unwrap();
    bytes[at] ^= 1;
    format!("pq1:{}", b64(&bytes))
}

#[test]
fn cle_publique_ml_kem_canonique() {
    let pk = kem_public_key_from_seed(&seed64(7)).unwrap();
    assert!(pk.starts_with(r#"{"alg":"ML-KEM-1024","kty":"AKP","pub":""#));
    assert_eq!(encryption_key_kind(&pk).unwrap(), EncryptionKeyKind::MlKem1024);
    let v: serde_json::Value = serde_json::from_str(&pk).unwrap();
    let reordered = format!(r#"{{"pub":"{}","kid":"x","kty":"AKP","alg":"ML-KEM-1024"}}"#, v["pub"].as_str().unwrap());
    assert_eq!(canonical_encryption_key(&reordered).unwrap(), pk);
    let rsa = r#"{"kty":"RSA","n":"abc","e":"AQAB","alg":"RSA-OAEP-256"}"#;
    assert_eq!(encryption_key_kind(rsa).unwrap(), EncryptionKeyKind::Rsa);
    assert_eq!(canonical_encryption_key(rsa).unwrap(), r#"{"e":"AQAB","kty":"RSA","n":"abc"}"#);
}

#[test]
fn cles_refusees() {
    let pk = kem_public_key_from_seed(&seed64(7)).unwrap();
    let v: serde_json::Value = serde_json::from_str(&pk).unwrap();
    let pub_b64u = v["pub"].as_str().unwrap();
    for bad in [
        r#"{"kty":"EC","crv":"P-256"}"#.to_owned(),
        format!(r#"{{"alg":"ML-KEM-768","kty":"AKP","pub":"{pub_b64u}"}}"#),
        format!(r#"{{"alg":"ML-KEM-1024","kty":"AKP","pub":"{}"}}"#, &pub_b64u[..pub_b64u.len() - 4]),
        format!(r#"{{"alg":"ML-KEM-1024","kty":"AKP","pub":"{pub_b64u}","priv":"AAAA"}}"#),
        format!(r#"{{"alg":"ML-KEM-1024","kty":"AKP","pub":"{pub_b64u}="}}"#),
        "[1]".to_owned(),
        "pas du json".to_owned(),
    ] {
        assert_eq!(canonical_encryption_key(&bad), Err(Error::InvalidKey), "{bad}");
    }
}

#[test]
fn scelle_aller_retour_et_taille() {
    let seed = seed64(1);
    let pk = kem_public_key_from_seed(&seed).unwrap();
    let raw = [0x42u8; 32];
    let sealed = seal_to(&pk, &raw, "thread:t1", 3, &mut OsRandom).unwrap();
    assert!(pq::is_pq_sealed(&sealed));
    assert_eq!(sealed.len(), 2176);
    assert_eq!(open_with_seed(&sealed, &seed, "thread:t1", 3).unwrap().as_slice(), &raw);
}

#[test]
fn scelle_lie_au_contexte_et_a_la_version() {
    let seed = seed64(2);
    let pk = kem_public_key_from_seed(&seed).unwrap();
    let sealed = seal_to(&pk, &[1u8; 32], "space:s1", 1, &mut OsRandom).unwrap();
    for (ctx, version) in [("space:s2", 1), ("space:s1", 2), ("thread:s1", 1)] {
        assert_eq!(
            open_with_seed(&sealed, &seed, ctx, version).map(|_| ()),
            Err(Error::PqSealUnusable),
            "{ctx} v{version}"
        );
    }
}

#[test]
fn alterations_et_mauvaises_entrees() {
    let seed = seed64(3);
    let pk = kem_public_key_from_seed(&seed).unwrap();
    let sealed = seal_to(&pk, &[9u8; 32], "dm:c1", 0, &mut OsRandom).unwrap();
    for at in [0, 1567, 1568, 1579, 1580, 1627] {
        assert_eq!(
            open_with_seed(&flip(&sealed, at), &seed, "dm:c1", 0).map(|_| ()),
            Err(Error::PqSealUnusable),
            "octet {at}"
        );
    }
    assert_eq!(open_with_seed(&sealed, &seed64(4), "dm:c1", 0).map(|_| ()), Err(Error::PqSealUnusable));
    assert_eq!(open_with_seed(&sealed[..200], &seed, "dm:c1", 0).map(|_| ()), Err(Error::PqSealUnusable));
    assert_eq!(open_with_seed(&sealed[4..], &seed, "dm:c1", 0).map(|_| ()), Err(Error::PqSealUnusable));
    assert_eq!(open_with_seed(&sealed, &seed[1..], "dm:c1", 0).map(|_| ()), Err(Error::InvalidKey));
    // Base64 non canonique : 1 628 octets → dernier groupe « xyz= » ; le bit de poids faible de
    // l'indice de « z » est un bit de remplissage. Même octets, forme refusée (comme côté app).
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut chars = sealed.as_bytes().to_vec();
    assert_eq!(chars.last(), Some(&b'='));
    let z = chars.len() - 2;
    let idx = ALPHABET.iter().position(|c| *c == chars[z]).unwrap();
    chars[z] = ALPHABET[idx ^ 1];
    let noncanon = String::from_utf8(chars).unwrap();
    assert_eq!(open_with_seed(&noncanon, &seed, "dm:c1", 0).map(|_| ()), Err(Error::PqSealUnusable));
}

#[test]
fn cle_publique_invalide_refusee_au_scelle() {
    let jwk = format!(r#"{{"alg":"ML-KEM-1024","kty":"AKP","pub":"{}"}}"#, b64u(&[0xffu8; 1568]));
    assert_eq!(seal_to(&jwk, &[0u8; 32], "thread:t1", 1, &mut OsRandom), Err(Error::InvalidKey));
}

#[test]
fn contexte_et_version_controles() {
    assert_eq!(seal_aad("thread:t1", 1).unwrap(), "synco-pq-seal-v1|thread:t1|v1");
    for ctx in ["thread:t|1", "thread:", ":t1", "Thread:t1", "threadt1"] {
        assert_eq!(seal_aad(ctx, 1), Err(Error::InvalidInput), "{ctx}");
    }
    assert_eq!(seal_aad("thread:t1", 9_007_199_254_740_992), Err(Error::InvalidInput));
}

#[test]
fn signatures_ml_dsa_87_et_44() {
    let msg = b"synco-e4-identity-transition|u1|1|newPub";
    for alg in [PqSignAlg::MlDsa87, PqSignAlg::MlDsa44] {
        let seed = [0x33u8; 32];
        let pk = pq_sign_public_key_from_seed(alg, &seed).unwrap();
        assert_eq!(sign_key_kind(&pk).unwrap(), SignKeyKind::MlDsa(alg));
        assert_eq!(canonical_pq_sign_key(&pk).unwrap(), pk);
        let a = pq_sign(alg, &seed, msg, "synco-e5-test", &mut OsRandom).unwrap();
        let b = pq_sign(alg, &seed, msg, "synco-e5-test", &mut OsRandom).unwrap();
        assert_eq!(a.len(), alg.signature_length());
        assert_ne!(a, b, "hedged : deux signatures différentes");
        assert!(pq_verify(&pk, &a, msg, "synco-e5-test", Some(alg)).unwrap());
        assert!(pq_verify(&pk, &b, msg, "synco-e5-test", None).unwrap());
        assert!(!pq_verify(&pk, &a, msg, "synco-e5-autre", None).unwrap());
        assert!(!pq_verify(&pk, &a, &msg[1..], "synco-e5-test", None).unwrap());
        let mut bad = a.clone();
        bad[10] ^= 1;
        assert!(!pq_verify(&pk, &bad, msg, "synco-e5-test", None).unwrap());
        assert!(!pq_verify(&pk, &a[1..], msg, "synco-e5-test", None).unwrap());
        let other = pq_sign_public_key_from_seed(alg, &[0x34u8; 32]).unwrap();
        assert!(!pq_verify(&other, &a, msg, "synco-e5-test", None).unwrap());
    }
}

#[test]
fn niveau_impose_et_cles_de_signature_refusees() {
    let pk44 = pq_sign_public_key_from_seed(PqSignAlg::MlDsa44, &[1u8; 32]).unwrap();
    let sig = pq_sign(PqSignAlg::MlDsa44, &[1u8; 32], b"m", "synco-e5-test", &mut OsRandom).unwrap();
    assert_eq!(pq_verify(&pk44, &sig, b"m", "synco-e5-test", Some(PqSignAlg::MlDsa87)), Err(Error::InvalidKey));
    assert_eq!(sign_key_kind(r#"{"kty":"EC","crv":"P-256","x":"a","y":"b"}"#).unwrap(), SignKeyKind::EcdsaP256);
    assert_eq!(sign_key_kind(r#"{"kty":"AKP","alg":"ML-DSA-65","pub":"AA"}"#), Err(Error::InvalidKey));
    let v: serde_json::Value = serde_json::from_str(&pk44).unwrap();
    let with_priv = format!(r#"{{"alg":"ML-DSA-44","kty":"AKP","pub":"{}","priv":"AA"}}"#, v["pub"].as_str().unwrap());
    assert_eq!(canonical_pq_sign_key(&with_priv), Err(Error::InvalidKey));
    let wrong_len = format!(r#"{{"alg":"ML-DSA-87","kty":"AKP","pub":"{}"}}"#, v["pub"].as_str().unwrap());
    assert_eq!(canonical_pq_sign_key(&wrong_len), Err(Error::InvalidKey));
}

#[test]
fn domaines_controles() {
    assert_eq!(sign_domain("synco-e5-device-cert").unwrap(), b"synco-e5-device-cert");
    let long = format!("synco-e5-{}", "a".repeat(250));
    for bad in ["", "synco-e4-x", "synco-e5-", "synco-e5-A", "synco-e5-a|b", "synco-e5-.a", long.as_str()] {
        assert_eq!(sign_domain(bad), Err(Error::InvalidInput), "{bad}");
    }
    assert_eq!(pq_sign(PqSignAlg::MlDsa44, &[1u8; 32], b"m", "x", &mut OsRandom), Err(Error::InvalidInput));
}

// --- P3 : encapsulation brute et clés secrètes du runtime -------------------------------------

#[test]
fn kem_encapsulate_decapsulate_round_trip() {
    let secret = pq::KemSecret::generate(&mut OsRandom).unwrap();
    let (ct, ss) = pq::kem_encapsulate(secret.public_key(), &mut OsRandom).unwrap();
    assert_eq!(ct.len(), pq::KEM_CIPHERTEXT_LENGTH);
    assert_eq!(*secret.decapsulate(&ct).unwrap(), *ss);
    // Chiffré altéré : secret différent (rejet implicite), jamais d'erreur.
    let mut bad = ct.clone();
    bad[0] ^= 1;
    assert_ne!(*secret.decapsulate(&bad).unwrap(), *ss);
    // Longueur fausse : erreur.
    assert!(secret.decapsulate(&ct[..100]).is_err());
    // Même graine → même clé publique.
    let again = pq::KemSecret::from_seed(secret.seed()).unwrap();
    assert_eq!(again.public_key(), secret.public_key());
    assert_eq!(kem_public_key_from_seed(secret.seed()).unwrap(), secret.public_key());
}

#[test]
fn pq_signing_key_signs_for_its_domain() {
    let key = pq::PqSigningKey::generate(PqSignAlg::MlDsa87, &mut OsRandom).unwrap();
    let sig = key.sign(b"msg", "synco-e5-rt-challenge", &mut OsRandom).unwrap();
    assert_eq!(sig.len(), 4627);
    assert!(pq_verify(key.public_key(), &sig, b"msg", "synco-e5-rt-challenge", Some(PqSignAlg::MlDsa87)).unwrap());
    assert!(!pq_verify(key.public_key(), &sig, b"msg", "synco-e5-rt-entry", Some(PqSignAlg::MlDsa87)).unwrap());
    let again = pq::PqSigningKey::from_seed(PqSignAlg::MlDsa87, key.seed()).unwrap();
    assert_eq!(again.public_key(), key.public_key());
    assert!(!format!("{key:?}").contains(&b64(key.seed())));
}
