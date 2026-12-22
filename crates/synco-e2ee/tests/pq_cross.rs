//! E2EE v5 (P0) : vecteurs TS → Rust produits par le code réel de l'app
//! (`synco_app/scripts/e2ee-vectors/generate-pq.ts` → `tests/vectors/pq-v5.json`).
//!
//! Avec le même aléa figé, la crate doit produire **exactement** les mêmes scellés `pq1` et les mêmes
//! signatures ML-DSA que l'app ; elle doit ouvrir, vérifier et canoniser comme elle, cas négatifs compris.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests : un vecteur illisible doit échouer bruyamment"
)]

use serde_json::Value;
use synco_e2ee::encoding::{from_hex, hex};
use synco_e2ee::pq::{
    PqSignAlg, canonical_encryption_key, canonical_pq_sign_key, kem_public_key_from_seed, open_with_seed, pq_sign,
    pq_sign_public_key_from_seed, pq_verify, seal_to,
};
use synco_e2ee::{Error, RandomSource, Result};

struct Fixed(Vec<Vec<u8>>);

impl RandomSource for Fixed {
    fn fill(&mut self, dest: &mut [u8]) -> Result<()> {
        assert!(!self.0.is_empty(), "aléa inattendu");
        let next = self.0.remove(0);
        assert_eq!(next.len(), dest.len(), "longueur d'aléa");
        dest.copy_from_slice(&next);
        Ok(())
    }
}

fn load() -> Value {
    let path = format!("{}/tests/vectors/pq-v5.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_else(|| panic!("champ {key} absent : {v}"))
}

fn b(v: &Value, key: &str) -> Vec<u8> {
    from_hex(s(v, key)).unwrap()
}

fn alg(name: &str) -> PqSignAlg {
    match name {
        "ML-DSA-87" => PqSignAlg::MlDsa87,
        "ML-DSA-44" => PqSignAlg::MlDsa44,
        other => panic!("niveau inconnu {other}"),
    }
}

#[test]
fn cles_publiques_depuis_les_graines() {
    let keys = &load()["keys"];
    assert_eq!(kem_public_key_from_seed(&b(keys, "kemSeedHex")).unwrap(), s(keys, "kemPublicKey"));
    assert_eq!(
        pq_sign_public_key_from_seed(PqSignAlg::MlDsa87, &b(keys, "mlDsa87SeedHex")).unwrap(),
        s(keys, "mlDsa87PublicKey")
    );
    assert_eq!(
        pq_sign_public_key_from_seed(PqSignAlg::MlDsa44, &b(keys, "mlDsa44SeedHex")).unwrap(),
        s(keys, "mlDsa44PublicKey")
    );
}

#[test]
fn scelles_pq1_identiques_et_ouverts() {
    let v = load();
    let keys = &v["keys"];
    let mut n = 0;
    for c in v["seals"].as_array().unwrap() {
        let name = s(c, "name");
        let ctx = s(c, "ctx");
        let version = c["version"].as_u64().unwrap();
        let seed = if s(c, "seed") == "kem" { b(keys, "kemSeedHex") } else { b(keys, "kemOtherSeedHex") };
        if s(c, "expect") == "ok" {
            let mut rng = Fixed(vec![b(c, "mHex"), b(c, "ivHex")]);
            let sealed = seal_to(s(keys, "kemPublicKey"), &b(c, "rawHex"), ctx, version, &mut rng).unwrap();
            assert_eq!(sealed, s(c, "sealed"), "{name} : scellé différent");
        }
        let opened = open_with_seed(s(c, "sealed"), &seed, s(c, "openCtx"), c["openVersion"].as_u64().unwrap());
        match s(c, "expect") {
            "ok" => assert_eq!(hex(&opened.unwrap()), s(c, "rawHex"), "{name}"),
            code => assert_eq!(opened.map(|_| ()).unwrap_err().code(), code, "{name}"),
        }
        n += 1;
    }
    assert_eq!(n, 18);
}

#[test]
fn signatures_ml_dsa_identiques_et_verifiees() {
    let v = load();
    let keys = &v["keys"];
    let mut n = 0;
    for c in v["signatures"].as_array().unwrap() {
        let name = s(c, "name");
        let a = alg(s(c, "alg"));
        let (seed, pk) = match a {
            PqSignAlg::MlDsa87 => (b(keys, "mlDsa87SeedHex"), s(keys, "mlDsa87PublicKey")),
            PqSignAlg::MlDsa44 => (b(keys, "mlDsa44SeedHex"), s(keys, "mlDsa44PublicKey")),
        };
        if c.get("forged").is_none() {
            let mut rng = Fixed(vec![b(c, "rndHex")]);
            let sig = pq_sign(a, &seed, &b(c, "messageHex"), s(c, "domain"), &mut rng).unwrap();
            assert_eq!(hex(&sig), s(c, "signatureHex"), "{name} : signature différente");
        }
        let expected = c["expected"].as_str().map(alg);
        let r = pq_verify(pk, &b(c, "signatureHex"), &b(c, "verifyMessageHex"), s(c, "verifyDomain"), expected);
        match s(c, "expect") {
            "true" => assert_eq!(r, Ok(true), "{name}"),
            "false" => assert_eq!(r, Ok(false), "{name}"),
            code => assert_eq!(r.unwrap_err().code(), code, "{name}"),
        }
        n += 1;
    }
    assert_eq!(n, 10);
}

#[test]
fn formes_canoniques() {
    let v = load();
    for c in v["canonicalKeys"].as_array().unwrap() {
        let name = s(c, "name");
        let r = if s(c, "kind") == "encryption" {
            canonical_encryption_key(s(c, "input"))
        } else {
            canonical_pq_sign_key(s(c, "input"))
        };
        match s(c, "expect") {
            "ok" => assert_eq!(r.unwrap(), s(c, "canonical"), "{name}"),
            code => assert_eq!(r.map(|_| ()), Err(Error::InvalidKey), "{name} ({code})"),
        }
    }
}
