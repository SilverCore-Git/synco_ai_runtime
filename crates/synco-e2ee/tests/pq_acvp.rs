//! Vecteurs NIST ACVP rejoués sur les crates livrées (spécification v5 §13) : ML-KEM-1024
//! (keyGen, encapsulation, décapsulation, contrôles de clés) et ML-DSA-44 / ML-DSA-87 (keyGen,
//! sigGen et sigVer, interfaces externe « pure » avec contexte et interne ; déterministe et hedged).
//! Mêmes fichiers et même filtre que `synco_app/src/assets/utils/pqAcvp.test.ts`.
//!
//! Fichiers : `node scripts/fetch-acvp.mjs` (figés par `tests/vectors/acvp.lock.json`). En CI
//! (`CI` défini), leur absence est un échec ; en local, les tests ne font rien et le signalent.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stderr,
    deprecated,
    reason = "tests : un vecteur illisible doit échouer bruyamment ; clés ML-DSA développées des vecteurs"
)]

use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, ExpandedSigningKeyBytes, MlDsa44, MlDsa87, MlDsaParams,
    Signature, VerifyingKey,
};
use ml_kem::{
    Decapsulate as _, DecapsulationKey, EncapsulationKey, ExpandedKeyEncoding as _, KeyExport as _, MlKem1024,
};
use serde_json::Value;
use synco_e2ee::encoding::{from_hex, hex};

fn load(name: &str) -> Option<Value> {
    let path = format!("{}/tests/vectors/acvp/{name}.json", env!("CARGO_MANIFEST_DIR"));
    match std::fs::read_to_string(&path) {
        Ok(text) => Some(serde_json::from_str(&text).unwrap()),
        Err(_) if std::env::var_os("CI").is_some() => panic!("{path} absent : lancer node scripts/fetch-acvp.mjs"),
        Err(_) => {
            eprintln!("pq_acvp : {path} absent, test sauté (node scripts/fetch-acvp.mjs)");
            None
        }
    }
}

fn h(v: &Value, key: &str) -> Vec<u8> {
    from_hex(&v[key].as_str().unwrap_or_else(|| panic!("champ {key} absent")).to_lowercase()).unwrap()
}

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_default()
}

fn groups<'a>(d: &'a Value, keep: impl Fn(&Value) -> bool + 'a) -> impl Iterator<Item = &'a Value> + 'a {
    d["testGroups"].as_array().unwrap().iter().filter(move |g| keep(g))
}

fn ours(g: &Value) -> bool {
    matches!(s(g, "parameterSet"), "ML-DSA-44" | "ML-DSA-87")
        && s(g, "preHash") != "preHash"
        && !g["externalMu"].as_bool().unwrap_or(false)
}

#[test]
fn ml_kem_1024_keygen() {
    let Some(d) = load("ML-KEM-keyGen-FIPS203") else { return };
    let mut n = 0;
    for g in groups(&d, |g| s(g, "parameterSet") == "ML-KEM-1024") {
        for t in g["tests"].as_array().unwrap() {
            let seed: Vec<u8> = [h(t, "d"), h(t, "z")].concat();
            let dk = DecapsulationKey::<MlKem1024>::from_seed(seed.as_slice().try_into().unwrap());
            assert_eq!(hex(&dk.encapsulation_key().to_bytes()), hex(&h(t, "ek")), "keyGen {}", t["tcId"]);
            assert_eq!(hex(&dk.to_expanded_bytes()), hex(&h(t, "dk")), "keyGen {}", t["tcId"]);
            n += 1;
        }
    }
    assert_eq!(n, 25);
}

#[test]
fn ml_kem_1024_encap_decap() {
    let Some(d) = load("ML-KEM-encapDecap-FIPS203") else { return };
    let mut n = 0;
    for g in groups(&d, |g| s(g, "parameterSet") == "ML-KEM-1024") {
        let function = s(g, "function");
        for t in g["tests"].as_array().unwrap() {
            let id = format!("{function} {}/{}", g["tgId"], t["tcId"]);
            match function {
                "encapsulation" => {
                    let ek = EncapsulationKey::<MlKem1024>::new(h(t, "ek").as_slice().try_into().unwrap()).unwrap();
                    let (c, k) = ek.encapsulate_deterministic(h(t, "m").as_slice().try_into().unwrap());
                    assert_eq!((hex(&c), hex(&k)), (hex(&h(t, "c")), hex(&h(t, "k"))), "{id}");
                }
                "decapsulation" => {
                    let dk =
                        DecapsulationKey::<MlKem1024>::from_expanded_bytes(h(t, "dk").as_slice().try_into().unwrap())
                            .unwrap();
                    let k = dk.decapsulate(h(t, "c").as_slice().try_into().unwrap());
                    assert_eq!(hex(&k), hex(&h(t, "k")), "{id}");
                }
                "encapsulationKeyCheck" => {
                    let bytes = h(t, "ek");
                    let ok = <&[u8; 1568]>::try_from(bytes.as_slice())
                        .is_ok_and(|b| EncapsulationKey::<MlKem1024>::new(b.into()).is_ok());
                    assert_eq!(ok, t["testPassed"].as_bool().unwrap(), "{id}");
                }
                "decapsulationKeyCheck" => {
                    let bytes = h(t, "dk");
                    let ok = <&[u8; 3168]>::try_from(bytes.as_slice())
                        .is_ok_and(|b| DecapsulationKey::<MlKem1024>::from_expanded_bytes(b.into()).is_ok());
                    assert_eq!(ok, t["testPassed"].as_bool().unwrap(), "{id}");
                }
                _ => continue,
            }
            n += 1;
        }
    }
    assert!(n >= 20, "{n}");
}

fn keygen<P: MlDsaParams>(t: &Value) {
    let sk = ExpandedSigningKey::<P>::from_seed(h(t, "seed").as_slice().try_into().unwrap());
    assert_eq!(hex(&sk.verifying_key().encode()), hex(&h(t, "pk")), "keyGen {}", t["tcId"]);
    assert_eq!(hex(&sk.to_expanded()), hex(&h(t, "sk")), "keyGen {}", t["tcId"]);
}

#[test]
fn ml_dsa_keygen() {
    let Some(d) = load("ML-DSA-keyGen-FIPS204") else { return };
    let mut n = 0;
    for g in groups(&d, ours) {
        for t in g["tests"].as_array().unwrap() {
            match s(g, "parameterSet") {
                "ML-DSA-44" => keygen::<MlDsa44>(t),
                _ => keygen::<MlDsa87>(t),
            }
            n += 1;
        }
    }
    assert_eq!(n, 50);
}

fn sig_gen<P: MlDsaParams>(g: &Value, t: &Value) {
    let sk_bytes = h(t, "sk");
    let sk =
        ExpandedSigningKey::<P>::from_expanded(&ExpandedSigningKeyBytes::<P>::try_from(sk_bytes.as_slice()).unwrap());
    let rnd: [u8; 32] = if g["deterministic"].as_bool().unwrap() { [0u8; 32] } else { h(t, "rnd").try_into().unwrap() };
    let msg = h(t, "message");
    let sig = if s(g, "signatureInterface") == "external" {
        let ctx = h(t, "context");
        let ctx_len = u8::try_from(ctx.len()).unwrap();
        sk.sign_internal(&[&[0u8, ctx_len], &ctx, &msg], &rnd.into())
    } else {
        sk.sign_internal(&[&msg], &rnd.into())
    };
    assert_eq!(hex(&sig.encode()), hex(&h(t, "signature")), "sigGen {}/{}", g["tgId"], t["tcId"]);
}

#[test]
fn ml_dsa_sig_gen() {
    let Some(d) = load("ML-DSA-sigGen-FIPS204") else { return };
    let mut n = 0;
    for g in groups(&d, ours) {
        for t in g["tests"].as_array().unwrap() {
            match s(g, "parameterSet") {
                "ML-DSA-44" => sig_gen::<MlDsa44>(g, t),
                _ => sig_gen::<MlDsa87>(g, t),
            }
            n += 1;
        }
    }
    assert_eq!(n, 120);
}

fn sig_ver<P: MlDsaParams>(g: &Value, t: &Value) -> bool {
    let (pk, sig) = (h(t, "pk"), h(t, "signature"));
    let (Ok(pk), Ok(sig)) =
        (EncodedVerifyingKey::<P>::try_from(pk.as_slice()), EncodedSignature::<P>::try_from(sig.as_slice()))
    else {
        return false;
    };
    let Some(sig) = Signature::<P>::decode(&sig) else { return false };
    let vk = VerifyingKey::<P>::decode(&pk);
    if s(g, "signatureInterface") == "external" {
        vk.verify_with_context(&h(t, "message"), &h(t, "context"), &sig)
    } else {
        vk.verify_internal(&h(t, "message"), &sig)
    }
}

#[test]
fn ml_dsa_sig_ver() {
    let Some(d) = load("ML-DSA-sigVer-FIPS204") else { return };
    let mut n = 0;
    for g in groups(&d, ours) {
        for t in g["tests"].as_array().unwrap() {
            let ok = match s(g, "parameterSet") {
                "ML-DSA-44" => sig_ver::<MlDsa44>(g, t),
                _ => sig_ver::<MlDsa87>(g, t),
            };
            assert_eq!(
                ok,
                t["testPassed"].as_bool().unwrap(),
                "sigVer {}/{} ({})",
                g["tgId"],
                t["tcId"],
                s(t, "reason")
            );
            n += 1;
        }
    }
    assert_eq!(n, 60);
}
