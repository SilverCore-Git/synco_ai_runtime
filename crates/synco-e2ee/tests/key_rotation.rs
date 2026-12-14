//! Vecteurs figés par la spécification (L21, L00h) : `docs/plan/vectors/key-rotation.json`, rejoués
//! sans modification (14 §3.2, §3.4, §8, §10).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests : un vecteur illisible doit échouer bruyamment"
)]

use serde_json::Value;
use synco_e2ee::ec::{EcPublicKey, EcSigningKey};
use synco_e2ee::encoding::{from_hex, hex};
use synco_e2ee::keys::{self, KeyEnvelopeSignature};
use synco_e2ee::{Error, RandomSource, SymmetricKey};

fn load() -> Value {
    let path = format!("{}/../../docs/plan/vectors/key-rotation.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_else(|| panic!("champ {key} absent"))
}

fn key(hex_key: &str) -> SymmetricKey {
    SymmetricKey::from_slice(&from_hex(hex_key).unwrap()).unwrap()
}

struct Fixed(Vec<u8>);

impl RandomSource for Fixed {
    fn fill(&mut self, dest: &mut [u8]) -> synco_e2ee::Result<()> {
        dest.copy_from_slice(&self.0[..dest.len()]);
        Ok(())
    }
}

#[test]
fn format_du_maillon() {
    let v = load();
    let f = &v["chainFormat"];
    assert_eq!(s(f, "prefix"), keys::CHAIN_PREFIX);
    assert_eq!(f["encodedLength"].as_u64().unwrap(), u64::try_from(keys::CHAIN_LENGTH).unwrap());
}

#[test]
fn chain_cases() {
    let v = load();
    for c in v["chainCases"].as_array().unwrap() {
        let name = s(c, "name");
        let got =
            keys::open_key_chain_link(&key(s(c, "keyHex")), s(c, "ctx"), c["version"].as_u64().unwrap(), s(c, "chain"));
        match s(c, "expect") {
            "ok" => {
                let plain = got.unwrap_or_else(|e| panic!("{name} : {e}"));
                assert_eq!(hex(plain.as_bytes()), s(c, "plainHex"), "{name}");
            }
            "chain_invalid" => assert_eq!(got.unwrap_err(), Error::ChainInvalid, "{name}"),
            other => panic!("verdict inconnu {other}"),
        }
    }
}

#[test]
fn seal_retrouve_les_maillons_figes() {
    // Les maillons ok des vecteurs ont un IV fixe (0x71…, 0x72…, 0x73…) : la crate les rescelle à l'octet près.
    let v = load();
    for (c, iv) in v["chainCases"].as_array().unwrap().iter().take(3).zip([0x71u8, 0x72, 0x73]) {
        let sealed = keys::seal_key_chain_link(
            &key(s(c, "keyHex")),
            &key(s(c, "plainHex")),
            s(c, "ctx"),
            c["version"].as_u64().unwrap(),
            &mut Fixed(vec![iv; 12]),
        )
        .unwrap();
        assert_eq!(sealed, s(c, "chain"), "{}", s(c, "name"));
    }
}

#[test]
fn seal_refuse_version_et_contexte_invalides() {
    let k = key(&"62".repeat(32));
    let p = key(&"61".repeat(32));
    let mut rng = Fixed(vec![1; 12]);
    for (ctx, ver) in [("thread:abc", 1), ("thread:abc", 0), ("dm:abc", 2), ("thread:a:b", 2), ("aiconv:abc", 2)] {
        assert_eq!(
            keys::seal_key_chain_link(&k, &p, ctx, ver, &mut rng).unwrap_err(),
            Error::ChainInvalid,
            "{ctx} {ver}"
        );
    }
}

#[test]
fn walk_remonte_de_k3_a_k1() {
    let v = load();
    let w = &v["walk"];
    let (ctx, mut version) = (s(w, "ctx"), w["currentVersion"].as_u64().unwrap());
    let mut current = key(s(w, "currentKeyHex"));
    let links = w["links"].as_array().unwrap();
    assert_eq!(hex(current.as_bytes()), s(&w["expectKeys"], &version.to_string()));
    while version > 1 {
        let link = links.iter().find(|l| l["version"].as_u64() == Some(version)).unwrap();
        current = keys::open_key_chain_link(&current, ctx, version, s(link, "chain")).unwrap();
        version -= 1;
        assert_eq!(hex(current.as_bytes()), s(&w["expectKeys"], &version.to_string()));
    }
    for (ver, commitment) in w["commitments"].as_object().unwrap() {
        let k = key(s(&w["expectKeys"], ver));
        assert_eq!(keys::key_commitment(k.as_bytes(), ctx, ver.parse().unwrap()), commitment.as_str().unwrap());
    }
}

#[test]
fn enveloppe_de_rotation_et_cas() {
    let v = load();
    let e = &v["rotationEnvelope"];
    let sk = EcSigningKey::from_scalar(&from_hex(s(&v["keys"], "ownerSignScalarHex")).unwrap()).unwrap();
    let signed =
        keys::sign_key_envelope(&sk, &from_hex(s(e, "keyHex")).unwrap(), s(e, "ctx"), e["version"].as_u64().unwrap());
    assert_eq!(signed.commitment, s(e, "commitment"));
    // Signatures du TS non déterministes : la crate vérifie celle figée, et la sienne.
    let public = sk.public_key().unwrap();
    assert_eq!(public.to_canonical(), s(&v["keys"], "ownerSignKey"));
    let fixed =
        KeyEnvelopeSignature { commitment: s(e, "commitment").to_owned(), signature: s(e, "signature").to_owned() };
    keys::verify_key_envelope(&from_hex(s(e, "keyHex")).unwrap(), s(e, "ctx"), 2, &fixed, &public).unwrap();
    keys::verify_key_envelope(&from_hex(s(e, "keyHex")).unwrap(), s(e, "ctx"), 2, &signed, &public).unwrap();
    assert_eq!(keys::key_envelope_bytes(s(e, "ctx"), 2, s(e, "commitment")), s(e, "bytes"));
    for c in v["envelopeCases"].as_array().unwrap() {
        let public = EcPublicKey::from_jwk(s(c, "signKey")).unwrap();
        let env =
            KeyEnvelopeSignature { commitment: s(c, "commitment").to_owned(), signature: s(c, "signature").to_owned() };
        let got = keys::verify_key_envelope(
            &from_hex(s(c, "keyHex")).unwrap(),
            s(c, "ctx"),
            c["version"].as_u64().unwrap(),
            &env,
            &public,
        );
        match s(c, "expect") {
            "ok" => got.unwrap(),
            "commitment-mismatch" => assert_eq!(got.unwrap_err(), Error::KeyCommitmentMismatch, "{}", s(c, "name")),
            "bad-signature" => assert_eq!(got.unwrap_err(), Error::KeyBadSignature, "{}", s(c, "name")),
            other => panic!("verdict inconnu {other}"),
        }
    }
}

#[test]
fn conversation_key_v1_et_v2() {
    let v = load();
    let c = &v["conversationKey"];
    let (org, sid) = (s(c, "orgId"), s(c, "sessionId"));
    assert_eq!(keys::conversation_context(sid), s(c, "ctxV1"));
    assert_eq!(keys::conversation_context_v2(org, sid).unwrap(), s(c, "ctxV2"));
    assert!(keys::conversation_context_v2("a:b", sid).is_err());
    assert!(keys::conversation_context_v2(org, "").is_err());
    let sk = EcSigningKey::from_scalar(&from_hex(s(&v["keys"], "ownerSignScalarHex")).unwrap()).unwrap();
    let raw = from_hex(s(c, "keyHex")).unwrap();
    for (suffix, ctx) in [("V1", s(c, "ctxV1")), ("V2", s(c, "ctxV2"))] {
        let signed = keys::sign_key_envelope(&sk, &raw, ctx, 1);
        assert_eq!(signed.commitment, s(c, &format!("commitment{suffix}")));
        let fixed = KeyEnvelopeSignature {
            commitment: s(c, &format!("commitment{suffix}")).to_owned(),
            signature: s(c, &format!("signature{suffix}")).to_owned(),
        };
        let public = sk.public_key().unwrap();
        keys::verify_key_envelope(&raw, ctx, 1, &fixed, &public).unwrap();
        keys::verify_key_envelope(&raw, ctx, 1, &signed, &public).unwrap();
        // Une signature v1 ne vaut pas pour le contexte v2, et inversement.
        let other = if suffix == "V1" { s(c, "ctxV2") } else { s(c, "ctxV1") };
        assert!(keys::verify_key_envelope(&raw, other, 1, &fixed, &public).is_err());
        assert_eq!(keys::key_envelope_bytes(ctx, 1, &signed.commitment), s(c, &format!("bytes{suffix}")));
    }
}
