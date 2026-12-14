//! Entrée de délégation `memory` (15 §4.4, 03 §2) : vecteurs `delegationEntry` et `delegationCases` de
//! `docs/plan/vectors/memory-envelope.json`, rejoués sans modification.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests : un vecteur illisible doit échouer bruyamment"
)]

use serde_json::Value;
use synco_e2ee::delegation::{self, DelegationContext, DelegationKey, EntryKind, Scope};
use synco_e2ee::encoding::from_hex;
use synco_e2ee::{Error, OsRandom, SymmetricKey};

fn load() -> Value {
    let path = format!("{}/../../docs/plan/vectors/memory-envelope.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_else(|| panic!("champ {key} absent"))
}

fn setup(v: &Value) -> (DelegationKey, DelegationContext) {
    let e = &v["delegationEntry"];
    let c = &e["context"];
    let dk: [u8; 32] = from_hex(s(e, "dkHex")).unwrap().try_into().unwrap();
    let ctx = DelegationContext {
        user_id: s(c, "userId").to_owned(),
        org_id: s(c, "orgId").to_owned(),
        runtime_id: s(c, "runtimeId").to_owned(),
        delegation_id: s(c, "delegationId").to_owned(),
        scope: Scope::Org,
        iat: 1_000,
        exp: 2_000,
    };
    (DelegationKey::from_bytes(dk), ctx)
}

#[test]
fn aad_de_l_entree_memory() {
    let v = load();
    let (_, ctx) = setup(&v);
    let user = s(&v["keys"], "userId");
    assert_eq!(ctx.entry_aad(EntryKind::Memory, user, 1).unwrap(), s(&v["delegationEntry"], "aad"));
}

#[test]
fn vecteurs_de_delegation() {
    let v = load();
    let (dk, ctx) = setup(&v);
    for c in v["delegationCases"].as_array().unwrap() {
        let name = s(c, "name");
        let r = delegation::open_entry(
            &dk,
            &ctx,
            s(c, "kind"),
            s(c, "ref"),
            c["version"].as_u64().unwrap(),
            s(c, "ciphertext"),
        );
        match s(c, "expect") {
            "ok" => assert_eq!(r.unwrap().as_bytes().as_slice(), from_hex(s(c, "keyHex")).unwrap(), "{name}"),
            "entry_unusable" => assert_eq!(r.unwrap_err(), Error::EntryUnusable, "{name}"),
            other => panic!("{name} : attente inconnue {other}"),
        }
    }
}

#[test]
fn aller_retour_et_kind_memory_lu_strictement() {
    let v = load();
    let (dk, ctx) = setup(&v);
    let user = s(&v["keys"], "userId");
    let key = SymmetricKey::from_bytes([0x6d; 32]);
    let ct = delegation::seal_entry(&dk, &ctx, EntryKind::Memory, user, 3, &key, &mut OsRandom).unwrap();
    assert!(delegation::open_entry(&dk, &ctx, "memory", user, 3, &ct).is_ok());
    // Version, kind ou ref différents : l'AAD ne correspond plus.
    assert!(delegation::open_entry(&dk, &ctx, "memory", user, 2, &ct).is_err());
    assert!(delegation::open_entry(&dk, &ctx, "conv", user, 3, &ct).is_err());
    assert!(delegation::open_entry(&dk, &ctx, "Memory", user, 3, &ct).is_err());
}
