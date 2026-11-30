//! Fichiers E2EE v2/v3 lus par la crate (L15-cdn) : `docs/plan/vectors/file-v2.json`, produits par le code réel de
//! l'app (`gen-file-vectors.ts`), valides et refusés.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests : un vecteur illisible doit échouer bruyamment"
)]

use serde_json::Value;
use synco_e2ee::SymmetricKey;
use synco_e2ee::encoding::{from_b64, from_hex};
use synco_e2ee::file::{decrypt_file, open_file_key, parse_file_iv, plain_size_for_encrypted};

fn load() -> Value {
    let path = format!("{}/../../docs/plan/vectors/file-v2.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_else(|| panic!("champ {key} absent"))
}

/// Lecture complète d'un cas : clé, format, clair ; le code d'erreur sinon.
fn read(case: &Value) -> Result<Vec<u8>, &'static str> {
    let kek = SymmetricKey::from_slice(&from_hex(s(case, "kekHex")).unwrap()).unwrap();
    let encrypted = from_b64(s(case, "encryptedB64")).unwrap();
    let opened = open_file_key(s(case, "encryptedFileKey"), &kek, s(case, "expectedName")).map_err(|e| e.code())?;
    let format = parse_file_iv(s(case, "iv")).map_err(|e| e.code())?;
    decrypt_file(&opened, &format, &encrypted).map(|p| p.to_vec()).map_err(|e| e.code())
}

#[test]
fn vecteurs_de_l_app() {
    let v = load();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 20);
    let mut ok = 0;
    for case in cases {
        let name = s(case, "name");
        let got = read(case);
        match s(case, "expect") {
            "ok" => {
                assert_eq!(got.as_deref().map(<[u8]>::to_vec), Ok(from_b64(s(case, "plainB64")).unwrap()), "{name}");
                ok += 1;
            }
            code => assert_eq!(got, Err(code), "{name}"),
        }
    }
    assert_eq!(ok, 5, "cinq fichiers valides : v3 (4) et ancien format (1)");
}

#[test]
fn manifeste_et_geometrie() {
    let v = load();
    let case = &v["cases"][1];
    let kek = SymmetricKey::from_slice(&from_hex(s(case, "kekHex")).unwrap()).unwrap();
    let opened = open_file_key(s(case, "encryptedFileKey"), &kek, "notes.md").unwrap();
    let m = opened.manifest().expect("manifeste v3");
    assert_eq!((m.name.as_str(), m.mime.as_str(), m.size), ("notes.md", "text/markdown", 150));
    let format = parse_file_iv(s(case, "iv")).unwrap();
    assert_eq!(format.chunk_size, 64);
    // 150 octets en trois morceaux : 64 + 64 + 22, chacun avec 16 octets d'étiquette.
    assert_eq!(plain_size_for_encrypted(150 + 3 * 16, 64), Ok(150));
    assert_eq!(plain_size_for_encrypted(16, 64), Ok(0), "fichier vide");
    assert!(plain_size_for_encrypted(15, 64).is_err());
    assert!(parse_file_iv("v2:64:AAAA").is_err(), "préfixe de nonce de 3 octets");
    assert!(parse_file_iv("v2:99999999999:AAECAwQFBgc=").is_err());
    assert!(parse_file_iv("v2:-1:AAECAwQFBgc=").is_err());
}
