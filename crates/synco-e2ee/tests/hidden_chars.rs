//! PC111 : `has_hidden_chars` refuse exactement les points de code que `hasHiddenChars` de l'app refuse
//! (`docs/plan/vectors/hidden-chars.json`, généré par `tests/ts/gen-hidden-chars.ts` depuis le code réel).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests : un vecteur illisible doit échouer bruyamment"
)]

use serde_json::Value;
use synco_e2ee::message::{has_hidden_chars, is_hidden_char};

fn load() -> Value {
    let path = format!("{}/../../docs/plan/vectors/hidden-chars.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

#[test]
fn memes_points_de_code_que_l_app() {
    let v = load();
    let ranges: Vec<(u32, u32)> = v["ranges"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (u32::try_from(r[0].as_u64().unwrap()).unwrap(), u32::try_from(r[1].as_u64().unwrap()).unwrap()))
        .collect();
    assert!(!ranges.is_empty());
    let mut refused = 0u32;
    for cp in 0..=0x10_ffff_u32 {
        let Some(c) = char::from_u32(cp) else { continue };
        let expected = ranges.iter().any(|&(lo, hi)| (lo..=hi).contains(&cp));
        assert_eq!(is_hidden_char(c), expected, "U+{cp:04X}");
        refused += u32::from(expected);
    }
    assert!(refused > 300);
}

#[test]
fn exemples_de_l_app() {
    for s in v_samples() {
        assert_eq!(has_hidden_chars(&s.0), s.1, "{:?}", s.0);
    }
}

fn v_samples() -> Vec<(String, bool)> {
    load()["samples"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| (x["text"].as_str().unwrap().to_owned(), x["hidden"].as_bool().unwrap()))
        .collect()
}
