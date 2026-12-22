//! E2EE v5 (P0) : vecteurs Rust → TS. La crate produit des scellés `pq1` et des signatures ML-DSA
//! que synco_app ouvre et vérifie (`scripts/e2ee-vectors/pqCross.test.ts`) et que synco_api vérifie.
//!
//! ```text
//! cargo run -q -p synco-e2ee --example emit_pq_vectors > <synco_app>/scripts/e2ee-vectors/pq-from-rust.json
//! ```
//!
//! Sortie entièrement déterministe : aléa figé (vecteurs uniquement).

use std::io::Write as _;

use serde_json::{Value, json};
use synco_e2ee::encoding::hex;
use synco_e2ee::pq::{PqSignAlg, kem_public_key_from_seed, pq_sign, pq_sign_public_key_from_seed, seal_to};
use synco_e2ee::{Error, RandomSource};

/// Aléa figé : chaque appel rend le prochain bloc (longueur exacte).
struct Fixed(Vec<Vec<u8>>);

impl RandomSource for Fixed {
    fn fill(&mut self, dest: &mut [u8]) -> synco_e2ee::Result<()> {
        if self.0.is_empty() {
            return Err(Error::RandomUnavailable);
        }
        let next = self.0.remove(0);
        if next.len() != dest.len() {
            return Err(Error::RandomUnavailable);
        }
        dest.copy_from_slice(&next);
        Ok(())
    }
}

fn fill(byte: u8, n: usize) -> Vec<u8> {
    vec![byte; n]
}

fn seq(start: u8, n: usize) -> Vec<u8> {
    (0..n).map(|i| start.wrapping_add(u8::try_from(i % 256).unwrap_or(0))).collect()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let kem_seed = seq(0x90, 64);
    let kem_pk = kem_public_key_from_seed(&kem_seed)?;
    let d87_seed = fill(0x78, 32);
    let d44_seed = fill(0x34, 32);
    let d87_pk = pq_sign_public_key_from_seed(PqSignAlg::MlDsa87, &d87_seed)?;
    let d44_pk = pq_sign_public_key_from_seed(PqSignAlg::MlDsa44, &d44_seed)?;

    let mut seals: Vec<Value> = Vec::new();
    for (name, raw, ctx, version, m, iv) in [
        (
            "clé de salon (Rust)",
            fill(0x5a, 32),
            "thread:4f1e2d3c-5b6a-4798-8c9d-0e1f2a3b4c5d",
            2u64,
            fill(0x31, 32),
            fill(0x32, 12),
        ),
        ("clé de conversation IA (Rust)", fill(0x6b, 32), "aiconv:conv-rust-1", 1, fill(0x33, 32), fill(0x34, 12)),
        ("clé SAV, version 0 (Rust)", seq(0, 48), "support:team-1", 0, fill(0x35, 32), fill(0x36, 12)),
    ] {
        let sealed = seal_to(&kem_pk, &raw, ctx, version, &mut Fixed(vec![m, iv]))?;
        seals.push(json!({ "name": name, "rawHex": hex(&raw), "ctx": ctx, "version": version, "sealed": sealed }));
    }

    let mut signatures: Vec<Value> = Vec::new();
    for (name, alg, seed, pk, msg, domain, rnd) in [
        (
            "ML-DSA-87, certificat (Rust)",
            PqSignAlg::MlDsa87,
            &d87_seed,
            &d87_pk,
            b"synco-e5 certificat d'appareil".to_vec(),
            "synco-e5-device-cert",
            fill(0x41, 32),
        ),
        (
            "ML-DSA-44, message (Rust)",
            PqSignAlg::MlDsa44,
            &d44_seed,
            &d44_pk,
            seq(3, 200),
            "synco-e5-message",
            fill(0x42, 32),
        ),
    ] {
        let sig = pq_sign(alg, seed, &msg, domain, &mut Fixed(vec![rnd]))?;
        signatures.push(json!({
            "name": name, "alg": alg.name(), "publicKey": pk, "messageHex": hex(&msg), "domain": domain, "signatureHex": hex(&sig),
        }));
    }

    let out = json!({
        "description": "E2EE v5 (P0) : scellés pq1 et signatures ML-DSA produits par synco-e2ee (Rust), ouverts et vérifiés par synco_app et synco_api. Ne pas modifier à la main : cargo run -q -p synco-e2ee --example emit_pq_vectors.",
        "keys": { "kemSeedHex": hex(&kem_seed), "kemPublicKey": kem_pk, "mlDsa87PublicKey": d87_pk, "mlDsa44PublicKey": d44_pk },
        "seals": seals,
        "signatures": signatures,
    });
    let mut stdout = std::io::stdout().lock();
    serde_json::to_writer_pretty(&mut stdout, &out)?;
    stdout.write_all(b"\n")?;
    Ok(())
}
