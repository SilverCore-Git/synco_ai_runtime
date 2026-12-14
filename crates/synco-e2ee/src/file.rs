//! Lecture d'un fichier E2EE v2/v3 (`chunkedCryptoCore.ts`, `fileKeyV3.ts`, `crypto.ts` de l'app ; L15-cdn).
//!
//! Le CDN ne sert que du chiffré opaque. Le worker déballe la clé du fichier (DEK) sous la clé d'espace, ouvre le
//! manifeste authentifié (v3), puis déchiffre chaque morceau :
//!
//! ```text
//! encryptedFileKey v3 = "v3:" b64(fileUid) ":" b64(wrapIv ‖ AES-GCM(KEK, DEK; aad = "synco-dek-v3|" b64(fileUid)))
//!                                           ":" b64(mIv ‖ AES-GCM(DEK, manifeste JSON; aad = "synco-manifest-v3|" b64(fileUid)))
//! encryptedFileKey ancien = b64(wrapIv ‖ AES-GCM(KEK, DEK))                                  (sans AAD, sans manifeste)
//! iv du fichier = "v2:" taille_de_morceau ":" b64(préfixe de nonce, 8 octets)
//! morceau i = AES-GCM(DEK, nonce = préfixe ‖ i (u32 BE); aad = "synco-e2ee-v3" ‖ fileUid ‖ i ‖ dernier
//!                                                        ("synco-e2ee-v2" ‖ i ‖ dernier pour un ancien fichier))
//! ```
//!
//! Le nom du manifeste doit être celui de l'enregistrement et sa taille celle du clair (FC11) : sinon
//! [`Error::FileSubstituted`]. Aucun octet clair n'est rendu avant que tous les morceaux soient authentifiés.
//! Vecteurs : `docs/plan/vectors/file-v2.json` (produits par le code réel de l'app).

use serde_json::Value;
use zeroize::Zeroizing;

use crate::encoding::from_b64;
use crate::error::{Error, Result};
use crate::primitives::{IV_LENGTH, open};
use crate::secret::SymmetricKey;

/// Longueur de l'identifiant d'un fichier v3.
pub const FILE_UID_LENGTH: usize = 16;
/// Longueur du préfixe de nonce d'un morceau.
pub const NONCE_PREFIX_LENGTH: usize = 8;
/// Plus gros morceau admis (comme `MAX_CHUNK_SIZE` de l'app).
pub const MAX_CHUNK_SIZE: u64 = 64 * 1024 * 1024;
/// Plus gros fichier chiffré que cette lecture traite (le relais en borne déjà la taille).
pub const MAX_ENCRYPTED_BYTES: usize = 8 * 1024 * 1024;

/// Étiquette GCM, en `u64`.
const TAG: u64 = 16;

const V3_PREFIX: &str = "v3:";
const IV_PREFIX: &str = "v2:";
const AAD_V2: &[u8] = b"synco-e2ee-v2";
const AAD_V3: &[u8] = b"synco-e2ee-v3";

/// Manifeste authentifié par la DEK (v3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileManifest {
    /// Nom du fichier.
    pub name: String,
    /// Type déclaré.
    pub mime: String,
    /// Taille du clair, en octets.
    pub size: u64,
}

/// Clé d'un fichier ouverte.
#[derive(Debug)]
pub struct OpenedFileKey {
    dek: SymmetricKey,
    file_uid: Option<[u8; FILE_UID_LENGTH]>,
    manifest: Option<FileManifest>,
}

impl OpenedFileKey {
    /// Manifeste (v3 seulement).
    #[must_use]
    pub const fn manifest(&self) -> Option<&FileManifest> {
        self.manifest.as_ref()
    }
}

/// Format d'un fichier (`iv` des métadonnées).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileFormat {
    /// Taille d'un morceau en clair.
    pub chunk_size: u32,
    /// Préfixe de nonce.
    pub nonce_prefix: [u8; NONCE_PREFIX_LENGTH],
}

/// Lit `"v2:<taille>:<préfixe b64>"`.
pub fn parse_file_iv(iv: &str) -> Result<FileFormat> {
    let rest = iv.strip_prefix(IV_PREFIX).ok_or(Error::FileUnusable)?;
    let (size, prefix) = rest.split_once(':').ok_or(Error::FileUnusable)?;
    if size.is_empty() || size.len() > 9 || !size.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::FileUnusable);
    }
    let size: u64 = size.parse().map_err(|_| Error::FileUnusable)?;
    if size == 0 || size > MAX_CHUNK_SIZE {
        return Err(Error::FileUnusable);
    }
    let nonce_prefix: [u8; NONCE_PREFIX_LENGTH] =
        from_b64(prefix).map_err(|_| Error::FileUnusable)?.try_into().map_err(|_| Error::FileUnusable)?;
    Ok(FileFormat { chunk_size: u32::try_from(size).map_err(|_| Error::FileUnusable)?, nonce_prefix })
}

fn aad_for(label: &str, file_uid: &[u8]) -> Vec<u8> {
    let mut aad = label.as_bytes().to_vec();
    aad.push(b'|');
    aad.extend_from_slice(crate::encoding::b64(file_uid).as_bytes());
    aad
}

/// Déballe la DEK de `encrypted_file_key` sous `kek` ; pour un fichier v3, ouvre le manifeste et exige que son nom
/// soit `expected_name` (nom de l'enregistrement : un nom absent ou différent est un contenu substitué).
pub fn open_file_key(encrypted_file_key: &str, kek: &SymmetricKey, expected_name: &str) -> Result<OpenedFileKey> {
    let Some(v3) = encrypted_file_key.strip_prefix(V3_PREFIX) else {
        // Ancien fichier : DEK emballée sans AAD, sans manifeste.
        let blob = from_b64(encrypted_file_key).map_err(|_| Error::FileUnusable)?;
        let raw = open(kek.as_bytes(), &[], &blob).ok_or(Error::FileUnusable)?;
        return Ok(OpenedFileKey {
            dek: SymmetricKey::from_slice(&raw).map_err(|_| Error::FileUnusable)?,
            file_uid: None,
            manifest: None,
        });
    };
    let parts: Vec<&str> = v3.split(':').collect();
    let [uid, wrapped, sealed_manifest] = parts.as_slice() else { return Err(Error::FileUnusable) };
    let file_uid: [u8; FILE_UID_LENGTH] =
        from_b64(uid).map_err(|_| Error::FileUnusable)?.try_into().map_err(|_| Error::FileUnusable)?;
    let wrapped = from_b64(wrapped).map_err(|_| Error::FileUnusable)?;
    let raw = open(kek.as_bytes(), &aad_for("synco-dek-v3", &file_uid), &wrapped).ok_or(Error::FileUnusable)?;
    let dek = SymmetricKey::from_slice(&raw).map_err(|_| Error::FileUnusable)?;
    let sealed = from_b64(sealed_manifest).map_err(|_| Error::FileUnusable)?;
    let json = open(dek.as_bytes(), &aad_for("synco-manifest-v3", &file_uid), &sealed).ok_or(Error::FileUnusable)?;
    let v: Value = serde_json::from_slice(&json).map_err(|_| Error::FileUnusable)?;
    let manifest = (|| {
        if v.get("v").and_then(Value::as_u64) != Some(3) {
            return None;
        }
        Some(FileManifest {
            name: v.get("name")?.as_str()?.to_owned(),
            mime: v.get("mime")?.as_str()?.to_owned(),
            size: v.get("size")?.as_u64().filter(|s| *s <= crate::encoding::MAX_SAFE_INTEGER)?,
        })
    })()
    .ok_or(Error::FileUnusable)?;
    if manifest.name != expected_name {
        return Err(Error::FileSubstituted);
    }
    Ok(OpenedFileKey { dek, file_uid: Some(file_uid), manifest: Some(manifest) })
}

/// Nombre de morceaux d'un fichier chiffré de `encrypted` octets.
fn chunk_count(encrypted: u64, chunk_size: u64) -> Result<u64> {
    let per = chunk_size.checked_add(TAG).ok_or(Error::FileUnusable)?;
    let count = encrypted.div_ceil(per).max(1);
    if encrypted < count.saturating_mul(TAG) {
        return Err(Error::FileUnusable);
    }
    Ok(count)
}

/// Taille du clair d'un fichier chiffré de `encrypted` octets.
pub fn plain_size_for_encrypted(encrypted: u64, chunk_size: u32) -> Result<u64> {
    let count = chunk_count(encrypted, u64::from(chunk_size))?;
    Ok(encrypted.saturating_sub(count.saturating_mul(TAG)))
}

fn chunk_open(
    opened: &OpenedFileKey,
    format: &FileFormat,
    index: u64,
    last: bool,
    cipher: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let index32 = u32::try_from(index).map_err(|_| Error::FileUnusable)?;
    let mut blob = Zeroizing::new(Vec::with_capacity(IV_LENGTH.saturating_add(cipher.len())));
    blob.extend_from_slice(&format.nonce_prefix);
    blob.extend_from_slice(&index32.to_be_bytes());
    blob.extend_from_slice(cipher);
    let mut aad = Vec::new();
    match &opened.file_uid {
        Some(uid) => {
            aad.extend_from_slice(AAD_V3);
            aad.extend_from_slice(uid);
        }
        None => aad.extend_from_slice(AAD_V2),
    }
    aad.extend_from_slice(&index32.to_be_bytes());
    aad.push(u8::from(last));
    open(opened.dek.as_bytes(), &aad, &blob).ok_or(Error::FileUnusable)
}

/// Déchiffre tout le fichier. Chaque morceau est authentifié (index et drapeau « dernier » dans l'AAD : aucun
/// réordonnancement ni troncature à une frontière) ; la taille du clair doit être celle du manifeste (v3).
/// Rend le clair seulement si tout est authentique.
pub fn decrypt_file(opened: &OpenedFileKey, format: &FileFormat, encrypted: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if encrypted.len() > MAX_ENCRYPTED_BYTES {
        return Err(Error::FileUnusable);
    }
    let total = u64::try_from(encrypted.len()).map_err(|_| Error::FileUnusable)?;
    let size = u64::from(format.chunk_size);
    let count = chunk_count(total, size)?;
    let plain_size = plain_size_for_encrypted(total, format.chunk_size)?;
    if let Some(m) = &opened.manifest
        && m.size != plain_size
    {
        return Err(Error::FileSubstituted);
    }
    let per = usize::try_from(size.saturating_add(TAG)).map_err(|_| Error::FileUnusable)?;
    let mut out = Zeroizing::new(Vec::with_capacity(usize::try_from(plain_size).map_err(|_| Error::FileUnusable)?));
    for (i, piece) in encrypted.chunks(per).enumerate() {
        let index = u64::try_from(i).map_err(|_| Error::FileUnusable)?;
        let last = index.saturating_add(1) == count;
        out.extend_from_slice(&chunk_open(opened, format, index, last, piece)?);
    }
    Ok(out)
}
