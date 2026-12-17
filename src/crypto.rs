use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, RngCore};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

pub const AIW_MAGIC: &str = "◈AIW1";
pub const AIW2_MAGIC: &str = "◈AIW2";
pub const VAULT_MAGIC: &str = "◈VAULT1";
pub const TOKEN_PREFIX: &str = "ailanm_tok_";
pub const PK_PREFIX: &str = "ailanm_pk_";
pub const SK_PREFIX: &str = "ailanm_sk_";
pub const SEAL_PK_PREFIX: &str = "ailanm_spk_";
pub const SEAL_SK_PREFIX: &str = "ailanm_ssk_";

#[derive(Debug)]
pub enum CryptoError {
    InvalidFormat(&'static str),
    InvalidToken,
    DecryptionFailed,
}

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CryptoError::InvalidFormat(msg) => write!(f, "Invalid format: {msg}"),
            CryptoError::InvalidToken => write!(f, "Invalid 256-bit Master Token"),
            CryptoError::DecryptionFailed => {
                write!(f, "Decryption failed (wrong token or tampered/sliced payload)")
            }
        }
    }
}

impl std::error::Error for CryptoError {}

/// Generate a fresh 256-bit Master Token formatted as `ailanm_tok_<64 hex>`.
pub fn generate_master_token() -> Zeroizing<String> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *bytes);
    let hex_str = Zeroizing::new(hex::encode(*bytes));
    Zeroizing::new(format!("{}{}", TOKEN_PREFIX, hex_str.as_str()))
}

/// Parse a Master Token string into 32 zeroizing bytes.
pub fn parse_master_token(token_str: &str) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let trimmed = token_str.trim();
    if trimmed.starts_with("ailanm_") && !trimmed.starts_with(TOKEN_PREFIX) {
        return Err(CryptoError::InvalidToken);
    }
    let hex_part = trimmed.strip_prefix(TOKEN_PREFIX).unwrap_or(trimmed);
    if hex_part.len() != 64 {
        return Err(CryptoError::InvalidToken);
    }
    let decoded = Zeroizing::new(hex::decode(hex_part).map_err(|_| CryptoError::InvalidToken)?);
    let mut arr = Zeroizing::new([0u8; 32]);
    arr.copy_from_slice(&decoded);
    Ok(arr)
}

/// Generate an X25519 Vault Keypair for asymmetric database encryption.
pub fn generate_vault_keypair() -> (String, Zeroizing<String>) {
    generate_x25519_pair(PK_PREFIX, SK_PREFIX)
}

/// Generate an X25519 Asymmetric Seal Keypair for blind AI sealing (`◈AIW2`).
pub fn generate_seal_keypair() -> (String, Zeroizing<String>) {
    generate_x25519_pair(SEAL_PK_PREFIX, SEAL_SK_PREFIX)
}

fn generate_x25519_pair(pk_prefix: &str, sk_prefix: &str) -> (String, Zeroizing<String>) {
    let secret = StaticSecret::random_from_rng(OsRng);
    let public = PublicKey::from(&secret);
    let pk_str = format!("{}{}", pk_prefix, hex::encode(public.as_bytes()));
    let sk_bytes = Zeroizing::new(secret.to_bytes());
    let sk_hex = Zeroizing::new(hex::encode(*sk_bytes));
    let sk_str = Zeroizing::new(format!("{}{}", sk_prefix, sk_hex.as_str()));
    (pk_str, sk_str)
}

fn to_braille_with_magic(magic: &str, bytes: &[u8]) -> String {
    let mut out = String::with_capacity(magic.len() + 1 + bytes.len() * 3 + bytes.len() / 72);
    out.push_str(magic);
    out.push('\n');
    for (i, &b) in bytes.iter().enumerate() {
        let ch = char::from_u32(0x2800 + b as u32).unwrap();
        out.push(ch);
        if (i + 1) % 72 == 0 && i + 1 < bytes.len() {
            out.push('\n');
        }
    }
    out.push('\n');
    out
}

fn from_braille_with_magic(text: &str, magic: &str) -> Result<Vec<u8>, CryptoError> {
    let clean = text.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
    let rest = clean
        .strip_prefix(magic)
        .ok_or(CryptoError::InvalidFormat("missing AIW header"))?;
    let mut out = Vec::with_capacity(rest.len() / 3);
    for ch in rest.chars() {
        if ch.is_whitespace() {
            continue;
        }
        let code = ch as u32;
        if !(0x2800..=0x28FF).contains(&code) {
            return Err(CryptoError::InvalidFormat("non-braille glyph in AIW stream"));
        }
        out.push((code - 0x2800) as u8);
    }
    Ok(out)
}

fn aont_wrap(plaintext: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let mut k_aont = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *k_aont);
    let mut nonce_aont = [0u8; 24];
    OsRng.fill_bytes(&mut nonce_aont);

    let inner_cipher = XChaCha20Poly1305::new((&*k_aont).into());
    let c_body = inner_cipher
        .encrypt(XNonce::from_slice(&nonce_aont), plaintext)
        .map_err(|_| CryptoError::DecryptionFailed)?;

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"AILanm::AONT::v1");
    hasher.update(&nonce_aont);
    hasher.update(&c_body);
    let h = hasher.finalize();

    let mut k_masked = [0u8; 32];
    for i in 0..32 {
        k_masked[i] = k_aont[i] ^ h.as_bytes()[i];
    }

    let mut aont_pkg = Zeroizing::new(Vec::with_capacity(24 + 32 + c_body.len()));
    aont_pkg.extend_from_slice(&nonce_aont);
    aont_pkg.extend_from_slice(&k_masked);
    aont_pkg.extend_from_slice(&c_body);
    Ok(aont_pkg)
}

fn aont_unwrap(aont_pkg: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if aont_pkg.len() < 24 + 32 + 16 {
        return Err(CryptoError::DecryptionFailed);
    }
    let nonce_aont = &aont_pkg[..24];
    let k_masked = &aont_pkg[24..56];
    let c_body = &aont_pkg[56..];

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"AILanm::AONT::v1");
    hasher.update(nonce_aont);
    hasher.update(c_body);
    let h = hasher.finalize();

    let mut k_aont = Zeroizing::new([0u8; 32]);
    for i in 0..32 {
        k_aont[i] = k_masked[i] ^ h.as_bytes()[i];
    }

    let inner_cipher = XChaCha20Poly1305::new((&*k_aont).into());
    let plaintext = inner_cipher
        .decrypt(XNonce::from_slice(nonce_aont), c_body)
        .map_err(|_| CryptoError::DecryptionFailed)?;

    Ok(Zeroizing::new(plaintext))
}

/// Seal plaintext source with AONT + XChaCha20-Poly1305 under the 256-bit Master Token.
/// Output is pure `◈AIW1` Braille glyphs. All sensitive intermediates are zeroized.
pub fn seal_aiw(plaintext: &[u8], token_str: &str) -> Result<String, CryptoError> {
    let master_raw = parse_master_token(token_str)?;
    let master_key = Zeroizing::new(blake3::derive_key(
        "AILanm::AIW1::MasterSeal::v1",
        &*master_raw,
    ));

    let aont_pkg = aont_wrap(plaintext)?;

    let mut nonce_outer = [0u8; 24];
    OsRng.fill_bytes(&mut nonce_outer);
    let outer_cipher = XChaCha20Poly1305::new((&*master_key).into());
    let c_outer = outer_cipher
        .encrypt(
            XNonce::from_slice(&nonce_outer),
            Payload {
                msg: aont_pkg.as_slice(),
                aad: AIW_MAGIC.as_bytes(),
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;

    let mut final_bin = Vec::with_capacity(24 + c_outer.len());
    final_bin.extend_from_slice(&nonce_outer);
    final_bin.extend_from_slice(&c_outer);

    Ok(to_braille_with_magic(AIW_MAGIC, &final_bin))
}

/// Unseal `◈AIW1` Braille payload using the 256-bit Master Token.
/// Rejects wrong tokens and any sliced/partial/tampered payloads.
pub fn unseal_aiw(aiw_text: &str, token_str: &str) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let master_raw = parse_master_token(token_str)?;
    let master_key = Zeroizing::new(blake3::derive_key(
        "AILanm::AIW1::MasterSeal::v1",
        &*master_raw,
    ));

    let raw_bin = from_braille_with_magic(aiw_text, AIW_MAGIC)?;
    if raw_bin.len() < 24 + 16 {
        return Err(CryptoError::DecryptionFailed);
    }
    let (nonce_outer, c_outer) = raw_bin.split_at(24);
    let outer_cipher = XChaCha20Poly1305::new((&*master_key).into());
    let aont_pkg = Zeroizing::new(
        outer_cipher
            .decrypt(
                XNonce::from_slice(nonce_outer),
                Payload {
                    msg: c_outer,
                    aad: AIW_MAGIC.as_bytes(),
                },
            )
            .map_err(|_| CryptoError::DecryptionFailed)?,
    );
    aont_unwrap(&aont_pkg)
}

/// Blind asymmetric seal (`◈AIW2`) using ONLY the owner's Seal Public Key (`ailanm_spk_...`).
/// AI agents can seal builds without ever possessing the decryption key.
pub fn seal_aiw_asymmetric(plaintext: &[u8], spk_str: &str) -> Result<String, CryptoError> {
    let hex_part = spk_str
        .trim()
        .strip_prefix(SEAL_PK_PREFIX)
        .ok_or(CryptoError::InvalidFormat("expected ailanm_spk_ prefix"))?;
    let pk_bytes = hex::decode(hex_part).map_err(|_| CryptoError::InvalidFormat("bad spk hex"))?;
    if pk_bytes.len() != 32 {
        return Err(CryptoError::InvalidFormat("spk must be 32 bytes"));
    }
    let mut pk_arr = [0u8; 32];
    pk_arr.copy_from_slice(&pk_bytes);
    let owner_pk = PublicKey::from(pk_arr);

    let eph_sk = StaticSecret::random_from_rng(OsRng);
    let eph_pk = PublicKey::from(&eph_sk);
    let shared_secret = eph_sk.diffie_hellman(&owner_pk);
    if !shared_secret.was_contributory() {
        return Err(CryptoError::InvalidFormat("non-contributory X25519 key"));
    }
    let shared = Zeroizing::new(shared_secret.to_bytes());
    let mut kdf_in = Zeroizing::new([0u8; 96]);
    kdf_in[..32].copy_from_slice(&*shared);
    kdf_in[32..64].copy_from_slice(eph_pk.as_bytes());
    kdf_in[64..96].copy_from_slice(owner_pk.as_bytes());
    let outer_key = Zeroizing::new(blake3::derive_key("AILanm::AIW2::AsymSeal::v1", &*kdf_in));

    let aont_pkg = aont_wrap(plaintext)?;

    let mut aad = Vec::with_capacity(AIW2_MAGIC.len() + 32);
    aad.extend_from_slice(AIW2_MAGIC.as_bytes());
    aad.extend_from_slice(eph_pk.as_bytes());

    let mut nonce_outer = [0u8; 24];
    OsRng.fill_bytes(&mut nonce_outer);
    let outer_cipher = XChaCha20Poly1305::new((&*outer_key).into());
    let c_outer = outer_cipher
        .encrypt(
            XNonce::from_slice(&nonce_outer),
            Payload {
                msg: aont_pkg.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;

    let mut final_bin = Vec::with_capacity(32 + 24 + c_outer.len());
    final_bin.extend_from_slice(eph_pk.as_bytes());
    final_bin.extend_from_slice(&nonce_outer);
    final_bin.extend_from_slice(&c_outer);

    Ok(to_braille_with_magic(AIW2_MAGIC, &final_bin))
}

/// Unseal `◈AIW2` payload using the owner's Seal Private Key (`ailanm_ssk_...`).
pub fn unseal_aiw_asymmetric(aiw_text: &str, ssk_str: &str) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let sk_hex = ssk_str
        .trim()
        .strip_prefix(SEAL_SK_PREFIX)
        .ok_or(CryptoError::InvalidFormat("expected ailanm_ssk_ prefix"))?;
    let mut sk_bytes = Zeroizing::new(
        hex::decode(sk_hex).map_err(|_| CryptoError::InvalidFormat("bad ssk hex"))?,
    );
    if sk_bytes.len() != 32 {
        return Err(CryptoError::InvalidFormat("ssk must be 32 bytes"));
    }
    let mut sk_arr = Zeroizing::new([0u8; 32]);
    sk_arr.copy_from_slice(&sk_bytes);
    sk_bytes.zeroize();
    let owner_sk = StaticSecret::from(*sk_arr);
    let owner_pk = PublicKey::from(&owner_sk);

    let raw_bin = from_braille_with_magic(aiw_text, AIW2_MAGIC)?;
    if raw_bin.len() < 32 + 24 + 16 {
        return Err(CryptoError::DecryptionFailed);
    }
    let mut epk_arr = [0u8; 32];
    epk_arr.copy_from_slice(&raw_bin[..32]);
    let eph_pk = PublicKey::from(epk_arr);
    let nonce_outer = &raw_bin[32..56];
    let c_outer = &raw_bin[56..];

    let shared_secret = owner_sk.diffie_hellman(&eph_pk);
    if !shared_secret.was_contributory() {
        return Err(CryptoError::DecryptionFailed);
    }
    let shared = Zeroizing::new(shared_secret.to_bytes());
    let mut kdf_in = Zeroizing::new([0u8; 96]);
    kdf_in[..32].copy_from_slice(&*shared);
    kdf_in[32..64].copy_from_slice(eph_pk.as_bytes());
    kdf_in[64..96].copy_from_slice(owner_pk.as_bytes());
    let outer_key = Zeroizing::new(blake3::derive_key("AILanm::AIW2::AsymSeal::v1", &*kdf_in));

    let mut aad = Vec::with_capacity(AIW2_MAGIC.len() + 32);
    aad.extend_from_slice(AIW2_MAGIC.as_bytes());
    aad.extend_from_slice(eph_pk.as_bytes());

    let outer_cipher = XChaCha20Poly1305::new((&*outer_key).into());
    let aont_pkg = Zeroizing::new(
        outer_cipher
            .decrypt(
                XNonce::from_slice(nonce_outer),
                Payload {
                    msg: c_outer,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::DecryptionFailed)?,
    );
    aont_unwrap(&aont_pkg)
}

/// Unseal either `◈AIW1` (Master Token) or `◈AIW2` (Seal Private Key) automatically.
pub fn unseal_aiw_auto(aiw_text: &str, secret_str: &str) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let clean = aiw_text.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
    if clean.starts_with(AIW2_MAGIC) {
        unseal_aiw_asymmetric(clean, secret_str)
    } else {
        unseal_aiw(clean, secret_str)
    }
}

/// Derive a 256-bit key for wrapping the persistent session key in DB.
pub fn derive_session_wrap_key(secret_str: &str) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let trimmed = secret_str.trim();
    let hex_part = trimmed
        .strip_prefix(TOKEN_PREFIX)
        .or_else(|| trimmed.strip_prefix(SEAL_SK_PREFIX))
        .unwrap_or(trimmed);
    if hex_part.len() != 64 {
        return Err(CryptoError::InvalidToken);
    }
    let decoded = Zeroizing::new(hex::decode(hex_part).map_err(|_| CryptoError::InvalidToken)?);
    Ok(Zeroizing::new(blake3::derive_key(
        "AILanm::SessionWrap::v1",
        &decoded,
    )))
}

#[allow(dead_code)]
pub fn wrap_secret_with_key(wrap_key: &[u8; 32], secret: &[u8]) -> Result<String, CryptoError> {
    wrap_secret_with_aad(wrap_key, secret, b"")
}

pub fn wrap_secret_with_aad(
    wrap_key: &[u8; 32],
    secret: &[u8],
    aad: &[u8],
) -> Result<String, CryptoError> {
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);
    let cipher = XChaCha20Poly1305::new(wrap_key.into());
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload { msg: secret, aad },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;
    Ok(format!("{}:{}", hex::encode(nonce), hex::encode(ct)))
}

pub fn unwrap_secret_with_key(
    wrap_key: &[u8; 32],
    sealed: &str,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    unwrap_secret_with_aad(wrap_key, sealed, b"")
}

pub fn unwrap_secret_with_aad(
    wrap_key: &[u8; 32],
    sealed: &str,
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let (nonce_hex, ct_hex) = sealed
        .trim()
        .split_once(':')
        .ok_or(CryptoError::InvalidFormat("bad wrapped secret"))?;
    let nonce = hex::decode(nonce_hex).map_err(|_| CryptoError::InvalidFormat("bad nonce"))?;
    let ct = hex::decode(ct_hex).map_err(|_| CryptoError::InvalidFormat("bad ct"))?;
    if nonce.len() != 24 {
        return Err(CryptoError::InvalidFormat("bad nonce length"));
    }
    let cipher = XChaCha20Poly1305::new(wrap_key.into());
    let pt = cipher
        .decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: ct.as_slice(),
                aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;
    Ok(Zeroizing::new(pt))
}

/// Seal sensitive user/database data on VPS using only the owner's Public Key.
pub fn vault_seal(pk_str: &str, plaintext: &[u8]) -> Result<String, CryptoError> {
    let hex_part = pk_str
        .trim()
        .strip_prefix(PK_PREFIX)
        .ok_or(CryptoError::InvalidFormat("expected ailanm_pk_ prefix"))?;
    let pk_bytes = hex::decode(hex_part).map_err(|_| CryptoError::InvalidFormat("bad pk hex"))?;
    if pk_bytes.len() != 32 {
        return Err(CryptoError::InvalidFormat("pk must be 32 bytes"));
    }
    let mut pk_arr = [0u8; 32];
    pk_arr.copy_from_slice(&pk_bytes);
    let owner_pk = PublicKey::from(pk_arr);

    let eph_sk = StaticSecret::random_from_rng(OsRng);
    let eph_pk = PublicKey::from(&eph_sk);
    let shared_secret = eph_sk.diffie_hellman(&owner_pk);
    if !shared_secret.was_contributory() {
        return Err(CryptoError::InvalidFormat("non-contributory X25519 key"));
    }
    let shared = Zeroizing::new(shared_secret.to_bytes());
    let mut kdf_in = Zeroizing::new([0u8; 96]);
    kdf_in[..32].copy_from_slice(&*shared);
    kdf_in[32..64].copy_from_slice(eph_pk.as_bytes());
    kdf_in[64..96].copy_from_slice(owner_pk.as_bytes());
    let sym_key = Zeroizing::new(blake3::derive_key("AILanm::VAULT1::v1", &*kdf_in));

    let mut aad = Vec::with_capacity(VAULT_MAGIC.len() + 32);
    aad.extend_from_slice(VAULT_MAGIC.as_bytes());
    aad.extend_from_slice(eph_pk.as_bytes());

    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);
    let cipher = XChaCha20Poly1305::new((&*sym_key).into());
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;

    Ok(format!(
        "{}:{}:{}:{}",
        VAULT_MAGIC,
        hex::encode(eph_pk.as_bytes()),
        hex::encode(nonce),
        hex::encode(ct)
    ))
}

/// Open vault-sealed data offline using the owner's Private Key.
pub fn vault_open(sk_str: &str, sealed: &str) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let parts: Vec<&str> = sealed.trim().split(':').collect();
    if parts.len() != 4 || parts[0] != VAULT_MAGIC {
        return Err(CryptoError::InvalidFormat("invalid ◈VAULT1 record"));
    }
    let sk_hex = sk_str
        .trim()
        .strip_prefix(SK_PREFIX)
        .ok_or(CryptoError::InvalidFormat("expected ailanm_sk_ prefix"))?;
    let mut sk_bytes = Zeroizing::new(
        hex::decode(sk_hex).map_err(|_| CryptoError::InvalidFormat("bad sk hex"))?,
    );
    if sk_bytes.len() != 32 {
        return Err(CryptoError::InvalidFormat("sk must be 32 bytes"));
    }
    let mut sk_arr = Zeroizing::new([0u8; 32]);
    sk_arr.copy_from_slice(&sk_bytes);
    sk_bytes.zeroize();
    let owner_sk = StaticSecret::from(*sk_arr);
    let owner_pk = PublicKey::from(&owner_sk);

    let epk_bytes = hex::decode(parts[1]).map_err(|_| CryptoError::InvalidFormat("bad epk"))?;
    let nonce_bytes = hex::decode(parts[2]).map_err(|_| CryptoError::InvalidFormat("bad nonce"))?;
    let ct_bytes = hex::decode(parts[3]).map_err(|_| CryptoError::InvalidFormat("bad ct"))?;
    if epk_bytes.len() != 32 || nonce_bytes.len() != 24 {
        return Err(CryptoError::InvalidFormat("bad epk/nonce length"));
    }
    let mut epk_arr = [0u8; 32];
    epk_arr.copy_from_slice(&epk_bytes);
    let eph_pk = PublicKey::from(epk_arr);

    let shared_secret = owner_sk.diffie_hellman(&eph_pk);
    if !shared_secret.was_contributory() {
        return Err(CryptoError::DecryptionFailed);
    }
    let shared = Zeroizing::new(shared_secret.to_bytes());
    let mut kdf_in = Zeroizing::new([0u8; 96]);
    kdf_in[..32].copy_from_slice(&*shared);
    kdf_in[32..64].copy_from_slice(eph_pk.as_bytes());
    kdf_in[64..96].copy_from_slice(owner_pk.as_bytes());
    let sym_key = Zeroizing::new(blake3::derive_key("AILanm::VAULT1::v1", &*kdf_in));

    let mut aad = Vec::with_capacity(VAULT_MAGIC.len() + 32);
    aad.extend_from_slice(VAULT_MAGIC.as_bytes());
    aad.extend_from_slice(eph_pk.as_bytes());

    let cipher = XChaCha20Poly1305::new((&*sym_key).into());
    let pt = cipher
        .decrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: ct_bytes.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;

    Ok(Zeroizing::new(pt))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_seal_unseal_roundtrip() {
        let tok = generate_master_token();
        let src = "◈IR1|⌘01:4F72646572|⌘10[2F]{⌘22(1,48656C6C6F)}".as_bytes();
        let sealed = seal_aiw(src, &tok).unwrap();
        assert!(sealed.starts_with(AIW_MAGIC));
        // Ensure zero ASCII English leaks in sealed body
        let body = sealed.strip_prefix(AIW_MAGIC).unwrap();
        assert!(!body.contains("Order"));
        assert!(!body.contains("Hello"));

        let unsealed = unseal_aiw(&sealed, &tok).unwrap();
        assert_eq!(unsealed.as_slice(), src);
    }

    #[test]
    fn test_wrong_token_rejected() {
        let tok1 = generate_master_token();
        let tok2 = generate_master_token();
        let sealed = seal_aiw("◈IR1|secret".as_bytes(), &tok1).unwrap();
        assert!(unseal_aiw(&sealed, &tok2).is_err());
    }

    #[test]
    fn test_partial_slice_rejected_by_aont() {
        let tok = generate_master_token();
        let sealed = seal_aiw("◈IR1|⌘01:long_payload_for_slicing_test_1234567890".as_bytes(), &tok).unwrap();
        let chars: Vec<char> = sealed.chars().collect();
        // Cut last 10 glyphs
        let truncated: String = chars[..chars.len() - 10].iter().collect();
        assert!(unseal_aiw(&truncated, &tok).is_err());

        // Cut middle 5 glyphs
        let mid = chars.len() / 2;
        let middle_cut: String = chars[..mid].iter().chain(chars[mid + 5..].iter()).collect();
        assert!(unseal_aiw(&middle_cut, &tok).is_err());
    }

    #[test]
    fn test_vault_asymmetric_seal_open() {
        let (pk, sk) = generate_vault_keypair();
        let data = b"Confidential user order #42";
        let sealed = vault_seal(&pk, data).unwrap();
        assert!(sealed.starts_with(VAULT_MAGIC));
        // Public key alone cannot open it
        assert!(vault_open(&pk, &sealed).is_err());
        // Owner private key opens it cleanly
        let opened = vault_open(&sk, &sealed).unwrap();
        assert_eq!(opened.as_slice(), data);
    }

    #[test]
    fn test_asymmetric_aiw2_blind_seal_and_wrap() {
        let (spk, ssk) = generate_seal_keypair();
        let src = b"{\"app\":\"test\"}";
        let sealed = seal_aiw_asymmetric(src, &spk).unwrap();
        assert!(sealed.starts_with(AIW2_MAGIC));
        // Public key cannot unseal
        assert!(unseal_aiw_auto(&sealed, &spk).is_err());
        // Private key unseals cleanly
        let pt = unseal_aiw_auto(&sealed, &ssk).unwrap();
        assert_eq!(pt.as_slice(), src);

        let wk = derive_session_wrap_key(&ssk).unwrap();
        let wrapped = wrap_secret_with_key(&wk, b"session_secret_32_bytes_12345678").unwrap();
        let unwrapped = unwrap_secret_with_key(&wk, &wrapped).unwrap();
        assert_eq!(unwrapped.as_slice(), b"session_secret_32_bytes_12345678");
    }

    #[test]
    fn fuzz_malformed_crypto_inputs_never_panic() {
        let tok = generate_master_token();
        let (_spk, ssk) = generate_seal_keypair();
        let (_pk, sk) = generate_vault_keypair();
        let mut seed: u64 = 0x517c_c1b7_2722_0a95;
        let mut next_u64 = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        let edge_aiw = [
            "",
            "◈AIW1",
            "◈AIW2",
            "◈AIW1\n",
            "◈AIW2\n⠀",
            "◈AIW1\nnot-braille",
        ];
        for case in edge_aiw {
            assert!(unseal_aiw_auto(case, &tok).is_err());
            assert!(unseal_aiw_auto(case, &ssk).is_err());
        }

        let edge_vault = [
            "",
            "◈VAULT1",
            "◈VAULT1:aa:bb:cc",
            "◈VAULT1:zzzz:zzzz:zzzz",
        ];
        for case in edge_vault {
            assert!(vault_open(&sk, case).is_err());
        }

        for _ in 0..300 {
            let len = (next_u64() % 160) as usize;
            let mut aiw1 = String::from("◈AIW1\n");
            let mut aiw2 = String::from("◈AIW2\n");
            for _ in 0..len {
                let g = char::from_u32(0x2800 + ((next_u64() & 0xff) as u32)).unwrap();
                aiw1.push(g);
                aiw2.push(g);
            }
            assert!(unseal_aiw_auto(&aiw1, &tok).is_err());
            assert!(unseal_aiw_auto(&aiw2, &ssk).is_err());
        }
    }
}
