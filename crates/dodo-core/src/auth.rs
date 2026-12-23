//! Password hashing helpers (argon2id PHC strings) and constant-time credential verification.

use std::sync::OnceLock;

use argon2::{
    Argon2, Params,
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
};
use rand_core::OsRng;

/// Maximum accepted password length in bytes to prevent Argon2 DoS.
pub const MAX_PASSWORD_LEN: usize = 256;
/// Maximum accepted session token length in bytes.
pub const MAX_TOKEN_LEN: usize = 512;

const MAX_ARGON2_M_COST_KIB: u32 = 65_536;
const MAX_ARGON2_T_COST: u32 = 10;
const MAX_ARGON2_P_COST: u32 = 4;

static DUMMY_HASH: OnceLock<String> = OnceLock::new();

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("password hash: {0}")]
    Hash(String),
    #[error("unauthorized")]
    Unauthorized,
}

fn validate_password_len(password: &str) -> Result<(), AuthError> {
    if password.is_empty() || password.len() > MAX_PASSWORD_LEN {
        return Err(AuthError::Hash(format!(
            "password must be 1..={MAX_PASSWORD_LEN} bytes"
        )));
    }
    Ok(())
}

pub fn hash_password(password: &str) -> Result<String, AuthError> {
    validate_password_len(password)?;
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| AuthError::Hash(e.to_string()))?
        .to_string();
    Ok(hash)
}

pub fn verify_password(password: &str, password_hash: &str) -> Result<(), AuthError> {
    if password.is_empty() || password.len() > MAX_PASSWORD_LEN {
        return Err(AuthError::Unauthorized);
    }
    let parsed = PasswordHash::new(password_hash).map_err(|e| AuthError::Hash(e.to_string()))?;
    let params = Params::try_from(&parsed).map_err(|e| AuthError::Hash(e.to_string()))?;
    if params.m_cost() > MAX_ARGON2_M_COST_KIB
        || params.t_cost() > MAX_ARGON2_T_COST
        || params.p_cost() > MAX_ARGON2_P_COST
    {
        return Err(AuthError::Hash(
            "argon2 parameters exceed safe verification limits".into(),
        ));
    }
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .map_err(|_| AuthError::Unauthorized)
}

fn dummy_argon2_hash() -> &'static str {
    DUMMY_HASH
        .get_or_init(|| hash_password("dodo-dummy-constant-time-pad").expect("dummy argon2id hash"))
}

/// Verify `password` against an optional PHC hash in constant time with respect
/// to username existence: when `password_hash` is `None`, still runs Argon2id
/// against a dummy hash before returning `false`.
pub fn verify_password_constant_time(password_hash: Option<&str>, password: &str) -> bool {
    if password.is_empty() || password.len() > MAX_PASSWORD_LEN {
        return false;
    }
    match password_hash {
        Some(h) => match verify_password(password, h) {
            Ok(()) => true,
            Err(AuthError::Unauthorized) => false,
            Err(AuthError::Hash(_)) => {
                let _ = verify_password(password, dummy_argon2_hash());
                false
            }
        },
        None => {
            let _ = verify_password(password, dummy_argon2_hash());
            false
        }
    }
}

/// Constant-time token comparison over SHA-256 digests of all configured tokens
/// without early exit.
pub fn verify_token_constant_time(tokens: &[String], candidate: &str) -> bool {
    if candidate.is_empty() || candidate.len() > MAX_TOKEN_LEN || tokens.is_empty() {
        return false;
    }
    let cand_digest = sha256(candidate.as_bytes());
    let mut matched = 0u8;
    for token in tokens {
        let tok_digest = sha256(token.as_bytes());
        let mut diff = u8::from(token.is_empty());
        for i in 0..32 {
            diff |= cand_digest[i] ^ tok_digest[i];
        }
        matched |= u8::from(std::hint::black_box(diff) == 0);
    }
    std::hint::black_box(matched) != 0
}

/// Detect known placeholder or empty tokens (safe for both test fixtures and
/// production profiles).
pub fn is_placeholder_token(token: &str) -> bool {
    let lower = token.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return true;
    }
    const PLACEHOLDER_PREFIXES: &[&str] = &[
        "replace-me-with-a-long-secret",
        "replace-me",
        "change-me",
        "changeme",
        "example",
        "your-token",
        "secret",
        "password",
    ];
    PLACEHOLDER_PREFIXES
        .iter()
        .any(|prefix| lower == *prefix || lower.starts_with(prefix))
}

/// Production token check: rejects placeholder tokens as well as short tokens (< 16 chars).
pub fn is_weak_production_token(token: &str) -> bool {
    token.trim().len() < 16 || is_placeholder_token(token)
}

/// Compact FIPS 180-4 SHA-256 over arbitrary bytes.
pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in w[..16].iter_mut().enumerate() {
            *word = u32::from_be_bytes([
                block[4 * i],
                block[4 * i + 1],
                block[4 * i + 2],
                block[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let h = hash_password("s3cret").unwrap();
        verify_password("s3cret", &h).unwrap();
        assert!(verify_password("wrong", &h).is_err());
    }

    #[test]
    fn password_bounds_enforced() {
        assert!(hash_password("").is_err());
        let too_long = "a".repeat(MAX_PASSWORD_LEN + 1);
        assert!(hash_password(&too_long).is_err());
        let max_ok = "a".repeat(MAX_PASSWORD_LEN);
        let h = hash_password(&max_ok).unwrap();
        verify_password(&max_ok, &h).unwrap();
        assert!(verify_password("", &h).is_err());
        assert!(verify_password(&too_long, &h).is_err());
    }

    #[test]
    fn rejects_excessive_argon2_params() {
        let excessive_m = "$argon2id$v=19$m=131072,t=2,p=1$c29tZXNhbHQ$AAAAAAAAAAAAAAAAAAAAAA";
        assert!(matches!(
            verify_password("test", excessive_m),
            Err(AuthError::Hash(_))
        ));
        let excessive_t = "$argon2id$v=19$m=19456,t=11,p=1$c29tZXNhbHQ$AAAAAAAAAAAAAAAAAAAAAA";
        assert!(matches!(
            verify_password("test", excessive_t),
            Err(AuthError::Hash(_))
        ));
        let excessive_p = "$argon2id$v=19$m=19456,t=2,p=5$c29tZXNhbHQ$AAAAAAAAAAAAAAAAAAAAAA";
        assert!(matches!(
            verify_password("test", excessive_p),
            Err(AuthError::Hash(_))
        ));
    }

    #[test]
    fn constant_time_password_verify_handles_missing_and_present_hashes() {
        let h = hash_password("correct-horse-battery").unwrap();
        assert!(verify_password_constant_time(
            Some(&h),
            "correct-horse-battery"
        ));
        assert!(!verify_password_constant_time(Some(&h), "wrong"));
        assert!(!verify_password_constant_time(None, "wrong"));
        assert!(!verify_password_constant_time(Some(&h), ""));
        assert!(!verify_password_constant_time(
            None,
            &"x".repeat(MAX_PASSWORD_LEN + 1)
        ));
    }

    #[test]
    fn sha256_matches_nist_vectors() {
        let hex = |d: [u8; 32]| -> String { d.iter().map(|b| format!("{b:02x}")).collect() };
        assert_eq!(
            hex(sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn constant_time_token_verify_checks_bounds_and_matches() {
        let tokens = vec![
            "alpha-token-0123456789".to_string(),
            "beta-token-9876543210".to_string(),
        ];
        assert!(verify_token_constant_time(
            &tokens,
            "alpha-token-0123456789"
        ));
        assert!(verify_token_constant_time(&tokens, "beta-token-9876543210"));
        assert!(!verify_token_constant_time(
            &tokens,
            "alpha-token-012345678"
        ));
        assert!(!verify_token_constant_time(&tokens, ""));
        assert!(!verify_token_constant_time(
            &tokens,
            &"a".repeat(MAX_TOKEN_LEN + 1)
        ));
        assert!(!verify_token_constant_time(&[], "alpha-token-0123456789"));
    }

    #[test]
    fn placeholder_and_weak_token_detection() {
        for bad in [
            "",
            "   ",
            "replace-me-with-a-long-secret",
            "Replace-Me-12345678",
            "change-me-now-please",
            "changeme123456789",
            "example-token-12345",
            "your-token-here-123",
            "secret-value-12345",
            "password1234567890",
        ] {
            assert!(is_placeholder_token(bad), "expected placeholder: {bad}");
            assert!(is_weak_production_token(bad), "expected weak: {bad}");
        }
        // Legitimate test fixture tokens must not be flagged as placeholders.
        assert!(!is_placeholder_token("m1-test-token"));
        assert!(!is_placeholder_token("machine-token-1"));
        assert!(is_weak_production_token("m1-test-token"));
        assert!(is_weak_production_token("machine-token-1"));
        let strong = "7f8c3a9b4e1d602c8f5a3e7b1d9c4f0a";
        assert!(!is_placeholder_token(strong));
        assert!(!is_weak_production_token(strong));
    }
}
