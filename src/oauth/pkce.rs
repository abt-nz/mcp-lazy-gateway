//! PKCE (RFC 7636, S256), the `state` parameter and random values. Randomness comes from
//! `/dev/urandom`; no extra dependency.

use std::io::Read;

use crate::hash::sha256;
use crate::scrub::base64_encode;

/// `n` random bytes.
pub fn random_bytes(n: usize) -> Result<Vec<u8>, String> {
    let mut f = std::fs::File::open("/dev/urandom")
        .map_err(|e| format!("cannot read /dev/urandom: {}", e.kind()))?;
    let mut buf = vec![0u8; n];
    f.read_exact(&mut buf)
        .map_err(|e| format!("cannot read /dev/urandom: {}", e.kind()))?;
    Ok(buf)
}

/// `n` random bytes as base64url without padding.
pub fn random_b64url(n: usize) -> Result<String, String> {
    Ok(base64_encode(&random_bytes(n)?, true, false))
}

/// A code verifier: 43 characters from `[A-Za-z0-9_-]`.
pub fn verifier() -> Result<String, String> {
    random_b64url(32)
}

/// The `state` value of an authorization request.
pub fn state() -> Result<String, String> {
    random_b64url(32)
}

/// The S256 challenge of a verifier.
pub fn challenge(verifier: &str) -> String {
    base64_encode(&sha256(verifier.as_bytes()), true, false)
}

/// A refresh jitter in seconds, 0 to 60.
pub fn jitter_s() -> u64 {
    random_bytes(1).map(|b| u64::from(b[0]) % 61).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc7636_vector() {
        assert_eq!(
            challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn verifier_shape_and_state_differ() {
        let v = verifier().unwrap();
        assert_eq!(v.len(), 43);
        assert!(v
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
        assert_ne!(state().unwrap(), state().unwrap());
        assert!(jitter_s() <= 60);
    }
}
