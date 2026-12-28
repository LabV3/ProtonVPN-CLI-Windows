use crate::error::{ProtonCliError, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use sha2::{Digest, Sha512};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

/// ASN.1 DER prefixes matching python-proton-vpn-api-core/proton/vpn/session/key_mgr.py
const PREFIX_SK: [u8; 16] = [
    0x30, 0x2E, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];
const PREFIX_PK: [u8; 12] = [
    0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// Manages an Ed25519 keypair and its derived X25519 (WireGuard) keypair,
/// identical to Proton's `KeyHandler` in `key_mgr.py`.
#[derive(Clone)]
pub struct VpnKeyPair {
    ed25519_sk: [u8; 32],
    ed25519_pk: [u8; 32],
    x25519_sk: [u8; 32],
    #[allow(dead_code)]
    x25519_pk: [u8; 32],
}

impl VpnKeyPair {
    pub fn generate() -> Self {
        let signing = SigningKey::generate(&mut OsRng);
        Self::from_ed25519_seed(signing.to_bytes())
    }

    pub fn from_ed25519_seed(seed: [u8; 32]) -> Self {
        let signing = SigningKey::from_bytes(&seed);
        let verifying: VerifyingKey = signing.verifying_key();
        let ed25519_pk = verifying.to_bytes();

        // Equivalent to libsodium crypto_sign_ed25519_sk_to_curve25519:
        // SHA512(seed)[..32] with Curve25519 clamping
        let hash = Sha512::digest(seed);
        let mut x_sk = [0u8; 32];
        x_sk.copy_from_slice(&hash[..32]);
        x_sk[0] &= 248;
        x_sk[31] &= 127;
        x_sk[31] |= 64;

        let x_secret = StaticSecret::from(x_sk);
        let x_public = X25519PublicKey::from(&x_secret);

        Self {
            ed25519_sk: seed,
            ed25519_pk,
            x25519_sk: x_sk,
            x25519_pk: *x_public.as_bytes(),
        }
    }

    pub fn from_ed25519_base64(b64_seed: &str) -> Result<Self> {
        let raw = B64
            .decode(b64_seed.trim())
            .map_err(|e| ProtonCliError::Crypto(format!("Invalid ed25519 key base64: {e}")))?;
        if raw.len() != 32 {
            return Err(ProtonCliError::Crypto(format!(
                "Expected 32-byte ed25519 seed, got {}",
                raw.len()
            )));
        }
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&raw);
        Ok(Self::from_ed25519_seed(seed))
    }

    pub fn ed25519_sk_base64(&self) -> String {
        B64.encode(self.ed25519_sk)
    }

    pub fn ed25519_pk_pem(&self) -> String {
        let mut der = Vec::with_capacity(PREFIX_PK.len() + 32);
        der.extend_from_slice(&PREFIX_PK);
        der.extend_from_slice(&self.ed25519_pk);
        wrap_pem("PUBLIC KEY", &der)
    }

    pub fn ed25519_sk_pem(&self) -> String {
        let mut der = Vec::with_capacity(PREFIX_SK.len() + 32);
        der.extend_from_slice(&PREFIX_SK);
        der.extend_from_slice(&self.ed25519_sk);
        wrap_pem("PRIVATE KEY", &der)
    }

    pub fn wg_private_key(&self) -> String {
        B64.encode(self.x25519_sk)
    }

    #[allow(dead_code)]
    pub fn wg_public_key(&self) -> String {
        B64.encode(self.x25519_pk)
    }
}

fn wrap_pem(label: &str, der: &[u8]) -> String {
    let b64 = B64.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_key_derivation_and_pem() {
        let kp = VpnKeyPair::from_ed25519_seed([7u8; 32]);
        assert!(kp.ed25519_pk_pem().starts_with("-----BEGIN PUBLIC KEY-----\n"));
        assert!(kp.ed25519_sk_pem().starts_with("-----BEGIN PRIVATE KEY-----\n"));
        assert_eq!(B64.decode(kp.wg_private_key()).unwrap().len(), 32);
        assert_eq!(B64.decode(kp.wg_public_key()).unwrap().len(), 32);

        // Verify rustls_pemfile can parse our PKCS#8 private key PEM
        let mut cursor = std::io::Cursor::new(kp.ed25519_sk_pem());
        let parsed = rustls_pemfile::private_key(&mut cursor).unwrap();
        assert!(parsed.is_some());
    }
}
