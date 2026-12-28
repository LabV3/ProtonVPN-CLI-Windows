use crate::error::{ProtonCliError, Result};
use num_bigint::BigUint;
use num_traits::Zero;
use rand::RngCore;
use sha2::{Digest, Sha512};

pub const SRP_LEN_BYTES: usize = 256;
#[allow(dead_code)]
pub const PM_VERSION: u32 = 4;

/// Proton's expanded SHA-512 hash (PMHash):
/// SHA512(b || 0x00) || SHA512(b || 0x01) || SHA512(b || 0x02) || SHA512(b || 0x03) -> 256 bytes.
pub fn pm_hash(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    for suffix in 0u8..4u8 {
        let mut hasher = Sha512::new();
        for part in parts {
            hasher.update(part);
        }
        hasher.update([suffix]);
        out.extend_from_slice(&hasher.finalize());
    }
    out
}

pub fn bytes_to_long_le(bytes: &[u8]) -> BigUint {
    BigUint::from_bytes_le(bytes)
}

pub fn long_to_bytes_le(n: &BigUint, len: usize) -> Vec<u8> {
    let mut b = n.to_bytes_le();
    if b.len() < len {
        b.resize(len, 0);
    } else if b.len() > len {
        b.truncate(len);
    }
    b
}

/// Proton password hash for auth versions 3 and 4:
/// salt16 = (salt + b"proton")[:16]
/// hashed = bcrypt(password[:72], $2y$10$ + bcrypt_b64(salt16)[:22])
/// return PMHash(hashed + modulus_le_256)
pub fn hash_password(
    password: &str,
    salt: &[u8],
    modulus_le: &[u8],
    version: u32,
) -> Result<Vec<u8>> {
    if version != 3 && version != 4 {
        return Err(ProtonCliError::Crypto(
            "Account auth_version is not supported. Login via webclient for it to be updated."
                .to_string(),
        ));
    }

    let mut extended = Vec::with_capacity(salt.len() + 6);
    extended.extend_from_slice(salt);
    extended.extend_from_slice(b"proton");
    if extended.len() < 16 {
        return Err(ProtonCliError::Crypto("SRP salt too short".to_string()));
    }
    let mut salt16 = [0u8; 16];
    salt16.copy_from_slice(&extended[..16]);

    // Truncate password to 72 bytes max (same as python-proton-core MAX_BCRYPT_PASSWORD_BYTES)
    let pw_bytes = password.as_bytes();
    let truncated_pw = &pw_bytes[..pw_bytes.len().min(72)];

    let hash_parts = bcrypt::hash_with_salt(truncated_pw, 10, salt16)
        .map_err(|e| ProtonCliError::Crypto(format!("bcrypt failed: {e}")))?;
    let hashed_str = hash_parts.format_for_version(bcrypt::Version::TwoY);

    Ok(pm_hash(&[hashed_str.as_bytes(), modulus_le]))
}

pub struct SrpClient {
    n: BigUint,
    g: BigUint,
    k: BigUint,
    a: BigUint,
    big_a: BigUint,
    password: String,
    expected_server_proof: Option<Vec<u8>>,
    authenticated: bool,
}

impl SrpClient {
    pub fn new(password: &str, modulus_le: &[u8]) -> Result<Self> {
        let mut a_bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut a_bytes);
        // Set MSB (offset = 32*8 - 1 = 255) matching python get_random_of_length(32)
        a_bytes[31] |= 0x80;
        Self::with_ephemeral(password, modulus_le, &a_bytes)
    }

    pub fn with_ephemeral(password: &str, modulus_le: &[u8], a_bytes_le: &[u8]) -> Result<Self> {
        if password.is_empty() {
            return Err(ProtonCliError::Crypto("Invalid password".to_string()));
        }
        if a_bytes_le.len() != 32 {
            return Err(ProtonCliError::Crypto(
                "32 bytes required for ephemeral secret".to_string(),
            ));
        }

        let n = bytes_to_long_le(modulus_le);
        let g = BigUint::from(2u32);

        let g_bytes = long_to_bytes_le(&g, SRP_LEN_BYTES);
        let n_bytes = long_to_bytes_le(&n, SRP_LEN_BYTES);
        let k = bytes_to_long_le(&pm_hash(&[&g_bytes, &n_bytes]));

        let a = bytes_to_long_le(a_bytes_le);
        let big_a = g.modpow(&a, &n);

        Ok(Self {
            n,
            g,
            k,
            a,
            big_a,
            password: password.to_string(),
            expected_server_proof: None,
            authenticated: false,
        })
    }

    pub fn get_challenge(&self) -> Vec<u8> {
        long_to_bytes_le(&self.big_a, SRP_LEN_BYTES)
    }

    /// Processes server challenge B and salt, returning client proof M (256 bytes).
    pub fn process_challenge(
        &mut self,
        salt: &[u8],
        server_challenge_b: &[u8],
        version: u32,
    ) -> Result<Vec<u8>> {
        let big_b = bytes_to_long_le(server_challenge_b);

        // SRP-6a safety check: B % N != 0
        if (&big_b % &self.n).is_zero() {
            return Err(ProtonCliError::Crypto(
                "Invalid SRP challenge (B % N == 0)".into(),
            ));
        }

        let a_bytes = long_to_bytes_le(&self.big_a, SRP_LEN_BYTES);
        let b_bytes = long_to_bytes_le(&big_b, SRP_LEN_BYTES);

        let u = bytes_to_long_le(&pm_hash(&[&a_bytes, &b_bytes]));
        if u.is_zero() {
            return Err(ProtonCliError::Crypto(
                "Invalid SRP challenge (u == 0)".into(),
            ));
        }

        let n_bytes = long_to_bytes_le(&self.n, SRP_LEN_BYTES);
        let x_bytes = hash_password(&self.password, salt, &n_bytes, version)?;
        let x = bytes_to_long_le(&x_bytes);

        let v = self.g.modpow(&x, &self.n);

        // S = (B - k*v)^(a + u*x) mod N
        let kv = (&self.k * &v) % &self.n;
        let b_mod = &big_b % &self.n;
        let base = if b_mod >= kv {
            b_mod - kv
        } else {
            &self.n - (kv - b_mod)
        };
        let exp = &self.a + &u * &x;
        let big_s = base.modpow(&exp, &self.n);

        let session_key = long_to_bytes_le(&big_s, SRP_LEN_BYTES);
        let client_proof = pm_hash(&[&a_bytes, &b_bytes, &session_key]);
        let server_proof = pm_hash(&[&a_bytes, &client_proof, &session_key]);

        self.expected_server_proof = Some(server_proof);
        Ok(client_proof)
    }

    pub fn verify_session(&mut self, server_proof: &[u8]) -> bool {
        if let Some(expected) = &self.expected_server_proof {
            if expected.as_slice() == server_proof {
                self.authenticated = true;
                return true;
            }
        }
        false
    }

    pub fn is_authenticated(&self) -> bool {
        self.authenticated
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD as B64, Engine};

    #[test]
    fn test_pm_hash_length() {
        let h = pm_hash(&[b"hello", b"world"]);
        assert_eq!(h.len(), 256);
        let mut s = Sha512::new();
        s.update(b"helloworld\0");
        assert_eq!(&h[..64], s.finalize().as_slice());
    }

    #[test]
    fn test_srp_roundtrip_math() {
        let mut modulus = vec![0u8; 256];
        modulus[0] = 0xFB;
        modulus[255] = 0x80;
        let salt = b"1234567890";
        let a_bytes = [0x42u8; 32];
        let mut client = SrpClient::with_ephemeral("test_password", &modulus, &a_bytes).unwrap();
        let a_pub = client.get_challenge();
        assert_eq!(a_pub.len(), 256);

        let mut b_pub = vec![0x07u8; 256];
        b_pub[255] = 0x01;
        let proof = client.process_challenge(salt, &b_pub, 4).unwrap();
        assert_eq!(proof.len(), 256);
    }

    #[test]
    fn test_srp_matches_official_python_proton_core() {
        // Golden vector generated directly from ProtonVPN/python-proton-core (_pysrp.py)
        let modulus = B64.decode("DTJXfKHG6xA1Wn+kye4TOF2Cp8zxFjtgharP9Bk+Y4it0vccQWaLsNX6H0RpjrPY/SJHbJG22wAlSm+Uud4DKE1yl7zhBitQdZq/5AkuU3idwucMMVZ7oMXqDzRZfqPI7RI3XIGmy/AVOl+Eqc7zGD1ih6zR9htAZYqv1PkeQ2iNstf8IUZrkLXa/yRJbpO43QInTHGWu+AFKk90mb7jCC1Sd5zB5gswVXqfxOkOM1h9osfsETZbgKXK7xQ5XoOozfIXPGGGq9D1Gj9kia7T+B1CZ4yx1vsgRWqPtNn+I0htkrfcASZLcJW63wQpTnOYveIHLFF2m8DlCi9UeZ7D6A==").unwrap();
        let expected_a = B64.decode("jW5+RfS69C1q0+smUbjvyiHyW4Usdu0KRcnjkOYAZrejcVlYhdECPlJ8/odaCodSw2ex6E4wqO+DWvHYVgRvg6rDmNHqEIkwvWBsm/kd2oVwZFE/eR23j2TLGDOaxb5W3RZO+pJhUOhTcGCI8PGMslm4bBMDIMJPeBI8vE7plDPuCvxWeyeUaGFOqQh8p4Ed38gLRn9TmE4lXKu8CBo5n/nCjrORAXUeaf9ca7zbq9UhPtp3UvAcPUTglL6ZNpHj2Jvy0dUkY6xqD1NsfadzTglmZO44bT/3fsEtlJtFiADKjgakm1XNVuGxkAFhD6xq14Bi6VdP4i0AwuXa9BEXSA==").unwrap();
        let expected_m = B64.decode("vV10IyZzPkNggT8HDJht5MRUPW0WoatwEQhSkyZucYBXEk5M4CjD7fPuafud2l+SCA8O1GBKxUf/T8KpLYbTqrT5dAD4MzwMhJdAyj8e/OcFQTGSaEHBBY9MQjxbj57i+9brQqScwJvp6s5g5t9ypOIIL2XTnKEdyiFYyX+LfXaM8/IXxwFKFVh4TePDfCb1wtOS/Zd6I87+KKWL2PFyH2+MFseU18MP6FPhregG2kdNfe29+UackJVvfY2p9U60a2BPztSMv5UrVGRiT2tJ7jFn+WX2MUGT2Fs3Oafwzijzg196nY6HkK0HKf+neIbLlta+2ktbmcb1z+pLvQHRqA==").unwrap();
        let expected_sp = B64.decode("xdsbn4ZgCZvWyhNrNKQiYY6P5CsSKta6xMx/vMErUyTJ01GOtccN/cY0ot7ImpsdiwHUPtnzYucFf0DYCiD/A4eEJ9h3Gvq8quqfXNk94JrTYeg4dpz+59g6h0/ogL/dbmPF7e43DL3r7UnvRB2+TaYhudDrHlysDMIRASfFXTelXtTq+HX9UPuwmdxrSlBIGMeNo5Ev4Gv82NmfC8zPnYCntCSF6iKu5dhYHh6KcylETahzKC975ekJ0MFKxiSoGcFaj9AtzplMPHv+84D4iBp0wvMX29z8N3TLL6xrXmE8X+oFdBBM99Y2b6Gi7lPyKhij7WW53Gaqauw+WLbuEQ==").unwrap();

        let mut a_bytes = [0x42u8; 32];
        a_bytes[31] = 0xC2;
        let salt = b"0123456789";
        let mut b_bytes = vec![0u8; 256];
        for i in 0..255 {
            b_bytes[i] = ((i * 19 + 5) & 0xFF) as u8;
        }
        b_bytes[255] = 0x01;

        let mut client = SrpClient::with_ephemeral("MySecretPass123!", &modulus, &a_bytes).unwrap();
        assert_eq!(client.get_challenge(), expected_a);

        let actual_m = client.process_challenge(salt, &b_bytes, 4).unwrap();
        assert_eq!(actual_m, expected_m);

        assert!(client.verify_session(&expected_sp));
        assert!(client.is_authenticated());
    }
}
