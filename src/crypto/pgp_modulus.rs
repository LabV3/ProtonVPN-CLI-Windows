use crate::error::{ProtonCliError, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256, Sha384, Sha512};

/// Official Proton SRP modulus PGP public key (from python-proton-core/proton/session/api.py).
pub const SRP_MODULUS_KEY: &str = r#"-----BEGIN PGP PUBLIC KEY BLOCK-----

xjMEXAHLgxYJKwYBBAHaRw8BAQdAFurWXXwjTemqjD7CXjXVyKf0of7n9Ctm
L8v9enkzggHNEnByb3RvbkBzcnAubW9kdWx1c8J3BBAWCgApBQJcAcuDBgsJ
BwgDAgkQNQWFxOlRjyYEFQgKAgMWAgECGQECGwMCHgEAAPGRAP9sauJsW12U
MnTQUZpsbJb53d0Wv55mZIIiJL2XulpWPQD/V6NglBd96lZKBmInSXX/kXat
Sv+y0io+LR8i2+jV+AbOOARcAcuDEgorBgEEAZdVAQUBAQdAeJHUz1c9+KfE
kSIgcBRE3WuXC4oj5a2/U3oASExGDW4DAQgHwmEEGBYIABMFAlwBy4MJEDUF
hcTpUY8mAhsMAAD/XQD8DxNI6E78meodQI+wLsrKLeHn32iLvUqJbVDhfWSU
WO4BAMcm1u02t4VKw++ttECPt+HUgPUq5pqQWe5Q2cW4TMsE
=Y4Mw
-----END PGP PUBLIC KEY BLOCK-----"#;

#[allow(dead_code)]
pub const SRP_MODULUS_KEY_FINGERPRINT: &str = "248097092b458509c508dac0350585c4e9518f26";

/// Extracts the 32-byte Ed25519 verifying key from Proton's hardcoded PGP public key block.
/// Also verifies that the key packet's v4 OpenPGP key ID / structure matches expectations.
fn extract_proton_ed25519_key() -> Result<VerifyingKey> {
    let raw = decode_armor_block(SRP_MODULUS_KEY, "PGP PUBLIC KEY BLOCK")?;
    let (tag, body, _) = read_pgp_packet(&raw)?;
    if tag != 6 {
        return Err(ProtonCliError::Crypto(format!(
            "Expected PGP Public-Key packet (tag 6), got tag {tag}"
        )));
    }
    // RFC 4880 v4 Public-Key packet:
    // [0] version = 4
    // [1..5] creation time
    // [5] pubkey algo = 22 (EdDSA)
    // [6] OID len (9 for Ed25519: 2B 06 01 04 01 DA 47 0F 01)
    // [7..7+oid_len] OID
    // MPI: 2-byte bit length, then 0x40 || 32-byte compressed Edwards point
    if body.len() < 10 || body[0] != 4 || body[5] != 22 {
        return Err(ProtonCliError::Crypto(
            "Invalid Proton SRP PGP public key format".into(),
        ));
    }

    let oid_len = body[6] as usize;
    let mpi_start = 7 + oid_len;
    if body.len() < mpi_start + 2 {
        return Err(ProtonCliError::Crypto("Truncated EdDSA MPI".into()));
    }
    let bit_len = u16::from_be_bytes([body[mpi_start], body[mpi_start + 1]]) as usize;
    let byte_len = bit_len.div_ceil(8);
    let mpi_data = &body[mpi_start + 2..mpi_start + 2 + byte_len];
    if mpi_data.len() != 33 || mpi_data[0] != 0x40 {
        return Err(ProtonCliError::Crypto(
            "Unexpected Ed25519 point encoding in PGP key".into(),
        ));
    }

    let mut key_bytes = [0u8; 32];
    key_bytes.copy_from_slice(&mpi_data[1..33]);
    VerifyingKey::from_bytes(&key_bytes)
        .map_err(|e| ProtonCliError::Crypto(format!("Invalid Ed25519 verifying key: {e}")))
}

/// Verifies an ASCII-armored PGP clearsigned SRP modulus returned by Proton `/auth/info`
/// against Proton's pinned Ed25519 SRP modulus key, and returns the decoded 256-byte modulus.
pub fn verify_and_decode_modulus(armored_modulus: &str) -> Result<Vec<u8>> {
    let verifying_key = extract_proton_ed25519_key()?;

    // Normalize line endings for parsing
    let normalized = armored_modulus.replace("\r\n", "\n");

    let signed_header = "-----BEGIN PGP SIGNED MESSAGE-----";
    let sig_header = "-----BEGIN PGP SIGNATURE-----";

    let after_signed = normalized
        .split_once(signed_header)
        .ok_or_else(|| ProtonCliError::Crypto("Missing PGP SIGNED MESSAGE header".into()))?
        .1;

    let (body_with_headers, rest_after_sig) = after_signed
        .split_once(sig_header)
        .ok_or_else(|| ProtonCliError::Crypto("Missing PGP SIGNATURE header".into()))?;

    // Skip armor headers (e.g. "Hash: SHA256") until first empty line
    let cleartext_raw = body_with_headers
        .split_once("\n\n")
        .ok_or_else(|| ProtonCliError::Crypto("Malformed clearsigned message headers".into()))?
        .1;

    // Strip the single trailing newline before -----BEGIN PGP SIGNATURE-----
    let cleartext_raw = cleartext_raw.strip_suffix('\n').unwrap_or(cleartext_raw);

    // Un-dash-escape lines (RFC 4880 §7.1: leading "- " removed) and canonicalize for hashing
    // Canonical text for clearsigned signature verification:
    // - Strip trailing spaces/tabs on each line
    // - Join lines with "\r\n" (no trailing CRLF after last line)
    let mut unescaped_lines = Vec::new();
    let mut canonical_lines = Vec::new();
    for line in cleartext_raw.split('\n') {
        let unescaped = line.strip_prefix("- ").unwrap_or(line);
        unescaped_lines.push(unescaped);
        canonical_lines.push(unescaped.trim_end_matches([' ', '\t']));
    }
    let canonical_text = canonical_lines.join("\r\n");

    // Reconstruct full signature block and decode armor
    let full_sig_block = format!("{sig_header}{rest_after_sig}");
    let sig_packet_raw = decode_armor_block(&full_sig_block, "PGP SIGNATURE")?;
    let (tag, sig_body, _) = read_pgp_packet(&sig_packet_raw)?;
    if tag != 2 {
        return Err(ProtonCliError::Crypto(format!(
            "Expected PGP Signature packet (tag 2), got tag {tag}"
        )));
    }

    verify_v4_ed25519_signature(&verifying_key, &canonical_text, &sig_body)?;

    // Decode base64 modulus from the verified cleartext
    let b64_modulus: String = unescaped_lines
        .join("")
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let modulus_bytes = B64
        .decode(b64_modulus)
        .map_err(|e| ProtonCliError::Crypto(format!("Invalid base64 in verified modulus: {e}")))?;

    if modulus_bytes.len() != 256 {
        return Err(ProtonCliError::Crypto(format!(
            "Expected 256-byte SRP modulus, got {} bytes",
            modulus_bytes.len()
        )));
    }

    Ok(modulus_bytes)
}

fn verify_v4_ed25519_signature(
    verifying_key: &VerifyingKey,
    canonical_text: &str,
    sig_body: &[u8],
) -> Result<()> {
    // RFC 4880 v4 signature packet:
    // [0] version = 4
    // [1] sig_type (0x01 for canonical text)
    // [2] pub_algo = 22 (EdDSA)
    // [3] hash_algo (8=SHA256, 9=SHA384, 10=SHA512)
    // [4..6] hashed_subpackets_len (be16)
    // [6..6+hsl] hashed_subpackets
    // [6+hsl..8+hsl] unhashed_subpackets_len (be16)
    // [8+hsl..8+hsl+usl] unhashed_subpackets
    // [..+2] left 16 bits of hash
    // [..] MPI(R), MPI(S)
    if sig_body.len() < 10 || sig_body[0] != 4 {
        return Err(ProtonCliError::Crypto("Unsupported PGP signature version".into()));
    }
    let pub_algo = sig_body[2];
    if pub_algo != 22 {
        return Err(ProtonCliError::Crypto(format!(
            "Expected EdDSA signature (algo 22), got {pub_algo}"
        )));
    }
    let hash_algo = sig_body[3];
    let hsl = u16::from_be_bytes([sig_body[4], sig_body[5]]) as usize;
    let hashed_end = 6 + hsl;
    if sig_body.len() < hashed_end + 2 {
        return Err(ProtonCliError::Crypto("Truncated hashed subpackets".into()));
    }
    let usl = u16::from_be_bytes([sig_body[hashed_end], sig_body[hashed_end + 1]]) as usize;
    let unhashed_end = hashed_end + 2 + usl;
    if sig_body.len() < unhashed_end + 2 {
        return Err(ProtonCliError::Crypto("Truncated unhashed subpackets".into()));
    }
    let hash_prefix = &sig_body[unhashed_end..unhashed_end + 2];

    // Parse MPI(R) and MPI(S)
    let (r_bytes, rem) = read_mpi_padded(&sig_body[unhashed_end + 2..], 32)?;
    let (s_bytes, _) = read_mpi_padded(rem, 32)?;
    let mut sig_64 = [0u8; 64];
    sig_64[..32].copy_from_slice(&r_bytes);
    sig_64[32..64].copy_from_slice(&s_bytes);
    let signature = Signature::from_bytes(&sig_64);

    // Compute RFC 4880 v4 signature hash
    let sig_header = &sig_body[..hashed_end];
    let trailer: [u8; 6] = {
        let len = (sig_header.len() as u32).to_be_bytes();
        [0x04, 0xFF, len[0], len[1], len[2], len[3]]
    };

    let digest: Vec<u8> = match hash_algo {
        8 => {
            let mut h = Sha256::new();
            h.update(canonical_text.as_bytes());
            h.update(sig_header);
            h.update(trailer);
            h.finalize().to_vec()
        }
        9 => {
            let mut h = Sha384::new();
            h.update(canonical_text.as_bytes());
            h.update(sig_header);
            h.update(trailer);
            h.finalize().to_vec()
        }
        10 => {
            let mut h = Sha512::new();
            h.update(canonical_text.as_bytes());
            h.update(sig_header);
            h.update(trailer);
            h.finalize().to_vec()
        }
        other => {
            return Err(ProtonCliError::Crypto(format!(
                "Unsupported PGP hash algorithm: {other}"
            )));
        }
    };

    if digest.len() < 2 || &digest[..2] != hash_prefix {
        return Err(ProtonCliError::Crypto(
            "Invalid modulus: PGP signature hash prefix mismatch".into(),
        ));
    }

    verifying_key
        .verify(&digest, &signature)
        .map_err(|_| ProtonCliError::Crypto("Invalid modulus: Ed25519 signature invalid".into()))?;

    Ok(())
}

fn read_mpi_padded(input: &[u8], target_len: usize) -> Result<(Vec<u8>, &[u8])> {
    if input.len() < 2 {
        return Err(ProtonCliError::Crypto("Truncated MPI header".into()));
    }
    let bit_len = u16::from_be_bytes([input[0], input[1]]) as usize;
    let byte_len = bit_len.div_ceil(8);
    if input.len() < 2 + byte_len || byte_len > target_len {
        return Err(ProtonCliError::Crypto("Invalid MPI length".into()));
    }
    let mut out = vec![0u8; target_len];
    let offset = target_len - byte_len;
    out[offset..].copy_from_slice(&input[2..2 + byte_len]);
    Ok((out, &input[2 + byte_len..]))
}

fn decode_armor_block(text: &str, block_type: &str) -> Result<Vec<u8>> {
    let begin_marker = format!("-----BEGIN {block_type}-----");
    let end_marker = format!("-----END {block_type}-----");

    let normalized = text.replace("\r\n", "\n");
    let after_begin = normalized
        .split_once(&begin_marker)
        .ok_or_else(|| ProtonCliError::Crypto(format!("Missing {begin_marker}")))?
        .1;
    let body = after_begin
        .split_once(&end_marker)
        .ok_or_else(|| ProtonCliError::Crypto(format!("Missing {end_marker}")))?
        .0;

    // Skip armor header lines until blank line
    let payload = match body.split_once("\n\n") {
        Some((_, p)) => p,
        None => body,
    };

    let mut b64_lines = String::new();
    let mut expected_crc: Option<u32> = None;

    for line in payload.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(crc_b64) = trimmed.strip_prefix('=') {
            let crc_bytes = B64
                .decode(crc_b64)
                .map_err(|e| ProtonCliError::Crypto(format!("Invalid armor CRC24: {e}")))?;
            if crc_bytes.len() == 3 {
                expected_crc = Some(
                    ((crc_bytes[0] as u32) << 16)
                        | ((crc_bytes[1] as u32) << 8)
                        | (crc_bytes[2] as u32),
                );
            }
            break;
        }
        b64_lines.push_str(trimmed);
    }

    let decoded = B64
        .decode(&b64_lines)
        .map_err(|e| ProtonCliError::Crypto(format!("Invalid armor base64: {e}")))?;

    if let Some(crc) = expected_crc {
        let actual = crc24(&decoded);
        if actual != crc {
            return Err(ProtonCliError::Crypto("PGP armor CRC24 mismatch".into()));
        }
    }

    Ok(decoded)
}

fn crc24(data: &[u8]) -> u32 {
    const INIT: u32 = 0xB704CE;
    const POLY: u32 = 0x1864CFB;
    let mut crc = INIT;
    for &byte in data {
        crc ^= (byte as u32) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if (crc & 0x1000000) != 0 {
                crc ^= POLY;
            }
        }
    }
    crc & 0xFFFFFF
}

/// Reads a single OpenPGP packet (old or new format) and returns (tag, body_slice, remaining_slice).
fn read_pgp_packet(data: &[u8]) -> Result<(u8, &[u8], &[u8])> {
    if data.is_empty() || (data[0] & 0x80) == 0 {
        return Err(ProtonCliError::Crypto("Invalid PGP packet header".into()));
    }
    let header = data[0];
    if (header & 0x40) != 0 {
        // New packet format
        let tag = header & 0x3F;
        if data.len() < 2 {
            return Err(ProtonCliError::Crypto("Truncated new-format PGP packet".into()));
        }
        let (len, offset) = if data[1] < 192 {
            (data[1] as usize, 2)
        } else if data[1] < 224 {
            if data.len() < 3 {
                return Err(ProtonCliError::Crypto("Truncated PGP packet length".into()));
            }
            ((((data[1] as usize) - 192) << 8) + (data[2] as usize) + 192, 3)
        } else if data[1] == 255 {
            if data.len() < 6 {
                return Err(ProtonCliError::Crypto("Truncated PGP packet length".into()));
            }
            (
                u32::from_be_bytes([data[2], data[3], data[4], data[5]]) as usize,
                6,
            )
        } else {
            return Err(ProtonCliError::Crypto(
                "Partial body length packets not supported".into(),
            ));
        };
        if data.len() < offset + len {
            return Err(ProtonCliError::Crypto("Truncated PGP packet body".into()));
        }
        Ok((tag, &data[offset..offset + len], &data[offset + len..]))
    } else {
        // Old packet format
        let tag = (header >> 2) & 0x0F;
        let len_type = header & 0x03;
        let (len, offset) = match len_type {
            0 => {
                if data.len() < 2 {
                    return Err(ProtonCliError::Crypto("Truncated PGP packet".into()));
                }
                (data[1] as usize, 2)
            }
            1 => {
                if data.len() < 3 {
                    return Err(ProtonCliError::Crypto("Truncated PGP packet".into()));
                }
                (u16::from_be_bytes([data[1], data[2]]) as usize, 3)
            }
            2 => {
                if data.len() < 5 {
                    return Err(ProtonCliError::Crypto("Truncated PGP packet".into()));
                }
                (
                    u32::from_be_bytes([data[1], data[2], data[3], data[4]]) as usize,
                    5,
                )
            }
            _ => (data.len() - 1, 1),
        };
        if data.len() < offset + len {
            return Err(ProtonCliError::Crypto("Truncated PGP packet body".into()));
        }
        Ok((tag, &data[offset..offset + len], &data[offset + len..]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_proton_modulus_key() {
        let key = extract_proton_ed25519_key().expect("Should parse Proton's SRP_MODULUS_KEY");
        assert_eq!(key.as_bytes().len(), 32);
    }

    #[test]
    fn test_verify_real_live_proton_modulus() {
        let live_modulus = "-----BEGIN PGP SIGNED MESSAGE-----\n\
Hash: SHA256\n\
\n\
m6V3I9fusOFsGnMtI+hVhjmN77YH6H+TeI5yaTvj/ehpLukt9qnuqy/enr0H/dOeq5ck1n8yqDsj9RvC6Xttzz1nzn10qmB2pqB4tzpEB5ybUwWwsZa3MGj0ZIaJwtOk4RUYGEpv4pd11FhscDv0pNknOVio7N7px6+oHiBwyQxDSZSbWCZYHUOJNu9bITp0C/F2hr9Vxkycyuz0E8tZQA0K7olWkIDfkLO1gVIDf/HJmJujhAxbblH7XtRpnzbm67Q3H6lulgMXCJ40M72zdCF1bYdlCrzkJApk0cpbb8L64LMF86hdRp6gJ4tpMQ/F6C76q04kvSki5RnbsFY9hQ==\n\
-----BEGIN PGP SIGNATURE-----\n\
Version: ProtonMail\n\
Comment: https://protonmail.com\n\
\n\
wl4EARYIABAFAlwB1j4JEDUFhcTpUY8mAAAGAgD/VZqGL2bmoen9c8zyVQ6z\n\
+JZB607BqbvvIce4j5+5zQcA/AkNAuO4oVBV90jJYR6LVyi8bV6hf5PXsh9Y\n\
DqkEgo0C\n\
=87Gf\n\
-----END PGP SIGNATURE-----\n";

        let decoded = verify_and_decode_modulus(live_modulus)
            .expect("Must verify live Proton Ed25519 PGP signature");
        assert_eq!(decoded.len(), 256);

        // Tampering with 1 character must fail verification
        let tampered = live_modulus.replace("m6V3I9", "m6V3I8");
        assert!(verify_and_decode_modulus(&tampered).is_err());
    }
}
