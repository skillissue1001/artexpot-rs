//! Stateless cross-protocol HMAC S3 canary credentials and bridge/edge HMAC auth.

use artexpot_proto::crypto::{ct_eq, hmac_sha256, sign_ts_body_hmac, verify_ts_body_hmac};
use artexpot_proto::state::write_bytes_atomic;
use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Read};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

const KEY_PREFIX: &str = concat!("AK", "IA");
const TAG_DOMAIN: &[u8] = b"artexpot-shield:s3-tag:v1|";
const MAC_DOMAIN: &[u8] = b"artexpot-shield:s3-mac:v1|";
const SECRET_DOMAIN: &[u8] = b"artexpot-shield:s3-secret:v1|";
pub const S3_BRIDGE_AUTH_DOMAIN: &[u8] = b"artexpot-shield:s3-bridge-auth:v1";
pub const S3_BRIDGE_MAX_SKEW_SECS: i64 = 60;
pub const EDGE_AUTH_MAX_SKEW_SECS: i64 = 60;
pub const CANARY_KEY_BYTES: usize = 32;

pub fn generate_canary_key() -> [u8; CANARY_KEY_BYTES] {
    let mut key = [0u8; CANARY_KEY_BYTES];
    rand::fill(&mut key);
    key
}

pub fn write_canary_key_file(path: &Path, key: &[u8; CANARY_KEY_BYTES]) -> io::Result<()> {
    write_bytes_atomic(path, format!("{}\n", hex::encode(key)).as_bytes(), 0o600)
}

pub fn load_canary_key_file(path: &Path) -> io::Result<[u8; CANARY_KEY_BYTES]> {
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                io::Error::new(ErrorKind::InvalidInput, "canary key file is a symlink")
            } else {
                e
            }
        })?;
    let meta = f.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "canary key is not regular",
        ));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!("insecure canary key mode {mode:04o}"),
        ));
    }
    let mut raw = Vec::new();
    f.read_to_end(&mut raw)?;
    let mut out = [0u8; CANARY_KEY_BYTES];
    if raw.len() == CANARY_KEY_BYTES {
        out.copy_from_slice(&raw);
        return Ok(out);
    }
    let trimmed = std::str::from_utf8(&raw)
        .map_err(|_| io::Error::new(ErrorKind::InvalidData, "invalid utf8 canary key"))?
        .trim();
    hex::decode_to_slice(trimmed, &mut out)
        .map_err(|_| io::Error::new(ErrorKind::InvalidData, "invalid hex canary key"))?;
    Ok(out)
}

pub fn load_or_create_canary_key(path: &Path) -> io::Result<[u8; CANARY_KEY_BYTES]> {
    if fs::symlink_metadata(path).is_ok() {
        return load_canary_key_file(path);
    }
    let key = generate_canary_key();
    write_canary_key_file(path, &key)?;
    Ok(key)
}

pub fn mint_s3_canary_credentials(
    canary_key: &[u8],
    source_id: &str,
    site_seed: &str,
) -> (String, String, String) {
    let tag_bytes = hmac_sha256(
        canary_key,
        &[TAG_DOMAIN, site_seed.as_bytes(), b"|", source_id.as_bytes()],
    );
    let tag_upper = hex::encode_upper(&tag_bytes[..4]);
    let access_key = format!(
        "{KEY_PREFIX}{tag_upper}{}",
        compute_auth_hex(canary_key, &tag_upper)
    );
    let sec = hmac_sha256(canary_key, &[SECRET_DOMAIN, access_key.as_bytes()]);
    let secret_key = format!(
        "decoy/{}/{}",
        hex::encode(&sec[..10]),
        hex::encode(&sec[10..18])
    );
    (access_key, secret_key, tag_upper.to_ascii_lowercase())
}

pub fn verify_s3_canary_key(canary_key: &[u8], access_key: &str) -> Option<String> {
    if access_key.len() != 20 || !access_key.starts_with(KEY_PREFIX) {
        return None;
    }
    let (tag_upper, given_mac) = (&access_key[4..12], &access_key[12..20]);
    if !is_upper_hex(tag_upper) || !is_upper_hex(given_mac) {
        return None;
    }
    let expected = compute_auth_hex(canary_key, tag_upper);
    ct_eq(given_mac.as_bytes(), expected.as_bytes())
        .then(|| format!("shield_hmac:{}", tag_upper.to_ascii_lowercase()))
}

fn compute_auth_hex(canary_key: &[u8], tag_upper: &str) -> String {
    hex::encode_upper(&hmac_sha256(canary_key, &[MAC_DOMAIN, tag_upper.as_bytes()])[..4])
}
fn is_upper_hex(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
}
pub fn derive_s3_bridge_key(canary_key: &[u8]) -> [u8; 32] {
    hmac_sha256(canary_key, &[S3_BRIDGE_AUTH_DOMAIN])
}
pub fn sign_s3_bridge_request(canary_key: &[u8], ts: i64, body: &[u8]) -> String {
    sign_ts_body_hmac(&derive_s3_bridge_key(canary_key), ts, body)
}
pub fn verify_s3_bridge_request(
    canary_key: &[u8],
    ts_hdr: Option<&str>,
    sig_hdr: Option<&str>,
    body: &[u8],
    now: i64,
) -> bool {
    verify_ts_body_hmac(
        &derive_s3_bridge_key(canary_key),
        ts_hdr,
        sig_hdr,
        body,
        now,
        S3_BRIDGE_MAX_SKEW_SECS as u64,
    )
}

fn edge_mac(
    secret: &[u8],
    ts: i64,
    nonce: &str,
    method: &str,
    path: &str,
    ip: &str,
    bot: bool,
) -> [u8; 32] {
    let (ts_s, m_up, vb) = (
        ts.to_string(),
        method.to_ascii_uppercase(),
        if bot { b"1" as &[u8] } else { b"0" },
    );
    hmac_sha256(
        secret,
        &[
            ts_s.as_bytes(),
            b".",
            nonce.as_bytes(),
            b".",
            m_up.as_bytes(),
            b".",
            path.as_bytes(),
            b".",
            ip.as_bytes(),
            b".",
            vb,
        ],
    )
}

pub fn sign_edge_request(
    edge_secret: &[u8],
    ts: i64,
    nonce: &str,
    method: &str,
    path: &str,
    client_ip: &str,
    verified_bot: bool,
) -> String {
    format!(
        "sha256={}",
        hex::encode(edge_mac(
            edge_secret,
            ts,
            nonce,
            method,
            path,
            client_ip,
            verified_bot
        ))
    )
}

#[allow(clippy::too_many_arguments)]
pub fn verify_edge_signature(
    edge_secret: &[u8],
    ts_header: Option<&str>,
    nonce_header: Option<&str>,
    sig_header: Option<&str>,
    method: &str,
    path: &str,
    client_ip: &str,
    verified_bot: bool,
    now: i64,
) -> Option<String> {
    let ts = ts_header?.trim().parse::<i64>().ok()?;
    let nonce = nonce_header?.trim();
    if now.abs_diff(ts) > EDGE_AUTH_MAX_SKEW_SECS as u64
        || nonce.is_empty()
        || nonce.len() > 128
        || nonce.chars().any(char::is_whitespace)
    {
        return None;
    }
    let mut given = [0u8; 32];
    hex::decode_to_slice(sig_header?.trim().strip_prefix("sha256=")?, &mut given).ok()?;
    ct_eq(
        &given,
        &edge_mac(
            edge_secret,
            ts,
            nonce,
            method,
            path,
            client_ip,
            verified_bot,
        ),
    )
    .then(|| nonce.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::tempdir;

    #[test]
    fn minted_key_verifies_statelessly_and_rejects_tampering() {
        let key = generate_canary_key();
        let (ak, sk, tag) = mint_s3_canary_credentials(&key, "203.0.113.42", "site-a");
        assert_eq!(ak.len(), 20);
        assert!(ak.starts_with(KEY_PREFIX));
        assert!(sk.starts_with("decoy/"));
        assert_eq!(
            verify_s3_canary_key(&key, &ak),
            Some(format!("shield_hmac:{tag}"))
        );

        let mut tampered = ak.into_bytes();
        tampered[19] = if tampered[19] == b'0' { b'1' } else { b'0' };
        assert!(verify_s3_canary_key(&key, std::str::from_utf8(&tampered).unwrap()).is_none());
        assert!(verify_s3_canary_key(&generate_canary_key(), "AKIA0000000000000000").is_none());
    }

    #[test]
    fn key_file_roundtrip_enforces_0600_mode() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("s3_canary.key");
        let k1 = load_or_create_canary_key(&path).unwrap();
        let k2 = load_or_create_canary_key(&path).unwrap();
        assert_eq!(k1, k2);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn load_canary_key_file_rejects_symlink_and_group_or_world_readable_mode() {
        let dir = tempdir().unwrap();
        let real = dir.path().join("real.key");
        let key = generate_canary_key();
        write_canary_key_file(&real, &key).unwrap();

        let link = dir.path().join("link.key");
        symlink(&real, &link).unwrap();
        assert!(load_canary_key_file(&link).is_err());
        assert!(load_or_create_canary_key(&link).is_err());

        fs::set_permissions(&real, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(load_canary_key_file(&real).is_err());
        fs::set_permissions(&real, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_canary_key_file(&real).is_err());
        fs::set_permissions(&real, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(load_canary_key_file(&real).unwrap(), key);
    }

    #[test]
    fn s3_bridge_auth_verifies_valid_and_rejects_expired_or_tampered() {
        let key = generate_canary_key();
        let now = 1_764_547_200i64;
        let body = br#"{"source":"203.0.113.42","cred_src":"shield_hmac:a1b2c3d4"}"#;
        let sig = sign_s3_bridge_request(&key, now, body);
        let ts = now.to_string();

        assert!(verify_s3_bridge_request(
            &key,
            Some(&ts),
            Some(&sig),
            body,
            now + 60
        ));
        assert!(!verify_s3_bridge_request(
            &key,
            Some(&ts),
            Some(&sig),
            body,
            now + 61
        ));
        assert!(!verify_s3_bridge_request(
            &key,
            Some(&ts),
            Some(&sig),
            br#"{"source":"203.0.113.99"}"#,
            now
        ));
        assert!(!verify_s3_bridge_request(&key, None, Some(&sig), body, now));
        assert!(!verify_s3_bridge_request(&key, Some(&ts), None, body, now));
        assert!(!verify_s3_bridge_request(
            &generate_canary_key(),
            Some(&ts),
            Some(&sig),
            body,
            now
        ));
    }

    #[test]
    fn edge_hmac_matches_cloudflare_worker_vector_and_enforces_skew() {
        let secret = b"edge-parity-secret-v2";
        let ts = 1_764_547_200i64;
        let nonce = "deadbeef01020304";
        let sig = sign_edge_request(secret, ts, nonce, "GET", "/.env", "203.0.113.42", false);
        assert_eq!(
            sig,
            "sha256=d11d7f67c87d6b39abe0091b327e05aa98c73a6c23cfc507285fd02aa5c376f7"
        );
        let ts_s = ts.to_string();
        assert_eq!(
            verify_edge_signature(
                secret,
                Some(&ts_s),
                Some(nonce),
                Some(&sig),
                "GET",
                "/.env",
                "203.0.113.42",
                false,
                ts + 60
            )
            .as_deref(),
            Some(nonce)
        );
        assert!(
            verify_edge_signature(
                secret,
                Some(&ts_s),
                Some(nonce),
                Some(&sig),
                "GET",
                "/.env",
                "203.0.113.42",
                false,
                ts + 61
            )
            .is_none()
        );
        assert!(
            verify_edge_signature(
                secret,
                Some(&ts_s),
                Some(nonce),
                Some(&sig),
                "GET",
                "/.env",
                "203.0.113.42",
                true,
                ts
            )
            .is_none()
        );
    }

    #[test]
    fn extreme_i64_timestamps_reject_cleanly_without_overflow() {
        let (key, secret, now) = (
            generate_canary_key(),
            b"edge-parity-secret-v2",
            1_764_547_200i64,
        );
        let body = br#"{"source":"203.0.113.42","cred_src":"shield_hmac:a1b2c3d4"}"#;
        for extreme in [i64::MIN, i64::MAX, i64::MIN + 1, i64::MAX - 1] {
            let ts_s = extreme.to_string();
            let s3_sig = sign_s3_bridge_request(&key, extreme, body);
            assert!(!verify_s3_bridge_request(
                &key,
                Some(&ts_s),
                Some(&s3_sig),
                body,
                now
            ));
            let edge_sig = sign_edge_request(
                secret,
                extreme,
                "deadbeef01020304",
                "GET",
                "/.env",
                "203.0.113.42",
                false,
            );
            assert!(
                verify_edge_signature(
                    secret,
                    Some(&ts_s),
                    Some("deadbeef01020304"),
                    Some(&edge_sig),
                    "GET",
                    "/.env",
                    "203.0.113.42",
                    false,
                    now
                )
                .is_none()
            );
        }
    }
}
