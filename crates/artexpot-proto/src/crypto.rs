//! Core protocol cryptography: MODP-2048 constant-time DH, SHA-256-CTR+HMAC AEAD, HMAC, RSA.

use crypto_bigint::modular::ConstMontyParams;
use crypto_bigint::{
    CtAssign, CtEq, Encoding, JacobiSymbol, U256, U2048, const_monty_form, const_monty_params,
};
use hmac::{Hmac, KeyInit, Mac};
use rsa::pkcs1v15::{Signature, SigningKey, VerifyingKey};
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use rsa::{
    BoxedUint, PrivateKey, PublicKey,
    signature::{SignatureEncoding, Signer, Verifier},
    traits::PublicKeyParts,
};
use sha2::{Digest, Sha256};
use std::{fmt, io::Write as _, sync::LazyLock};
use thiserror::Error;

type HmacSha256 = Hmac<Sha256>;
pub const MODP2048_HEX: &str = concat!(
    "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed",
    "ee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3b",
    "e39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf6955817183995497cea956ae515d2261898fa051015728e5a8aacaa68ffffffffffffffff"
);
pub const DH_BYTES: usize = 256;
pub const NONCE_BYTES: usize = 16;
pub const MAC_BYTES: usize = 32;
pub const MIN_SEALED_BYTES: usize = NONCE_BYTES + MAC_BYTES;
pub const SID_BYTES: usize = 16;

const_monty_params!(Modp2048, U2048, MODP2048_HEX);
const_monty_form!(Modp2048Fe, Modp2048);
const P_MINUS_ONE: U2048 = U2048::from_be_hex(MODP2048_HEX).wrapping_sub(&U2048::ONE);

static G_TABLE: LazyLock<Vec<[Modp2048Fe; 16]>> = LazyLock::new(|| {
    let mut base = Modp2048Fe::new(&U2048::from_u8(2));
    (0..64)
        .map(|_| {
            let mut row = [Modp2048Fe::ONE; 16];
            for k in 1..16 {
                row[k] = row[k - 1].mul(&base);
            }
            base = base.square().square().square().square();
            row
        })
        .collect()
});

macro_rules! redacted_debug { ($($t:ident),+) => {$(
    impl fmt::Debug for $t {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(concat!(stringify!($t), "([REDACTED])")) }
    }
)+}; }

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("DH public value out of valid prime-order subgroup")]
    DhOutOfRange,
    #[error("invalid ciphertext length or MAC verification failed")]
    AuthenticationFailed,
    #[error("invalid key material: {0}")]
    InvalidKey(String),
    #[error("RSA operation failed: {0}")]
    Rsa(String),
}
#[derive(Clone, PartialEq, Eq)]
pub struct DhPublic(U2048);
#[derive(Clone, PartialEq, Eq)]
pub struct DhSecret(U256);
#[derive(Clone)]
pub struct AeadKey {
    ke: [u8; 32],
    mac_state: HmacSha256,
}
#[derive(Clone, PartialEq, Eq)]
pub struct SessionKeys {
    pub k1: [u8; 32],
    pub m: [u8; 32],
    pub master_k: [u8; 32],
    pub sid: [u8; SID_BYTES],
    pub kc: [u8; 32],
    pub ks: [u8; 32],
}
redacted_debug!(DhPublic, DhSecret, AeadKey, SessionKeys);
impl DhSecret {
    pub fn to_hex(&self) -> String {
        hex::encode(self.0.to_be_bytes())
    }
}

pub fn dh_secret_from_hex(hex_str: &str) -> Result<DhSecret, CryptoError> {
    let trimmed = hex_str.trim().trim_start_matches('0');
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(CryptoError::InvalidKey("invalid DH secret hex".into()));
    }
    let (mut padded, mut bytes) = ([b'0'; 64], [0u8; 32]);
    padded[64 - trimmed.len()..].copy_from_slice(trimmed.as_bytes());
    hex::decode_to_slice(padded, &mut bytes)
        .map_err(|_| CryptoError::InvalidKey("invalid DH secret hex".into()))?;
    let val = U256::from_be_bytes(bytes.into());
    (val >= U256::from_u8(2))
        .then_some(DhSecret(val))
        .ok_or_else(|| CryptoError::InvalidKey("DH secret < 2".into()))
}
pub fn validate_dh_public(bytes: &[u8; DH_BYTES]) -> Result<DhPublic, CryptoError> {
    let a = U2048::from_be_bytes((*bytes).into());
    if a <= U2048::ONE
        || a >= P_MINUS_ONE
        || a.jacobi_symbol_vartime(Modp2048::PARAMS.modulus()) != JacobiSymbol::One
    {
        return Err(CryptoError::DhOutOfRange);
    }
    Ok(DhPublic(a))
}
pub fn dh_pub_from_secret(priv_exp: &DhSecret) -> [u8; DH_BYTES] {
    let bytes = priv_exp.0.to_be_bytes();
    let mut acc = Modp2048Fe::ONE;
    for (w, row) in G_TABLE.iter().enumerate() {
        let byte = bytes[31 - (w >> 1)];
        let nib = if (w & 1) == 0 { byte & 0x0f } else { byte >> 4 };
        let mut picked = row[0];
        for (k, entry) in row.iter().enumerate().skip(1) {
            picked.ct_assign(entry, nib.ct_eq(&(k as u8)));
        }
        acc = if w == 0 { picked } else { acc.mul(&picked) };
    }
    acc.retrieve().to_be_bytes().into()
}
pub fn generate_dh_keypair() -> (DhSecret, [u8; DH_BYTES]) {
    let mut buf = [0u8; 32];
    let exp = loop {
        rand::fill(&mut buf);
        let v = U256::from_be_bytes(buf.into());
        if v >= U256::from_u8(2) {
            break DhSecret(v);
        }
    };
    let pub_bytes = dh_pub_from_secret(&exp);
    (exp, pub_bytes)
}
pub fn dh_shared(peer_pub: &DhPublic, priv_exp: &DhSecret) -> [u8; DH_BYTES] {
    Modp2048Fe::new(&peer_pub.0)
        .pow(&priv_exp.0)
        .retrieve()
        .to_be_bytes()
        .into()
}

pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}
pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC key");
    for p in parts {
        mac.update(p);
    }
    mac.finalize().into_bytes().into()
}
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}
pub fn ct_eq_hash(a: &[u8], b: &[u8]) -> bool {
    bool::from(sha256(&[a]).ct_eq(&sha256(&[b])))
}

fn fmt_ts(ts: i64, buf: &mut [u8; 24]) -> &[u8] {
    let mut cur = buf.as_mut_slice();
    let _ = write!(cur, "{ts}");
    let n = 24 - cur.len();
    &buf[..n]
}
pub fn sign_ts_body_hmac(key: &[u8], ts: i64, body: &[u8]) -> String {
    let mut b = [0u8; 24];
    format!(
        "sha256={}",
        hex::encode(hmac_sha256(key, &[fmt_ts(ts, &mut b), b".", body]))
    )
}
pub fn verify_ts_body_hmac(
    key: &[u8],
    ts_hdr: Option<&str>,
    sig_hdr: Option<&str>,
    body: &[u8],
    now: i64,
    max_skew: u64,
) -> bool {
    let Some(ts) = ts_hdr.and_then(|s| s.trim().parse::<i64>().ok()) else {
        return false;
    };
    let Some(sig_hex) = sig_hdr.and_then(|s| s.trim().strip_prefix("sha256=")) else {
        return false;
    };
    let mut given = [0u8; 32];
    if now.abs_diff(ts) > max_skew || hex::decode_to_slice(sig_hex, &mut given).is_err() {
        return false;
    }
    let mut b = [0u8; 24];
    ct_eq(&given, &hmac_sha256(key, &[fmt_ts(ts, &mut b), b".", body]))
}

fn xor_ctr_into(key: &[u8; 32], nonce: &[u8; NONCE_BYTES], src: &[u8], dst: &mut [u8]) {
    let mut base = Sha256::new();
    base.update(key);
    base.update(nonce);
    for (i, (s, d)) in src.chunks(32).zip(dst.chunks_mut(32)).enumerate() {
        let mut h = base.clone();
        h.update((i as u64).to_be_bytes());
        for (o, (&b, &k)) in d.iter_mut().zip(s.iter().zip(h.finalize().iter())) {
            *o = b ^ k;
        }
    }
}
pub fn xor_ctr(key: &[u8; 32], nonce: &[u8; NONCE_BYTES], msg: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; msg.len()];
    xor_ctr_into(key, nonce, msg, &mut out);
    out
}

impl AeadKey {
    pub fn new(key: &[u8; 32]) -> Self {
        Self {
            ke: sha256(&[b"e", key]),
            mac_state: HmacSha256::new_from_slice(&sha256(&[b"m", key])).expect("HMAC key"),
        }
    }
    pub fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
        let mut nonce = [0u8; NONCE_BYTES];
        rand::fill(&mut nonce);
        self.seal_with_nonce(aad, plaintext, nonce)
    }
    fn mac(&self, aad: &[u8], data: &[u8]) -> [u8; 32] {
        let mut m = self.mac_state.clone();
        m.update(aad);
        m.update(data);
        m.finalize().into_bytes().into()
    }
    pub fn seal_with_nonce(
        &self,
        aad: &[u8],
        plaintext: &[u8],
        nonce: [u8; NONCE_BYTES],
    ) -> Vec<u8> {
        let ct_end = NONCE_BYTES + plaintext.len();
        let mut out = vec![0u8; ct_end + MAC_BYTES];
        out[..NONCE_BYTES].copy_from_slice(&nonce);
        xor_ctr_into(&self.ke, &nonce, plaintext, &mut out[NONCE_BYTES..ct_end]);
        let tag = self.mac(aad, &out[..ct_end]);
        out[ct_end..].copy_from_slice(&tag);
        out
    }
    pub fn open(&self, aad: &[u8], blob: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if blob.len() < MIN_SEALED_BYTES {
            return Err(CryptoError::AuthenticationFailed);
        }
        let ct_end = blob.len() - MAC_BYTES;
        if !ct_eq(&blob[ct_end..], &self.mac(aad, &blob[..ct_end])) {
            return Err(CryptoError::AuthenticationFailed);
        }
        let mut pt = vec![0u8; ct_end - NONCE_BYTES];
        xor_ctr_into(
            &self.ke,
            blob[..NONCE_BYTES].try_into().unwrap(),
            &blob[NONCE_BYTES..ct_end],
            &mut pt,
        );
        Ok(pt)
    }
}
pub fn seal(key: &[u8; 32], aad: &[u8], pt: &[u8]) -> Vec<u8> {
    AeadKey::new(key).seal(aad, pt)
}
pub fn seal_with_nonce(key: &[u8; 32], aad: &[u8], pt: &[u8], n: [u8; NONCE_BYTES]) -> Vec<u8> {
    AeadKey::new(key).seal_with_nonce(aad, pt, n)
}
pub fn open(key: &[u8; 32], aad: &[u8], blob: &[u8]) -> Result<Vec<u8>, CryptoError> {
    AeadKey::new(key).open(aad, blob)
}
pub fn derive_k0(z: &[u8; DH_BYTES], a: &[u8; DH_BYTES]) -> [u8; 32] {
    sha256(&[b"h0", z, a])
}
pub fn derive_session_keys(
    z: &[u8; DH_BYTES],
    y: &[u8; DH_BYTES],
    a: &[u8; DH_BYTES],
    b: &[u8; DH_BYTES],
    reg_kc: &[u8],
    canary: &str,
) -> SessionKeys {
    derive_client_session_keys(
        z,
        y,
        a,
        b,
        hmac_sha256(reg_kc, &[b"sess", a, b, canary.as_bytes()]),
        canary,
    )
}
pub fn derive_client_session_keys(
    z: &[u8; DH_BYTES],
    y: &[u8; DH_BYTES],
    a: &[u8; DH_BYTES],
    b: &[u8; DH_BYTES],
    m: [u8; 32],
    canary: &str,
) -> SessionKeys {
    let k1 = sha256(&[b"h1", z, y, a, b]);
    let master_k = sha256(&[b"k", &k1, &m, canary.as_bytes()]);
    let mut sid = [0u8; SID_BYTES];
    sid.copy_from_slice(&sha256(&[b"sid", a, b, &m])[..SID_BYTES]);
    SessionKeys {
        k1,
        m,
        master_k,
        sid,
        kc: sha256(&[&master_k, b"c2s"]),
        ks: sha256(&[&master_k, b"s2c"]),
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RsaPubJson {
    pub n: String,
    pub e: u64,
    pub bits: usize,
    pub fp: String,
}
pub fn generate_rsa_keypair(bits: usize) -> Result<(String, RsaPubJson), CryptoError> {
    let pk = PrivateKey::new(&mut rand::rngs::SysRng, bits)
        .map_err(|e| CryptoError::Rsa(e.to_string()))?;
    let pem = pk
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| CryptoError::Rsa(e.to_string()))?
        .to_string();
    let nb = PublicKey::from(&pk).n().to_be_bytes_trimmed_vartime();
    Ok((
        pem,
        RsaPubJson {
            n: hex::encode(&nb),
            e: 65537,
            bits,
            fp: hex::encode(sha256(&[&nb]))[..16].to_string(),
        },
    ))
}
pub fn rsa_sign(priv_pem: &str, payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let pk =
        PrivateKey::from_pkcs8_pem(priv_pem).map_err(|e| CryptoError::InvalidKey(e.to_string()))?;
    Ok(SigningKey::<Sha256>::new(pk)
        .sign(payload)
        .to_bytes()
        .to_vec())
}
pub fn rsa_verify(
    pub_json: &RsaPubJson,
    payload: &[u8],
    sig_bytes: &[u8],
) -> Result<bool, CryptoError> {
    let nb = hex::decode(&pub_json.n)
        .map_err(|_| CryptoError::InvalidKey("invalid hex modulus".into()))?;
    let bits = u32::try_from(nb.len().saturating_mul(8))
        .ok()
        .filter(|&b| b > 0)
        .ok_or_else(|| CryptoError::InvalidKey("invalid modulus size".into()))?;
    let n = BoxedUint::from_be_slice(&nb, bits)
        .map_err(|_| CryptoError::InvalidKey("invalid modulus".into()))?;
    let pk = PublicKey::new(n, BoxedUint::from(pub_json.e))
        .map_err(|e| CryptoError::InvalidKey(e.to_string()))?;
    Ok(Signature::try_from(sig_bytes).is_ok_and(|sig| {
        VerifyingKey::<Sha256>::new(pk)
            .verify(payload, &sig)
            .is_ok()
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn seal_open_roundtrip_and_tamper_detection() {
        let (key, aad) = (sha256(&[b"test-key"]), b"c2s-session-1");
        for len in [0usize, 1, 15, 31, 32, 33, 64, 100] {
            let pt: Vec<u8> = (0..len).map(|i| (i * 37) as u8).collect();
            let blob = seal(&key, aad, &pt);
            assert_eq!(blob.len(), pt.len() + MIN_SEALED_BYTES);
            assert_eq!(open(&key, aad, &blob).unwrap(), pt);
            assert_eq!(AeadKey::new(&key).open(aad, &blob).unwrap(), pt);
        }
        let blob = seal(&key, aad, b"{\"m\":\"p\",\"q\":1}");
        let mut flipped = blob.clone();
        flipped[20] ^= 0x01;
        assert!(open(&key, aad, &flipped).is_err());
        assert!(open(&key, b"wrong-aad", &blob).is_err());
    }

    #[test]
    fn dh_handshake_key_agreement_and_table_matches_pow() {
        let (s_priv, s_pub_bytes) = generate_dh_keypair();
        let (x_priv, a_bytes) = generate_dh_keypair();
        let (y_priv, b_bytes) = generate_dh_keypair();
        let ref_pub: [u8; DH_BYTES] = Modp2048Fe::new(&U2048::from_u8(2))
            .pow(&s_priv.0)
            .retrieve()
            .to_be_bytes()
            .into();
        assert_eq!(s_pub_bytes, ref_pub);
        assert_eq!(dh_secret_from_hex(&s_priv.to_hex()).unwrap(), s_priv);
        let (s_pub, a_pub, b_pub) = (
            validate_dh_public(&s_pub_bytes).unwrap(),
            validate_dh_public(&a_bytes).unwrap(),
            validate_dh_public(&b_bytes).unwrap(),
        );
        let (z_srv, z_cli) = (dh_shared(&a_pub, &s_priv), dh_shared(&s_pub, &x_priv));
        let (y_srv, y_cli) = (dh_shared(&a_pub, &y_priv), dh_shared(&b_pub, &x_priv));
        assert_eq!(z_srv, z_cli);
        assert_eq!(y_srv, y_cli);
        let srv = derive_session_keys(
            &z_srv,
            &y_srv,
            &a_bytes,
            &b_bytes,
            &[0x42; 32],
            "selftest-rust-1",
        );
        assert_eq!(
            srv,
            derive_client_session_keys(
                &z_cli,
                &y_cli,
                &a_bytes,
                &b_bytes,
                srv.m,
                "selftest-rust-1"
            )
        );
    }

    #[test]
    fn dh_rejects_trivial_and_non_subgroup_values() {
        assert!(validate_dh_public(&[0u8; DH_BYTES]).is_err());
        let mut one = [0u8; DH_BYTES];
        one[DH_BYTES - 1] = 1;
        assert!(validate_dh_public(&one).is_err());
        assert!(validate_dh_public(&P_MINUS_ONE.to_be_bytes().into()).is_err());
        assert!(
            validate_dh_public(&P_MINUS_ONE.wrapping_sub(&U2048::ONE).to_be_bytes().into())
                .is_err()
        );
        let mut two = [0u8; DH_BYTES];
        two[DH_BYTES - 1] = 2;
        assert!(validate_dh_public(&two).is_ok());
    }

    #[test]
    fn debug_redacts_all_secret_types() {
        let (sec, pub_b) = generate_dh_keypair();
        let pub_v = validate_dh_public(&pub_b).unwrap();
        let key = [0xabu8; 32];
        let aead = AeadKey::new(&key);
        let sk = derive_session_keys(&pub_b, &pub_b, &pub_b, &pub_b, &key, "selftest-a");
        for dbg in [
            format!("{sec:?}"),
            format!("{pub_v:?}"),
            format!("{aead:?}"),
            format!("{sk:?}"),
        ] {
            assert!(dbg.contains("REDACTED") && !dbg.contains("abab"));
        }
    }

    #[test]
    fn ts_body_hmac_and_ct_eq_hash() {
        let (key, now, body) = (
            b"bridge-secret-key",
            1_764_547_200i64,
            br#"{"event":"probe"}"#,
        );
        let (sig, ts) = (sign_ts_body_hmac(key, now, body), now.to_string());
        assert!(verify_ts_body_hmac(
            key,
            Some(&ts),
            Some(&sig),
            body,
            now,
            60
        ));
        assert!(verify_ts_body_hmac(
            key,
            Some(&ts),
            Some(&sig),
            body,
            now + 60,
            60
        ));
        assert!(!verify_ts_body_hmac(
            key,
            Some(&ts),
            Some(&sig),
            body,
            now + 61,
            60
        ));
        assert!(!verify_ts_body_hmac(
            key,
            Some(&ts),
            Some(&sig),
            b"tampered",
            now,
            60
        ));
        assert!(
            ct_eq_hash(b"secret-token", b"secret-token") && !ct_eq_hash(b"secret-token", b"short")
        );
    }

    #[test]
    fn rsa_sign_verify_roundtrip() {
        let (pem, pub_json) = generate_rsa_keypair(2048).unwrap();
        let payload = b"{\"v\":2,\"id\":\"t1\",\"can\":\"selftest-a\"}";
        let sig = rsa_sign(&pem, payload).unwrap();
        assert!(rsa_verify(&pub_json, payload, &sig).unwrap());
        let mut bad = sig.clone();
        bad[0] ^= 0x80;
        assert!(!rsa_verify(&pub_json, payload, &bad).unwrap());
    }

    proptest! {
        #[test]
        fn prop_dh_fixed_base_matches_reference(raw in any::<[u8; 32]>()) {
            let v = U256::from_be_bytes(raw.into());
            prop_assume!(v >= U256::from_u8(2));
            let fast = dh_pub_from_secret(&DhSecret(v));
            let ref_val: [u8; DH_BYTES] = Modp2048Fe::new(&U2048::from_u8(2)).pow(&v).retrieve().to_be_bytes().into();
            prop_assert_eq!(fast, ref_val);
            prop_assert!(validate_dh_public(&fast).is_ok());
        }
    }
}
