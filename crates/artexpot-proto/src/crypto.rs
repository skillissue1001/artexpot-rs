//! Core protocol cryptography: MODP-2048 constant-time DH, SHA-256-CTR+HMAC AEAD, HMAC, RSA.

#[cfg(test)]
use crypto_bigint::JacobiSymbol;
use crypto_bigint::modular::ConstMontyParams;
use crypto_bigint::{CtAssign, CtEq, Encoding, U256, U2048, const_monty_form, const_monty_params};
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
    ipad_state: [u32; 8],
    opad_state: [u32; 8],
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
    if a <= U2048::ONE || a >= P_MINUS_ONE || fast_jacobi::jacobi_modp2048(&a) != 1 {
        return Err(CryptoError::DhOutOfRange);
    }
    Ok(DhPublic(a))
}
fn dh_pub_from_secret_portable(priv_exp: &DhSecret) -> [u8; DH_BYTES] {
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
pub fn dh_pub_from_secret(priv_exp: &DhSecret) -> [u8; DH_BYTES] {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx512ifma")
            && std::arch::is_x86_feature_detected!("avx512vl")
        {
            return unsafe { fast_modp::dh_pub_ifma(priv_exp) };
        }
        if std::arch::is_x86_feature_detected!("bmi2") && std::arch::is_x86_feature_detected!("adx")
        {
            return unsafe { fast_modp::dh_pub_bmi2(priv_exp) };
        }
    }
    dh_pub_from_secret_portable(priv_exp)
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
fn dh_shared_portable(peer_pub: &DhPublic, priv_exp: &DhSecret) -> [u8; DH_BYTES] {
    Modp2048Fe::new(&peer_pub.0)
        .pow(&priv_exp.0)
        .retrieve()
        .to_be_bytes()
        .into()
}
pub fn dh_shared(peer_pub: &DhPublic, priv_exp: &DhSecret) -> [u8; DH_BYTES] {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx512ifma")
            && std::arch::is_x86_feature_detected!("avx512vl")
        {
            return unsafe { fast_modp::dh_shared_ifma(peer_pub, priv_exp) };
        }
        if std::arch::is_x86_feature_detected!("bmi2") && std::arch::is_x86_feature_detected!("adx")
        {
            return unsafe { fast_modp::dh_shared_bmi2(peer_pub, priv_exp) };
        }
    }
    dh_shared_portable(peer_pub, priv_exp)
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

fn xor_ctr_into_scalar(
    key: &[u8; 32],
    nonce: &[u8; NONCE_BYTES],
    start_block: u64,
    src: &[u8],
    dst: &mut [u8],
) {
    let mut base = Sha256::new();
    base.update(key);
    base.update(nonce);
    for (idx, (s, d)) in src.chunks(32).zip(dst.chunks_mut(32)).enumerate() {
        let mut h = base.clone();
        h.update((start_block + idx as u64).to_be_bytes());
        let ks = h.finalize();
        for (o, (&b, &k)) in d.iter_mut().zip(s.iter().zip(ks.iter())) {
            *o = b ^ k;
        }
    }
}
fn xor_ctr_into(key: &[u8; 32], nonce: &[u8; NONCE_BYTES], src: &[u8], dst: &mut [u8]) {
    debug_assert_eq!(src.len(), dst.len());
    fast_aead::xor_ctr_dispatch(key, nonce, src, dst);
}
pub fn xor_ctr(key: &[u8; 32], nonce: &[u8; NONCE_BYTES], msg: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(msg.len());
    // SAFETY: `xor_ctr_into` writes every byte of `0..msg.len()` before `set_len`.
    unsafe {
        let dst = std::slice::from_raw_parts_mut(out.as_mut_ptr(), msg.len());
        xor_ctr_into(key, nonce, msg, dst);
        out.set_len(msg.len());
    }
    out
}

impl AeadKey {
    pub fn new(key: &[u8; 32]) -> Self {
        let km = sha256(&[b"m", key]);
        let (ipad_state, opad_state) = fast_aead::hmac_key_states(&km);
        Self {
            ke: sha256(&[b"e", key]),
            ipad_state,
            opad_state,
            mac_state: HmacSha256::new_from_slice(&km).expect("HMAC key"),
        }
    }
    pub fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
        let mut nonce = [0u8; NONCE_BYTES];
        rand::fill(&mut nonce);
        self.seal_with_nonce(aad, plaintext, nonce)
    }
    fn mac(&self, aad: &[u8], data: &[u8]) -> [u8; 32] {
        #[cfg(target_arch = "x86_64")]
        if std::arch::is_x86_feature_detected!("sha")
            && std::arch::is_x86_feature_detected!("sse4.1")
            && std::arch::is_x86_feature_detected!("ssse3")
        {
            return unsafe {
                fast_aead::hmac_sha_ni(&self.ipad_state, &self.opad_state, &[aad, data])
            };
        }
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
        let total = ct_end + MAC_BYTES;
        let mut out = Vec::with_capacity(total);
        // SAFETY: all bytes `0..total` are written (nonce, ciphertext, tag) before `set_len`.
        unsafe {
            let buf = std::slice::from_raw_parts_mut(out.as_mut_ptr(), total);
            buf[..NONCE_BYTES].copy_from_slice(&nonce);
            #[cfg(target_arch = "x86_64")]
            let tag = if std::arch::is_x86_feature_detected!("avx512f")
                && std::arch::is_x86_feature_detected!("avx512bw")
                && std::arch::is_x86_feature_detected!("sha")
                && std::arch::is_x86_feature_detected!("sse4.1")
                && std::arch::is_x86_feature_detected!("ssse3")
            {
                fast_aead::seal_fused_avx512_shani(
                    &self.ke,
                    &self.ipad_state,
                    &self.opad_state,
                    aad,
                    &nonce,
                    plaintext,
                    &mut buf[NONCE_BYTES..ct_end],
                )
            } else {
                xor_ctr_into(&self.ke, &nonce, plaintext, &mut buf[NONCE_BYTES..ct_end]);
                self.mac(aad, &buf[..ct_end])
            };
            #[cfg(not(target_arch = "x86_64"))]
            let tag = {
                xor_ctr_into(&self.ke, &nonce, plaintext, &mut buf[NONCE_BYTES..ct_end]);
                self.mac(aad, &buf[..ct_end])
            };
            buf[ct_end..total].copy_from_slice(&tag);
            out.set_len(total);
        }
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
        let pt_len = ct_end - NONCE_BYTES;
        let mut pt = Vec::with_capacity(pt_len);
        let nonce: &[u8; NONCE_BYTES] = blob[..NONCE_BYTES].try_into().unwrap();
        // SAFETY: `xor_ctr_into` writes every byte of `0..pt_len` before `set_len`.
        unsafe {
            let dst = std::slice::from_raw_parts_mut(pt.as_mut_ptr(), pt_len);
            xor_ctr_into(&self.ke, nonce, &blob[NONCE_BYTES..ct_end], dst);
            pt.set_len(pt_len);
        }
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

mod fast_jacobi {
    use super::{DH_BYTES, MODP2048_HEX};
    use crypto_bigint::U2048;
    use std::cmp::Ordering;

    const fn hex_nibble(b: u8) -> u8 {
        match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => panic!("invalid hex"),
        }
    }

    const fn parse_modp2048_limbs64() -> [u64; 32] {
        let h = MODP2048_HEX.as_bytes();
        assert!(h.len() == 512);
        let mut out = [0u64; 32];
        let mut limb = 0;
        while limb < 32 {
            let base = (31 - limb) * 16;
            let mut val = 0u64;
            let mut j = 0;
            while j < 16 {
                val = (val << 4) | (hex_nibble(h[base + j]) as u64);
                j += 1;
            }
            out[limb] = val;
            limb += 1;
        }
        out
    }

    pub(super) const MODP2048_LIMBS64: [u64; 32] = parse_modp2048_limbs64();
    const _: () = assert!(MODP2048_LIMBS64[0] == u64::MAX);

    pub(super) fn u2048_to_limbs64(v: &U2048) -> [u64; 32] {
        let le = v.to_le_bytes();
        let mut out = [0u64; 32];
        for (dst, chunk) in out.iter_mut().zip(le.as_chunks::<8>().0) {
            *dst = u64::from_le_bytes(*chunk);
        }
        out
    }

    #[cfg(target_arch = "x86_64")]
    pub(super) fn limbs64_to_be_bytes(limbs: &[u64; 32]) -> [u8; DH_BYTES] {
        let mut out = [0u8; DH_BYTES];
        for i in 0..32 {
            out[(31 - i) * 8..(32 - i) * 8].copy_from_slice(&limbs[i].to_be_bytes());
        }
        out
    }

    #[inline]
    fn active_len(x: &[u64; 32], mut len: usize) -> usize {
        while len > 0 && x[len - 1] == 0 {
            len -= 1;
        }
        len
    }

    #[inline]
    fn bit_len(x: &[u64; 32], len: usize) -> usize {
        let n = active_len(x, len);
        if n == 0 {
            0
        } else {
            (n - 1) * 64 + (64 - x[n - 1].leading_zeros() as usize)
        }
    }

    #[inline]
    fn top63(x: &[u64; 32], len: usize, shift: usize) -> u64 {
        let word = shift >> 6;
        let bits = shift & 63;
        let lo = if word < len { x[word] } else { 0 };
        if bits == 0 {
            lo
        } else {
            let hi = if word + 1 < len { x[word + 1] } else { 0 };
            (lo >> bits) | (hi << (64 - bits))
        }
    }

    fn shr_multi(x: &mut [u64; 32], len: usize, shift: usize) {
        let words = shift >> 6;
        let bits = shift & 63;
        if words >= len {
            x[..len].fill(0);
            return;
        }
        if bits == 0 {
            for i in 0..(len - words) {
                x[i] = x[i + words];
            }
        } else {
            let inv = 64 - bits;
            for i in 0..(len - words - 1) {
                x[i] = (x[i + words] >> bits) | (x[i + words + 1] << inv);
            }
            x[len - words - 1] = x[len - 1] >> bits;
        }
        x[(len - words)..len].fill(0);
    }

    #[inline]
    fn lincomb_shr(
        a: &[u64; 32],
        b: &[u64; 32],
        len: usize,
        f: i64,
        g: i64,
        k: u32,
        out: &mut [u64; 32],
    ) {
        let fi = f as i128;
        let gi = g as i128;
        let inv = 64 - k;
        let acc0 = fi * (a[0] as i128) + gi * (b[0] as i128);
        let mut prev = acc0 as u64;
        let mut carry = acc0 >> 64;
        debug_assert_eq!(prev & ((1u64 << k) - 1), 0);
        for i in 1..len {
            let acc = carry + fi * (a[i] as i128) + gi * (b[i] as i128);
            let lo = acc as u64;
            carry = acc >> 64;
            out[i - 1] = (prev >> k) | (lo << inv);
            prev = lo;
        }
        out[len - 1] = (prev >> k) | ((carry as u64) << inv);
    }

    fn cmp_limbs(a: &[u64; 32], b: &[u64; 32], len: usize) -> Ordering {
        for i in (0..len).rev() {
            match a[i].cmp(&b[i]) {
                Ordering::Equal => continue,
                ord => return ord,
            }
        }
        Ordering::Equal
    }

    fn sub_shr1(a: &mut [u64; 32], b: &[u64; 32], len: usize) {
        let (d0, b0) = a[0].overflowing_sub(b[0]);
        let mut borrow = u64::from(b0);
        let mut prev = d0;
        for i in 1..len {
            let (d1, o1) = a[i].overflowing_sub(b[i]);
            let (d2, o2) = d1.overflowing_sub(borrow);
            borrow = u64::from(o1 | o2);
            a[i - 1] = (prev >> 1) | (d2 << 63);
            prev = d2;
        }
        a[len - 1] = prev >> 1;
    }

    #[inline]
    fn is_one(x: &[u64; 32], len: usize) -> bool {
        x[0] == 1 && x[1..len].iter().all(|&w| w == 0)
    }

    #[inline]
    fn jacobi_u64(mut a: u64, mut b: u64, mut neg: u64) -> i8 {
        while a != 0 {
            let tz = a.trailing_zeros();
            neg ^= ((tz as u64) & 1) & ((b >> 1) ^ (b >> 2)) & 1;
            a >>= tz;
            if a < b {
                neg ^= ((a & b) >> 1) & 1;
                std::mem::swap(&mut a, &mut b);
            }
            a -= b;
        }
        if b == 1 {
            if (neg & 1) == 0 { 1 } else { -1 }
        } else {
            0
        }
    }

    pub(super) fn jacobi_modp2048(a_val: &U2048) -> i8 {
        let mut a = u2048_to_limbs64(a_val);
        let mut b = MODP2048_LIMBS64;
        let mut len = 32usize;
        let mut neg = 0u64;
        let mut na = [0u64; 32];
        let mut nb = [0u64; 32];

        loop {
            let alen = active_len(&a, len);
            if alen == 0 {
                return if is_one(&b, len) {
                    if (neg & 1) == 0 { 1 } else { -1 }
                } else {
                    0
                };
            }
            let blen = active_len(&b, len);
            len = alen.max(blen);

            if a[0] & 1 == 0 {
                let mut tz = 0usize;
                let mut w = 0usize;
                while a[w] == 0 {
                    tz += 64;
                    w += 1;
                }
                tz += a[w].trailing_zeros() as usize;
                neg ^= ((tz as u64) & 1) & ((b[0] >> 1) ^ (b[0] >> 2)) & 1;
                shr_multi(&mut a, alen, tz);
                let alen2 = active_len(&a, alen);
                len = alen2.max(blen);
            }

            if len == 1 {
                return jacobi_u64(a[0], b[0], neg);
            }

            let bits = bit_len(&a, len).max(bit_len(&b, len));
            if bits <= 64 {
                return jacobi_u64(a[0], b[0], neg);
            }

            let shift = bits - 63;
            let ah = top63(&a, len, shift);
            let bh = top63(&b, len, shift);
            let mut a_min = ah;
            let mut a_max = ah + 1;
            let mut b_min = bh;
            let mut b_max = bh + 1;
            let mut al = a[0];
            let mut bl = b[0];
            let (mut f0, mut g0, mut f1, mut g1) = (1i64, 0i64, 0i64, 1i64);
            let mut k = 0u32;

            while k < 60 {
                if (al & 1) == 0 {
                    let tz = al.trailing_zeros().min(60 - k);
                    neg ^= ((tz as u64) & 1) & ((bl >> 1) ^ (bl >> 2)) & 1;
                    al >>= tz;
                    a_min >>= tz;
                    a_max = (a_max + (1u64 << tz) - 1) >> tz;
                    f1 <<= tz;
                    g1 <<= tz;
                    k += tz;
                } else if a_min >= b_max {
                    neg ^= ((bl >> 1) ^ (bl >> 2)) & 1;
                    al = al.wrapping_sub(bl) >> 1;
                    a_min = (a_min - b_max) >> 1;
                    a_max = (a_max - b_min + 1) >> 1;
                    f0 -= f1;
                    g0 -= g1;
                    f1 <<= 1;
                    g1 <<= 1;
                    k += 1;
                } else if b_min >= a_max {
                    neg ^= ((al & bl) >> 1) & 1;
                    std::mem::swap(&mut a_min, &mut b_min);
                    std::mem::swap(&mut a_max, &mut b_max);
                    std::mem::swap(&mut al, &mut bl);
                    std::mem::swap(&mut f0, &mut f1);
                    std::mem::swap(&mut g0, &mut g1);
                    neg ^= ((bl >> 1) ^ (bl >> 2)) & 1;
                    al = al.wrapping_sub(bl) >> 1;
                    a_min = (a_min - b_max) >> 1;
                    a_max = (a_max - b_min + 1) >> 1;
                    f0 -= f1;
                    g0 -= g1;
                    f1 <<= 1;
                    g1 <<= 1;
                    k += 1;
                } else {
                    break;
                }
            }

            if k > 0 {
                lincomb_shr(&a, &b, len, f0, g0, k, &mut na);
                lincomb_shr(&a, &b, len, f1, g1, k, &mut nb);
                a[..len].copy_from_slice(&na[..len]);
                b[..len].copy_from_slice(&nb[..len]);
            } else {
                match cmp_limbs(&a, &b, len) {
                    Ordering::Equal => {
                        return if is_one(&b, len) {
                            if (neg & 1) == 0 { 1 } else { -1 }
                        } else {
                            0
                        };
                    }
                    Ordering::Less => {
                        neg ^= ((a[0] & b[0]) >> 1) & 1;
                        for i in 0..len {
                            std::mem::swap(&mut a[i], &mut b[i]);
                        }
                    }
                    Ordering::Greater => {}
                }
                neg ^= ((b[0] >> 1) ^ (b[0] >> 2)) & 1;
                sub_shr1(&mut a, &b, len);
            }
        }
    }
}

#[cfg(target_arch = "x86_64")]
mod fast_modp {
    use super::fast_jacobi::{MODP2048_LIMBS64, limbs64_to_be_bytes, u2048_to_limbs64};
    use super::{DH_BYTES, DhPublic, DhSecret, Modp2048Fe};
    use core::arch::x86_64::*;
    use crypto_bigint::{CtEq, U256, U2048};
    use std::sync::LazyLock;

    const MASK52: u64 = (1u64 << 52) - 1;

    #[derive(Clone, Copy)]
    #[repr(C, align(64))]
    struct Fe52([u64; 40]);

    const fn u64x32_to_u52x40(src: &[u64; 32]) -> [u64; 40] {
        let mut out = [0u64; 40];
        let mut i = 0;
        while i < 40 {
            let bit = i * 52;
            let w = bit >> 6;
            let sh = bit & 63;
            let lo = src[w] >> sh;
            let hi = if sh > 12 && w + 1 < 32 {
                src[w + 1] << (64 - sh)
            } else {
                0
            };
            out[i] = (lo | hi) & MASK52;
            i += 1;
        }
        out
    }

    fn u52x40_to_u64x32(src: &[u64; 40]) -> [u64; 32] {
        let mut out = [0u64; 32];
        for (i, &limb) in src.iter().enumerate() {
            let bit = i * 52;
            let w = bit >> 6;
            let sh = bit & 63;
            out[w] |= limb << sh;
            if sh > 12 && w + 1 < 32 {
                out[w + 1] |= limb >> (64 - sh);
            }
        }
        out
    }

    const MODP2048_LIMBS52: [u64; 40] = u64x32_to_u52x40(&MODP2048_LIMBS64);
    const _: () = assert!(MODP2048_LIMBS52[0] == MASK52);

    const fn build_modp52_z0() -> Fe52 {
        let mut p = MODP2048_LIMBS52;
        p[0] = 0;
        Fe52(p)
    }
    static MODP52_Z0: Fe52 = build_modp52_z0();

    struct Params52 {
        one: Fe52,
        r2: Fe52,
    }

    static PARAMS_52: LazyLock<Params52> = LazyLock::new(|| {
        let two = Modp2048Fe::new(&U2048::from_u8(2));
        let one_u = two.pow(&U256::from_u32(2080)).retrieve();
        let r2_u = two.pow(&U256::from_u32(4160)).retrieve();
        Params52 {
            one: Fe52(u64x32_to_u52x40(&u2048_to_limbs64(&one_u))),
            r2: Fe52(u64x32_to_u52x40(&u2048_to_limbs64(&r2_u))),
        }
    });

    static G_TABLE_52: LazyLock<Vec<[Fe52; 16]>> = LazyLock::new(|| {
        let p = &*PARAMS_52;
        let mut base = Modp2048Fe::new(&U2048::from_u8(2));
        let r52 = Modp2048Fe::new(&U2048::from_u8(2)).pow(&U256::from_u32(2080));
        (0..64)
            .map(|_| {
                let mut row = [p.one; 16];
                let mut cur = base;
                for entry in row.iter_mut().skip(1) {
                    let mont = cur.mul(&r52).retrieve();
                    *entry = Fe52(u64x32_to_u52x40(&u2048_to_limbs64(&mont)));
                    cur = cur.mul(&base);
                }
                base = base.square().square().square().square();
                row
            })
            .collect()
    });

    #[inline]
    fn ct_sub_p(mut x: [u64; 32], top: u64) -> [u64; 32] {
        let mut d = [0u64; 32];
        let mut borrow = 0u64;
        for i in 0..32 {
            let (s1, o1) = x[i].overflowing_sub(MODP2048_LIMBS64[i]);
            let (s2, o2) = s1.overflowing_sub(borrow);
            d[i] = s2;
            borrow = u64::from(o1 | o2);
        }
        let ge = top | (borrow ^ 1);
        let mask = 0u64.wrapping_sub((ge | ge.wrapping_neg()) >> 63);
        for i in 0..32 {
            x[i] = (d[i] & mask) | (x[i] & !mask);
        }
        x
    }

    #[target_feature(enable = "avx512f,avx512ifma,avx512vl")]
    unsafe fn mont_mul_52(a: &Fe52, b: &Fe52) -> Fe52 {
        unsafe {
            let bp = b.0.as_ptr();
            let pp = MODP52_Z0.0.as_ptr();
            let b0 = _mm512_load_si512(bp.add(0).cast());
            let b1 = _mm512_load_si512(bp.add(8).cast());
            let b2 = _mm512_load_si512(bp.add(16).cast());
            let b3 = _mm512_load_si512(bp.add(24).cast());
            let b4 = _mm512_load_si512(bp.add(32).cast());

            let p0 = _mm512_load_si512(pp.add(0).cast());
            let p1 = _mm512_load_si512(pp.add(8).cast());
            let p2 = _mm512_load_si512(pp.add(16).cast());
            let p3 = _mm512_load_si512(pp.add(24).cast());
            let p4 = _mm512_load_si512(pp.add(32).cast());

            let zero = _mm512_setzero_si512();
            let (mut t0, mut t1, mut t2, mut t3, mut t4) = (zero, zero, zero, zero, zero);

            for &ai in &a.0 {
                let va = _mm512_set1_epi64(ai as i64);
                t0 = _mm512_madd52lo_epu64(t0, va, b0);
                t1 = _mm512_madd52lo_epu64(t1, va, b1);
                t2 = _mm512_madd52lo_epu64(t2, va, b2);
                t3 = _mm512_madd52lo_epu64(t3, va, b3);
                t4 = _mm512_madd52lo_epu64(t4, va, b4);

                let w0 = _mm_cvtsi128_si64(_mm512_castsi512_si128(t0)) as u64;
                let m = w0 & MASK52;
                let carry0 = (w0 >> 52) + m;
                let vm = _mm512_set1_epi64(m as i64);

                t0 = _mm512_madd52lo_epu64(t0, vm, p0);
                t1 = _mm512_madd52lo_epu64(t1, vm, p1);
                t2 = _mm512_madd52lo_epu64(t2, vm, p2);
                t3 = _mm512_madd52lo_epu64(t3, vm, p3);
                t4 = _mm512_madd52lo_epu64(t4, vm, p4);

                t0 = _mm512_alignr_epi64(t1, t0, 1);
                t1 = _mm512_alignr_epi64(t2, t1, 1);
                t2 = _mm512_alignr_epi64(t3, t2, 1);
                t3 = _mm512_alignr_epi64(t4, t3, 1);
                t4 = _mm512_alignr_epi64(zero, t4, 1);

                let vc = _mm512_zextsi128_si512(_mm_cvtsi64_si128(carry0 as i64));
                t0 = _mm512_add_epi64(t0, vc);

                t0 = _mm512_madd52hi_epu64(t0, va, b0);
                t1 = _mm512_madd52hi_epu64(t1, va, b1);
                t2 = _mm512_madd52hi_epu64(t2, va, b2);
                t3 = _mm512_madd52hi_epu64(t3, va, b3);
                t4 = _mm512_madd52hi_epu64(t4, va, b4);

                t0 = _mm512_madd52hi_epu64(t0, vm, p0);
                t1 = _mm512_madd52hi_epu64(t1, vm, p1);
                t2 = _mm512_madd52hi_epu64(t2, vm, p2);
                t3 = _mm512_madd52hi_epu64(t3, vm, p3);
                t4 = _mm512_madd52hi_epu64(t4, vm, p4);
            }

            let mut out = Fe52([0u64; 40]);
            let op = out.0.as_mut_ptr();
            _mm512_store_si512(op.add(0).cast(), t0);
            _mm512_store_si512(op.add(8).cast(), t1);
            _mm512_store_si512(op.add(16).cast(), t2);
            _mm512_store_si512(op.add(24).cast(), t3);
            _mm512_store_si512(op.add(32).cast(), t4);

            let mut carry = 0u64;
            for limb in &mut out.0 {
                let v = *limb + carry;
                *limb = v & MASK52;
                carry = v >> 52;
            }
            out
        }
    }

    #[target_feature(enable = "avx512f,avx512ifma,avx512vl")]
    unsafe fn mont_mul_52_x2(a1: &Fe52, b1: &Fe52, a2: &Fe52, b2: &Fe52) -> (Fe52, Fe52) {
        unsafe {
            let bp1 = b1.0.as_ptr();
            let bp2 = b2.0.as_ptr();
            let pp = MODP52_Z0.0.as_ptr();
            let b1_0 = _mm512_load_si512(bp1.add(0).cast());
            let b1_1 = _mm512_load_si512(bp1.add(8).cast());
            let b1_2 = _mm512_load_si512(bp1.add(16).cast());
            let b1_3 = _mm512_load_si512(bp1.add(24).cast());
            let b1_4 = _mm512_load_si512(bp1.add(32).cast());

            let b2_0 = _mm512_load_si512(bp2.add(0).cast());
            let b2_1 = _mm512_load_si512(bp2.add(8).cast());
            let b2_2 = _mm512_load_si512(bp2.add(16).cast());
            let b2_3 = _mm512_load_si512(bp2.add(24).cast());
            let b2_4 = _mm512_load_si512(bp2.add(32).cast());

            let p0 = _mm512_load_si512(pp.add(0).cast());
            let p1 = _mm512_load_si512(pp.add(8).cast());
            let p2 = _mm512_load_si512(pp.add(16).cast());
            let p3 = _mm512_load_si512(pp.add(24).cast());
            let p4 = _mm512_load_si512(pp.add(32).cast());

            let zero = _mm512_setzero_si512();
            let (mut s0, mut s1, mut s2, mut s3, mut s4) = (zero, zero, zero, zero, zero);
            let (mut t0, mut t1, mut t2, mut t3, mut t4) = (zero, zero, zero, zero, zero);

            for i in 0..40 {
                let va1 = _mm512_set1_epi64(a1.0[i] as i64);
                let va2 = _mm512_set1_epi64(a2.0[i] as i64);

                s0 = _mm512_madd52lo_epu64(s0, va1, b1_0);
                t0 = _mm512_madd52lo_epu64(t0, va2, b2_0);
                s1 = _mm512_madd52lo_epu64(s1, va1, b1_1);
                t1 = _mm512_madd52lo_epu64(t1, va2, b2_1);
                s2 = _mm512_madd52lo_epu64(s2, va1, b1_2);
                t2 = _mm512_madd52lo_epu64(t2, va2, b2_2);
                s3 = _mm512_madd52lo_epu64(s3, va1, b1_3);
                t3 = _mm512_madd52lo_epu64(t3, va2, b2_3);
                s4 = _mm512_madd52lo_epu64(s4, va1, b1_4);
                t4 = _mm512_madd52lo_epu64(t4, va2, b2_4);

                let w1 = _mm_cvtsi128_si64(_mm512_castsi512_si128(s0)) as u64;
                let w2 = _mm_cvtsi128_si64(_mm512_castsi512_si128(t0)) as u64;
                let m1 = w1 & MASK52;
                let m2 = w2 & MASK52;
                let c1 = (w1 >> 52) + m1;
                let c2 = (w2 >> 52) + m2;
                let vm1 = _mm512_set1_epi64(m1 as i64);
                let vm2 = _mm512_set1_epi64(m2 as i64);

                s0 = _mm512_madd52lo_epu64(s0, vm1, p0);
                t0 = _mm512_madd52lo_epu64(t0, vm2, p0);
                s1 = _mm512_madd52lo_epu64(s1, vm1, p1);
                t1 = _mm512_madd52lo_epu64(t1, vm2, p1);
                s2 = _mm512_madd52lo_epu64(s2, vm1, p2);
                t2 = _mm512_madd52lo_epu64(t2, vm2, p2);
                s3 = _mm512_madd52lo_epu64(s3, vm1, p3);
                t3 = _mm512_madd52lo_epu64(t3, vm2, p3);
                s4 = _mm512_madd52lo_epu64(s4, vm1, p4);
                t4 = _mm512_madd52lo_epu64(t4, vm2, p4);

                s0 = _mm512_alignr_epi64(s1, s0, 1);
                t0 = _mm512_alignr_epi64(t1, t0, 1);
                s1 = _mm512_alignr_epi64(s2, s1, 1);
                t1 = _mm512_alignr_epi64(t2, t1, 1);
                s2 = _mm512_alignr_epi64(s3, s2, 1);
                t2 = _mm512_alignr_epi64(t3, t2, 1);
                s3 = _mm512_alignr_epi64(s4, s3, 1);
                t3 = _mm512_alignr_epi64(t4, t3, 1);
                s4 = _mm512_alignr_epi64(zero, s4, 1);
                t4 = _mm512_alignr_epi64(zero, t4, 1);

                s0 = _mm512_add_epi64(s0, _mm512_zextsi128_si512(_mm_cvtsi64_si128(c1 as i64)));
                t0 = _mm512_add_epi64(t0, _mm512_zextsi128_si512(_mm_cvtsi64_si128(c2 as i64)));

                s0 = _mm512_madd52hi_epu64(s0, va1, b1_0);
                t0 = _mm512_madd52hi_epu64(t0, va2, b2_0);
                s1 = _mm512_madd52hi_epu64(s1, va1, b1_1);
                t1 = _mm512_madd52hi_epu64(t1, va2, b2_1);
                s2 = _mm512_madd52hi_epu64(s2, va1, b1_2);
                t2 = _mm512_madd52hi_epu64(t2, va2, b2_2);
                s3 = _mm512_madd52hi_epu64(s3, va1, b1_3);
                t3 = _mm512_madd52hi_epu64(t3, va2, b2_3);
                s4 = _mm512_madd52hi_epu64(s4, va1, b1_4);
                t4 = _mm512_madd52hi_epu64(t4, va2, b2_4);

                s0 = _mm512_madd52hi_epu64(s0, vm1, p0);
                t0 = _mm512_madd52hi_epu64(t0, vm2, p0);
                s1 = _mm512_madd52hi_epu64(s1, vm1, p1);
                t1 = _mm512_madd52hi_epu64(t1, vm2, p1);
                s2 = _mm512_madd52hi_epu64(s2, vm1, p2);
                t2 = _mm512_madd52hi_epu64(t2, vm2, p2);
                s3 = _mm512_madd52hi_epu64(s3, vm1, p3);
                t3 = _mm512_madd52hi_epu64(t3, vm2, p3);
                s4 = _mm512_madd52hi_epu64(s4, vm1, p4);
                t4 = _mm512_madd52hi_epu64(t4, vm2, p4);
            }

            let (mut o1, mut o2) = (Fe52([0u64; 40]), Fe52([0u64; 40]));
            let p1_out = o1.0.as_mut_ptr();
            _mm512_store_si512(p1_out.add(0).cast(), s0);
            _mm512_store_si512(p1_out.add(8).cast(), s1);
            _mm512_store_si512(p1_out.add(16).cast(), s2);
            _mm512_store_si512(p1_out.add(24).cast(), s3);
            _mm512_store_si512(p1_out.add(32).cast(), s4);

            let p2_out = o2.0.as_mut_ptr();
            _mm512_store_si512(p2_out.add(0).cast(), t0);
            _mm512_store_si512(p2_out.add(8).cast(), t1);
            _mm512_store_si512(p2_out.add(16).cast(), t2);
            _mm512_store_si512(p2_out.add(24).cast(), t3);
            _mm512_store_si512(p2_out.add(32).cast(), t4);

            let (mut c1, mut c2) = (0u64, 0u64);
            for j in 0..40 {
                let v1 = o1.0[j] + c1;
                o1.0[j] = v1 & MASK52;
                c1 = v1 >> 52;
                let v2 = o2.0[j] + c2;
                o2.0[j] = v2 & MASK52;
                c2 = v2 >> 52;
            }
            (o1, o2)
        }
    }

    #[target_feature(enable = "avx512f,avx512ifma,avx512vl")]
    unsafe fn ct_select_fe52(row: &[Fe52; 16], idx: u8) -> Fe52 {
        unsafe {
            let target = _mm512_set1_epi64(i64::from(idx));
            let p0 = row[0].0.as_ptr();
            let mut a0 = _mm512_load_si512(p0.add(0).cast());
            let mut a1 = _mm512_load_si512(p0.add(8).cast());
            let mut a2 = _mm512_load_si512(p0.add(16).cast());
            let mut a3 = _mm512_load_si512(p0.add(24).cast());
            let mut a4 = _mm512_load_si512(p0.add(32).cast());
            for (k, entry) in row.iter().enumerate().skip(1) {
                let m = _mm512_cmpeq_epi64_mask(target, _mm512_set1_epi64(k as i64));
                let ep = entry.0.as_ptr();
                a0 = _mm512_mask_mov_epi64(a0, m, _mm512_load_si512(ep.add(0).cast()));
                a1 = _mm512_mask_mov_epi64(a1, m, _mm512_load_si512(ep.add(8).cast()));
                a2 = _mm512_mask_mov_epi64(a2, m, _mm512_load_si512(ep.add(16).cast()));
                a3 = _mm512_mask_mov_epi64(a3, m, _mm512_load_si512(ep.add(24).cast()));
                a4 = _mm512_mask_mov_epi64(a4, m, _mm512_load_si512(ep.add(32).cast()));
            }
            let mut out = Fe52([0u64; 40]);
            let op = out.0.as_mut_ptr();
            _mm512_store_si512(op.add(0).cast(), a0);
            _mm512_store_si512(op.add(8).cast(), a1);
            _mm512_store_si512(op.add(16).cast(), a2);
            _mm512_store_si512(op.add(24).cast(), a3);
            _mm512_store_si512(op.add(32).cast(), a4);
            out
        }
    }

    #[target_feature(enable = "avx512f,avx512ifma,avx512vl")]
    unsafe fn from_mont_52(x: &Fe52) -> [u8; DH_BYTES] {
        let mut one = Fe52([0u64; 40]);
        one.0[0] = 1;
        let red = unsafe { mont_mul_52(x, &one) };
        let limbs = ct_sub_p(u52x40_to_u64x32(&red.0), 0);
        limbs64_to_be_bytes(&limbs)
    }

    #[target_feature(enable = "avx512f,avx512ifma,avx512vl")]
    pub(super) unsafe fn dh_pub_ifma(priv_exp: &DhSecret) -> [u8; DH_BYTES] {
        let table = &*G_TABLE_52;
        let bytes = priv_exp.0.to_be_bytes();
        let mut acc0 = unsafe { ct_select_fe52(&table[0], bytes[31] & 0x0f) };
        let mut acc1 = unsafe { ct_select_fe52(&table[1], bytes[31] >> 4) };
        for byte_idx in (0..31).rev() {
            let w = (31 - byte_idx) * 2;
            let b = bytes[byte_idx];
            let p0 = unsafe { ct_select_fe52(&table[w], b & 0x0f) };
            let p1 = unsafe { ct_select_fe52(&table[w + 1], b >> 4) };
            (acc0, acc1) = unsafe { mont_mul_52_x2(&acc0, &p0, &acc1, &p1) };
        }
        let total = unsafe { mont_mul_52(&acc0, &acc1) };
        unsafe { from_mont_52(&total) }
    }

    #[target_feature(enable = "avx512f,avx512ifma,avx512vl")]
    pub(super) unsafe fn dh_shared_ifma(
        peer_pub: &DhPublic,
        priv_exp: &DhSecret,
    ) -> [u8; DH_BYTES] {
        let params = &*PARAMS_52;
        let base_raw = Fe52(u64x32_to_u52x40(&u2048_to_limbs64(&peer_pub.0)));
        let x = unsafe { mont_mul_52(&base_raw, &params.r2) };
        let mut tbl = [params.one; 16];
        tbl[1] = x;
        tbl[2] = unsafe { mont_mul_52(&x, &x) };
        (tbl[3], tbl[4]) = unsafe { mont_mul_52_x2(&tbl[2], &x, &tbl[2], &tbl[2]) };
        (tbl[5], tbl[6]) = unsafe { mont_mul_52_x2(&tbl[4], &x, &tbl[3], &tbl[3]) };
        (tbl[7], tbl[8]) = unsafe { mont_mul_52_x2(&tbl[4], &tbl[3], &tbl[4], &tbl[4]) };
        (tbl[9], tbl[10]) = unsafe { mont_mul_52_x2(&tbl[8], &x, &tbl[5], &tbl[5]) };
        (tbl[11], tbl[12]) = unsafe { mont_mul_52_x2(&tbl[8], &tbl[3], &tbl[6], &tbl[6]) };
        (tbl[13], tbl[14]) = unsafe { mont_mul_52_x2(&tbl[8], &tbl[5], &tbl[7], &tbl[7]) };
        tbl[15] = unsafe { mont_mul_52(&tbl[8], &tbl[7]) };

        let bytes = priv_exp.0.to_be_bytes();
        let mut acc = unsafe { ct_select_fe52(&tbl, bytes[0] >> 4) };
        let mut first = true;
        for &b in bytes.as_slice() {
            for nib in [b >> 4, b & 0x0f] {
                if first {
                    first = false;
                    continue;
                }
                acc = unsafe { mont_mul_52(&acc, &acc) };
                acc = unsafe { mont_mul_52(&acc, &acc) };
                acc = unsafe { mont_mul_52(&acc, &acc) };
                acc = unsafe { mont_mul_52(&acc, &acc) };
                let picked = unsafe { ct_select_fe52(&tbl, nib) };
                acc = unsafe { mont_mul_52(&acc, &picked) };
            }
        }
        unsafe { from_mont_52(&acc) }
    }

    // BMI2 + ADX 32-limb Montgomery fallback for x86_64 CPUs without AVX-512 IFMA.
    struct Params64 {
        one: [u64; 32],
        r2: [u64; 32],
    }

    static PARAMS_64: LazyLock<Params64> = LazyLock::new(|| {
        let two = Modp2048Fe::new(&U2048::from_u8(2));
        let one_u = two.pow(&U256::from_u32(2048)).retrieve();
        let r2_u = two.pow(&U256::from_u32(4096)).retrieve();
        Params64 {
            one: u2048_to_limbs64(&one_u),
            r2: u2048_to_limbs64(&r2_u),
        }
    });

    static G_TABLE_64: LazyLock<Vec<[[u64; 32]; 16]>> = LazyLock::new(|| {
        let p = &*PARAMS_64;
        let mut base = Modp2048Fe::new(&U2048::from_u8(2));
        let r64 = Modp2048Fe::new(&U2048::from_u8(2)).pow(&U256::from_u32(2048));
        (0..64)
            .map(|_| {
                let mut row = [p.one; 16];
                let mut cur = base;
                for entry in row.iter_mut().skip(1) {
                    let mont = cur.mul(&r64).retrieve();
                    *entry = u2048_to_limbs64(&mont);
                    cur = cur.mul(&base);
                }
                base = base.square().square().square().square();
                row
            })
            .collect()
    });

    #[target_feature(enable = "bmi2,adx")]
    unsafe fn mont_mul_64(a: &[u64; 32], b: &[u64; 32]) -> [u64; 32] {
        let mut t = [0u64; 33];
        for &ai in a {
            let mut hi_prev = 0u64;
            let (mut c1, mut c2) = (0u8, 0u8);
            for j in 0..32 {
                let mut hi = 0u64;
                let lo = _mulx_u64(ai, b[j], &mut hi);
                let mut s = 0u64;
                c1 = _addcarryx_u64(c1, t[j], lo, &mut s);
                c2 = _addcarryx_u64(c2, s, hi_prev, &mut t[j]);
                hi_prev = hi;
            }
            let mut s = 0u64;
            c1 = _addcarryx_u64(c1, t[32], 0, &mut s);
            c2 = _addcarryx_u64(c2, s, hi_prev, &mut t[32]);
            let t_hi = u64::from(c1) + u64::from(c2);

            // MODP2048_LIMBS64[0] == u64::MAX => n0 = 1, m = t[0], limb-0 carry is m.
            let m = t[0];
            let mut r_hi_prev = m;
            let (mut rc1, mut rc2) = (0u8, 0u8);
            for j in 1..32 {
                let mut hi = 0u64;
                let lo = _mulx_u64(m, MODP2048_LIMBS64[j], &mut hi);
                let mut s = 0u64;
                rc1 = _addcarryx_u64(rc1, t[j], lo, &mut s);
                rc2 = _addcarryx_u64(rc2, s, r_hi_prev, &mut t[j - 1]);
                r_hi_prev = hi;
            }
            let mut s = 0u64;
            rc1 = _addcarryx_u64(rc1, t[32], 0, &mut s);
            rc2 = _addcarryx_u64(rc2, s, r_hi_prev, &mut t[31]);
            t[32] = t_hi + u64::from(rc1) + u64::from(rc2);
        }
        let mut res = [0u64; 32];
        res.copy_from_slice(&t[..32]);
        ct_sub_p(res, t[32])
    }

    #[target_feature(enable = "bmi2,adx")]
    unsafe fn mont_sqr_64(a: &[u64; 32]) -> [u64; 32] {
        let mut r = [0u64; 64];
        for i in 0..31 {
            let ai = a[i];
            let mut hi_prev = 0u64;
            let (mut c1, mut c2) = (0u8, 0u8);
            for j in (i + 1)..32 {
                let mut hi = 0u64;
                let lo = _mulx_u64(ai, a[j], &mut hi);
                let mut s = 0u64;
                c1 = _addcarryx_u64(c1, r[i + j], lo, &mut s);
                c2 = _addcarryx_u64(c2, s, hi_prev, &mut r[i + j]);
                hi_prev = hi;
            }
            let mut s = 0u64;
            c1 = _addcarryx_u64(c1, r[i + 32], 0, &mut s);
            c2 = _addcarryx_u64(c2, s, hi_prev, &mut r[i + 32]);
            let mut carry = u64::from(c1) + u64::from(c2);
            let mut k = i + 33;
            while carry != 0 && k < 64 {
                let (nv, ov) = r[k].overflowing_add(carry);
                r[k] = nv;
                carry = u64::from(ov);
                k += 1;
            }
        }
        let mut sh = 0u64;
        for limb in &mut r {
            let next_sh = *limb >> 63;
            *limb = (*limb << 1) | sh;
            sh = next_sh;
        }
        let mut c = 0u8;
        for i in 0..32 {
            let mut hi = 0u64;
            let lo = _mulx_u64(a[i], a[i], &mut hi);
            c = _addcarryx_u64(c, r[2 * i], lo, &mut r[2 * i]);
            c = _addcarryx_u64(c, r[2 * i + 1], hi, &mut r[2 * i + 1]);
        }

        let mut carry_prev = 0u64;
        for i in 0..32 {
            let m = r[i];
            let mut hi_prev = m;
            let (mut c1, mut c2) = (0u8, 0u8);
            for j in 1..32 {
                let mut hi = 0u64;
                let lo = _mulx_u64(m, MODP2048_LIMBS64[j], &mut hi);
                let mut s = 0u64;
                c1 = _addcarryx_u64(c1, r[i + j], lo, &mut s);
                c2 = _addcarryx_u64(c2, s, hi_prev, &mut r[i + j]);
                hi_prev = hi;
            }
            let mut s = 0u64;
            c1 = _addcarryx_u64(c1, r[i + 32], carry_prev, &mut s);
            c2 = _addcarryx_u64(c2, s, hi_prev, &mut r[i + 32]);
            carry_prev = u64::from(c1) + u64::from(c2);
        }
        let mut res = [0u64; 32];
        res.copy_from_slice(&r[32..64]);
        ct_sub_p(res, carry_prev)
    }

    fn ct_select_fe64(row: &[[u64; 32]], idx: u8) -> [u64; 32] {
        let mut acc = row[0];
        for (k, entry) in row.iter().enumerate().skip(1) {
            let mask = 0u64.wrapping_sub(u64::from(bool::from(idx.ct_eq(&(k as u8)))));
            for i in 0..32 {
                acc[i] = (entry[i] & mask) | (acc[i] & !mask);
            }
        }
        acc
    }

    #[target_feature(enable = "bmi2,adx")]
    pub(super) unsafe fn dh_pub_bmi2(priv_exp: &DhSecret) -> [u8; DH_BYTES] {
        let table = &*G_TABLE_64;
        let bytes = priv_exp.0.to_be_bytes();
        let mut acc = ct_select_fe64(&table[0], bytes[31] & 0x0f);
        for (w, row) in table.iter().enumerate().skip(1) {
            let byte = bytes[31 - (w >> 1)];
            let nib = if (w & 1) == 0 { byte & 0x0f } else { byte >> 4 };
            let picked = ct_select_fe64(row, nib);
            acc = unsafe { mont_mul_64(&acc, &picked) };
        }
        let mut one = [0u64; 32];
        one[0] = 1;
        let out = unsafe { mont_mul_64(&acc, &one) };
        limbs64_to_be_bytes(&out)
    }

    #[target_feature(enable = "bmi2,adx")]
    pub(super) unsafe fn dh_shared_bmi2(
        peer_pub: &DhPublic,
        priv_exp: &DhSecret,
    ) -> [u8; DH_BYTES] {
        let params = &*PARAMS_64;
        let x = unsafe { mont_mul_64(&u2048_to_limbs64(&peer_pub.0), &params.r2) };
        let mut tbl = [params.one; 16];
        tbl[1] = x;
        for k in 2..16 {
            tbl[k] = if (k & 1) == 0 {
                unsafe { mont_sqr_64(&tbl[k >> 1]) }
            } else {
                unsafe { mont_mul_64(&tbl[k - 1], &x) }
            };
        }
        let bytes = priv_exp.0.to_be_bytes();
        let mut acc = ct_select_fe64(&tbl, bytes[0] >> 4);
        let mut first = true;
        for &b in bytes.as_slice() {
            for nib in [b >> 4, b & 0x0f] {
                if first {
                    first = false;
                    continue;
                }
                acc = unsafe { mont_sqr_64(&acc) };
                acc = unsafe { mont_sqr_64(&acc) };
                acc = unsafe { mont_sqr_64(&acc) };
                acc = unsafe { mont_sqr_64(&acc) };
                let picked = ct_select_fe64(&tbl, nib);
                acc = unsafe { mont_mul_64(&acc, &picked) };
            }
        }
        let mut one = [0u64; 32];
        one[0] = 1;
        let out = unsafe { mont_mul_64(&acc, &one) };
        limbs64_to_be_bytes(&out)
    }
}

mod fast_aead {
    use super::{NONCE_BYTES, xor_ctr_into_scalar};

    const SHA256_H0: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    const SHA256_K: [u32; 64] = [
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

    #[inline(always)]
    const fn s0(x: u32) -> u32 {
        x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)
    }
    #[inline(always)]
    const fn s1(x: u32) -> u32 {
        x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10)
    }
    #[inline(always)]
    const fn big_s0(x: u32) -> u32 {
        x.rotate_right(2) ^ x.rotate_right(13) ^ x.rotate_right(22)
    }
    #[inline(always)]
    const fn big_s1(x: u32) -> u32 {
        x.rotate_right(6) ^ x.rotate_right(11) ^ x.rotate_right(25)
    }

    const fn build_block2_kw() -> [u32; 64] {
        let mut w = [0u32; 64];
        w[15] = 448;
        let mut i = 16;
        while i < 64 {
            w[i] = w[i - 16]
                .wrapping_add(s0(w[i - 15]))
                .wrapping_add(w[i - 7])
                .wrapping_add(s1(w[i - 2]));
            i += 1;
        }
        let mut kw = [0u32; 64];
        let mut j = 0;
        while j < 64 {
            kw[j] = w[j].wrapping_add(SHA256_K[j]);
            j += 1;
        }
        kw
    }

    const BLOCK2_KW: [u32; 64] = build_block2_kw();

    fn sha256_compress_scalar(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(block[4 * i..4 * i + 4].try_into().unwrap());
        }
        for i in 16..64 {
            w[i] = w[i - 16]
                .wrapping_add(s0(w[i - 15]))
                .wrapping_add(w[i - 7])
                .wrapping_add(s1(w[i - 2]));
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for i in 0..64 {
            let t1 = h
                .wrapping_add(big_s1(e))
                .wrapping_add((e & f) ^ (!e & g))
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let t2 = big_s0(a).wrapping_add((a & b) ^ (a & c) ^ (b & c));
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *s = s.wrapping_add(v);
        }
    }

    pub(super) fn hmac_key_states(km: &[u8; 32]) -> ([u32; 8], [u32; 8]) {
        let (mut ipad, mut opad) = ([0x36u8; 64], [0x5cu8; 64]);
        for i in 0..32 {
            ipad[i] ^= km[i];
            opad[i] ^= km[i];
        }
        let (mut si, mut so) = (SHA256_H0, SHA256_H0);
        sha256_compress_scalar(&mut si, &ipad);
        sha256_compress_scalar(&mut so, &opad);
        (si, so)
    }

    #[cfg(target_arch = "x86_64")]
    struct Block1Prefix {
        w: [u32; 16],
        s13: [u32; 8],
        w16: u32,
        w17: u32,
        w18: u32,
        w19: u32,
        c20: u32,
        w21: u32,
        c22: u32,
        w23: u32,
    }

    #[cfg(target_arch = "x86_64")]
    impl Block1Prefix {
        fn new(key: &[u8; 32], nonce: &[u8; NONCE_BYTES], ctr_hi: u32) -> Self {
            let mut w = [0u32; 16];
            for i in 0..8 {
                w[i] = u32::from_be_bytes(key[4 * i..4 * i + 4].try_into().unwrap());
            }
            for i in 0..4 {
                w[8 + i] = u32::from_be_bytes(nonce[4 * i..4 * i + 4].try_into().unwrap());
            }
            w[12] = ctr_hi;
            w[14] = 0x8000_0000;
            let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = SHA256_H0;
            for i in 0..13 {
                let t1 = h
                    .wrapping_add(big_s1(e))
                    .wrapping_add((e & f) ^ (!e & g))
                    .wrapping_add(SHA256_K[i])
                    .wrapping_add(w[i]);
                let t2 = big_s0(a).wrapping_add((a & b) ^ (a & c) ^ (b & c));
                h = g;
                g = f;
                f = e;
                e = d.wrapping_add(t1);
                d = c;
                c = b;
                b = a;
                a = t1.wrapping_add(t2);
            }
            let w16 = w[0]
                .wrapping_add(s0(w[1]))
                .wrapping_add(w[9])
                .wrapping_add(s1(w[14]));
            let w17 = w[1]
                .wrapping_add(s0(w[2]))
                .wrapping_add(w[10])
                .wrapping_add(s1(w[15]));
            let w18 = w[2]
                .wrapping_add(s0(w[3]))
                .wrapping_add(w[11])
                .wrapping_add(s1(w16));
            let w19 = w[3]
                .wrapping_add(s0(w[4]))
                .wrapping_add(w[12])
                .wrapping_add(s1(w17));
            let c20 = w[4].wrapping_add(s0(w[5])).wrapping_add(s1(w18));
            let w21 = w[5]
                .wrapping_add(s0(w[6]))
                .wrapping_add(w[14])
                .wrapping_add(s1(w19));
            let c22 = w[6].wrapping_add(s0(w[7])).wrapping_add(w[15]);
            let w23 = w[7]
                .wrapping_add(s0(w[8]))
                .wrapping_add(w16)
                .wrapping_add(s1(w21));
            Self {
                w,
                s13: [a, b, c, d, e, f, g, h],
                w16,
                w17,
                w18,
                w19,
                c20,
                w21,
                c22,
                w23,
            }
        }
    }

    pub(super) fn xor_ctr_dispatch(
        key: &[u8; 32],
        nonce: &[u8; NONCE_BYTES],
        src: &[u8],
        dst: &mut [u8],
    ) {
        let mut offset = 0usize;
        #[cfg(target_arch = "x86_64")]
        {
            if src.len() >= 512
                && std::arch::is_x86_feature_detected!("avx512f")
                && std::arch::is_x86_feature_detected!("avx512bw")
            {
                offset = unsafe { xor_ctr_avx512(key, nonce, src, dst) };
            } else if src.len() >= 256 && std::arch::is_x86_feature_detected!("avx2") {
                offset = unsafe { xor_ctr_avx2(key, nonce, src, dst) };
            }
        }
        if offset < src.len() {
            xor_ctr_into_scalar(
                key,
                nonce,
                (offset / 32) as u64,
                &src[offset..],
                &mut dst[offset..],
            );
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx512f,avx512bw")]
    unsafe fn ctr_block16_avx512(p: &Block1Prefix, base_ctr: u32, src: &[u8], dst: &mut [u8]) {
        use core::arch::x86_64::*;
        macro_rules! round512 {
            ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $wk:expr) => {{
                let s1e = _mm512_ternarylogic_epi32(
                    _mm512_ror_epi32::<6>($e),
                    _mm512_ror_epi32::<11>($e),
                    _mm512_ror_epi32::<25>($e),
                    0x96,
                );
                let ch = _mm512_ternarylogic_epi32($e, $f, $g, 0xCA);
                let t1 = _mm512_add_epi32(_mm512_add_epi32($h, s1e), _mm512_add_epi32(ch, $wk));
                let s0a = _mm512_ternarylogic_epi32(
                    _mm512_ror_epi32::<2>($a),
                    _mm512_ror_epi32::<13>($a),
                    _mm512_ror_epi32::<22>($a),
                    0x96,
                );
                let maj = _mm512_ternarylogic_epi32($a, $b, $c, 0xE8);
                let t2 = _mm512_add_epi32(s0a, maj);
                $d = _mm512_add_epi32($d, t1);
                $h = _mm512_add_epi32(t1, t2);
            }};
        }
        macro_rules! msg_s0 {
            ($x:expr) => {
                _mm512_ternarylogic_epi32(
                    _mm512_ror_epi32::<7>($x),
                    _mm512_ror_epi32::<18>($x),
                    _mm512_srli_epi32::<3>($x),
                    0x96,
                )
            };
        }
        macro_rules! msg_s1 {
            ($x:expr) => {
                _mm512_ternarylogic_epi32(
                    _mm512_ror_epi32::<17>($x),
                    _mm512_ror_epi32::<19>($x),
                    _mm512_srli_epi32::<10>($x),
                    0x96,
                )
            };
        }

        // Counter offsets ordered so 8x vpermt2q emits linear [0..16] without extra shuffles.
        let lane_offs = _mm512_setr_epi32(0, 2, 4, 6, 1, 3, 5, 7, 8, 10, 12, 14, 9, 11, 13, 15);
        let ctr = _mm512_add_epi32(_mm512_set1_epi32(base_ctr as i32), lane_offs);

        let mut w = [_mm512_setzero_si512(); 16];
        w[13] = ctr;
        w[14] = _mm512_set1_epi32(0x8000_0000u32 as i32);
        w[15] = _mm512_setzero_si512();
        w[0] = _mm512_set1_epi32(p.w16 as i32);
        w[1] = _mm512_set1_epi32(p.w17 as i32);
        w[2] = _mm512_set1_epi32(p.w18 as i32);
        w[3] = _mm512_set1_epi32(p.w19 as i32);
        let w20 = _mm512_add_epi32(_mm512_set1_epi32(p.c20 as i32), ctr);
        w[4] = w20;
        w[5] = _mm512_set1_epi32(p.w21 as i32);
        let w22 = _mm512_add_epi32(_mm512_set1_epi32(p.c22 as i32), msg_s1!(w20));
        w[6] = w22;
        w[7] = _mm512_set1_epi32(p.w23 as i32);
        // Pre-fill w[8..13] = W[8..13] from p.w so W[24..29] can read w[r & 15] directly.
        for i in 8..13 {
            w[i] = _mm512_set1_epi32(p.w[i] as i32);
        }

        let mut a = _mm512_set1_epi32(p.s13[0] as i32);
        let mut b = _mm512_set1_epi32(p.s13[1] as i32);
        let mut c = _mm512_set1_epi32(p.s13[2] as i32);
        let mut d = _mm512_set1_epi32(p.s13[3] as i32);
        let mut e = _mm512_set1_epi32(p.s13[4] as i32);
        let mut f = _mm512_set1_epi32(p.s13[5] as i32);
        let mut g = _mm512_set1_epi32(p.s13[6] as i32);
        let mut h = _mm512_set1_epi32(p.s13[7] as i32);

        // Rounds 13..24 (using precomputed w[13..16] and w[0..8]=W[16..24]).
        round512!(
            a,
            b,
            c,
            d,
            e,
            f,
            g,
            h,
            _mm512_add_epi32(w[13], _mm512_set1_epi32(SHA256_K[13] as i32))
        );
        round512!(
            h,
            a,
            b,
            c,
            d,
            e,
            f,
            g,
            _mm512_set1_epi32(0x8000_0000u32.wrapping_add(SHA256_K[14]) as i32)
        );
        round512!(
            g,
            h,
            a,
            b,
            c,
            d,
            e,
            f,
            _mm512_set1_epi32(SHA256_K[15] as i32)
        );
        round512!(
            f,
            g,
            h,
            a,
            b,
            c,
            d,
            e,
            _mm512_set1_epi32(p.w16.wrapping_add(SHA256_K[16]) as i32)
        );
        round512!(
            e,
            f,
            g,
            h,
            a,
            b,
            c,
            d,
            _mm512_set1_epi32(p.w17.wrapping_add(SHA256_K[17]) as i32)
        );
        round512!(
            d,
            e,
            f,
            g,
            h,
            a,
            b,
            c,
            _mm512_set1_epi32(p.w18.wrapping_add(SHA256_K[18]) as i32)
        );
        round512!(
            c,
            d,
            e,
            f,
            g,
            h,
            a,
            b,
            _mm512_set1_epi32(p.w19.wrapping_add(SHA256_K[19]) as i32)
        );
        round512!(
            b,
            c,
            d,
            e,
            f,
            g,
            h,
            a,
            _mm512_add_epi32(w[4], _mm512_set1_epi32(SHA256_K[20] as i32))
        );
        round512!(
            a,
            b,
            c,
            d,
            e,
            f,
            g,
            h,
            _mm512_set1_epi32(p.w21.wrapping_add(SHA256_K[21]) as i32)
        );
        round512!(
            h,
            a,
            b,
            c,
            d,
            e,
            f,
            g,
            _mm512_add_epi32(w[6], _mm512_set1_epi32(SHA256_K[22] as i32))
        );
        round512!(
            g,
            h,
            a,
            b,
            c,
            d,
            e,
            f,
            _mm512_set1_epi32(p.w23.wrapping_add(SHA256_K[23]) as i32)
        );

        // Rounds 24..64: rolling 16-slot schedule w[r & 15].
        macro_rules! sched_round512 {
            ($r:expr, $a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident) => {{
                let idx = $r & 15;
                let nw = _mm512_add_epi32(
                    _mm512_add_epi32(w[idx], msg_s0!(w[($r - 15) & 15])),
                    _mm512_add_epi32(w[($r - 7) & 15], msg_s1!(w[($r - 2) & 15])),
                );
                w[idx] = nw;
                let wk = _mm512_add_epi32(nw, _mm512_set1_epi32(SHA256_K[$r] as i32));
                round512!($a, $b, $c, $d, $e, $f, $g, $h, wk);
            }};
        }
        let mut r = 24usize;
        while r < 64 {
            sched_round512!(r, f, g, h, a, b, c, d, e);
            sched_round512!(r + 1, e, f, g, h, a, b, c, d);
            sched_round512!(r + 2, d, e, f, g, h, a, b, c);
            sched_round512!(r + 3, c, d, e, f, g, h, a, b);
            sched_round512!(r + 4, b, c, d, e, f, g, h, a);
            sched_round512!(r + 5, a, b, c, d, e, f, g, h);
            sched_round512!(r + 6, h, a, b, c, d, e, f, g);
            sched_round512!(r + 7, g, h, a, b, c, d, e, f);
            r += 8;
        }
        // After round 63 (which wrote to `f`), the rotated state is (f, g, h, a, b, c, d, e).
        // Wait: trace rotation! Round 23 ended with (f, g, h, a, b, c, d, e) -> round 24 takes f..e ->
        // round 31 ends with (f, g, h, a, b, c, d, e) -> round 63 ends with (f, g, h, a, b, c, d, e)!
        let mut h0 = _mm512_add_epi32(f, _mm512_set1_epi32(SHA256_H0[0] as i32));
        let mut h1 = _mm512_add_epi32(g, _mm512_set1_epi32(SHA256_H0[1] as i32));
        let mut h2 = _mm512_add_epi32(h, _mm512_set1_epi32(SHA256_H0[2] as i32));
        let mut h3 = _mm512_add_epi32(a, _mm512_set1_epi32(SHA256_H0[3] as i32));
        let mut h4 = _mm512_add_epi32(b, _mm512_set1_epi32(SHA256_H0[4] as i32));
        let mut h5 = _mm512_add_epi32(c, _mm512_set1_epi32(SHA256_H0[5] as i32));
        let mut h6 = _mm512_add_epi32(d, _mm512_set1_epi32(SHA256_H0[6] as i32));
        let mut h7 = _mm512_add_epi32(e, _mm512_set1_epi32(SHA256_H0[7] as i32));

        // Block 2: 100% constant schedule BLOCK2_KW[0..64].
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h) =
            (h0, h1, h2, h3, h4, h5, h6, h7);
        let mut r2 = 0usize;
        while r2 < 64 {
            round512!(
                a,
                b,
                c,
                d,
                e,
                f,
                g,
                h,
                _mm512_set1_epi32(BLOCK2_KW[r2] as i32)
            );
            round512!(
                h,
                a,
                b,
                c,
                d,
                e,
                f,
                g,
                _mm512_set1_epi32(BLOCK2_KW[r2 + 1] as i32)
            );
            round512!(
                g,
                h,
                a,
                b,
                c,
                d,
                e,
                f,
                _mm512_set1_epi32(BLOCK2_KW[r2 + 2] as i32)
            );
            round512!(
                f,
                g,
                h,
                a,
                b,
                c,
                d,
                e,
                _mm512_set1_epi32(BLOCK2_KW[r2 + 3] as i32)
            );
            round512!(
                e,
                f,
                g,
                h,
                a,
                b,
                c,
                d,
                _mm512_set1_epi32(BLOCK2_KW[r2 + 4] as i32)
            );
            round512!(
                d,
                e,
                f,
                g,
                h,
                a,
                b,
                c,
                _mm512_set1_epi32(BLOCK2_KW[r2 + 5] as i32)
            );
            round512!(
                c,
                d,
                e,
                f,
                g,
                h,
                a,
                b,
                _mm512_set1_epi32(BLOCK2_KW[r2 + 6] as i32)
            );
            round512!(
                b,
                c,
                d,
                e,
                f,
                g,
                h,
                a,
                _mm512_set1_epi32(BLOCK2_KW[r2 + 7] as i32)
            );
            r2 += 8;
        }
        h0 = _mm512_add_epi32(h0, a);
        h1 = _mm512_add_epi32(h1, b);
        h2 = _mm512_add_epi32(h2, c);
        h3 = _mm512_add_epi32(h3, d);
        h4 = _mm512_add_epi32(h4, e);
        h5 = _mm512_add_epi32(h5, f);
        h6 = _mm512_add_epi32(h6, g);
        h7 = _mm512_add_epi32(h7, h);

        // Byte-swap each u32 to big-endian bytes and transpose 8x16 -> 8 contiguous 64-byte chunks.
        let bswap = _mm512_set4_epi32(0x0c0d_0e0f, 0x0809_0a0b, 0x0405_0607, 0x0001_0203);
        let s0 = _mm512_shuffle_epi8(h0, bswap);
        let s1 = _mm512_shuffle_epi8(h1, bswap);
        let s2 = _mm512_shuffle_epi8(h2, bswap);
        let s3 = _mm512_shuffle_epi8(h3, bswap);
        let s4 = _mm512_shuffle_epi8(h4, bswap);
        let s5 = _mm512_shuffle_epi8(h5, bswap);
        let s6 = _mm512_shuffle_epi8(h6, bswap);
        let s7 = _mm512_shuffle_epi8(h7, bswap);

        let u0 = _mm512_unpacklo_epi32(s0, s1);
        let u1 = _mm512_unpackhi_epi32(s0, s1);
        let u2 = _mm512_unpacklo_epi32(s2, s3);
        let u3 = _mm512_unpackhi_epi32(s2, s3);
        let u4 = _mm512_unpacklo_epi32(s4, s5);
        let u5 = _mm512_unpackhi_epi32(s4, s5);
        let u6 = _mm512_unpacklo_epi32(s6, s7);
        let u7 = _mm512_unpackhi_epi32(s6, s7);

        let v0 = _mm512_unpacklo_epi64(u0, u2);
        let v1 = _mm512_unpackhi_epi64(u0, u2);
        let v2 = _mm512_unpacklo_epi64(u1, u3);
        let v3 = _mm512_unpackhi_epi64(u1, u3);
        let v4 = _mm512_unpacklo_epi64(u4, u6);
        let v5 = _mm512_unpackhi_epi64(u4, u6);
        let v6 = _mm512_unpacklo_epi64(u5, u7);
        let v7 = _mm512_unpackhi_epi64(u5, u7);

        let idx_lo = _mm512_setr_epi64(0, 1, 8, 9, 2, 3, 10, 11);
        let idx_hi = _mm512_setr_epi64(4, 5, 12, 13, 6, 7, 14, 15);
        let ks = [
            _mm512_permutex2var_epi64(v0, idx_lo, v4),
            _mm512_permutex2var_epi64(v1, idx_lo, v5),
            _mm512_permutex2var_epi64(v2, idx_lo, v6),
            _mm512_permutex2var_epi64(v3, idx_lo, v7),
            _mm512_permutex2var_epi64(v0, idx_hi, v4),
            _mm512_permutex2var_epi64(v1, idx_hi, v5),
            _mm512_permutex2var_epi64(v2, idx_hi, v6),
            _mm512_permutex2var_epi64(v3, idx_hi, v7),
        ];
        let sp = src.as_ptr();
        let dp = dst.as_mut_ptr();
        for (k, &kv) in ks.iter().enumerate() {
            unsafe {
                let sv = _mm512_loadu_si512(sp.add(k * 64).cast());
                _mm512_storeu_si512(dp.add(k * 64).cast(), _mm512_xor_si512(sv, kv));
            }
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx512f,avx512bw")]
    unsafe fn xor_ctr_avx512(
        key: &[u8; 32],
        nonce: &[u8; NONCE_BYTES],
        src: &[u8],
        dst: &mut [u8],
    ) -> usize {
        let prefix = Block1Prefix::new(key, nonce, 0);
        let mut offset = 0usize;
        let mut block = 0u64;
        while offset + 512 <= src.len() && block <= (u32::MAX as u64 - 16) {
            unsafe {
                ctr_block16_avx512(
                    &prefix,
                    block as u32,
                    &src[offset..offset + 512],
                    &mut dst[offset..offset + 512],
                );
            }
            offset += 512;
            block += 16;
        }
        offset
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn xor_ctr_avx2(
        key: &[u8; 32],
        nonce: &[u8; NONCE_BYTES],
        src: &[u8],
        dst: &mut [u8],
    ) -> usize {
        use core::arch::x86_64::*;
        macro_rules! ror256 {
            ($x:expr, $n:literal) => {
                _mm256_or_si256(
                    _mm256_srli_epi32::<$n>($x),
                    _mm256_slli_epi32::<{ 32 - $n }>($x),
                )
            };
        }
        macro_rules! round256 {
            ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $wk:expr) => {{
                let s1e = _mm256_xor_si256(
                    _mm256_xor_si256(ror256!($e, 6), ror256!($e, 11)),
                    ror256!($e, 25),
                );
                let ch = _mm256_xor_si256(_mm256_and_si256($e, $f), _mm256_andnot_si256($e, $g));
                let t1 = _mm256_add_epi32(_mm256_add_epi32($h, s1e), _mm256_add_epi32(ch, $wk));
                let s0a = _mm256_xor_si256(
                    _mm256_xor_si256(ror256!($a, 2), ror256!($a, 13)),
                    ror256!($a, 22),
                );
                let maj = _mm256_or_si256(
                    _mm256_and_si256($a, $b),
                    _mm256_and_si256($c, _mm256_xor_si256($a, $b)),
                );
                let t2 = _mm256_add_epi32(s0a, maj);
                $d = _mm256_add_epi32($d, t1);
                $h = _mm256_add_epi32(t1, t2);
            }};
        }
        macro_rules! msg_s0_256 {
            ($x:expr) => {
                _mm256_xor_si256(
                    _mm256_xor_si256(ror256!($x, 7), ror256!($x, 18)),
                    _mm256_srli_epi32::<3>($x),
                )
            };
        }
        macro_rules! msg_s1_256 {
            ($x:expr) => {
                _mm256_xor_si256(
                    _mm256_xor_si256(ror256!($x, 17), ror256!($x, 19)),
                    _mm256_srli_epi32::<10>($x),
                )
            };
        }

        let p = Block1Prefix::new(key, nonce, 0);
        let lane_offs = _mm256_setr_epi32(0, 1, 2, 3, 4, 5, 6, 7);
        let bswap = _mm256_setr_epi8(
            3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12, 3, 2, 1, 0, 7, 6, 5, 4, 11, 10,
            9, 8, 15, 14, 13, 12,
        );
        let mut offset = 0usize;
        let mut block = 0u64;
        while offset + 256 <= src.len() && block <= (u32::MAX as u64 - 8) {
            let ctr = _mm256_add_epi32(_mm256_set1_epi32(block as i32), lane_offs);
            let mut w = [_mm256_setzero_si256(); 16];
            w[13] = ctr;
            w[14] = _mm256_set1_epi32(0x8000_0000u32 as i32);
            w[0] = _mm256_set1_epi32(p.w16 as i32);
            w[1] = _mm256_set1_epi32(p.w17 as i32);
            w[2] = _mm256_set1_epi32(p.w18 as i32);
            w[3] = _mm256_set1_epi32(p.w19 as i32);
            let w20 = _mm256_add_epi32(_mm256_set1_epi32(p.c20 as i32), ctr);
            w[4] = w20;
            w[5] = _mm256_set1_epi32(p.w21 as i32);
            w[6] = _mm256_add_epi32(_mm256_set1_epi32(p.c22 as i32), msg_s1_256!(w20));
            w[7] = _mm256_set1_epi32(p.w23 as i32);
            for i in 8..13 {
                w[i] = _mm256_set1_epi32(p.w[i] as i32);
            }

            let mut a = _mm256_set1_epi32(p.s13[0] as i32);
            let mut b = _mm256_set1_epi32(p.s13[1] as i32);
            let mut c = _mm256_set1_epi32(p.s13[2] as i32);
            let mut d = _mm256_set1_epi32(p.s13[3] as i32);
            let mut e = _mm256_set1_epi32(p.s13[4] as i32);
            let mut f = _mm256_set1_epi32(p.s13[5] as i32);
            let mut g = _mm256_set1_epi32(p.s13[6] as i32);
            let mut h = _mm256_set1_epi32(p.s13[7] as i32);

            round256!(
                a,
                b,
                c,
                d,
                e,
                f,
                g,
                h,
                _mm256_add_epi32(w[13], _mm256_set1_epi32(SHA256_K[13] as i32))
            );
            round256!(
                h,
                a,
                b,
                c,
                d,
                e,
                f,
                g,
                _mm256_set1_epi32(0x8000_0000u32.wrapping_add(SHA256_K[14]) as i32)
            );
            round256!(
                g,
                h,
                a,
                b,
                c,
                d,
                e,
                f,
                _mm256_set1_epi32(SHA256_K[15] as i32)
            );
            round256!(
                f,
                g,
                h,
                a,
                b,
                c,
                d,
                e,
                _mm256_set1_epi32(p.w16.wrapping_add(SHA256_K[16]) as i32)
            );
            round256!(
                e,
                f,
                g,
                h,
                a,
                b,
                c,
                d,
                _mm256_set1_epi32(p.w17.wrapping_add(SHA256_K[17]) as i32)
            );
            round256!(
                d,
                e,
                f,
                g,
                h,
                a,
                b,
                c,
                _mm256_set1_epi32(p.w18.wrapping_add(SHA256_K[18]) as i32)
            );
            round256!(
                c,
                d,
                e,
                f,
                g,
                h,
                a,
                b,
                _mm256_set1_epi32(p.w19.wrapping_add(SHA256_K[19]) as i32)
            );
            round256!(
                b,
                c,
                d,
                e,
                f,
                g,
                h,
                a,
                _mm256_add_epi32(w[4], _mm256_set1_epi32(SHA256_K[20] as i32))
            );
            round256!(
                a,
                b,
                c,
                d,
                e,
                f,
                g,
                h,
                _mm256_set1_epi32(p.w21.wrapping_add(SHA256_K[21]) as i32)
            );
            round256!(
                h,
                a,
                b,
                c,
                d,
                e,
                f,
                g,
                _mm256_add_epi32(w[6], _mm256_set1_epi32(SHA256_K[22] as i32))
            );
            round256!(
                g,
                h,
                a,
                b,
                c,
                d,
                e,
                f,
                _mm256_set1_epi32(p.w23.wrapping_add(SHA256_K[23]) as i32)
            );

            macro_rules! sched_round256 {
                ($r:expr, $a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident) => {{
                    let idx = $r & 15;
                    let nw = _mm256_add_epi32(
                        _mm256_add_epi32(w[idx], msg_s0_256!(w[($r - 15) & 15])),
                        _mm256_add_epi32(w[($r - 7) & 15], msg_s1_256!(w[($r - 2) & 15])),
                    );
                    w[idx] = nw;
                    let wk = _mm256_add_epi32(nw, _mm256_set1_epi32(SHA256_K[$r] as i32));
                    round256!($a, $b, $c, $d, $e, $f, $g, $h, wk);
                }};
            }
            let mut r = 24usize;
            while r < 64 {
                sched_round256!(r, f, g, h, a, b, c, d, e);
                sched_round256!(r + 1, e, f, g, h, a, b, c, d);
                sched_round256!(r + 2, d, e, f, g, h, a, b, c);
                sched_round256!(r + 3, c, d, e, f, g, h, a, b);
                sched_round256!(r + 4, b, c, d, e, f, g, h, a);
                sched_round256!(r + 5, a, b, c, d, e, f, g, h);
                sched_round256!(r + 6, h, a, b, c, d, e, f, g);
                sched_round256!(r + 7, g, h, a, b, c, d, e, f);
                r += 8;
            }
            let h0 = _mm256_add_epi32(f, _mm256_set1_epi32(SHA256_H0[0] as i32));
            let h1 = _mm256_add_epi32(g, _mm256_set1_epi32(SHA256_H0[1] as i32));
            let h2 = _mm256_add_epi32(h, _mm256_set1_epi32(SHA256_H0[2] as i32));
            let h3 = _mm256_add_epi32(a, _mm256_set1_epi32(SHA256_H0[3] as i32));
            let h4 = _mm256_add_epi32(b, _mm256_set1_epi32(SHA256_H0[4] as i32));
            let h5 = _mm256_add_epi32(c, _mm256_set1_epi32(SHA256_H0[5] as i32));
            let h6 = _mm256_add_epi32(d, _mm256_set1_epi32(SHA256_H0[6] as i32));
            let h7 = _mm256_add_epi32(e, _mm256_set1_epi32(SHA256_H0[7] as i32));

            let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h) =
                (h0, h1, h2, h3, h4, h5, h6, h7);
            let mut r2 = 0usize;
            while r2 < 64 {
                round256!(
                    a,
                    b,
                    c,
                    d,
                    e,
                    f,
                    g,
                    h,
                    _mm256_set1_epi32(BLOCK2_KW[r2] as i32)
                );
                round256!(
                    h,
                    a,
                    b,
                    c,
                    d,
                    e,
                    f,
                    g,
                    _mm256_set1_epi32(BLOCK2_KW[r2 + 1] as i32)
                );
                round256!(
                    g,
                    h,
                    a,
                    b,
                    c,
                    d,
                    e,
                    f,
                    _mm256_set1_epi32(BLOCK2_KW[r2 + 2] as i32)
                );
                round256!(
                    f,
                    g,
                    h,
                    a,
                    b,
                    c,
                    d,
                    e,
                    _mm256_set1_epi32(BLOCK2_KW[r2 + 3] as i32)
                );
                round256!(
                    e,
                    f,
                    g,
                    h,
                    a,
                    b,
                    c,
                    d,
                    _mm256_set1_epi32(BLOCK2_KW[r2 + 4] as i32)
                );
                round256!(
                    d,
                    e,
                    f,
                    g,
                    h,
                    a,
                    b,
                    c,
                    _mm256_set1_epi32(BLOCK2_KW[r2 + 5] as i32)
                );
                round256!(
                    c,
                    d,
                    e,
                    f,
                    g,
                    h,
                    a,
                    b,
                    _mm256_set1_epi32(BLOCK2_KW[r2 + 6] as i32)
                );
                round256!(
                    b,
                    c,
                    d,
                    e,
                    f,
                    g,
                    h,
                    a,
                    _mm256_set1_epi32(BLOCK2_KW[r2 + 7] as i32)
                );
                r2 += 8;
            }
            let s0 = _mm256_shuffle_epi8(_mm256_add_epi32(h0, a), bswap);
            let s1 = _mm256_shuffle_epi8(_mm256_add_epi32(h1, b), bswap);
            let s2 = _mm256_shuffle_epi8(_mm256_add_epi32(h2, c), bswap);
            let s3 = _mm256_shuffle_epi8(_mm256_add_epi32(h3, d), bswap);
            let s4 = _mm256_shuffle_epi8(_mm256_add_epi32(h4, e), bswap);
            let s5 = _mm256_shuffle_epi8(_mm256_add_epi32(h5, f), bswap);
            let s6 = _mm256_shuffle_epi8(_mm256_add_epi32(h6, g), bswap);
            let s7 = _mm256_shuffle_epi8(_mm256_add_epi32(h7, h), bswap);

            let u0 = _mm256_unpacklo_epi32(s0, s1);
            let u1 = _mm256_unpackhi_epi32(s0, s1);
            let u2 = _mm256_unpacklo_epi32(s2, s3);
            let u3 = _mm256_unpackhi_epi32(s2, s3);
            let u4 = _mm256_unpacklo_epi32(s4, s5);
            let u5 = _mm256_unpackhi_epi32(s4, s5);
            let u6 = _mm256_unpacklo_epi32(s6, s7);
            let u7 = _mm256_unpackhi_epi32(s6, s7);

            let v0 = _mm256_unpacklo_epi64(u0, u2);
            let v1 = _mm256_unpackhi_epi64(u0, u2);
            let v2 = _mm256_unpacklo_epi64(u1, u3);
            let v3 = _mm256_unpackhi_epi64(u1, u3);
            let v4 = _mm256_unpacklo_epi64(u4, u6);
            let v5 = _mm256_unpackhi_epi64(u4, u6);
            let v6 = _mm256_unpacklo_epi64(u5, u7);
            let v7 = _mm256_unpackhi_epi64(u5, u7);

            let ks = [
                _mm256_permute2x128_si256::<0x20>(v0, v4),
                _mm256_permute2x128_si256::<0x20>(v1, v5),
                _mm256_permute2x128_si256::<0x20>(v2, v6),
                _mm256_permute2x128_si256::<0x20>(v3, v7),
                _mm256_permute2x128_si256::<0x31>(v0, v4),
                _mm256_permute2x128_si256::<0x31>(v1, v5),
                _mm256_permute2x128_si256::<0x31>(v2, v6),
                _mm256_permute2x128_si256::<0x31>(v3, v7),
            ];
            let sp = unsafe { src.as_ptr().add(offset) };
            let dp = unsafe { dst.as_mut_ptr().add(offset) };
            for (k, &kv) in ks.iter().enumerate() {
                unsafe {
                    let sv = _mm256_loadu_si256(sp.add(k * 32).cast());
                    _mm256_storeu_si256(dp.add(k * 32).cast(), _mm256_xor_si256(sv, kv));
                }
            }
            offset += 256;
            block += 8;
        }
        offset
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "sha,sse4.1,ssse3")]
    unsafe fn sha_ni_compress_blocks(state: &mut [u32; 8], blocks: &[u8]) {
        use core::arch::x86_64::*;
        let shuf = _mm_setr_epi8(3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12);
        let mut state0 = _mm_set_epi32(
            state[0] as i32,
            state[1] as i32,
            state[4] as i32,
            state[5] as i32,
        );
        let mut state1 = _mm_set_epi32(
            state[2] as i32,
            state[3] as i32,
            state[6] as i32,
            state[7] as i32,
        );
        for chunk in blocks.as_chunks::<64>().0 {
            let ptr = chunk.as_ptr();
            let abef_save = state0;
            let cdgh_save = state1;

            let mut msg0 = _mm_shuffle_epi8(unsafe { _mm_loadu_si128(ptr.cast()) }, shuf);
            let mut msg1 = _mm_shuffle_epi8(unsafe { _mm_loadu_si128(ptr.add(16).cast()) }, shuf);
            let mut msg2 = _mm_shuffle_epi8(unsafe { _mm_loadu_si128(ptr.add(32).cast()) }, shuf);
            let mut msg3 = _mm_shuffle_epi8(unsafe { _mm_loadu_si128(ptr.add(48).cast()) }, shuf);

            macro_rules! k4 {
                ($i:expr) => {
                    _mm_setr_epi32(
                        SHA256_K[$i] as i32,
                        SHA256_K[$i + 1] as i32,
                        SHA256_K[$i + 2] as i32,
                        SHA256_K[$i + 3] as i32,
                    )
                };
            }
            macro_rules! rnd4 {
                ($m:expr, $k:expr) => {{
                    let msg = _mm_add_epi32($m, $k);
                    state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
                    let msg = _mm_shuffle_epi32::<0x0E>(msg);
                    state0 = _mm_sha256rnds2_epu32(state0, state1, msg);
                }};
            }
            macro_rules! sched_step {
                ($m0:ident, $m1:ident, $m2:ident, $m3:ident) => {{
                    $m0 = _mm_sha256msg1_epu32($m0, $m1);
                    let tmp = _mm_alignr_epi8::<4>($m3, $m2);
                    $m0 = _mm_add_epi32($m0, tmp);
                    $m0 = _mm_sha256msg2_epu32($m0, $m3);
                }};
            }

            // Rounds 0..16
            rnd4!(msg0, k4!(0));
            rnd4!(msg1, k4!(4));
            rnd4!(msg2, k4!(8));
            rnd4!(msg3, k4!(12));
            // Rounds 16..64
            let mut r = 16usize;
            while r < 64 {
                sched_step!(msg0, msg1, msg2, msg3);
                rnd4!(msg0, k4!(r));
                sched_step!(msg1, msg2, msg3, msg0);
                rnd4!(msg1, k4!(r + 4));
                sched_step!(msg2, msg3, msg0, msg1);
                rnd4!(msg2, k4!(r + 8));
                sched_step!(msg3, msg0, msg1, msg2);
                rnd4!(msg3, k4!(r + 12));
                r += 16;
            }

            state0 = _mm_add_epi32(state0, abef_save);
            state1 = _mm_add_epi32(state1, cdgh_save);
        }
        let mut s0_arr = [0i32; 4];
        let mut s1_arr = [0i32; 4];
        unsafe {
            _mm_storeu_si128(s0_arr.as_mut_ptr().cast(), state0);
            _mm_storeu_si128(s1_arr.as_mut_ptr().cast(), state1);
        }
        state[0] = s0_arr[3] as u32;
        state[1] = s0_arr[2] as u32;
        state[2] = s1_arr[3] as u32;
        state[3] = s1_arr[2] as u32;
        state[4] = s0_arr[1] as u32;
        state[5] = s0_arr[0] as u32;
        state[6] = s1_arr[1] as u32;
        state[7] = s1_arr[0] as u32;
    }

    #[cfg(target_arch = "x86_64")]
    struct ShaNiHasher {
        state: [u32; 8],
        buf: [u8; 64],
        buf_len: usize,
        total_bytes: u64,
    }

    #[cfg(target_arch = "x86_64")]
    impl ShaNiHasher {
        fn from_ipad(ipad_state: &[u32; 8]) -> Self {
            Self {
                state: *ipad_state,
                buf: [0u8; 64],
                buf_len: 0,
                total_bytes: 64,
            }
        }

        #[target_feature(enable = "sha,sse4.1,ssse3")]
        unsafe fn update(&mut self, mut data: &[u8]) {
            self.total_bytes += data.len() as u64;
            if self.buf_len > 0 {
                let take = (64 - self.buf_len).min(data.len());
                self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
                self.buf_len += take;
                data = &data[take..];
                if self.buf_len == 64 {
                    unsafe { sha_ni_compress_blocks(&mut self.state, &self.buf) };
                    self.buf_len = 0;
                }
            }
            let full = data.len() & !63;
            if full > 0 {
                unsafe { sha_ni_compress_blocks(&mut self.state, &data[..full]) };
                data = &data[full..];
            }
            if !data.is_empty() {
                self.buf[..data.len()].copy_from_slice(data);
                self.buf_len = data.len();
            }
        }

        #[target_feature(enable = "sha,sse4.1,ssse3")]
        unsafe fn finalize_hmac(mut self, opad_state: &[u32; 8]) -> [u8; 32] {
            let bit_len = self.total_bytes * 8;
            self.buf[self.buf_len] = 0x80;
            self.buf_len += 1;
            if self.buf_len > 56 {
                self.buf[self.buf_len..64].fill(0);
                unsafe { sha_ni_compress_blocks(&mut self.state, &self.buf) };
                self.buf_len = 0;
            }
            self.buf[self.buf_len..56].fill(0);
            self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
            unsafe { sha_ni_compress_blocks(&mut self.state, &self.buf) };

            let mut outer_block = [0u8; 64];
            for i in 0..8 {
                outer_block[4 * i..4 * i + 4].copy_from_slice(&self.state[i].to_be_bytes());
            }
            outer_block[32] = 0x80;
            outer_block[56..64].copy_from_slice(&(96u64 * 8).to_be_bytes());
            let mut outer = *opad_state;
            unsafe { sha_ni_compress_blocks(&mut outer, &outer_block) };
            let mut out = [0u8; 32];
            for i in 0..8 {
                out[4 * i..4 * i + 4].copy_from_slice(&outer[i].to_be_bytes());
            }
            out
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "sha,sse4.1,ssse3")]
    pub(super) unsafe fn hmac_sha_ni(
        ipad_state: &[u32; 8],
        opad_state: &[u32; 8],
        parts: &[&[u8]],
    ) -> [u8; 32] {
        let mut h = ShaNiHasher::from_ipad(ipad_state);
        for p in parts {
            unsafe { h.update(p) };
        }
        unsafe { h.finalize_hmac(opad_state) }
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx512f,avx512bw,sha,sse4.1,ssse3")]
    pub(super) unsafe fn seal_fused_avx512_shani(
        ke: &[u8; 32],
        ipad_state: &[u32; 8],
        opad_state: &[u32; 8],
        aad: &[u8],
        nonce: &[u8; NONCE_BYTES],
        plaintext: &[u8],
        ct_out: &mut [u8],
    ) -> [u8; 32] {
        let mut h = ShaNiHasher::from_ipad(ipad_state);
        unsafe {
            h.update(aad);
            h.update(nonce);
        }
        let mut offset = 0usize;
        if plaintext.len() >= 512 {
            let prefix = Block1Prefix::new(ke, nonce, 0);
            let mut block = 0u64;
            while offset + 512 <= plaintext.len() && block <= (u32::MAX as u64 - 16) {
                unsafe {
                    ctr_block16_avx512(
                        &prefix,
                        block as u32,
                        &plaintext[offset..offset + 512],
                        &mut ct_out[offset..offset + 512],
                    );
                    h.update(&ct_out[offset..offset + 512]);
                }
                offset += 512;
                block += 16;
            }
        }
        if offset < plaintext.len() {
            xor_ctr_into_scalar(
                ke,
                nonce,
                (offset / 32) as u64,
                &plaintext[offset..],
                &mut ct_out[offset..],
            );
            unsafe { h.update(&ct_out[offset..]) };
        }
        unsafe { h.finalize_hmac(opad_state) }
    }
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

    #[test]
    fn fast_jacobi_matches_crypto_bigint_across_random_and_edges() {
        let to_i8 = |j: JacobiSymbol| match j {
            JacobiSymbol::One => 1i8,
            JacobiSymbol::MinusOne => -1i8,
            JacobiSymbol::Zero => 0i8,
        };
        let modulus = Modp2048::PARAMS.modulus();
        let p = U2048::from_be_hex(MODP2048_HEX);
        let mut edges = vec![
            U2048::ZERO,
            U2048::ONE,
            U2048::from_u8(2),
            U2048::from_u8(3),
            U2048::from_u8(5),
            U2048::from_u8(7),
            P_MINUS_ONE,
            P_MINUS_ONE.wrapping_sub(&U2048::ONE),
            p,
            p.wrapping_add(&U2048::ONE),
        ];
        for shift in [
            1u32, 2, 3, 7, 31, 32, 63, 64, 127, 128, 512, 1024, 2046, 2047,
        ] {
            edges.push(U2048::ONE.shl_vartime(shift));
        }
        // Known squares (QR) and non-squares (QNR, since -1 is QR? wait: p ≡ 3 mod 4 => -1 is QNR!)
        for k in [2u8, 3, 5, 11, 17, 251] {
            let sq = Modp2048Fe::new(&U2048::from_u8(k)).square().retrieve();
            edges.push(sq);
            edges.push(p.wrapping_sub(&sq));
        }
        for (idx, v) in edges.iter().enumerate() {
            assert_eq!(
                fast_jacobi::jacobi_modp2048(v),
                to_i8(v.jacobi_symbol_vartime(modulus)),
                "edge case {idx} mismatch"
            );
        }
        // 5,000 deterministic pseudo-random 2048-bit values via xorshift64*.
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next_u64 = || {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            state.wrapping_mul(0x2545_f491_4f6c_dd1d)
        };
        for idx in 0..5000 {
            let mut buf = [0u8; DH_BYTES];
            for chunk in buf.as_chunks_mut::<8>().0 {
                *chunk = next_u64().to_be_bytes();
            }
            let v = U2048::from_be_bytes(buf.into());
            assert_eq!(
                fast_jacobi::jacobi_modp2048(&v),
                to_i8(v.jacobi_symbol_vartime(modulus)),
                "random sample {idx} mismatch"
            );
        }
    }

    #[test]
    fn fast_dh_matches_crypto_bigint_reference() {
        let mut state = 0xd1b5_4a32_d192_ed03u64;
        let mut next_bytes = |out: &mut [u8]| {
            for chunk in out.as_chunks_mut::<8>().0 {
                state ^= state >> 12;
                state ^= state << 25;
                state ^= state >> 27;
                *chunk = state.wrapping_mul(0x2545_f491_4f6c_dd1d).to_be_bytes();
            }
        };
        for i in 0..100 {
            let (mut s1, mut s2) = ([0u8; 32], [0u8; 32]);
            next_bytes(&mut s1);
            next_bytes(&mut s2);
            s1[31] |= 2;
            s2[31] |= 2;
            let sec1 = DhSecret(U256::from_be_bytes(s1.into()));
            let sec2 = DhSecret(U256::from_be_bytes(s2.into()));

            let ref_pub1: [u8; DH_BYTES] = Modp2048Fe::new(&U2048::from_u8(2))
                .pow(&sec1.0)
                .retrieve()
                .to_be_bytes()
                .into();
            let fast_pub1 = dh_pub_from_secret(&sec1);
            assert_eq!(fast_pub1, ref_pub1, "dh_pub mismatch at {i}");

            let peer = validate_dh_public(&fast_pub1).unwrap();
            let ref_sh = dh_shared_portable(&peer, &sec2);
            let fast_sh = dh_shared(&peer, &sec2);
            assert_eq!(fast_sh, ref_sh, "dh_shared mismatch at {i}");

            #[cfg(target_arch = "x86_64")]
            if std::arch::is_x86_feature_detected!("bmi2")
                && std::arch::is_x86_feature_detected!("adx")
            {
                assert_eq!(
                    unsafe { fast_modp::dh_pub_bmi2(&sec1) },
                    ref_pub1,
                    "bmi2 pub mismatch at {i}"
                );
                assert_eq!(
                    unsafe { fast_modp::dh_shared_bmi2(&peer, &sec2) },
                    ref_sh,
                    "bmi2 shared mismatch at {i}"
                );
            }
        }
    }

    #[test]
    fn fast_xor_ctr_and_aead_match_scalar_reference() {
        let key = sha256(&[b"diff-oracle-key"]);
        let nonce = [0x3cu8; NONCE_BYTES];
        let aad = b"diff-oracle-aad-payload";
        let aead = AeadKey::new(&key);
        for len in [
            0usize, 1, 31, 32, 33, 255, 256, 257, 511, 512, 513, 4096, 65536, 65537,
        ] {
            let msg: Vec<u8> = (0..len)
                .map(|i| ((i.wrapping_mul(131)) ^ (i >> 3)) as u8)
                .collect();
            let mut ref_ctr = vec![0u8; len];
            xor_ctr_into_scalar(&key, &nonce, 0, &msg, &mut ref_ctr);
            let fast_ctr = xor_ctr(&key, &nonce, &msg);
            assert_eq!(fast_ctr, ref_ctr, "xor_ctr mismatch at len {len}");

            #[cfg(target_arch = "x86_64")]
            if len >= 256 && std::arch::is_x86_feature_detected!("avx2") {
                let mut avx2_out = vec![0u8; len];
                let done = unsafe { fast_aead::xor_ctr_avx2(&key, &nonce, &msg, &mut avx2_out) };
                xor_ctr_into_scalar(
                    &key,
                    &nonce,
                    (done / 32) as u64,
                    &msg[done..],
                    &mut avx2_out[done..],
                );
                assert_eq!(avx2_out, ref_ctr, "avx2 xor_ctr mismatch at len {len}");
            }

            // Reference AEAD seal via scalar CTR + HmacSha256
            let ke = sha256(&[b"e", &key]);
            let km = sha256(&[b"m", &key]);
            let mut ref_sealed = Vec::with_capacity(NONCE_BYTES + len + MAC_BYTES);
            ref_sealed.extend_from_slice(&nonce);
            let mut ref_ct = vec![0u8; len];
            xor_ctr_into_scalar(&ke, &nonce, 0, &msg, &mut ref_ct);
            ref_sealed.extend_from_slice(&ref_ct);
            let ref_tag = hmac_sha256(&km, &[aad, &ref_sealed]);
            ref_sealed.extend_from_slice(&ref_tag);

            let fast_sealed = aead.seal_with_nonce(aad, &msg, nonce);
            assert_eq!(
                fast_sealed, ref_sealed,
                "seal_with_nonce mismatch at len {len}"
            );
            let opened = aead.open(aad, &fast_sealed).unwrap();
            assert_eq!(opened, msg, "open mismatch at len {len}");
        }
    }
}
