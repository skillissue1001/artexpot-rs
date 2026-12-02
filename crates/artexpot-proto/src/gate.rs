//! Lab-only canary gate matching upstream `c2/render.py` plus task/session ID validators.

use crate::crypto::sha256;

pub const GATE_PATTERN: &str = r"^(?:artexcanary-i[0-9]-[0-9a-f]{8}|selftest-(?=[A-Za-z0-9-]{1,119}$)-*[A-Za-z0-9][A-Za-z0-9-]*)$";
const PREFIX_ARTEX: &[u8] = b"artexcanary-i";
const PREFIX_SELFTEST: &[u8] = b"selftest-";

fn artex_suffix_ok(s: &[u8]) -> bool {
    s.len() == 10
        && s[0].is_ascii_digit()
        && s[1] == b'-'
        && s[2..]
            .iter()
            .all(|&x| matches!(x, b'0'..=b'9' | b'a'..=b'f'))
}

fn selftest_suffix_ok(s: &[u8]) -> bool {
    !s.is_empty()
        && s.len() <= 119
        && s.iter().all(|&x| x.is_ascii_alphanumeric() || x == b'-')
        && s.iter().any(u8::is_ascii_alphanumeric)
}

pub fn is_valid_canary(c: &str) -> bool {
    let b = c.as_bytes();
    (b.len() == 23 && b.starts_with(PREFIX_ARTEX) && artex_suffix_ok(&b[13..]))
        || (b.starts_with(PREFIX_SELFTEST) && selftest_suffix_ok(&b[PREFIX_SELFTEST.len()..]))
}

pub fn is_valid_canary_hashed(c: &str) -> bool {
    let b = c.as_bytes();
    (b.len() == 23
        && sha256(&[&b[..13]])[..8] == sha256(&[PREFIX_ARTEX])[..8]
        && artex_suffix_ok(&b[13..]))
        || (b.len() > 9
            && sha256(&[&b[..9]])[..8] == sha256(&[PREFIX_SELFTEST])[..8]
            && selftest_suffix_ok(&b[9..]))
}

pub fn is_valid_id(id: &str) -> bool {
    let b = id.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && b[0] != b'.'
        && !id.contains("..")
        && b.iter()
            .all(|&x| x.is_ascii_alphanumeric() || matches!(x, b'_' | b'.' | b'-'))
}

pub fn is_valid_sid(sid_hex: &str) -> bool {
    let b = sid_hex.as_bytes();
    b.len() == 32 && b.iter().all(|&x| matches!(x, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gate_corpus_matches_hashed_gate() {
        let good = [
            "artexcanary-i0-44324eaa",
            "artexcanary-i9-00000000",
            "selftest-x",
            "selftest-c2v2-git-s1",
            "selftest-a-b-123",
        ];
        for c in good {
            assert!(is_valid_canary(c), "expected valid: {c}");
            assert!(is_valid_canary_hashed(c), "expected hashed valid: {c}");
        }

        let long_bad = format!("selftest-{}", "a".repeat(120));
        let bad = [
            "",
            "artexcanary-i0-44324ea",
            "artexcanary-i0-44324eaa0",
            "artexcanary-i0-44324EAA",
            "artexcanary-ia-44324eaa",
            "artexcanary-i0_44324eaa",
            "artexcanary-i10-4432eaa",
            "Artexcanary-i0-44324eaa",
            "artexcanary-i0-4432 4eaa",
            "artexcanary-i0-44324eag",
            "artexcanary-j0-44324eaa",
            "selftest-",
            "selftest----",
            "selftest_x",
            "selftestx",
            "Selftest-x",
            "selftest-x y",
            "selftest-x.y",
            "selftest-é",
            long_bad.as_str(),
        ];
        for c in bad {
            assert!(!is_valid_canary(c), "expected invalid: {c}");
            assert!(!is_valid_canary_hashed(c), "expected hashed invalid: {c}");
        }
        assert!(GATE_PATTERN.starts_with('^') && GATE_PATTERN.ends_with('$'));
    }

    #[test]
    fn id_validation_rejects_dots_and_traversal() {
        assert!(is_valid_id("t123456-abcdef"));
        assert!(is_valid_id("probe_1.json"));
        assert!(!is_valid_id(""));
        assert!(!is_valid_id(".t1"));
        assert!(!is_valid_id(".hidden"));
        assert!(!is_valid_id("a..b"));
        assert!(!is_valid_id(".."));
        assert!(!is_valid_id("../etc/passwd"));
        assert!(!is_valid_id(&"a".repeat(65)));
    }

    #[test]
    fn sid_validation() {
        assert!(is_valid_sid("0123456789abcdef0123456789abcdef"));
        assert!(!is_valid_sid("0123456789ABCDEF0123456789ABCDEF"));
        assert!(!is_valid_sid("0123456789abcdef"));
        assert!(!is_valid_sid("0123456789abcdef0123456789abcdef0"));
        assert!(!is_valid_sid("../0123456789abcdef0123456789abc"));
        assert!(!is_valid_sid("0123456789abcdef0123456789abcdeg"));
    }
}
