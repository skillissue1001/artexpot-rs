//! Pure, deterministic URL canonicalizer and route classifier (`RealRoutesNeverDiverted`).

use crate::config::{CompiledShieldConfig, ProbeMode, ShieldConfig};
use http::{HeaderMap, Method};
use percent_encoding::percent_decode_str;
use std::borrow::Cow;
use std::collections::HashSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RealRouteReason {
    VerifiedBot,
    WellKnown,
    WriteOrNonRead,
    InvalidOrTraversalPath,
    PublicRoute,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteDecision {
    PassReal(RealRouteReason),
    WatchSensor,
    HoneySourceMap,
    WatchBeacon,
    JourneyLead { subpath: String },
    DecoyProbe { canonical_path: String },
}

fn has_forbidden_percent(bytes: &[u8]) -> bool {
    bytes.iter().enumerate().any(|(i, &b)| {
        b == b'%'
            && bytes.get(i + 1..i + 3).is_some_and(|h| {
                h.eq_ignore_ascii_case(b"00")
                    || h.eq_ignore_ascii_case(b"2e")
                    || h.eq_ignore_ascii_case(b"2f")
                    || h.eq_ignore_ascii_case(b"5c")
            })
    })
}

/// Canonicalize a raw request path, borrowing with zero allocation when already clean.
pub fn canonicalize_path(raw_target: &str) -> Option<Cow<'_, str>> {
    let path_only = raw_target.split(['?', '#']).next().unwrap_or(raw_target);
    let bytes = path_only.as_bytes();
    if !path_only.starts_with('/') || bytes.iter().any(|&b| b.is_ascii_control() || b == b'\\') {
        return None;
    }
    let (has_pct, has_dup) = (bytes.contains(&b'%'), bytes.windows(2).any(|w| w == b"//"));
    if !has_pct && !has_dup {
        return (!path_only.split('/').any(|s| s == "." || s == ".."))
            .then_some(Cow::Borrowed(path_only));
    }
    if has_pct && has_forbidden_percent(bytes) {
        return None;
    }
    let decoded: Cow<'_, str> = if has_pct {
        percent_decode_str(path_only).decode_utf8().ok()?
    } else {
        Cow::Borrowed(path_only)
    };
    if decoded.bytes().any(|b| b.is_ascii_control() || b == b'\\') {
        return None;
    }
    let mut out = String::with_capacity(decoded.len());
    for seg in decoded.split('/').filter(|s| !s.is_empty()) {
        if seg == "." || seg == ".." {
            return None;
        }
        out.push('/');
        out.push_str(seg);
    }
    if out.is_empty() {
        return Some(Cow::Borrowed("/"));
    }
    if decoded.ends_with('/') {
        out.push('/');
    }
    Some(Cow::Owned(out))
}

fn path_prefix_matches(canonical: &str, probe: &str) -> bool {
    let base = probe.trim_end_matches('/');
    !base.is_empty()
        && (canonical == base
            || canonical
                .strip_prefix(base)
                .is_some_and(|r| r.starts_with('/')))
}

pub struct RouteClassifier;

impl RouteClassifier {
    pub fn classify(
        cfg: &ShieldConfig,
        method: &Method,
        raw_path: &str,
        headers: &HeaderMap,
    ) -> RouteDecision {
        Self::classify_inner(cfg, None, method, raw_path, headers)
    }

    pub fn classify_compiled(
        compiled: &CompiledShieldConfig,
        method: &Method,
        raw_path: &str,
        headers: &HeaderMap,
    ) -> RouteDecision {
        Self::classify_inner(
            &compiled.config,
            Some(&compiled.probe_exact),
            method,
            raw_path,
            headers,
        )
    }

    fn classify_inner(
        cfg: &ShieldConfig,
        probe_exact: Option<&HashSet<String>>,
        method: &Method,
        raw_path: &str,
        headers: &HeaderMap,
    ) -> RouteDecision {
        if cfg.is_verified_bot(headers) {
            return RouteDecision::PassReal(RealRouteReason::VerifiedBot);
        }
        let Some(canonical) = canonicalize_path(raw_path) else {
            return RouteDecision::PassReal(RealRouteReason::InvalidOrTraversalPath);
        };
        let c = canonical.as_ref();
        if c == "/.well-known" || c.starts_with("/.well-known/") || c == "/robots.txt" {
            return RouteDecision::PassReal(RealRouteReason::WellKnown);
        }
        if *method == Method::POST && c == cfg.beacon_path {
            return RouteDecision::WatchBeacon;
        }
        if *method != Method::GET && *method != Method::HEAD {
            return RouteDecision::PassReal(RealRouteReason::WriteOrNonRead);
        }
        if c == cfg.sensor_path {
            return RouteDecision::WatchSensor;
        }
        if c == cfg.sensor_map_path {
            return RouteDecision::HoneySourceMap;
        }
        if let Some(subpath) = c.strip_prefix(&cfg.journey_prefix)
            && !subpath.is_empty()
        {
            return RouteDecision::JourneyLead {
                subpath: subpath.to_string(),
            };
        }
        let matched = match cfg.probe_mode {
            ProbeMode::Exact => probe_exact
                .map_or_else(|| cfg.probe_paths.iter().any(|p| p == c), |s| s.contains(c)),
            ProbeMode::Path => cfg.probe_paths.iter().any(|p| path_prefix_matches(c, p)),
        };
        if matched {
            RouteDecision::DecoyProbe {
                canonical_path: canonical.into_owned(),
            }
        } else {
            RouteDecision::PassReal(RealRouteReason::PublicRoute)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    #[test]
    fn isolates_real_routes_well_known_writes_and_verified_bots() {
        let (cfg, empty) = (ShieldConfig::default(), HeaderMap::new());
        assert_eq!(
            RouteClassifier::classify(&cfg, &Method::GET, "/", &empty),
            RouteDecision::PassReal(RealRouteReason::PublicRoute)
        );
        assert_eq!(
            RouteClassifier::classify(&cfg, &Method::GET, "/pricing", &empty),
            RouteDecision::PassReal(RealRouteReason::PublicRoute)
        );
        assert_eq!(
            RouteClassifier::classify(
                &cfg,
                &Method::GET,
                "/.well-known/acme-challenge/token",
                &empty
            ),
            RouteDecision::PassReal(RealRouteReason::WellKnown)
        );
        assert_eq!(
            RouteClassifier::classify(&cfg, &Method::POST, "/.env", &empty),
            RouteDecision::PassReal(RealRouteReason::WriteOrNonRead)
        );

        let mut fake_bot = HeaderMap::new();
        fake_bot.insert("user-agent", HeaderValue::from_static("Googlebot/2.1"));
        assert_eq!(
            RouteClassifier::classify(&cfg, &Method::GET, "/.env", &fake_bot),
            RouteDecision::DecoyProbe {
                canonical_path: "/.env".into()
            }
        );

        let mut real_bot = HeaderMap::new();
        real_bot.insert("x-shield-verified-bot", HeaderValue::from_static(" 1 "));
        assert_eq!(
            RouteClassifier::classify(&cfg, &Method::GET, "/.env", &real_bot),
            RouteDecision::PassReal(RealRouteReason::VerifiedBot)
        );
    }

    #[test]
    fn canonicalization_rejects_traversal_and_enforces_exact_vs_path() {
        let (mut cfg, empty) = (ShieldConfig::default(), HeaderMap::new());
        assert!(matches!(
            canonicalize_path("/.env?a=1"),
            Some(Cow::Borrowed("/.env"))
        ));
        assert_eq!(
            RouteClassifier::classify(&cfg, &Method::GET, "/%2e%2e/.env", &empty),
            RouteDecision::PassReal(RealRouteReason::InvalidOrTraversalPath)
        );
        assert_eq!(
            RouteClassifier::classify(&cfg, &Method::GET, "/foo/../.env", &empty),
            RouteDecision::PassReal(RealRouteReason::InvalidOrTraversalPath)
        );
        assert_eq!(
            RouteClassifier::classify(&cfg, &Method::GET, "/.env/extra", &empty),
            RouteDecision::PassReal(RealRouteReason::PublicRoute)
        );
        cfg.probe_mode = ProbeMode::Path;
        assert_eq!(
            RouteClassifier::classify(&cfg, &Method::GET, "/.env/extra", &empty),
            RouteDecision::DecoyProbe {
                canonical_path: "/.env/extra".into()
            }
        );
    }

    #[test]
    fn path_mode_matches_trailing_slash_probe_prefix_inv_shield_03() {
        let mut cfg = ShieldConfig {
            probe_mode: ProbeMode::Path,
            ..Default::default()
        };
        cfg.probe_paths.push("/wp-admin/".to_string());
        let empty = HeaderMap::new();
        assert_eq!(
            RouteClassifier::classify(&cfg, &Method::GET, "/wp-admin/index.php", &empty),
            RouteDecision::DecoyProbe {
                canonical_path: "/wp-admin/index.php".into()
            }
        );
        assert_eq!(
            RouteClassifier::classify(&cfg, &Method::GET, "/wp-admin/", &empty),
            RouteDecision::DecoyProbe {
                canonical_path: "/wp-admin/".into()
            }
        );
        assert_eq!(
            RouteClassifier::classify(&cfg, &Method::GET, "/wp-admin", &empty),
            RouteDecision::DecoyProbe {
                canonical_path: "/wp-admin".into()
            }
        );
        assert_eq!(
            RouteClassifier::classify(&cfg, &Method::GET, "/wp-admin2", &empty),
            RouteDecision::PassReal(RealRouteReason::PublicRoute)
        );
    }

    #[test]
    fn verified_bot_check_trims_and_ignores_ascii_case() {
        let cfg = ShieldConfig {
            verified_bot_value: "True".into(),
            ..Default::default()
        };
        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            "x-shield-verified-bot",
            HeaderValue::from_static("  tRuE  "),
        );
        assert!(cfg.is_verified_bot(&hdrs));
        assert_eq!(
            RouteClassifier::classify(&cfg, &Method::GET, "/.env", &hdrs),
            RouteDecision::PassReal(RealRouteReason::VerifiedBot)
        );
    }
}
