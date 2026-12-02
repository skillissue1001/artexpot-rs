//! Mode 1 async `<script>` Watch sensor with SHA-384 SRI and honey `.js.map`.

use crate::config::ShieldConfig;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::json;
use sha2::{Digest, Sha384};

#[derive(Debug, Clone)]
pub struct SensorAssets {
    pub js_body: String,
    pub js_sri: String,
    pub map_body: String,
    pub sensor_path: String,
    pub sensor_map_path: String,
}

impl SensorAssets {
    pub fn build(cfg: &ShieldConfig) -> Self {
        let js_body = format!(
            "/* artexpot-shield watch sensor v1 (passive, privacy-preserving, non-blocking) */\n\
             (function(){{\n  try {{\n    if (navigator && navigator.webdriver === true) {{\n\
             \x20     fetch(\"{}\", {{\n        method: \"POST\",\n        credentials: \"omit\",\n\
             \x20       referrerPolicy: \"no-referrer\",\n        keepalive: true,\n\
             \x20       headers: {{ \"content-type\": \"application/json\" }},\n\
             \x20       body: JSON.stringify({{ v: 1, wd: true }})\n      }});\n    }}\n\
             \x20 }} catch (_) {{}}\n}})();\n//# sourceMappingURL={}\n",
            cfg.beacon_path, cfg.sensor_map_path
        );
        let js_sri = compute_sri_sha384(js_body.as_bytes());
        let honey_lead = format!("{}internal/config-manifest.json", cfg.journey_prefix);
        let map_json = json!({
            "version": 3,
            "file": cfg.sensor_path.rsplit('/').next().unwrap_or("watch.js"),
            "sourceRoot": "",
            "sources": [format!("{}src/bootstrap.ts", cfg.journey_prefix)],
            "names": ["shieldBootstrap", "manifestEndpoint"],
            "mappings": "AAAA,IAAIA,eAAe,CAAC",
            "sourcesContent": [format!("// Synthetic honey source map — zero origin secrets\nexport const manifestEndpoint = \"{honey_lead}\";\n")]
        });
        Self {
            js_body,
            js_sri,
            map_body: serde_json::to_string_pretty(&map_json).expect("valid sourcemap json"),
            sensor_path: cfg.sensor_path.clone(),
            sensor_map_path: cfg.sensor_map_path.clone(),
        }
    }

    pub fn script_tag(&self, base_url: Option<&str>) -> String {
        let src = base_url.map_or_else(
            || self.sensor_path.clone(),
            |b| format!("{}{}", b.trim_end_matches('/'), self.sensor_path),
        );
        format!(
            "<script async src=\"{src}\" integrity=\"{}\" crossorigin=\"anonymous\" referrerpolicy=\"no-referrer\"></script>",
            self.js_sri
        )
    }
}

pub fn compute_sri_sha384(bytes: &[u8]) -> String {
    format!("sha384-{}", B64.encode(Sha384::digest(bytes)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watch_sensor_has_valid_sha384_sri_and_paired_honey_map() {
        let assets = SensorAssets::build(&ShieldConfig::default());
        assert!(assets.js_sri.starts_with("sha384-"));
        assert_eq!(assets.js_sri, compute_sri_sha384(assets.js_body.as_bytes()));
        assert!(
            assets
                .js_body
                .contains("sourceMappingURL=/__shield/watch.js.map")
        );
        assert!(assets.js_body.contains("navigator.webdriver === true"));
        assert!(assets.js_body.contains("credentials: \"omit\""));
        assert!(assets.js_body.contains("referrerPolicy: \"no-referrer\""));
        assert!(assets.js_body.contains("keepalive: true"));
        assert!(!assets.js_body.contains("sendBeacon"));
        assert!(!assets.js_body.contains("resolvedOptions"));
        assert!(!assets.js_body.contains("screen"));
        assert!(
            assets
                .map_body
                .contains("/__shield/j/internal/config-manifest.json")
        );

        let tag = assets.script_tag(Some("https://example.com"));
        assert!(
            tag.contains("async")
                && tag.contains(&assets.js_sri)
                && tag.contains("crossorigin=\"anonymous\"")
                && tag.contains("referrerpolicy=\"no-referrer\"")
        );
    }
}
