//! Deterministic HMAC-SHA256 seeded synthetic decoy maze (`DecoyMaze`).

use crate::canary::mint_s3_canary_credentials;
use crate::config::ShieldConfig;
use artexpot_proto::crypto::hmac_sha256;
use artexpot_proto::state::read_contained_file;

const MAX_STATIC_CORPUS_BYTES: u64 = 1024 * 1024;
const TEXT_CT: &str = "text/plain; charset=utf-8";
const JSON_CT: &str = "application/json; charset=utf-8";

#[derive(Debug, Clone)]
pub struct DecoyResponse {
    pub content_type: &'static str,
    pub body: String,
    pub minted_s3_key: Option<String>,
    pub minted_s3_tag: Option<String>,
    pub journey_lead: String,
}

impl DecoyResponse {
    fn plain(content_type: &'static str, body: String, journey_lead: String) -> Self {
        Self {
            content_type,
            body,
            minted_s3_key: None,
            minted_s3_tag: None,
            journey_lead,
        }
    }
    fn with_canary(body: String, ak: String, tag: String, journey_lead: String) -> Self {
        Self {
            content_type: TEXT_CT,
            body,
            minted_s3_key: Some(ak),
            minted_s3_tag: Some(tag),
            journey_lead,
        }
    }
}

pub struct DecoyMaze;

impl DecoyMaze {
    pub fn render_probe(
        cfg: &ShieldConfig,
        canary_key: &[u8],
        source_id: &str,
        canonical_path: &str,
    ) -> DecoyResponse {
        let token = derive_token(&cfg.site_seed, source_id, canonical_path);
        if let Some(dir) = &cfg.static_corpus_dir
            && let Some(bytes) = read_contained_file(
                dir,
                canonical_path.trim_start_matches('/'),
                Some(MAX_STATIC_CORPUS_BYTES),
            )
            && let Ok(body) = String::from_utf8(bytes)
        {
            return DecoyResponse::plain(
                TEXT_CT,
                body,
                format!("{}corpus/{token}.json", cfg.journey_prefix),
            );
        }
        match canonical_path {
            "/.env" | "/.env.local" | "/.env.production" => {
                let (ak, sk, tag) =
                    mint_s3_canary_credentials(canary_key, source_id, &cfg.site_seed);
                let lead = format!("{}env/{token}/config.json", cfg.journey_prefix);
                let body = format!(
                    "APP_ENV=staging\nAPP_INSTANCE=decoy-{}\nAWS_DEFAULT_REGION=us-east-1\nAWS_ACCESS_KEY_ID={ak}\nAWS_SECRET_ACCESS_KEY={sk}\nAWS_S3_BACKUP_BUCKET=backups\nINTERNAL_SNAPSHOT_URL={lead}\n",
                    &token[..8]
                );
                DecoyResponse::with_canary(body, ak, tag, lead)
            }
            "/.aws/credentials" => {
                let (ak, sk, tag) =
                    mint_s3_canary_credentials(canary_key, source_id, &cfg.site_seed);
                let lead = format!("{}aws/{token}/profile.json", cfg.journey_prefix);
                let body = format!(
                    "# profile snapshot: {lead}\n[default]\naws_access_key_id = {ak}\naws_secret_access_key = {sk}\nregion = us-east-1\n"
                );
                DecoyResponse::with_canary(body, ak, tag, lead)
            }
            "/.git/config" => {
                let lead = format!("{}git/{token}/mirror.git", cfg.journey_prefix);
                let body = format!(
                    "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n[remote \"origin\"]\n\turl = {lead}\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
                );
                DecoyResponse::plain(TEXT_CT, body, lead)
            }
            "/backup.sql" => {
                let lead = format!("{}dumps/{token}/incremental.sql", cfg.journey_prefix);
                let body = format!(
                    "-- Synthetic schema export (ref: {lead})\nCREATE TABLE IF NOT EXISTS audit_snapshots (\n  id VARCHAR(32) PRIMARY KEY,\n  label VARCHAR(64) NOT NULL\n);\nINSERT INTO audit_snapshots VALUES ('snap-{}', 'archive-placeholder');\n",
                    &token[..8]
                );
                DecoyResponse::plain(TEXT_CT, body, lead)
            }
            _ => {
                let lead = format!("{}probe/{token}/index.json", cfg.journey_prefix);
                let body = format!(
                    "{{\"status\":\"ok\",\"ref\":\"{lead}\",\"snapshot\":\"decoy-{}\"}}\n",
                    &token[..8]
                );
                DecoyResponse::plain(JSON_CT, body, lead)
            }
        }
    }

    pub fn render_journey(cfg: &ShieldConfig, source_id: &str, subpath: &str) -> DecoyResponse {
        let token = derive_token(&cfg.site_seed, source_id, subpath);
        let next_lead = format!("{}next/{token}/chunk.json", cfg.journey_prefix);
        let body = format!(
            "{{\"snapshot\":\"decoy-{}\",\"next\":\"{next_lead}\"}}\n",
            &token[..12]
        );
        DecoyResponse::plain(JSON_CT, body, next_lead)
    }
}

fn derive_token(site_seed: &str, source_id: &str, path: &str) -> String {
    hex::encode(
        &hmac_sha256(
            site_seed.as_bytes(),
            &[
                b"artexpot-shield:maze:v1|",
                source_id.as_bytes(),
                b"|",
                path.as_bytes(),
            ],
        )[..8],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canary::{generate_canary_key, verify_s3_canary_key};
    use tempfile::tempdir;

    #[test]
    fn deterministic_env_decoy_mints_verifiable_s3_canary_and_journey_lead() {
        let (cfg, key) = (ShieldConfig::default(), generate_canary_key());
        let r1 = DecoyMaze::render_probe(&cfg, &key, "198.51.100.7", "/.env");
        let r2 = DecoyMaze::render_probe(&cfg, &key, "198.51.100.7", "/.env");
        assert_eq!(r1.body, r2.body);
        assert!(r1.journey_lead.starts_with("/__shield/j/") && r1.body.contains(&r1.journey_lead));
        let (ak, tag) = (r1.minted_s3_key.unwrap(), r1.minted_s3_tag.unwrap());
        assert_eq!(
            verify_s3_canary_key(&key, &ak),
            Some(format!("shield_hmac:{tag}"))
        );
    }

    #[test]
    fn static_corpus_enforces_size_cap_and_rejects_symlinks() {
        let (dir, outside) = (tempdir().unwrap(), tempdir().unwrap());
        std::fs::write(outside.path().join("secret"), "TOP_SECRET").unwrap();
        std::os::unix::fs::symlink(outside.path().join("secret"), dir.path().join(".env")).unwrap();
        std::fs::write(
            dir.path().join("backup.sql"),
            vec![b'a'; (MAX_STATIC_CORPUS_BYTES + 16) as usize],
        )
        .unwrap();

        let cfg = ShieldConfig {
            static_corpus_dir: Some(dir.path().to_path_buf()),
            ..Default::default()
        };
        let key = generate_canary_key();
        assert!(
            !DecoyMaze::render_probe(&cfg, &key, "198.51.100.7", "/.env")
                .body
                .contains("TOP_SECRET")
        );
        assert!(
            DecoyMaze::render_probe(&cfg, &key, "198.51.100.7", "/backup.sql")
                .body
                .contains("Synthetic schema export")
        );
    }
}
