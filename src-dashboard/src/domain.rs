//! Optional custom LAN-only domain configuration reader.
//!
//! Reads `/etc/smolofis/domain.json` (or `SMOLOFIS_DOMAIN_CONFIG` for tests)
//! so console and landing-page launchers link to the custom HTTPS subdomains
//! when accessed via the configured custom console hostname, while keeping
//! host-relative port links for Tailscale, `smolofis.local`, and IP visitors.

use std::fs;
use std::path::Path;

use serde::Deserialize;

const DEFAULT_PATH: &str = "/etc/smolofis/domain.json";
const MAX_BYTES: u64 = 16 * 1024;

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct DomainServices {
    pub console: String,
    pub gitea: String,
    pub coolify: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct DomainConfig {
    pub version: u32,
    pub base_domain: String,
    pub services: DomainServices,
    /// `domain.py` marks Gitea's cookies Secure unless this is false.
    #[serde(default = "secure_by_default")]
    pub gitea_cookie_secure: bool,
}

fn secure_by_default() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceUrls {
    pub gitea: String,
    pub coolify: String,
}

/// Load the optional custom domain config, returning `None` if missing,
/// unreadable, oversized, or malformed so optional config never breaks boot.
pub fn load() -> Option<DomainConfig> {
    let env_path = std::env::var_os("SMOLOFIS_DOMAIN_CONFIG");
    let path = env_path
        .as_deref()
        .map(Path::new)
        .unwrap_or_else(|| Path::new(DEFAULT_PATH));
    load_from(path)
}

pub fn load_from(path: &Path) -> Option<DomainConfig> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_BYTES {
        return None;
    }
    let raw = fs::read(path).ok()?;
    let cfg: DomainConfig = serde_json::from_slice(&raw).ok()?;
    if cfg.version != 1
        || !valid_host(&cfg.services.console)
        || !valid_host(&cfg.services.gitea)
        || !valid_host(&cfg.services.coolify)
    {
        return None;
    }
    Some(cfg)
}

fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('.')
        && !host.ends_with('.')
        && host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
}

/// Strip an optional standard HTTP/HTTPS port from a Host header value.
fn normalize_host(host_header: &str) -> Option<String> {
    let trimmed = host_header.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('[') {
        return None;
    }
    let host = match trimmed.split_once(':') {
        Some((h, "443" | "80")) => h,
        Some(_) => return None,
        None => trimmed,
    };
    Some(host.to_ascii_lowercase())
}

/// Return custom HTTPS URLs for Gitea and Coolify when the request Host
/// matches the configured custom console hostname.
pub fn service_urls_for_host(
    config: Option<&DomainConfig>,
    host_header: Option<&str>,
) -> Option<ServiceUrls> {
    let cfg = config?;
    let host = normalize_host(host_header?)?;
    if host == cfg.services.console {
        Some(ServiceUrls {
            gitea: format!("https://{}/", cfg.services.gitea),
            coolify: format!("https://{}/", cfg.services.coolify),
        })
    } else {
        None
    }
}

/// The custom Gitea address, when it is the only one where signing in works:
/// browsers drop Gitea's Secure cookies on the plain HTTP `host:port` link that
/// visitors of any other console address get.
pub fn gitea_sign_in_elsewhere(
    config: Option<&DomainConfig>,
    host_header: Option<&str>,
) -> Option<String> {
    let cfg = config.filter(|cfg| cfg.gitea_cookie_secure)?;
    service_urls_for_host(config, host_header)
        .is_none()
        .then(|| format!("https://{}/", cfg.services.gitea))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn sample() -> DomainConfig {
        DomainConfig {
            version: 1,
            base_domain: "office.example.com".into(),
            services: DomainServices {
                console: "office.example.com".into(),
                gitea: "git.office.example.com".into(),
                coolify: "coolify.office.example.com".into(),
            },
            gitea_cookie_secure: true,
        }
    }

    #[test]
    fn resolves_custom_urls_only_for_matching_console_host() {
        let cfg = sample();
        for matching in [
            "office.example.com",
            "OFFICE.EXAMPLE.COM",
            "office.example.com:443",
            "office.example.com:80",
        ] {
            let urls = service_urls_for_host(Some(&cfg), Some(matching)).unwrap();
            assert_eq!(urls.gitea, "https://git.office.example.com/");
            assert_eq!(urls.coolify, "https://coolify.office.example.com/");
        }

        for non_matching in [
            "smolofis.local",
            "smolofis.tailnet.ts.net",
            "192.168.10.20",
            "[::1]:8090",
            "office.example.com:8443",
            "git.office.example.com",
            "",
        ] {
            assert!(
                service_urls_for_host(Some(&cfg), Some(non_matching)).is_none(),
                "{non_matching}"
            );
        }
        assert!(service_urls_for_host(None, Some("office.example.com")).is_none());
        assert!(service_urls_for_host(Some(&cfg), None).is_none());
    }

    #[test]
    fn gitea_sign_in_needs_the_domain_only_with_secure_cookies_elsewhere() {
        let mut cfg = sample();
        let elsewhere = |cfg: &DomainConfig, host| gitea_sign_in_elsewhere(Some(cfg), Some(host));
        for host in ["192.168.10.20", "smolofis.local"] {
            assert_eq!(
                elsewhere(&cfg, host).as_deref(),
                Some("https://git.office.example.com/")
            );
        }
        assert_eq!(elsewhere(&cfg, "office.example.com"), None);
        cfg.gitea_cookie_secure = false;
        assert_eq!(elsewhere(&cfg, "192.168.10.20"), None);
        assert_eq!(gitea_sign_in_elsewhere(None, Some("192.168.10.20")), None);
    }

    #[test]
    fn loads_valid_file_and_ignores_missing_or_malformed() {
        let dir = std::env::temp_dir().join(format!("smolofis-domain-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let missing = dir.join("missing.json");
        assert!(load_from(&missing).is_none());

        let valid = dir.join("domain.json");
        let mut f = fs::File::create(&valid).unwrap();
        f.write_all(
            br#"{"version":1,"base_domain":"office.example.com","services":{"console":"office.example.com","gitea":"git.office.example.com","coolify":"coolify.office.example.com"}}"#,
        )
        .unwrap();
        assert_eq!(load_from(&valid), Some(sample()));

        let bad = dir.join("bad.json");
        fs::write(&bad, b"{not json").unwrap();
        assert!(load_from(&bad).is_none());

        let wrong_version = dir.join("v2.json");
        fs::write(
            &wrong_version,
            br#"{"version":2,"base_domain":"office.example.com","services":{"console":"office.example.com","gitea":"git.office.example.com","coolify":"coolify.office.example.com"}}"#,
        )
        .unwrap();
        assert!(load_from(&wrong_version).is_none());

        let _ = fs::remove_dir_all(&dir);
    }
}
