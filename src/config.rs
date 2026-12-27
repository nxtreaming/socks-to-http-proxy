use crate::domain::validate_domain_pattern;
use clap::{value_parser, Args, Parser};
use std::collections::HashSet;
use std::net::IpAddr;

use clap::ValueEnum;

const MAX_NORMALIZED_SOCKS_RATIO_TOTAL: u32 = 10_000;

fn gcd_u32(mut a: u32, mut b: u32) -> u32 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

/// Listen mode for the proxy server
#[derive(Copy, Clone, Debug, Eq, PartialEq, ValueEnum)]
pub enum ListenMode {
    /// HTTP proxy -> upstream SOCKS5
    Http,
    /// SOCKS5 proxy -> upstream SOCKS5
    Socks,
}

/// SOCKS5 authentication credentials
#[derive(Debug, Clone, Args)]
pub struct Auths {
    /// Socks5 username (optional; not needed in --soax-sticky mode)
    #[arg(short = 'u', long, env = "SOCKS5_USER", hide_env_values = true)]
    pub username: Option<String>,

    /// Socks5/vendor password (-P)
    /// - SOAX mode: package_key
    /// - Connpnt mode: vendor password
    #[arg(short = 'P', long, env = "SOCKS5_PASSWORD", hide_env_values = true)]
    pub password: Option<String>,
}

/// Command line interface configuration
#[derive(Parser, Debug)]
#[command(
    author, version,
    about = "SOCKS/HTTP proxy forwarder",
    long_about = "sthp converts between protocols and forwards via an upstream SOCKS5 proxy.\n\nModes:\n- http  : HTTP proxy -> upstream SOCKS5 (existing)\n- socks : SOCKS5 proxy -> upstream SOCKS5 (new)\n\nFeatures:\n- Optional HTTP Basic or inbound SOCKS5 auth\n- Domain allowlist\n- Connection caps and idle timeout\n- Traffic statistics with persistence (--stats-dir, --stats-interval)\n- Management endpoints (HTTP mode only): GET /stats, POST /stats/add, POST /stats/reset\n- Optional watermark sync from an old instance (--stats-sync-from) during DNS cutover\n- Optional --stats-host for domain-based collectors of GET /stats\n"
)]

pub struct Cli {
    /// Listen mode: http or socks
    #[arg(long, value_enum, default_value_t = ListenMode::Http)]
    pub mode: ListenMode,

    /// Port to listen on (HTTP). Use --http-port to override.
    #[arg(short, long, default_value_t = 8080)]
    pub port: u16,

    /// HTTP listen port (overrides --port when provided)
    #[arg(long = "http-port")]
    pub http_port: Option<u16>,

    /// Optional extra SOCKS5 listen port to enable concurrent SOCKS server
    #[arg(long = "socks-port")]
    pub socks_port: Option<u16>,

    /// IP address to bind the server (applies to both HTTP and SOCKS listeners)
    #[arg(long, default_value = "127.0.0.1")]
    pub listen_ip: IpAddr,

    /// Run in the background (Unix only)
    #[cfg(unix)]
    #[arg(short, long)]
    pub detached: bool,

    /// SOCKS5 authentication credentials for upstream server (single-provider mode)
    #[command(flatten)]
    pub auth: Option<Auths>,

    /// Upstream SOCKS5 proxy address or hostname:port (single-provider mode)
    #[arg(short, long, default_value = "127.0.0.1:1080", value_name = "HOST:PORT")]
    pub socks_address: String,

    /// Optional second upstream SOCKS5 proxy address (multi-provider mode)
    /// When set together with --socks-address, enables two-provider weighted routing.
    #[arg(long = "socks-address2", value_name = "HOST:PORT")]
    pub socks_address2: Option<String>,

    /// SOCKS5 auth for first upstream provider in multi-provider mode
    #[arg(long = "socks1-user")]
    pub socks1_user: Option<String>,
    #[arg(long = "socks1-pass")]
    pub socks1_pass: Option<String>,

    /// SOCKS5 auth for second upstream provider in multi-provider mode
    #[arg(long = "socks2-user")]
    pub socks2_user: Option<String>,
    #[arg(long = "socks2-pass")]
    pub socks2_pass: Option<String>,

    /// Weights for upstream providers in multi-provider mode, as "W1:W2" (e.g. 80:20)
    #[arg(long = "socks-ratio", value_name = "W1:W2")]
    pub socks_ratio: Option<String>,

    /// Inbound SOCKS5 auth for socks mode (format: user:pass)
    #[arg(long = "socks-in-auth")]
    pub socks_in_auth: Option<String>,

    /// Enable SOAX sticky session per client connection: 1 or 0
    #[arg(long = "soax-sticky", value_parser = value_parser!(u8).range(0..=1), default_value_t = 0)]
    pub soax_sticky: u8,

    /// SOAX package id (required when --soax-sticky=1)
    #[arg(long)]
    pub soax_package_id: Option<String>,

    /// SOAX target country (ISO 3166-1 alpha-2 code or full name), e.g., "US" or "United States" (optional)
    #[arg(long, value_name = "COUNTRY")]
    pub soax_country: Option<String>,

    /// SOAX target region/state/province within the country, e.g., "California" or "CA" (optional)
    #[arg(long, value_name = "REGION")]
    pub soax_region: Option<String>,

    /// SOAX target city name, e.g., "Los Angeles" (optional)
    #[arg(long, value_name = "CITY")]
    pub soax_city: Option<String>,

    /// SOAX target ISP/carrier name, e.g., "AT&T" (optional)
    #[arg(long, value_name = "ISP")]
    pub soax_isp: Option<String>,

    /// SOAX session length in seconds (only used when sticky is enabled)
    #[arg(long, default_value_t = 300)]
    pub soax_sessionlength: u32,

    /// SOAX bind TTL in seconds (optional)
    #[arg(long)]
    pub soax_bindttl: Option<u32>,

    /// SOAX idle TTL in seconds (optional)
    #[arg(long)]
    pub soax_idlettl: Option<u32>,

    /// SOAX opt flags (comma-separated, e.g., 'lookalike,uniqip')
    #[arg(long = "soax-opt", value_delimiter = ',')]
    pub soax_opt: Option<Vec<String>>,

    /// Connpnt vendor: enable mode (1/0)
    #[arg(long = "connpnt-enable", value_parser = value_parser!(u8).range(0..=1), default_value_t = 0)]
    pub connpnt_enable: u8,

    /// Connpnt base username (e.g., "ku2605kbkxid")
    #[arg(long = "connpnt-user")]
    pub connpnt_user: Option<String>,

    /// Connpnt target country (e.g., "US", "BR")
    #[arg(long = "connpnt-country")]
    pub connpnt_country: Option<String>,

    /// Connpnt keeptime in minutes (0 means unlimited)
    #[arg(long = "connpnt-keeptime")]
    pub connpnt_keeptime: Option<u32>,

    /// Connpnt project name to prefix ipstr (e.g., proj1, proj2)
    #[arg(long = "connpnt-project")]
    pub connpnt_project: Option<String>,

    /// Connpnt entry hosts (comma-separated)
    #[arg(long = "connpnt-entry-hosts", value_delimiter = ',')]
    pub connpnt_entry_hosts: Option<Vec<String>>,

    /// Connpnt SOCKS port (default 9135)
    #[arg(long = "connpnt-socks-port")]
    pub connpnt_socks_port: Option<u16>,

    /// Comma-separated list of allowed domains
    #[arg(long, value_delimiter = ',')]
    pub allowed_domains: Option<Vec<String>>,

    /// HTTP Basic Auth credentials in the format "user:passwd"
    #[arg(long)]
    pub http_basic: Option<String>,

    /// Disable HTTP authentication: 1 disables, 0 requires; omitted auto-enables when --http-basic is set
    #[arg(long, value_parser = value_parser!(u8).range(0..=1))]
    pub no_httpauth: Option<u8>,

    /// Idle timeout in seconds for tunnel connections
    #[arg(long, value_parser = value_parser!(u64).range(1..), default_value_t = 540)]
    pub idle_timeout: u64,

    /// Maximum connections per IP address
    #[arg(long = "conn-per-ip", default_value_t = 500)]
    pub conn_per_ip: usize,

    /// Force 'Connection: close' on forwarded HTTP requests
    #[arg(long, default_value_t = true)]
    pub force_close: bool,

    /// Directory to persist traffic stats files (per-port). Default: current dir.
    #[arg(long = "stats-dir")]
    pub stats_dir: Option<String>,

    /// Interval seconds to log and persist traffic stats
    #[arg(long = "stats-interval", default_value_t = 60)]
    pub stats_interval: u64,

    /// Pull GET /stats from an old instance and watermark-sync into this process.
    /// Use the old server IPv4 address (not the migrating domain; IPv6 URLs are not supported).
    /// Optional `http://user:pass@host:port/stats`; otherwise the new process `--http-basic`
    /// credentials are sent as Proxy-Authorization. DNS lookup shares the sync I/O timeout.
    #[arg(long = "stats-sync-from")]
    pub stats_sync_from: Option<String>,

    /// Interval seconds for --stats-sync-from pulls [default: 5]
    #[arg(long = "stats-sync-interval", default_value_t = 5)]
    pub stats_sync_interval: u64,

    /// Hostname or IP allowed in absolute-form management URIs (GET /stats, POST /stats/add, POST /stats/reset).
    /// Repeatable. Required when scrapers use a domain or, with `--listen-ip 0.0.0.0`, a non-loopback IP
    /// rather than origin-form. Origin-form, loopback, and the specific listen IP do not need this.
    #[arg(long = "stats-host", value_name = "HOST", action = clap::ArgAction::Append)]
    pub stats_host: Vec<String>,
}

/// Connpnt-style vendor settings (dynamic username pattern)
#[derive(Clone, Debug)]
pub struct ConnpntSettings {
    pub enabled: bool,
    pub base_user: Option<String>,
    pub country: Option<String>,
    pub keeptime_minutes: u32,
    pub project: Option<String>,
    pub entry_hosts: Vec<String>,
    pub socks_port: u16,
}

impl ConnpntSettings {
    pub fn from_cli(args: &Cli) -> Self {
        let enabled = args.connpnt_enable == 1;
        let entry_hosts = if let Some(hs) = args.connpnt_entry_hosts.clone() {
            hs
        } else {
            let is_us = args
                .connpnt_country
                .as_deref()
                .map(|s| s.eq_ignore_ascii_case("US"))
                .unwrap_or(false);
            if is_us {
                vec![
                    "pv3.connpnt134.com".to_string(),
                    "pv2.connpnt134.com".to_string(),
                ]
            } else {
                vec![
                    "pv5.connpnt134.com".to_string(),
                    "pv4.connpnt134.com".to_string(),
                ]
            }
        };
        Self {
            enabled,
            base_user: args.connpnt_user.clone(),
            country: args.connpnt_country.clone(),
            keeptime_minutes: args.connpnt_keeptime.unwrap_or(0),
            project: args.connpnt_project.clone(),
            entry_hosts,
            socks_port: args.connpnt_socks_port.unwrap_or(9135),
        }
    }

    pub fn validate(&self, vendor_password: &Option<String>) -> Result<(), String> {
        if !self.enabled { return Ok(()); }
        if self.base_user.as_ref().map(|s| s.is_empty()).unwrap_or(true) {
            return Err("Connpnt mode requires --connpnt-user".to_string());
        }
        if self.country.as_ref().map(|s| s.is_empty()).unwrap_or(true) {
            return Err("Connpnt mode requires --connpnt-country".to_string());
        }
        match vendor_password {
            Some(p) if !p.is_empty() => {},
            _ => return Err("Connpnt mode requires --password (-P) as vendor password".to_string()),
        }
        if self.entry_hosts.is_empty() {
            return Err("Connpnt mode requires at least one --connpnt-entry-hosts".to_string());
        }
        Ok(())
    }
}

/// SOAX proxy configuration settings
#[derive(Clone, Debug)]
pub struct SoaxSettings {
    pub enabled: bool,
    pub package_id: Option<String>,
    pub country: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    pub isp: Option<String>,
    pub sessionlength: u32,
    pub bindttl: Option<u32>,
    pub idlettl: Option<u32>,
    pub opts: Vec<String>,
}

impl SoaxSettings {
    /// Build SOAX username string from configuration parameters
    pub fn build_username(&self, sessionid: Option<&str>) -> String {
        fn append_key_value(username: &mut String, key: &str, value: impl std::fmt::Display) {
            if !username.is_empty() {
                username.push('-');
            }
            username.push_str(key);
            username.push('-');
            use std::fmt::Write as _;
            let _ = write!(username, "{}", value);
        }

        let estimated_len = 32 + self.opts.iter().map(|opt| opt.len() + 5).sum::<usize>();
        let mut username = String::with_capacity(estimated_len);

        if let Some(pkg) = &self.package_id {
            append_key_value(&mut username, "package", pkg);
        }
        if let Some(country) = &self.country {
            append_key_value(&mut username, "country", country);
        }
        if let Some(region) = &self.region {
            append_key_value(&mut username, "region", region);
        }
        if let Some(city) = &self.city {
            append_key_value(&mut username, "city", city);
        }
        if let Some(isp) = &self.isp {
            append_key_value(&mut username, "isp", isp);
        }

        for opt in &self.opts {
            append_key_value(&mut username, "opt", opt);
        }

        if let Some(sid) = sessionid {
            append_key_value(&mut username, "sessionid", sid);
            // sessionlength only meaningful when sessionid is present
            append_key_value(&mut username, "sessionlength", self.sessionlength);
            if let Some(bindttl) = self.bindttl {
                append_key_value(&mut username, "bindttl", bindttl);
            }
            if let Some(idlettl) = self.idlettl {
                append_key_value(&mut username, "idlettl", idlettl);
            }
        }

        username
    }

    /// Create SoaxSettings from CLI arguments
    pub fn from_cli(args: &Cli) -> Self {
        Self {
            enabled: args.soax_sticky == 1,
            package_id: args.soax_package_id.clone(),
            country: args.soax_country.clone(),
            region: args.soax_region.clone(),
            city: args.soax_city.clone(),
            isp: args.soax_isp.clone(),
            sessionlength: args.soax_sessionlength,
            bindttl: args.soax_bindttl,
            idlettl: args.soax_idlettl,
            opts: args.soax_opt.clone().unwrap_or_default(),
        }
    }

    /// Validate SOAX configuration
    pub fn validate(&self, soax_password: &Option<String>) -> Result<(), String> {
        if !self.enabled {
            return Ok(());
        }

        if self.package_id.is_none() {
            return Err("SOAX mode requires --soax-package-id".to_string());
        }

        match soax_password {
            Some(p) if !p.is_empty() => Ok(()),
            _ => Err("SOAX mode requires --auth -P <package_key> (SOAX password)".to_string()),
        }
    }
}

/// Proxy server configuration derived from CLI arguments
#[derive(Clone, Debug)]
pub struct ProxyConfig {
    pub mode: ListenMode,
    pub listen_addr: std::net::SocketAddr,
    pub socks_addr: std::net::SocketAddr,
    /// Optional second upstream SOCKS5 server (multi-provider mode)
    pub socks_addr2: Option<std::net::SocketAddr>,
    pub socks_listen_addr: Option<std::net::SocketAddr>,

    pub allowed_domains: Option<HashSet<String>>,
    pub http_basic_auth: Option<hyper::header::HeaderValue>,
    pub no_httpauth: bool,
    pub idle_timeout: u64,
    pub conn_per_ip: usize,
    pub force_close: bool,
    pub soax_settings: SoaxSettings,
    pub vendor_password: Option<String>,
    pub socks_auth: Option<crate::auth::Auth>,
    /// Optional per-provider auth for multi-provider mode
    pub socks_auth1: Option<crate::auth::Auth>,
    pub socks_auth2: Option<crate::auth::Auth>,
    pub socks_in_auth: Option<crate::auth::Auth>,
    pub management_enabled: bool,
    pub stats_dir: Option<String>,
    pub stats_interval: u64,
    /// Direct URL to an old instance's GET /stats (host should be the old IP)
    pub stats_sync_from: Option<String>,
    pub stats_sync_interval: u64,
    /// Extra hostnames accepted as local management targets in absolute-form URIs
    pub stats_hosts: Vec<String>,
    pub connpnt_settings: ConnpntSettings,
    /// Optional weights for two-provider mode (w1, w2)
    pub socks_weights: Option<(u32, u32)>,
}

fn normalize_stats_hosts(hosts: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for raw in hosts {
        for part in raw.split(',') {
            let host = part.trim().to_ascii_lowercase();
            if !host.is_empty() && !out.iter().any(|h| h == &host) {
                out.push(host);
            }
        }
    }
    out
}

impl ProxyConfig {
    /// Create ProxyConfig from CLI arguments
    pub async fn from_cli(args: Cli) -> color_eyre::Result<Self> {
        use base64::engine::general_purpose;
        use base64::Engine;
        use hyper::header::HeaderValue;

        if args.idle_timeout == 0 {
            return Err(color_eyre::eyre::eyre!(
                "--idle-timeout must be at least 1 second"
            ));
        }

        if let Some(url) = &args.stats_sync_from {
            crate::traffic::parse_stats_sync_url(url).map_err(|e| color_eyre::eyre::eyre!(e))?;
        }

        // Resolve primary SOCKS5 address (used in Standard/SOAX modes and as provider1 in multi-provider)
        let socks_addr = match tokio::net::lookup_host(&args.socks_address).await {
            Ok(mut addrs) => match addrs.next() {
                Some(addr) => addr,
                None => return Err(color_eyre::eyre::eyre!("No addresses found for {}", args.socks_address)),
            },
            Err(e) => return Err(color_eyre::eyre::eyre!("Failed to resolve {}: {}", args.socks_address, e)),
        };

        // Optional secondary SOCKS5 address for two-provider mode
        let socks_addr2 = if let Some(addr2) = &args.socks_address2 {
            let mut addrs = tokio::net::lookup_host(addr2).await.map_err(|e| {
                color_eyre::eyre::eyre!("Failed to resolve {}: {}", addr2, e)
            })?;
            match addrs.next() {
                Some(a) => Some(a),
                None => {
                    return Err(color_eyre::eyre::eyre!(
                        "No addresses found for secondary SOCKS address {}",
                        addr2
                    ))
                }
            }
        } else {
            None
        };

        // Create HTTP listen address (supports --http-port override)
        let http_port = args.http_port.unwrap_or(args.port);
        let listen_addr = std::net::SocketAddr::from((args.listen_ip, http_port));

        // Optional extra SOCKS listener address when --socks-port is provided
        let socks_listen_addr = args
            .socks_port
            .map(|p| std::net::SocketAddr::from((args.listen_ip, p)));

        // Convert allowed domains to normalized, validated patterns.
        let allowed_domains = match args.allowed_domains.clone() {
            Some(patterns) => {
                let mut normalized = HashSet::new();
                for raw_pattern in patterns {
                    let pattern = raw_pattern.trim().to_ascii_lowercase();
                    validate_domain_pattern(&pattern).map_err(|err| {
                        color_eyre::eyre::eyre!(
                            "Invalid --allowed-domains pattern {:?}: {}",
                            raw_pattern,
                            err
                        )
                    })?;
                    normalized.insert(pattern);
                }
                Some(normalized)
            }
            None => None,
        };

        // Extract vendor password (-P) and SOCKS auth (single-provider)
        let vendor_password = args.auth.as_ref().and_then(|a| a.password.clone());
        let socks_auth = args.auth.as_ref().and_then(|a| match (&a.username, &a.password) {
            (Some(u), Some(p)) => Some(crate::auth::Auth::new(u.clone(), p.clone())),
            _ => None,
        });

        // Multi-provider per-upstream auth (takes precedence over shared socks_auth when used)
        let socks_auth1 = match (&args.socks1_user, &args.socks1_pass) {
            (Some(u), Some(p)) => Some(crate::auth::Auth::new(u.clone(), p.clone())),
            _ => None,
        };
        let socks_auth2 = match (&args.socks2_user, &args.socks2_pass) {
            (Some(u), Some(p)) => Some(crate::auth::Auth::new(u.clone(), p.clone())),
            _ => None,
        };

        // Create HTTP Basic Auth header
        let http_basic_auth = match args.http_basic.as_deref() {
            Some(credentials) => {
                let mut parts = credentials.splitn(2, ':');
                let username = parts.next().unwrap_or("");
                let password = parts.next().unwrap_or("");
                if username.is_empty() || password.is_empty() {
                    return Err(color_eyre::eyre::eyre!(
                        "Invalid --http-basic, expected non-empty user:pass"
                    ));
                }

                let auth_str = format!("Basic {}", general_purpose::STANDARD.encode(credentials));
                Some(
                    HeaderValue::from_str(&auth_str)
                        .map_err(|_| color_eyre::eyre::eyre!("Invalid HTTP Basic auth string"))?,
                )
            }
            None => None,
        };

        let no_httpauth = match args.no_httpauth {
            Some(1) => true,
            Some(0) => false,
            Some(_) => false,
            None => http_basic_auth.is_none(),
        };

        // Provider settings
        let soax_settings = SoaxSettings::from_cli(&args);
        let connpnt_settings = ConnpntSettings::from_cli(&args);

        // Validate provider configuration and mutual exclusivity
        if soax_settings.enabled && connpnt_settings.enabled {
            return Err(color_eyre::eyre::eyre!("SOAX and Connpnt modes cannot both be enabled"));
        }
        soax_settings
            .validate(&vendor_password)
            .map_err(|e| color_eyre::eyre::eyre!(e))?;
        connpnt_settings
            .validate(&vendor_password)
            .map_err(|e| color_eyre::eyre::eyre!(e))?;

        // Parse optional two-provider weights from socks_ratio ("W1:W2")
        let socks_weights = if let Some(ratio) = &args.socks_ratio {
            let parts: Vec<&str> = ratio.split(':').collect();
            if parts.len() != 2 {
                return Err(color_eyre::eyre::eyre!(
                    "Invalid --socks-ratio format, expected W1:W2, got {}",
                    ratio
                ));
            }
            let w1: u32 = parts[0].parse().map_err(|_| {
                color_eyre::eyre::eyre!("Invalid first weight in --socks-ratio: {}", parts[0])
            })?;
            let w2: u32 = parts[1].parse().map_err(|_| {
                color_eyre::eyre::eyre!("Invalid second weight in --socks-ratio: {}", parts[1])
            })?;
            if w1 == 0 || w2 == 0 {
                return Err(color_eyre::eyre::eyre!(
                    "Both weights in --socks-ratio must be positive (got {}:{})",
                    w1, w2
                ));
            }
            let divisor = gcd_u32(w1, w2);
            let normalized = (w1 / divisor, w2 / divisor);
            let normalized_total = u64::from(normalized.0) + u64::from(normalized.1);
            if normalized_total > u64::from(MAX_NORMALIZED_SOCKS_RATIO_TOTAL) {
                return Err(color_eyre::eyre::eyre!(
                    "The normalized total for --socks-ratio is too large ({} > {}). Use smaller weights or a reducible ratio.",
                    normalized_total,
                    MAX_NORMALIZED_SOCKS_RATIO_TOTAL
                ));
            }
            Some(normalized)
        } else {
            None
        };

        // Basic validation for multi-provider vs vendor modes
        if socks_addr2.is_some() || socks_weights.is_some() || socks_auth1.is_some() || socks_auth2.is_some() {
            if soax_settings.enabled || connpnt_settings.enabled {
                return Err(color_eyre::eyre::eyre!(
                    "Multi-provider SOCKS cannot be combined with SOAX or Connpnt vendor modes"
                ));
            }
            if socks_addr2.is_none() {
                return Err(color_eyre::eyre::eyre!(
                    "Multi-provider mode requires --socks-address2 and --socks-ratio"
                ));
            }
            if socks_weights.is_none() {
                return Err(color_eyre::eyre::eyre!(
                    "Multi-provider mode requires --socks-ratio when --socks-address2 is set"
                ));
            }
        }

        // Inbound SOCKS5 auth (socks mode)
        let socks_in_auth = match args.socks_in_auth.as_ref() {
            Some(s) => {
                let mut parts = s.splitn(2, ':');
                let u = parts.next().unwrap_or("").to_string();
                let p = parts.next().unwrap_or("").to_string();
                if u.is_empty() || p.is_empty() {
                    return Err(color_eyre::eyre::eyre!("Invalid --socks-in-auth, expected user:pass"));
                }
                Some(crate::auth::Auth::new(u, p))
            }
            None => None,
        };

        Ok(Self {
            mode: args.mode,
            listen_addr,
            socks_listen_addr,
            socks_addr,
            socks_addr2,
            allowed_domains,
            http_basic_auth,
            no_httpauth,
            idle_timeout: args.idle_timeout,
            conn_per_ip: args.conn_per_ip,
            force_close: args.force_close,
            soax_settings,
            vendor_password,
            socks_auth,
            socks_auth1,
            socks_auth2,
            socks_in_auth,
            management_enabled: true,
            stats_dir: args.stats_dir.clone(),
            stats_interval: args.stats_interval,
            stats_sync_from: args.stats_sync_from.clone(),
            stats_sync_interval: args.stats_sync_interval.max(1),
            stats_hosts: normalize_stats_hosts(&args.stats_host),
            connpnt_settings,
            socks_weights,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Cli, ProxyConfig, SoaxSettings};
    use clap::Parser;
    use std::collections::HashSet;

    #[tokio::test]
    async fn listeners_default_to_loopback_and_accept_ipv6() {
        for (args, ip) in [
            (vec!["sthp"], "127.0.0.1"),
            (vec!["sthp", "--listen-ip", "::1"], "::1"),
            (vec!["sthp", "--listen-ip", "0.0.0.0"], "0.0.0.0"),
        ] {
            let cli = Cli::try_parse_from(args.into_iter().chain(["--socks-port", "1081"])).unwrap();
            let cfg = ProxyConfig::from_cli(cli).await.unwrap();
            assert_eq!(cfg.listen_addr.ip().to_string(), ip);
            assert_eq!(cfg.socks_listen_addr.unwrap().ip(), cfg.listen_addr.ip());
        }
    }

    fn base_settings() -> SoaxSettings {
        SoaxSettings {
            enabled: true,
            package_id: Some("pkg123".to_string()),
            country: Some("US".to_string()),
            region: Some("CA".to_string()),
            city: Some("LosAngeles".to_string()),
            isp: Some("ATT".to_string()),
            sessionlength: 300,
            bindttl: Some(120),
            idlettl: Some(60),
            opts: vec!["uniqip".to_string(), "lookalike".to_string()],
        }
    }

    #[test]
    fn build_username_without_session() {
        let mut settings = base_settings();
        settings.bindttl = None;
        settings.idlettl = None;

        let username = settings.build_username(None);
        assert_eq!(
            username,
            "package-pkg123-country-US-region-CA-city-LosAngeles-isp-ATT-opt-uniqip-opt-lookalike"
        );
    }

    #[test]
    fn build_username_with_session_and_ttls() {
        let settings = base_settings();
        let username = settings.build_username(Some("abcdef"));
        assert_eq!(
            username,
            "package-pkg123-country-US-region-CA-city-LosAngeles-isp-ATT-opt-uniqip-opt-lookalike-\
sessionid-abcdef-sessionlength-300-bindttl-120-idlettl-60"
        );
    }

    #[tokio::test]
    async fn socks_ratio_is_normalized_before_storage() {
        let args = Cli::try_parse_from([
            "sthp",
            "--socks-address2",
            "127.0.0.1:1081",
            "--socks-ratio",
            "1000000000:1000000000",
        ])
        .expect("parse cli");

        let config = ProxyConfig::from_cli(args).await.expect("build config");
        assert_eq!(config.socks_weights, Some((1, 1)));
    }

    #[tokio::test]
    async fn socks_ratio_rejects_large_normalized_total() {
        let args = Cli::try_parse_from([
            "sthp",
            "--socks-address2",
            "127.0.0.1:1081",
            "--socks-ratio",
            "10001:10000",
        ])
        .expect("parse cli");

        let err = ProxyConfig::from_cli(args)
            .await
            .expect_err("oversized normalized ratio should be rejected");
        assert!(
            err.to_string().contains("normalized total"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn idle_timeout_zero_is_rejected_by_cli() {
        let err = Cli::try_parse_from(["sthp", "--idle-timeout", "0"])
            .expect_err("zero idle timeout should be rejected by CLI parser");
        assert!(
            err.to_string().contains("invalid value")
                || err.to_string().contains("not in"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn idle_timeout_zero_is_rejected_by_config_builder() {
        let mut args = Cli::try_parse_from(["sthp"]).expect("parse cli");
        args.idle_timeout = 0;

        let err = ProxyConfig::from_cli(args)
            .await
            .expect_err("zero idle timeout should be rejected by config builder");
        assert!(
            err.to_string().contains("idle-timeout"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn allowed_domains_are_trimmed_and_lowercased() {
        let args = Cli::try_parse_from([
            "sthp",
            "--allowed-domains",
            " Example.COM, *.Test.ORG ",
        ])
        .expect("parse cli");

        let config = ProxyConfig::from_cli(args).await.expect("build config");

        assert_eq!(
            config.allowed_domains,
            Some(HashSet::from([
                "example.com".to_string(),
                "*.test.org".to_string(),
            ]))
        );
    }

    #[tokio::test]
    async fn allowed_domains_reject_invalid_patterns() {
        let args = Cli::try_parse_from(["sthp", "--allowed-domains", "example..com"])
            .expect("parse cli");

        let err = ProxyConfig::from_cli(args)
            .await
            .expect_err("invalid domain pattern should be rejected");
        assert!(
            err.to_string().contains("--allowed-domains"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn allowed_domains_reject_empty_patterns_after_trimming() {
        let args = Cli::try_parse_from(["sthp", "--allowed-domains", "example.com, "])
            .expect("parse cli");

        let err = ProxyConfig::from_cli(args)
            .await
            .expect_err("empty domain pattern should be rejected");
        assert!(
            err.to_string().contains("--allowed-domains"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn stats_host_flags_are_trimmed_and_lowercased() {
        let args = Cli::try_parse_from([
            "sthp",
            "--stats-host",
            " API.Example.COM ",
            "--stats-host",
            "other.example,API.example.com",
        ])
        .expect("parse cli");

        let config = ProxyConfig::from_cli(args).await.expect("build config");
        assert_eq!(
            config.stats_hosts,
            vec!["api.example.com".to_string(), "other.example".to_string()]
        );
    }

    #[tokio::test]
    async fn http_basic_enables_http_auth_by_default() {
        let args = Cli::try_parse_from(["sthp", "--http-basic", "user:pass"]).expect("parse cli");

        let config = ProxyConfig::from_cli(args).await.expect("build config");

        assert!(
            !config.no_httpauth,
            "--http-basic should require proxy auth unless --no-httpauth=1 is explicit"
        );
    }

    #[tokio::test]
    async fn explicit_no_httpauth_can_disable_http_basic_auth() {
        let args = Cli::try_parse_from(["sthp", "--http-basic", "user:pass", "--no-httpauth", "1"])
            .expect("parse cli");

        let config = ProxyConfig::from_cli(args).await.expect("build config");

        assert!(
            config.no_httpauth,
            "--no-httpauth=1 should explicitly disable HTTP auth even when credentials exist"
        );
    }

    #[tokio::test]
    async fn invalid_programmatic_no_httpauth_value_does_not_panic_or_disable_auth() {
        let mut args =
            Cli::try_parse_from(["sthp", "--http-basic", "user:pass"]).expect("parse cli");
        args.no_httpauth = Some(5);

        let config = ProxyConfig::from_cli(args).await.expect("build config");

        assert!(
            !config.no_httpauth,
            "invalid programmatic --no-httpauth values should fall back to requiring auth"
        );
    }

    #[tokio::test]
    async fn http_basic_requires_non_empty_user_and_password() {
        for value in ["user", ":pass", "user:"] {
            let args = Cli::try_parse_from(["sthp", "--http-basic", value]).expect("parse cli");

            let err = ProxyConfig::from_cli(args)
                .await
                .expect_err("invalid http-basic credentials should be rejected");
            assert!(
                err.to_string().contains("--http-basic"),
                "unexpected error for {value:?}: {err}"
            );
        }
    }
}
