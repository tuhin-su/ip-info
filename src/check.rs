use crate::http::{self, Endpoint, IpFamily};
use crate::json::{self, JsonValue};
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::io::Read;
use std::net::{IpAddr, Ipv6Addr, UdpSocket};
use std::time::{SystemTime, UNIX_EPOCH};

const IP_API_CHECK_FIELDS: &str = "status,message,country,countryCode,region,regionName,city,district,zip,lat,lon,timezone,offset,currency,isp,org,as,asname,reverse,mobile,proxy,hosting,query";

#[derive(Debug, Clone)]
pub struct CheckReport {
    pub public_ip: Result<JsonValue, String>,
    pub ipv4_probe: Option<Result<String, String>>,
    pub ipv6_probe: Option<Result<String, String>>,
    pub edns_info: Result<JsonValue, String>,
    pub resolv_nameservers: Vec<String>,
    pub resolv_search: Vec<String>,
    pub outbound_ipv4: Option<String>,
    pub outbound_ipv6: Option<String>,
    pub interfaces: Vec<NetInterface>,
    pub ipv6_addrs: Vec<LocalIpv6>,
    pub proxy_env: Vec<(String, String)>,
    pub timezone_local: Option<String>,
    pub tz_env: Option<String>,
    pub locale_env: Vec<(String, String)>,
    pub os_info: OsInfo,
    pub user_info: UserInfo,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone)]
pub struct NetInterface {
    pub name: String,
    pub state: String,
    pub mac: Option<String>,
    pub is_tunnel: bool,
}

#[derive(Debug, Clone)]
pub struct LocalIpv6 {
    pub iface: String,
    pub addr: String,
    pub scope: &'static str,
}

#[derive(Debug, Clone)]
pub struct OsInfo {
    pub os: String,
    pub arch: String,
    pub family: String,
    pub distro: Option<String>,
    pub kernel: Option<String>,
    pub hostname: Option<String>,
    pub uptime_secs: Option<u64>,
    pub cpu_model: Option<String>,
    pub cpu_cores: Option<usize>,
    pub mem_total_kb: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct UserInfo {
    pub user: Option<String>,
    pub uid: Option<String>,
    pub gid: Option<String>,
    pub home: Option<String>,
    pub shell: Option<String>,
    pub session_type: Option<String>,
    pub desktop: Option<String>,
    pub display: Option<String>,
    pub ssh_connection: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Severity {
    Info,
    Warn,
    Ok,
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub severity: Severity,
    pub message: String,
}

pub fn run_check() -> CheckReport {
    let api_url = env::var("IP_API_URL")
        .unwrap_or_else(|_| format!("{}?fields={IP_API_CHECK_FIELDS}", http::DEFAULT_API_URL));
    let edns_url = env::var("IP_EDNS_URL").unwrap_or_else(|_| build_edns_url());
    run_check_with_urls(&api_url, &edns_url)
}

pub fn run_check_with_urls(api_url: &str, edns_url: &str) -> CheckReport {
    let public_ip = fetch_json_url(api_url, None);

    let is_literal_host = Endpoint::parse(api_url)
        .map(|ep| ep.host.parse::<IpAddr>().is_ok() || ep.host.eq_ignore_ascii_case("localhost"))
        .unwrap_or(true);

    let (ipv4_probe, ipv6_probe) = if is_literal_host {
        (None, None)
    } else {
        let v4_url = format!("{}?fields=status,query", http::DEFAULT_API_URL);
        let v4 = fetch_json_url(&v4_url, Some(IpFamily::V4)).and_then(|v| extract_query_ip(&v));
        let v6 = fetch_json_url(&v4_url, Some(IpFamily::V6)).and_then(|v| extract_query_ip(&v));
        (Some(v4), Some(v6))
    };

    let edns_info = fetch_json_url(edns_url, None);

    let (resolv_nameservers, resolv_search) = parse_resolv_conf("/etc/resolv.conf");
    let outbound_ipv4 = probe_outbound_ip("0.0.0.0:0", "8.8.8.8:80");
    let outbound_ipv6 = probe_outbound_ip("[::]:0", "[2001:4860:4860::8888]:80");
    let interfaces = read_network_interfaces("/sys/class/net");
    let ipv6_addrs = read_proc_if_inet6("/proc/net/if_inet6");
    let proxy_env = collect_proxy_env();
    let timezone_local = detect_local_timezone();
    let tz_env = env::var("TZ").ok().filter(|s| !s.is_empty());
    let locale_env = collect_locale_env();
    let os_info = collect_os_info();
    let user_info = collect_user_info();

    let mut report = CheckReport {
        public_ip,
        ipv4_probe,
        ipv6_probe,
        edns_info,
        resolv_nameservers,
        resolv_search,
        outbound_ipv4,
        outbound_ipv6,
        interfaces,
        ipv6_addrs,
        proxy_env,
        timezone_local,
        tz_env,
        locale_env,
        os_info,
        user_info,
        findings: Vec::new(),
    };
    report.findings = analyze_findings(&report);
    report
}

fn fetch_json_url(url: &str, family: Option<IpFamily>) -> Result<JsonValue, String> {
    let body = http::get_url(url, family)?;
    json::parse(&body).map_err(|e| format!("invalid JSON: {e}"))
}

fn extract_query_ip(val: &JsonValue) -> Result<String, String> {
    val.get("query")
        .and_then(JsonValue::as_str)
        .map(ToString::to_string)
        .ok_or_else(|| "missing query field".to_string())
}

pub fn build_edns_url() -> String {
    let token = random_alnum_32();
    format!("http://{token}.edns.ip-api.com/json")
}

fn random_alnum_32() -> String {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut seed_bytes = [0u8; 32];
    let filled_from_urandom = fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut seed_bytes))
        .is_ok();

    if filled_from_urandom {
        return seed_bytes
            .iter()
            .map(|b| ALPHABET[(*b as usize) % ALPHABET.len()] as char)
            .collect();
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9E37_79B9_7F4A_7C15);
    let mut state = nanos ^ (std::process::id() as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    let mut out = String::with_capacity(32);
    for _ in 0..32 {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        out.push(ALPHABET[(z as usize) % ALPHABET.len()] as char);
    }
    out
}

fn parse_resolv_conf(path: &str) -> (Vec<String>, Vec<String>) {
    let Ok(content) = fs::read_to_string(path) else {
        return (Vec::new(), Vec::new());
    };
    parse_resolv_conf_str(&content)
}

fn parse_resolv_conf_str(content: &str) -> (Vec<String>, Vec<String>) {
    let mut nameservers = Vec::new();
    let mut search = Vec::new();

    for raw_line in content.lines() {
        let line = raw_line.split(['#', ';']).next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        match parts.next() {
            Some("nameserver") => {
                if let Some(ns) = parts.next() {
                    nameservers.push(ns.to_string());
                }
            }
            Some("search" | "domain") => {
                for dom in parts {
                    search.push(dom.to_string());
                }
            }
            _ => {}
        }
    }

    (nameservers, search)
}

fn probe_outbound_ip(bind_addr: &str, remote_addr: &str) -> Option<String> {
    let sock = UdpSocket::bind(bind_addr).ok()?;
    sock.connect(remote_addr).ok()?;
    let local = sock.local_addr().ok()?;
    Some(local.ip().to_string())
}

fn read_network_interfaces(sys_net_dir: &str) -> Vec<NetInterface> {
    let Ok(entries) = fs::read_dir(sys_net_dir) else {
        return Vec::new();
    };
    let mut list = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let iface_dir = entry.path();
        let state = fs::read_to_string(iface_dir.join("operstate"))
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "unknown".to_string());
        let mac = fs::read_to_string(iface_dir.join("address"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && s != "00:00:00:00:00:00");
        let is_tunnel = is_tunnel_iface_name(&name);
        list.push(NetInterface {
            name,
            state,
            mac,
            is_tunnel,
        });
    }
    list.sort_by(|a, b| a.name.cmp(&b.name));
    list
}

fn is_tunnel_iface_name(name: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "tun",
        "tap",
        "wg",
        "ppp",
        "tailscale",
        "nordlynx",
        "proton",
        "mullvad",
        "utun",
        "zt",
        "ipsec",
    ];
    PREFIXES.iter().any(|p| name.starts_with(p))
}

fn read_proc_if_inet6(path: &str) -> Vec<LocalIpv6> {
    let Ok(content) = fs::read_to_string(path) else {
        return Vec::new();
    };
    parse_proc_if_inet6_str(&content)
}

fn parse_proc_if_inet6_str(content: &str) -> Vec<LocalIpv6> {
    let mut result = Vec::new();
    for line in content.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 6 || parts[0].len() != 32 {
            continue;
        }
        if let Ok(raw) = u128::from_str_radix(parts[0], 16) {
            let addr = Ipv6Addr::from(raw);
            let scope = classify_ipv6(&addr);
            result.push(LocalIpv6 {
                iface: parts[5].to_string(),
                addr: addr.to_string(),
                scope,
            });
        }
    }
    result
}

fn classify_ipv6(addr: &Ipv6Addr) -> &'static str {
    if addr.is_loopback() {
        "loopback"
    } else if (addr.segments()[0] & 0xffc0) == 0xfe80 {
        "link-local"
    } else if (addr.segments()[0] & 0xfe00) == 0xfc00 {
        "unique-local"
    } else if (addr.segments()[0] & 0xe000) == 0x2000 {
        "global"
    } else {
        "other"
    }
}

fn collect_proxy_env() -> Vec<(String, String)> {
    const VARS: &[&str] = &[
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "SOCKS_PROXY",
        "socks_proxy",
        "NO_PROXY",
        "no_proxy",
    ];
    VARS.iter()
        .filter_map(|&k| {
            env::var(k)
                .ok()
                .filter(|v| !v.is_empty())
                .map(|v| (k.to_string(), sanitize_proxy_url(&v)))
        })
        .collect()
}

pub fn sanitize_proxy_url(val: &str) -> String {
    let Some((scheme_part, rest)) = val.split_once("://") else {
        return val.to_string();
    };
    let Some((userinfo, host_part)) = rest.split_once('@') else {
        return val.to_string();
    };
    if let Some((user, _pass)) = userinfo.split_once(':') {
        format!("{scheme_part}://{user}:***@{host_part}")
    } else {
        format!("{scheme_part}://***@{host_part}")
    }
}

fn detect_local_timezone() -> Option<String> {
    if let Ok(tz) = env::var("TZ") {
        let trimmed = tz.trim().trim_start_matches(':');
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    if let Ok(tz) = fs::read_to_string("/etc/timezone") {
        let trimmed = tz.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    if let Ok(target) = fs::read_link("/etc/localtime") {
        let s = target.to_string_lossy();
        if let Some((_, zone)) = s.split_once("zoneinfo/") {
            return Some(zone.to_string());
        }
        return Some(s.to_string());
    }
    None
}

fn collect_locale_env() -> Vec<(String, String)> {
    const VARS: &[&str] = &["LANG", "LC_ALL", "LC_TIME", "LC_MONETARY", "LC_NUMERIC"];
    VARS.iter()
        .filter_map(|&k| {
            env::var(k)
                .ok()
                .filter(|v| !v.is_empty())
                .map(|v| (k.to_string(), v))
        })
        .collect()
}

fn collect_os_info() -> OsInfo {
    let distro = fs::read_to_string("/etc/os-release")
        .ok()
        .and_then(|s| parse_os_release_pretty(&s));
    let kernel = fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let hostname = fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| env::var("HOSTNAME").ok().filter(|s| !s.is_empty()));
    let uptime_secs = fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
        .map(|f| f as u64);
    let cpu_model = fs::read_to_string("/proc/cpuinfo").ok().and_then(|s| {
        s.lines()
            .find(|l| l.starts_with("model name") || l.starts_with("Hardware"))
            .and_then(|l| l.split_once(':'))
            .map(|(_, v)| v.trim().to_string())
    });
    let cpu_cores = std::thread::available_parallelism().ok().map(|n| n.get());
    let mem_total_kb = fs::read_to_string("/proc/meminfo").ok().and_then(|s| {
        s.lines()
            .find(|l| l.starts_with("MemTotal:"))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|v| v.parse::<u64>().ok())
    });

    OsInfo {
        os: env::consts::OS.to_string(),
        arch: env::consts::ARCH.to_string(),
        family: env::consts::FAMILY.to_string(),
        distro,
        kernel,
        hostname,
        uptime_secs,
        cpu_model,
        cpu_cores,
        mem_total_kb,
    }
}

fn parse_os_release_pretty(content: &str) -> Option<String> {
    for line in content.lines() {
        if let Some(val) = line.strip_prefix("PRETTY_NAME=") {
            return Some(val.trim().trim_matches('"').to_string());
        }
    }
    None
}

fn collect_user_info() -> UserInfo {
    let (uid, gid) = fs::read_to_string("/proc/self/status")
        .ok()
        .map(|s| parse_proc_uid_gid(&s))
        .unwrap_or((None, None));

    let ssh_connection = env::var("SSH_CONNECTION")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| env::var("SSH_CLIENT").ok().filter(|s| !s.is_empty()));

    UserInfo {
        user: env::var("USER")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| env::var("LOGNAME").ok().filter(|s| !s.is_empty())),
        uid,
        gid,
        home: env::var("HOME").ok().filter(|s| !s.is_empty()),
        shell: env::var("SHELL").ok().filter(|s| !s.is_empty()),
        session_type: env::var("XDG_SESSION_TYPE").ok().filter(|s| !s.is_empty()),
        desktop: env::var("XDG_CURRENT_DESKTOP")
            .ok()
            .filter(|s| !s.is_empty()),
        display: env::var("WAYLAND_DISPLAY")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| env::var("DISPLAY").ok().filter(|s| !s.is_empty())),
        ssh_connection,
    }
}

fn parse_proc_uid_gid(content: &str) -> (Option<String>, Option<String>) {
    let mut uid = None;
    let mut gid = None;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            uid = rest.split_whitespace().next().map(ToString::to_string);
        } else if let Some(rest) = line.strip_prefix("Gid:") {
            gid = rest.split_whitespace().next().map(ToString::to_string);
        }
    }
    (uid, gid)
}

fn analyze_findings(report: &CheckReport) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut pub_country: Option<&str> = None;
    let mut pub_tz: Option<&str> = None;
    let mut is_masked = false;

    if let Ok(ip_json) = &report.public_ip {
        let ip = ip_json.get("query").and_then(JsonValue::as_str);
        let country = ip_json.get("country").and_then(JsonValue::as_str);
        let isp = ip_json.get("isp").and_then(JsonValue::as_str);
        let proxy = ip_json.get("proxy").and_then(JsonValue::as_bool);
        let hosting = ip_json.get("hosting").and_then(JsonValue::as_bool);
        pub_country = country;
        pub_tz = ip_json.get("timezone").and_then(JsonValue::as_str);

        if proxy == Some(true) || hosting == Some(true) {
            is_masked = true;
            findings.push(Finding {
                severity: Severity::Ok,
                message: format!(
                    "Public IP {} is flagged as proxy/VPN/hosting (proxy={}, hosting={}).",
                    ip.unwrap_or("unknown"),
                    proxy.unwrap_or(false),
                    hosting.unwrap_or(false)
                ),
            });
        } else if let Some(ip_str) = ip {
            findings.push(Finding {
                severity: Severity::Warn,
                message: format!(
                    "Public IP {ip_str} appears to be a direct connection (not flagged as VPN/proxy/hosting; ISP: {}).",
                    isp.unwrap_or("unknown")
                ),
            });
        }
    } else if let Err(err) = &report.public_ip {
        findings.push(Finding {
            severity: Severity::Warn,
            message: format!("Could not reach public IP API: {err}"),
        });
    }

    if let Ok(edns_json) = &report.edns_info {
        let dns_ip = edns_json
            .get("dns")
            .and_then(|d| d.get("ip"))
            .and_then(JsonValue::as_str);
        let dns_geo = edns_json
            .get("dns")
            .and_then(|d| d.get("geo"))
            .and_then(JsonValue::as_str);
        let edns_ip = edns_json
            .get("edns")
            .and_then(|e| e.get("ip"))
            .and_then(JsonValue::as_str);
        let edns_geo = edns_json
            .get("edns")
            .and_then(|e| e.get("geo"))
            .and_then(JsonValue::as_str);

        if let (Some(dip), Some(dgeo)) = (dns_ip, dns_geo) {
            let country_mismatch = pub_country
                .map(|c| !dgeo.to_ascii_lowercase().contains(&c.to_ascii_lowercase()))
                .unwrap_or(false);
            if is_masked && country_mismatch {
                findings.push(Finding {
                    severity: Severity::Warn,
                    message: format!(
                        "Possible DNS leak: DNS resolver {dip} ({dgeo}) is in a different region from your exit IP country ({}).",
                        pub_country.unwrap_or("unknown")
                    ),
                });
            } else {
                findings.push(Finding {
                    severity: Severity::Info,
                    message: format!("Observed DNS resolver: {dip} ({dgeo})."),
                });
            }
        }

        if let (Some(eip), Some(egeo)) = (edns_ip, edns_geo) {
            findings.push(Finding {
                severity: Severity::Warn,
                message: format!(
                    "EDNS Client Subnet (ECS) exposed: {eip} ({egeo}) is forwarded to authoritative DNS servers."
                ),
            });
        }
    }

    if let (Some(Ok(v4)), Some(Ok(v6))) = (&report.ipv4_probe, &report.ipv6_probe) {
        findings.push(Finding {
            severity: Severity::Warn,
            message: format!(
                "Dual-stack exposure: both IPv4 ({v4}) and IPv6 ({v6}) reach external hosts; IPv4-only VPNs can leak over IPv6."
            ),
        });
    }

    let global_v6: Vec<&LocalIpv6> = report
        .ipv6_addrs
        .iter()
        .filter(|a| a.scope == "global")
        .collect();
    if !global_v6.is_empty() {
        findings.push(Finding {
            severity: Severity::Info,
            message: format!(
                "Global IPv6 address(es) configured locally: {}.",
                global_v6
                    .iter()
                    .map(|a| format!("{} ({})", a.addr, a.iface))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        });
    }

    let tunnels: Vec<&str> = report
        .interfaces
        .iter()
        .filter(|i| i.is_tunnel)
        .map(|i| i.name.as_str())
        .collect();
    if !tunnels.is_empty() {
        findings.push(Finding {
            severity: Severity::Ok,
            message: format!(
                "Active tunnel/VPN interface(s) detected: {}.",
                tunnels.join(", ")
            ),
        });
    }

    if let (Some(local_tz), Some(remote_tz)) = (&report.timezone_local, pub_tz) {
        if local_tz != remote_tz {
            findings.push(Finding {
                severity: Severity::Warn,
                message: format!(
                    "Timezone fingerprint mismatch: local timezone is '{local_tz}' while public IP timezone is '{remote_tz}'."
                ),
            });
        }
    }

    if let Some(ssh) = &report.user_info.ssh_connection {
        if let Some(client_ip) = ssh.split_whitespace().next() {
            findings.push(Finding {
                severity: Severity::Warn,
                message: format!("SSH session environment reveals client source IP: {client_ip}."),
            });
        }
    }

    if !report.proxy_env.is_empty() {
        findings.push(Finding {
            severity: Severity::Info,
            message: format!(
                "Proxy environment variables set: {}.",
                report
                    .proxy_env
                    .iter()
                    .map(|(k, _)| k.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        });
    }

    findings
}

pub fn format_human(report: &CheckReport, colored: bool) -> String {
    let mut out = String::new();
    let title = |out: &mut String, text: &str| {
        if colored {
            let _ = writeln!(out, "\x1b[1;36m== {text} ==\x1b[0m");
        } else {
            let _ = writeln!(out, "== {text} ==");
        }
    };
    let kv = |out: &mut String, key: &str, val: &str| {
        if colored {
            let _ = writeln!(out, "  \x1b[1m{key:<22}\x1b[0m {val}");
        } else {
            let _ = writeln!(out, "  {key:<22} {val}");
        }
    };

    title(&mut out, "Public IP & Network Identity");
    match &report.public_ip {
        Ok(val) => {
            for (label, key) in [
                ("Public IP", "query"),
                ("Reverse DNS", "reverse"),
                ("Country", "country"),
                ("Country Code", "countryCode"),
                ("Region", "regionName"),
                ("City", "city"),
                ("Postal / ZIP", "zip"),
                ("ISP", "isp"),
                ("Organization", "org"),
                ("AS / AS Name", "as"),
                ("AS Short Name", "asname"),
                ("API Timezone", "timezone"),
                ("Currency", "currency"),
                ("Mobile", "mobile"),
                ("Proxy / VPN / Tor", "proxy"),
                ("Hosting / Datacenter", "hosting"),
            ] {
                if let Some(v) = val.get(key) {
                    let text = match v {
                        JsonValue::String(s) if !s.is_empty() => s.clone(),
                        JsonValue::Bool(b) => b.to_string(),
                        JsonValue::Number(n) => n.clone(),
                        _ => continue,
                    };
                    kv(&mut out, label, &text);
                }
            }
            if let (Some(lat), Some(lon)) = (
                val.get("lat").and_then(JsonValue::as_number_str),
                val.get("lon").and_then(JsonValue::as_number_str),
            ) {
                kv(&mut out, "Coordinates", &format!("{lat}, {lon}"));
            }
        }
        Err(err) => kv(
            &mut out,
            "Public IP Lookup",
            &format!("unavailable ({err})"),
        ),
    }
    if let Some(v4) = &report.ipv4_probe {
        let text = match v4 {
            Ok(ip) => ip.clone(),
            Err(e) => format!("unavailable ({e})"),
        };
        kv(&mut out, "IPv4 Exit", &text);
    }
    if let Some(v6) = &report.ipv6_probe {
        let text = match v6 {
            Ok(ip) => ip.clone(),
            Err(e) => format!("unavailable ({e})"),
        };
        kv(&mut out, "IPv6 Exit", &text);
    }

    out.push('\n');
    title(&mut out, "DNS & EDNS Leak Check");
    match &report.edns_info {
        Ok(val) => {
            if let Some(dns) = val.get("dns") {
                let dip = dns.get("ip").and_then(JsonValue::as_str).unwrap_or("-");
                let dgeo = dns.get("geo").and_then(JsonValue::as_str).unwrap_or("-");
                kv(&mut out, "Observed DNS Server", &format!("{dip} ({dgeo})"));
            }
            if let Some(edns) = val.get("edns") {
                let eip = edns.get("ip").and_then(JsonValue::as_str).unwrap_or("-");
                let egeo = edns.get("geo").and_then(JsonValue::as_str).unwrap_or("-");
                kv(
                    &mut out,
                    "EDNS Client Subnet",
                    &format!("{eip} ({egeo}) [EXPOSED]"),
                );
            } else {
                kv(&mut out, "EDNS Client Subnet", "not sent / absent");
            }
        }
        Err(err) => kv(&mut out, "EDNS Leak Probe", &format!("unavailable ({err})")),
    }
    if report.resolv_nameservers.is_empty() {
        kv(&mut out, "Local Nameservers", "none / unreadable");
    } else {
        kv(
            &mut out,
            "Local Nameservers",
            &report.resolv_nameservers.join(", "),
        );
    }
    if !report.resolv_search.is_empty() {
        kv(
            &mut out,
            "DNS Search Domains",
            &report.resolv_search.join(", "),
        );
    }

    out.push('\n');
    title(&mut out, "Local Network, Routing & Proxy");
    kv(
        &mut out,
        "Outbound Local IPv4",
        report.outbound_ipv4.as_deref().unwrap_or("unavailable"),
    );
    kv(
        &mut out,
        "Outbound Local IPv6",
        report.outbound_ipv6.as_deref().unwrap_or("unavailable"),
    );
    if !report.interfaces.is_empty() {
        let iface_summary = report
            .interfaces
            .iter()
            .map(|i| {
                let mut tags = vec![i.state.as_str()];
                if i.is_tunnel {
                    tags.push("tunnel");
                }
                if let Some(mac) = &i.mac {
                    format!("{} ({}, mac={mac})", i.name, tags.join(","))
                } else {
                    format!("{} ({})", i.name, tags.join(","))
                }
            })
            .collect::<Vec<_>>()
            .join("; ");
        kv(&mut out, "Network Interfaces", &iface_summary);
    }
    if !report.ipv6_addrs.is_empty() {
        let v6_summary = report
            .ipv6_addrs
            .iter()
            .filter(|a| a.scope != "loopback")
            .map(|a| format!("{} [{} on {}]", a.addr, a.scope, a.iface))
            .collect::<Vec<_>>()
            .join("; ");
        if !v6_summary.is_empty() {
            kv(&mut out, "Local IPv6 Addrs", &v6_summary);
        }
    }
    if report.proxy_env.is_empty() {
        kv(&mut out, "Proxy Env Vars", "none set");
    } else {
        let joined = report
            .proxy_env
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(", ");
        kv(&mut out, "Proxy Env Vars", &joined);
    }

    out.push('\n');
    title(&mut out, "Timezone & Locale Fingerprint");
    kv(
        &mut out,
        "Local Timezone",
        report.timezone_local.as_deref().unwrap_or("unknown"),
    );
    if let Some(tz) = &report.tz_env {
        kv(&mut out, "TZ Env Var", tz);
    }
    if report.locale_env.is_empty() {
        kv(&mut out, "Locale Env", "none set");
    } else {
        let joined = report
            .locale_env
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(", ");
        kv(&mut out, "Locale Env", &joined);
    }

    out.push('\n');
    title(&mut out, "OS, Hardware & User Identity");
    kv(
        &mut out,
        "OS / Arch",
        &format!(
            "{} / {} ({})",
            report.os_info.os, report.os_info.arch, report.os_info.family
        ),
    );
    if let Some(distro) = &report.os_info.distro {
        kv(&mut out, "Distribution", distro);
    }
    if let Some(kernel) = &report.os_info.kernel {
        kv(&mut out, "Kernel", kernel);
    }
    if let Some(hostname) = &report.os_info.hostname {
        kv(&mut out, "Hostname", hostname);
    }
    if let Some(uptime) = report.os_info.uptime_secs {
        let hours = uptime / 3600;
        let mins = (uptime % 3600) / 60;
        kv(&mut out, "Uptime", &format!("{hours}h {mins}m"));
    }
    if let Some(cpu) = &report.os_info.cpu_model {
        let cores = report
            .os_info
            .cpu_cores
            .map(|c| format!(" ({c} cores)"))
            .unwrap_or_default();
        kv(&mut out, "CPU", &format!("{cpu}{cores}"));
    } else if let Some(cores) = report.os_info.cpu_cores {
        kv(&mut out, "CPU Cores", &cores.to_string());
    }
    if let Some(mem_kb) = report.os_info.mem_total_kb {
        let mem_mib = mem_kb / 1024;
        kv(&mut out, "Memory", &format!("{mem_mib} MiB"));
    }
    if let Some(user) = &report.user_info.user {
        let ids = match (&report.user_info.uid, &report.user_info.gid) {
            (Some(u), Some(g)) => format!(" (uid={u}, gid={g})"),
            _ => String::new(),
        };
        kv(&mut out, "User", &format!("{user}{ids}"));
    }
    if let Some(home) = &report.user_info.home {
        kv(&mut out, "Home Dir", home);
    }
    if let Some(shell) = &report.user_info.shell {
        kv(&mut out, "Shell", shell);
    }
    if report.user_info.session_type.is_some()
        || report.user_info.desktop.is_some()
        || report.user_info.display.is_some()
    {
        let sess = format!(
            "type={}, desktop={}, display={}",
            report.user_info.session_type.as_deref().unwrap_or("-"),
            report.user_info.desktop.as_deref().unwrap_or("-"),
            report.user_info.display.as_deref().unwrap_or("-"),
        );
        kv(&mut out, "Session", &sess);
    }
    if let Some(ssh) = &report.user_info.ssh_connection {
        kv(&mut out, "SSH Connection", ssh);
    }

    out.push('\n');
    title(&mut out, "Privacy & Traceability Findings");
    for finding in &report.findings {
        let (tag, color) = match finding.severity {
            Severity::Ok => ("OK", "\x1b[32m"),
            Severity::Warn => ("WARN", "\x1b[33m"),
            Severity::Info => ("INFO", "\x1b[36m"),
        };
        if colored {
            let _ = writeln!(out, "  {color}[{tag}]\x1b[0m {}", finding.message);
        } else {
            let _ = writeln!(out, "  [{tag}] {}", finding.message);
        }
    }

    out.trim_end().to_string()
}

pub fn to_json_value(report: &CheckReport) -> JsonValue {
    let public_ip = match &report.public_ip {
        Ok(v) => v.clone(),
        Err(e) => JsonValue::Object(vec![("error".into(), JsonValue::String(e.clone()))]),
    };
    let edns = match &report.edns_info {
        Ok(v) => v.clone(),
        Err(e) => JsonValue::Object(vec![("error".into(), JsonValue::String(e.clone()))]),
    };

    let mut root = Vec::new();
    root.push(("public_ip".into(), public_ip));
    if let Some(v4) = &report.ipv4_probe {
        root.push(("ipv4_exit".into(), result_str_json(v4)));
    }
    if let Some(v6) = &report.ipv6_probe {
        root.push(("ipv6_exit".into(), result_str_json(v6)));
    }

    root.push((
        "dns_leak".into(),
        JsonValue::Object(vec![
            ("edns_probe".into(), edns),
            (
                "local_nameservers".into(),
                JsonValue::Array(
                    report
                        .resolv_nameservers
                        .iter()
                        .cloned()
                        .map(JsonValue::String)
                        .collect(),
                ),
            ),
            (
                "search_domains".into(),
                JsonValue::Array(
                    report
                        .resolv_search
                        .iter()
                        .cloned()
                        .map(JsonValue::String)
                        .collect(),
                ),
            ),
        ]),
    ));

    root.push((
        "network".into(),
        JsonValue::Object(vec![
            (
                "outbound_ipv4".into(),
                opt_str_json(report.outbound_ipv4.as_deref()),
            ),
            (
                "outbound_ipv6".into(),
                opt_str_json(report.outbound_ipv6.as_deref()),
            ),
            (
                "interfaces".into(),
                JsonValue::Array(
                    report
                        .interfaces
                        .iter()
                        .map(|i| {
                            JsonValue::Object(vec![
                                ("name".into(), JsonValue::String(i.name.clone())),
                                ("state".into(), JsonValue::String(i.state.clone())),
                                ("mac".into(), opt_str_json(i.mac.as_deref())),
                                ("tunnel".into(), JsonValue::Bool(i.is_tunnel)),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "local_ipv6".into(),
                JsonValue::Array(
                    report
                        .ipv6_addrs
                        .iter()
                        .map(|a| {
                            JsonValue::Object(vec![
                                ("iface".into(), JsonValue::String(a.iface.clone())),
                                ("addr".into(), JsonValue::String(a.addr.clone())),
                                ("scope".into(), JsonValue::String(a.scope.to_string())),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "proxy_env".into(),
                JsonValue::Object(
                    report
                        .proxy_env
                        .iter()
                        .map(|(k, v)| (k.clone(), JsonValue::String(v.clone())))
                        .collect(),
                ),
            ),
        ]),
    ));

    root.push((
        "locale_timezone".into(),
        JsonValue::Object(vec![
            (
                "local_timezone".into(),
                opt_str_json(report.timezone_local.as_deref()),
            ),
            ("tz_env".into(), opt_str_json(report.tz_env.as_deref())),
            (
                "locale_env".into(),
                JsonValue::Object(
                    report
                        .locale_env
                        .iter()
                        .map(|(k, v)| (k.clone(), JsonValue::String(v.clone())))
                        .collect(),
                ),
            ),
        ]),
    ));

    root.push((
        "system_identity".into(),
        JsonValue::Object(vec![
            ("os".into(), JsonValue::String(report.os_info.os.clone())),
            (
                "arch".into(),
                JsonValue::String(report.os_info.arch.clone()),
            ),
            (
                "family".into(),
                JsonValue::String(report.os_info.family.clone()),
            ),
            (
                "distro".into(),
                opt_str_json(report.os_info.distro.as_deref()),
            ),
            (
                "kernel".into(),
                opt_str_json(report.os_info.kernel.as_deref()),
            ),
            (
                "hostname".into(),
                opt_str_json(report.os_info.hostname.as_deref()),
            ),
            (
                "uptime_secs".into(),
                report
                    .os_info
                    .uptime_secs
                    .map(|u| JsonValue::Number(u.to_string()))
                    .unwrap_or(JsonValue::Null),
            ),
            (
                "cpu_model".into(),
                opt_str_json(report.os_info.cpu_model.as_deref()),
            ),
            (
                "cpu_cores".into(),
                report
                    .os_info
                    .cpu_cores
                    .map(|c| JsonValue::Number(c.to_string()))
                    .unwrap_or(JsonValue::Null),
            ),
            (
                "mem_total_kb".into(),
                report
                    .os_info
                    .mem_total_kb
                    .map(|m| JsonValue::Number(m.to_string()))
                    .unwrap_or(JsonValue::Null),
            ),
            (
                "user".into(),
                opt_str_json(report.user_info.user.as_deref()),
            ),
            ("uid".into(), opt_str_json(report.user_info.uid.as_deref())),
            ("gid".into(), opt_str_json(report.user_info.gid.as_deref())),
            (
                "home".into(),
                opt_str_json(report.user_info.home.as_deref()),
            ),
            (
                "shell".into(),
                opt_str_json(report.user_info.shell.as_deref()),
            ),
            (
                "session_type".into(),
                opt_str_json(report.user_info.session_type.as_deref()),
            ),
            (
                "desktop".into(),
                opt_str_json(report.user_info.desktop.as_deref()),
            ),
            (
                "display".into(),
                opt_str_json(report.user_info.display.as_deref()),
            ),
            (
                "ssh_connection".into(),
                opt_str_json(report.user_info.ssh_connection.as_deref()),
            ),
        ]),
    ));

    root.push((
        "findings".into(),
        JsonValue::Array(
            report
                .findings
                .iter()
                .map(|f| {
                    let sev = match f.severity {
                        Severity::Ok => "ok",
                        Severity::Warn => "warn",
                        Severity::Info => "info",
                    };
                    JsonValue::Object(vec![
                        ("severity".into(), JsonValue::String(sev.to_string())),
                        ("message".into(), JsonValue::String(f.message.clone())),
                    ])
                })
                .collect(),
        ),
    ));

    JsonValue::Object(root)
}

fn opt_str_json(val: Option<&str>) -> JsonValue {
    match val {
        Some(s) => JsonValue::String(s.to_string()),
        None => JsonValue::Null,
    }
}

fn result_str_json(res: &Result<String, String>) -> JsonValue {
    match res {
        Ok(s) => JsonValue::Object(vec![("ip".into(), JsonValue::String(s.clone()))]),
        Err(e) => JsonValue::Object(vec![("error".into(), JsonValue::String(e.clone()))]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn parses_resolv_conf_correctly() {
        let sample = "\
# Generated by NetworkManager
search home.arpa example.local
nameserver 1.1.1.1
nameserver 127.0.0.53 ; systemd-resolved
";
        let (ns, search) = parse_resolv_conf_str(sample);
        assert_eq!(ns, vec!["1.1.1.1", "127.0.0.53"]);
        assert_eq!(search, vec!["home.arpa", "example.local"]);
    }

    #[test]
    fn parses_proc_if_inet6_correctly() {
        let sample = "\
00000000000000000000000000000001 01 80 10 80       lo
fe80000000000000021122fffe334455 02 40 20 80     eth0
20010db8000000000000000000000001 02 40 00 80     eth0
";
        let addrs = parse_proc_if_inet6_str(sample);
        assert_eq!(addrs.len(), 3);
        assert_eq!(addrs[0].addr, "::1");
        assert_eq!(addrs[0].scope, "loopback");
        assert_eq!(addrs[1].scope, "link-local");
        assert_eq!(addrs[2].addr, "2001:db8::1");
        assert_eq!(addrs[2].scope, "global");
    }

    #[test]
    fn sanitizes_proxy_credentials() {
        assert_eq!(
            sanitize_proxy_url("http://alice:supersecret@proxy.local:8080"),
            "http://alice:***@proxy.local:8080"
        );
        assert_eq!(
            sanitize_proxy_url("socks5://token@127.0.0.1:1080"),
            "socks5://***@127.0.0.1:1080"
        );
        assert_eq!(
            sanitize_proxy_url("http://127.0.0.1:8080"),
            "http://127.0.0.1:8080"
        );
    }

    #[test]
    fn random_edns_url_has_32_alnum_subdomain() {
        let url = build_edns_url();
        let rest = url.strip_prefix("http://").unwrap();
        let token = rest.strip_suffix(".edns.ip-api.com/json").unwrap();
        assert_eq!(token.len(), 32);
        assert!(token
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()));
    }

    fn spawn_mock_json_server(body: &'static str) -> (String, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(resp.as_bytes()).expect("write");
        });
        (format!("http://127.0.0.1:{port}/json"), handle)
    }

    #[test]
    fn check_with_mock_servers_detects_dns_leak_and_edns() {
        let api_body = r#"{"status":"success","country":"Netherlands","countryCode":"NL","regionName":"North Holland","city":"Amsterdam","timezone":"Europe/Amsterdam","isp":"Example VPN","proxy":true,"hosting":true,"query":"198.51.100.10"}"#;
        let edns_body = r#"{"dns":{"ip":"203.0.113.5","geo":"United States - Local ISP"},"edns":{"ip":"203.0.113.0","geo":"United States - Local ISP"}}"#;

        let (api_url, h1) = spawn_mock_json_server(api_body);
        let (edns_url, h2) = spawn_mock_json_server(edns_body);

        let report = run_check_with_urls(&api_url, &edns_url);
        h1.join().unwrap();
        h2.join().unwrap();

        assert!(report
            .findings
            .iter()
            .any(|f| f.message.contains("proxy/VPN/hosting")));
        assert!(report
            .findings
            .iter()
            .any(|f| f.message.contains("Possible DNS leak")));
        assert!(report
            .findings
            .iter()
            .any(|f| f.message.contains("EDNS Client Subnet (ECS) exposed")));

        let human = format_human(&report, false);
        assert!(human.contains("198.51.100.10"));
        assert!(human.contains("203.0.113.5 (United States - Local ISP)"));

        let json_out = json::format_pretty(&to_json_value(&report), false);
        assert!(json_out.contains("\"dns_leak\""));
        assert!(json_out.contains("\"system_identity\""));
    }
}
