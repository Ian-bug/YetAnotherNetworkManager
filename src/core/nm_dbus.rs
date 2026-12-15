use crate::core::diagnostics::detect_default_route_interface;
use crate::core::privilege::{PrivilegeError, PrivilegeManager};
use anyhow::{Context, Result, anyhow};
use qrcode::{EcLevel, QrCode};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Command as StdCommand;
use std::time::Duration;
use zbus::Connection;
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};
use zeroize::Zeroizing;

pub const VIRTUAL_AP_IFACE: &str = "yanm-ap0";
pub const VIRTUAL_AP_ACTIVE_PATH: &str = "yanm-virtual-ap";
const YANM_HOTSPOT_CONN_ID: &str = "yanm-hotspot";
const VIRTUAL_AP_RUN_DIR: &str = "/run/yanm-hotspot";
const VIRTUAL_AP_NM_UNMANAGED_CONF: &str = "/run/NetworkManager/conf.d/99-yanm-ap-unmanaged.conf";
const VIRTUAL_AP_IP_CIDR: &str = "10.42.99.1/24";
const VIRTUAL_AP_GW_IP: &str = "10.42.99.1";
const VIRTUAL_AP_SUBNET: &str = "10.42.99.0/24";

const NM_DEST: &str = "org.freedesktop.NetworkManager";
const NM_PATH: &str = "/org/freedesktop/NetworkManager";
const NM_IFACE: &str = "org.freedesktop.NetworkManager";
const NM_DEV_IFACE: &str = "org.freedesktop.NetworkManager.Device";
const NM_WIFI_IFACE: &str = "org.freedesktop.NetworkManager.Device.Wireless";
const NM_AP_IFACE: &str = "org.freedesktop.NetworkManager.AccessPoint";
const NM_ACTIVE_IFACE: &str = "org.freedesktop.NetworkManager.Connection.Active";
const NM_IP4_IFACE: &str = "org.freedesktop.NetworkManager.IP4Config";

const NM_DEVICE_TYPE_WIFI: u32 = 2;
const NM_WIFI_MODE_AP: u32 = 3;
const NM_CONNECTIVITY_PORTAL: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WifiSecurity {
    Open,
    Wep,
    Wpa2,
    Wpa3,
    Enterprise,
}

impl WifiSecurity {
    pub fn label(self) -> &'static str {
        match self {
            Self::Open => "Open",
            Self::Wep => "WEP",
            Self::Wpa2 => "WPA2",
            Self::Wpa3 => "WPA3",
            Self::Enterprise => "802.1X",
        }
    }

    pub fn qr_auth_type(self) -> &'static str {
        match self {
            Self::Open => "nopass",
            Self::Wep => "WEP",
            Self::Wpa2 | Self::Wpa3 | Self::Enterprise => "WPA",
        }
    }

    pub fn requires_password(self) -> bool {
        !matches!(self, Self::Open)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessPoint {
    pub ssid: String,
    pub bssid: String,
    pub strength: u8,
    pub dbm: i32,
    pub frequency: u32,
    pub security: WifiSecurity,
    pub connected: bool,
    pub saved: bool,
    pub hidden: bool,
    pub ap_path: String,
    pub device_path: String,
    pub active_conn_path: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EapMethod {
    Peap,
    Ttls,
}

impl EapMethod {
    pub fn as_nm_str(self) -> &'static str {
        match self {
            Self::Peap => "peap",
            Self::Ttls => "ttls",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Peap => "PEAP",
            Self::Ttls => "TTLS",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnterpriseCredentials {
    pub eap: EapMethod,
    pub identity: String,
    pub password: Zeroizing<String>,
    pub phase2_auth: String,
}

pub fn validate_enterprise_creds(creds: &EnterpriseCredentials) -> Result<()> {
    if creds.identity.trim().is_empty() {
        return Err(anyhow!("802.1X identity cannot be empty"));
    }
    if creds.password.is_empty() {
        return Err(anyhow!("802.1X password cannot be empty"));
    }
    Ok(())
}

fn default_share_wifi() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotspotConfig {
    pub ssid: String,
    pub password: String,
    pub band: Option<String>,
    #[serde(default = "default_share_wifi")]
    pub share_wifi: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApStaCapability {
    pub supported: bool,
    pub max_channels: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveHotspotInfo {
    pub active_conn_path: String,
    pub connection_name: String,
    pub ssid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    pub interface: String,
    pub uplink_interface: Option<String>,
    pub uplink_ssid: Option<String>,
    pub ip_address: Option<String>,
    pub band: Option<String>,
    pub channel: Option<u32>,
    pub frequency: Option<u32>,
    pub security: WifiSecurity,
    pub connected_clients: usize,
    pub is_virtual_ap: bool,
}

impl ActiveHotspotInfo {
    pub fn qr_payload(&self) -> String {
        wifi_qr_payload(&self.ssid, self.security, self.password.as_deref(), false)
    }
}

impl HotspotConfig {
    pub fn validate(&self) -> Result<()> {
        if self.ssid.trim().is_empty() {
            return Err(anyhow!("hotspot SSID cannot be empty"));
        }
        if self.ssid.contains(['\n', '\r', '\0']) {
            return Err(anyhow!("hotspot SSID contains invalid control characters"));
        }
        if self.password.contains(['\n', '\r', '\0']) {
            return Err(anyhow!(
                "hotspot password contains invalid control characters"
            ));
        }
        if !self.password.is_empty() && self.password.chars().count() < 8 {
            return Err(anyhow!(
                "WPA2 hotspot password must be at least 8 characters (or empty for open)"
            ));
        }
        Ok(())
    }

    pub fn qr_payload(&self) -> String {
        let sec = if self.password.is_empty() {
            WifiSecurity::Open
        } else {
            WifiSecurity::Wpa2
        };
        wifi_qr_payload(&self.ssid, sec, Some(&self.password), false)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedNmProfile {
    pub uuid: String,
    pub name: String,
    pub conn_type: String,
    pub ssid: Option<String>,
    pub interface_name: Option<String>,
    pub ipv4_method: Option<String>,
    pub ipv4_address: Option<String>,
    pub ipv4_gateway: Option<String>,
    pub ipv4_dns: Vec<String>,
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait NetworkBackend: Send + Sync {
    fn scan_wifi(&self) -> BoxFuture<'_, Result<Vec<AccessPoint>>>;
    fn connect_wifi<'a>(
        &'a self,
        ap: &'a AccessPoint,
        password: Option<&'a str>,
    ) -> BoxFuture<'a, Result<()>>;
    fn disconnect_wifi<'a>(&'a self, ap: &'a AccessPoint) -> BoxFuture<'a, Result<()>>;
    fn check_portal(&self) -> BoxFuture<'_, Result<Option<String>>>;

    fn connect_enterprise<'a>(
        &'a self,
        _ap: &'a AccessPoint,
        creds: &'a EnterpriseCredentials,
    ) -> BoxFuture<'a, Result<()>> {
        let res = validate_enterprise_creds(creds);
        Box::pin(async move {
            res?;
            Err(anyhow!("802.1X enterprise not supported by backend"))
        })
    }

    fn connect_hidden<'a>(
        &'a self,
        _device_path: &'a str,
        _ssid: &'a str,
        _security: WifiSecurity,
        _password: Option<&'a str>,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async { Err(anyhow!("hidden SSID not supported by backend")) })
    }

    fn start_hotspot<'a>(&'a self, cfg: &'a HotspotConfig) -> BoxFuture<'a, Result<String>> {
        let res = cfg.validate().map(|()| cfg.qr_payload());
        Box::pin(async move {
            let _qr = res?;
            Err(anyhow!("hotspot not supported by backend"))
        })
    }

    fn start_hotspot_with_privilege<'a>(
        &'a self,
        cfg: &'a HotspotConfig,
        _privilege: &'a PrivilegeManager,
    ) -> BoxFuture<'a, Result<ActiveHotspotInfo>> {
        let res = cfg.validate();
        Box::pin(async move {
            res?;
            Err(anyhow!("hotspot not supported by backend"))
        })
    }

    fn stop_hotspot<'a>(&'a self, _active_conn_path: &'a str) -> BoxFuture<'a, Result<()>> {
        Box::pin(async { Err(anyhow!("hotspot stop not supported by backend")) })
    }

    fn get_active_hotspot(&self) -> BoxFuture<'_, Result<Option<ActiveHotspotInfo>>> {
        Box::pin(async { Ok(None) })
    }

    fn list_saved_profiles(&self) -> BoxFuture<'_, Result<Vec<SavedNmProfile>>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn detect_wifi_interface(&self) -> BoxFuture<'_, Result<Option<String>>> {
        Box::pin(async { Ok(None) })
    }

    fn get_wifi_psk<'a>(
        &'a self,
        _ssid: &'a str,
    ) -> BoxFuture<'a, Result<Option<Zeroizing<String>>>> {
        Box::pin(async { Ok(None) })
    }
}

/// Convert Wi-Fi frequency (MHz) to NM band (`"bg"` or `"a"`) and channel number.
pub fn freq_mhz_to_band_channel(freq: u32) -> Option<(&'static str, u32)> {
    if (2412..=2472).contains(&freq) && (freq - 2407).is_multiple_of(5) {
        Some(("bg", (freq - 2407) / 5))
    } else if freq == 2484 {
        Some(("bg", 14))
    } else if (5180..=5885).contains(&freq) && (freq - 5000).is_multiple_of(5) {
        Some(("a", (freq - 5000) / 5))
    } else {
        None
    }
}

/// Derive a distinct locally-administered unicast MAC address for the virtual AP interface.
pub fn derive_virtual_ap_mac(sta_mac: &str) -> Option<String> {
    let parts: Vec<&str> = sta_mac.trim().split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut b = [0u8; 6];
    for (i, part) in parts.iter().enumerate() {
        if part.len() != 2 {
            return None;
        }
        b[i] = u8::from_str_radix(part, 16).ok()?;
    }
    let orig = b;
    b[0] = (b[0] | 0x02) & 0xfe;
    b[5] ^= 0x01;
    if b == orig {
        b[0] ^= 0x04;
    }
    Some(format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5]
    ))
}

fn contains_ap_token(combo: &str) -> bool {
    combo
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
        .any(|tok| tok == "AP")
}

/// Parse `iw list` output to determine simultaneous STA (`managed`) + `AP` support.
pub fn parse_ap_sta_concurrency(iw_list_output: &str) -> ApStaCapability {
    let mut in_section = false;
    let mut bullets: Vec<String> = Vec::new();
    let mut current = String::new();

    for line in iw_list_output.lines() {
        let trimmed = line.trim();
        if trimmed.eq_ignore_ascii_case("valid interface combinations:") {
            in_section = true;
            continue;
        }
        if !in_section {
            continue;
        }
        let is_indented = line.starts_with('\t') || line.starts_with(' ');
        if !is_indented && !trimmed.is_empty() {
            break;
        }
        if !trimmed.is_empty()
            && !trimmed.starts_with('*')
            && !trimmed.starts_with('#')
            && !trimmed.starts_with("total")
            && line.matches('\t').count() <= 1
        {
            // Next subsection header (e.g., "\tHT Capability overrides:")
            if !current.is_empty() {
                bullets.push(current);
            }
            return evaluate_combo_bullets(&bullets);
        }
        if let Some(rest) = trimmed.strip_prefix('*') {
            if !current.is_empty() {
                bullets.push(current);
            }
            current = rest.trim().to_string();
        } else if !trimmed.is_empty() && !current.is_empty() {
            current.push(' ');
            current.push_str(trimmed);
        }
    }
    if !current.is_empty() {
        bullets.push(current);
    }

    evaluate_combo_bullets(&bullets)
}

fn evaluate_combo_bullets(bullets: &[String]) -> ApStaCapability {
    let mut supported = false;
    let mut max_channels = 0u32;

    for bullet in bullets {
        let has_managed = bullet
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
            .any(|t| t == "managed");
        if has_managed && contains_ap_token(bullet) {
            supported = true;
            let ch = bullet
                .split("#channels <=")
                .nth(1)
                .and_then(|s| {
                    s.split(|c: char| !c.is_ascii_digit())
                        .find(|w| !w.is_empty())
                })
                .and_then(|d| d.parse::<u32>().ok())
                .unwrap_or(1);
            max_channels = max_channels.max(ch);
        }
    }

    ApStaCapability {
        supported,
        max_channels,
    }
}

/// Count associated client stations from `iw dev <iface> station dump` output.
pub fn count_station_clients(station_dump: &str) -> usize {
    station_dump
        .lines()
        .filter(|line| line.trim_start().starts_with("Station "))
        .count()
}

/// Parse `(channel, frequency_mhz)` from `iw dev <iface> info` output.
pub fn parse_iw_info_channel_freq(iw_info: &str) -> (Option<u32>, Option<u32>) {
    for line in iw_info.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("channel ") {
            let mut parts = rest.split_whitespace();
            let ch = parts.next().and_then(|s| s.parse::<u32>().ok());
            let freq = rest
                .split('(')
                .nth(1)
                .and_then(|s| s.split_whitespace().next())
                .and_then(|s| s.parse::<u32>().ok());
            return (ch, freq);
        }
    }
    (None, None)
}

pub fn is_valid_iface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
}

pub fn detect_ap_sta_capability() -> ApStaCapability {
    let Ok(out) = StdCommand::new("iw").arg("list").output() else {
        return ApStaCapability {
            supported: false,
            max_channels: 0,
        };
    };
    let text = String::from_utf8_lossy(&out.stdout);
    parse_ap_sta_concurrency(&text)
}

pub fn read_interface_mac(iface: &str) -> Option<String> {
    if !is_valid_iface_name(iface) {
        return None;
    }
    std::fs::read_to_string(Path::new("/sys/class/net").join(iface).join("address"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn read_iw_station_count(iface: &str) -> usize {
    if !is_valid_iface_name(iface) {
        return 0;
    }
    let Ok(out) = StdCommand::new("iw")
        .args(["dev", iface, "station", "dump"])
        .output()
    else {
        return 0;
    };
    count_station_clients(&String::from_utf8_lossy(&out.stdout))
}

pub fn read_iw_channel_freq(iface: &str) -> (Option<u32>, Option<u32>) {
    if !is_valid_iface_name(iface) {
        return (None, None);
    }
    let Ok(out) = StdCommand::new("iw").args(["dev", iface, "info"]).output() else {
        return (None, None);
    };
    parse_iw_info_channel_freq(&String::from_utf8_lossy(&out.stdout))
}

/// Create a virtual `__ap` interface alongside `sta_iface` if not already present.
pub async fn ensure_virtual_ap_interface(
    sta_iface: &str,
    ap_iface: &str,
    sta_mac: Option<&str>,
    privilege: &PrivilegeManager,
) -> Result<()> {
    if !is_valid_iface_name(sta_iface) {
        return Err(anyhow!("invalid station interface name '{sta_iface}'"));
    }
    if !is_valid_iface_name(ap_iface) {
        return Err(anyhow!("invalid virtual AP interface name '{ap_iface}'"));
    }
    if Path::new("/sys/class/net").join(ap_iface).exists() {
        return Ok(());
    }

    let derived_mac = sta_mac.and_then(derive_virtual_ap_mac);
    let script = if let Some(mac) = derived_mac {
        format!(
            "iw dev {sta_iface} interface add {ap_iface} type __ap addr {mac} 2>/dev/null || {{ iw dev {sta_iface} interface add {ap_iface} type __ap && (ip link set dev {ap_iface} address {mac} 2>/dev/null || true); }}"
        )
    } else {
        format!("iw dev {sta_iface} interface add {ap_iface} type __ap")
    };

    privilege
        .execute("sh", &["-c", &script])
        .await
        .map_err(anyhow::Error::new)?;
    Ok(())
}

/// Remove the virtual `__ap` interface if it exists.
pub async fn remove_virtual_ap_interface(
    ap_iface: &str,
    privilege: &PrivilegeManager,
) -> Result<()> {
    if !is_valid_iface_name(ap_iface) {
        return Err(anyhow!("invalid virtual AP interface name '{ap_iface}'"));
    }
    if !Path::new("/sys/class/net").join(ap_iface).exists() {
        return Ok(());
    }
    privilege
        .execute("iw", &["dev", ap_iface, "del"])
        .await
        .map_err(anyhow::Error::new)?;
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VirtualApState {
    ssid: String,
    password: Option<String>,
    interface: String,
    ip_address: String,
    band: String,
    channel: u32,
    security: WifiSecurity,
    uplink_interface: Option<String>,
    uplink_ssid: Option<String>,
}

/// Render `hostapd.conf` for concurrent AP mode on a virtual `__ap` interface.
pub fn render_hostapd_conf(
    iface: &str,
    ssid: &str,
    password: &str,
    band: &str,
    channel: u32,
) -> String {
    let hw_mode = if band == "a" { "a" } else { "g" };
    let mut conf = format!(
        "interface={iface}\ndriver=nl80211\nssid={ssid}\nhw_mode={hw_mode}\nchannel={channel}\nieee80211n=1\nwmm_enabled=1\nignore_broadcast_ssid=0\n"
    );
    if !password.is_empty() {
        conf.push_str(&format!(
            "wpa=2\nwpa_passphrase={password}\nwpa_key_mgmt=WPA-PSK\nrsn_pairwise=CCMP\n"
        ));
    }
    conf
}

fn find_binary(name: &str) -> Option<PathBuf> {
    for dir in ["/usr/bin", "/usr/sbin", "/sbin", "/bin"] {
        let p = Path::new(dir).join(name);
        if p.exists() {
            return Some(p);
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let p = dir.join(name);
            if p.exists() {
                return Some(p);
            }
        }
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissingHotspotDepsError {
    pub packages: Vec<String>,
    pub install_hint: String,
}

impl std::fmt::Display for MissingHotspotDepsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "missing required package(s) for Wi-Fi sharing (STA+AP): {} ({})",
            self.packages.join(", "),
            self.install_hint
        )
    }
}

impl std::error::Error for MissingHotspotDepsError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageManager {
    Pacman,
    Apt,
    Dnf,
    Zypper,
    Apk,
}

impl PackageManager {
    pub fn detect() -> Option<Self> {
        if find_binary("pacman").is_some() {
            Some(Self::Pacman)
        } else if find_binary("apt-get").is_some() {
            Some(Self::Apt)
        } else if find_binary("dnf").is_some() {
            Some(Self::Dnf)
        } else if find_binary("zypper").is_some() {
            Some(Self::Zypper)
        } else if find_binary("apk").is_some() {
            Some(Self::Apk)
        } else {
            None
        }
    }

    pub fn install_program_and_args(&self, packages: &[String]) -> (&'static str, Vec<String>) {
        let (prog, mut args): (&'static str, Vec<String>) = match self {
            Self::Pacman => (
                "pacman",
                vec!["-S".into(), "--noconfirm".into(), "--needed".into()],
            ),
            Self::Apt => ("apt-get", vec!["install".into(), "-y".into()]),
            Self::Dnf => ("dnf", vec!["install".into(), "-y".into()]),
            Self::Zypper => ("zypper", vec!["--non-interactive".into(), "install".into()]),
            Self::Apk => ("apk", vec!["add".into()]),
        };
        args.extend(packages.iter().cloned());
        (prog, args)
    }

    pub fn format_sudo_command(&self, packages: &[String]) -> String {
        let (prog, args) = self.install_program_and_args(packages);
        format!("sudo {prog} {}", args.join(" "))
    }
}

pub fn missing_virtual_ap_packages() -> Vec<String> {
    ["hostapd", "dnsmasq"]
        .into_iter()
        .filter(|pkg| find_binary(pkg).is_none())
        .map(str::to_string)
        .collect()
}

pub fn hotspot_install_hint(packages: &[String]) -> String {
    match PackageManager::detect() {
        Some(pm) => pm.format_sudo_command(packages),
        None => format!("Install packages: {}", packages.join(" ")),
    }
}

pub async fn install_hotspot_packages(
    packages: &[String],
    privilege: &PrivilegeManager,
) -> Result<()> {
    let pm = PackageManager::detect().ok_or_else(|| {
        anyhow!(
            "unsupported package manager; install manually: {}",
            packages.join(", ")
        )
    })?;
    install_hotspot_packages_with_pm(pm, packages, privilege).await
}

pub async fn install_hotspot_packages_with_pm(
    pm: PackageManager,
    packages: &[String],
    privilege: &PrivilegeManager,
) -> Result<()> {
    if packages.is_empty() {
        return Ok(());
    }
    for pkg in packages {
        if !matches!(pkg.as_str(), "hostapd" | "dnsmasq") {
            return Err(anyhow!("refused unexpected hotspot package '{pkg}'"));
        }
    }
    let (prog, args) = pm.install_program_and_args(packages);
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    privilege
        .execute(prog, &arg_refs)
        .await
        .map_err(anyhow::Error::new)?;
    Ok(())
}

fn current_uid_gid() -> (u32, u32) {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return (0, 0);
    };
    let mut uid = 0u32;
    let mut gid = 0u32;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:")
            && let Some(val) = rest.split_whitespace().next()
            && let Ok(n) = val.parse::<u32>()
        {
            uid = n;
        } else if let Some(rest) = line.strip_prefix("Gid:")
            && let Some(val) = rest.split_whitespace().next()
            && let Ok(n) = val.parse::<u32>()
        {
            gid = n;
        }
    }
    (uid, gid)
}

pub fn query_virtual_ap_hotspot() -> Option<ActiveHotspotInfo> {
    let run_dir = Path::new(VIRTUAL_AP_RUN_DIR);
    let state_path = run_dir.join("state.json");
    let pid_path = run_dir.join("hostapd.pid");
    if !state_path.exists()
        || !pid_path.exists()
        || !Path::new("/sys/class/net").join(VIRTUAL_AP_IFACE).exists()
    {
        return None;
    }

    let pid_str = std::fs::read_to_string(&pid_path).ok()?;
    let pid: u32 = pid_str.trim().parse().ok()?;
    if !Path::new("/proc").join(pid.to_string()).exists() {
        return None;
    }

    let state_raw = std::fs::read_to_string(&state_path).ok()?;
    let state: VirtualApState = serde_json::from_str(&state_raw).ok()?;
    let (live_ch, live_freq) = read_iw_channel_freq(&state.interface);
    let connected_clients = read_iw_station_count(&state.interface);
    let uplink_interface = detect_default_route_interface()
        .filter(|u| u != &state.interface)
        .or(state.uplink_interface);

    Some(ActiveHotspotInfo {
        active_conn_path: VIRTUAL_AP_ACTIVE_PATH.to_string(),
        connection_name: "yanm-virtual-ap".to_string(),
        ssid: state.ssid,
        password: state.password,
        interface: state.interface,
        uplink_interface,
        uplink_ssid: state.uplink_ssid,
        ip_address: Some(state.ip_address),
        band: Some(state.band),
        channel: live_ch.or(Some(state.channel)),
        frequency: live_freq,
        security: state.security,
        connected_clients,
        is_virtual_ap: true,
    })
}

/// Start concurrent AP+STA hotspot via `hostapd` + `dnsmasq` + `nft`/`iptables` on `yanm-ap0`
/// kept unmanaged by NetworkManager so `wlan0` stays connected and forwards traffic.
pub async fn start_virtual_ap_hotspot(
    sta_iface: &str,
    sta_ssid: Option<String>,
    cfg: &HotspotConfig,
    band: &str,
    channel: u32,
    privilege: &PrivilegeManager,
) -> Result<ActiveHotspotInfo> {
    if !is_valid_iface_name(sta_iface) {
        return Err(anyhow!("invalid station interface name '{sta_iface}'"));
    }
    cfg.validate()?;

    let missing = missing_virtual_ap_packages();
    if !missing.is_empty() {
        let install_hint = hotspot_install_hint(&missing);
        return Err(anyhow::Error::new(MissingHotspotDepsError {
            packages: missing,
            install_hint,
        }));
    }
    let hostapd_bin = find_binary("hostapd").expect("checked non-missing");
    let dnsmasq_bin = find_binary("dnsmasq").expect("checked non-missing");

    let hostapd_conf =
        render_hostapd_conf(VIRTUAL_AP_IFACE, &cfg.ssid, &cfg.password, band, channel);
    let security = if cfg.password.is_empty() {
        WifiSecurity::Open
    } else {
        WifiSecurity::Wpa2
    };
    let state = VirtualApState {
        ssid: cfg.ssid.clone(),
        password: (!cfg.password.is_empty()).then(|| cfg.password.clone()),
        interface: VIRTUAL_AP_IFACE.to_string(),
        ip_address: VIRTUAL_AP_IP_CIDR.to_string(),
        band: band.to_string(),
        channel,
        security,
        uplink_interface: Some(sta_iface.to_string()),
        uplink_ssid: sta_ssid.clone(),
    };
    let state_json = serde_json::to_string_pretty(&state).context("serialize virtual AP state")?;

    let mac_opt = read_interface_mac(sta_iface).and_then(|m| derive_virtual_ap_mac(&m));
    let create_ap_cmd = if let Some(mac) = mac_opt {
        format!(
            "iw dev {sta_iface} interface add {VIRTUAL_AP_IFACE} type __ap addr {mac} 2>/dev/null || {{ iw dev {sta_iface} interface add {VIRTUAL_AP_IFACE} type __ap && (ip link set dev {VIRTUAL_AP_IFACE} address {mac} 2>/dev/null || true); }}"
        )
    } else {
        format!("iw dev {sta_iface} interface add {VIRTUAL_AP_IFACE} type __ap")
    };

    let (uid, gid) = current_uid_gid();
    let hostapd_path = hostapd_bin.display();
    let dnsmasq_path = dnsmasq_bin.display();
    let script = format!(
        r#"set -eu
mkdir -p /run/NetworkManager/conf.d
cat <<'YANM_NM_EOF' > {nm_conf}
[keyfile]
unmanaged-devices=interface-name:{ap}
YANM_NM_EOF
systemctl reload NetworkManager 2>/dev/null || true

if [ -f {run_dir}/hostapd.pid ]; then kill "$(cat {run_dir}/hostapd.pid)" 2>/dev/null || true; fi
if [ -f {run_dir}/dnsmasq.pid ]; then kill "$(cat {run_dir}/dnsmasq.pid)" 2>/dev/null || true; fi
iw dev {ap} del 2>/dev/null || true
sleep 0.2

{create_ap_cmd}
ip addr replace {ip_cidr} dev {ap}
ip link set dev {ap} up

mkdir -p {run_dir}
chmod 755 {run_dir}
cat <<'YANM_HOSTAPD_8F4A2' > {run_dir}/hostapd.conf
{hostapd_conf}YANM_HOSTAPD_8F4A2
chmod 600 {run_dir}/hostapd.conf

cat <<'YANM_STATE_8F4A2' > {run_dir}/state.json
{state_json}
YANM_STATE_8F4A2
chmod 600 {run_dir}/state.json
chown {uid}:{gid} {run_dir}/state.json

{hostapd_path} -B -P {run_dir}/hostapd.pid -f {run_dir}/hostapd.log {run_dir}/hostapd.conf </dev/null >/dev/null 2>&1 || true
sleep 0.6
if [ ! -s {run_dir}/hostapd.pid ] || ! kill -0 "$(cat {run_dir}/hostapd.pid)" 2>/dev/null; then
    tail -n 20 {run_dir}/hostapd.log >&2 2>/dev/null || true
    iw dev {ap} del 2>/dev/null || true
    rm -rf {run_dir} {nm_conf}
    systemctl reload NetworkManager 2>/dev/null || true
    exit 1
fi

{dnsmasq_path} --interface={ap} --bind-interfaces --except-interface=lo --listen-address={gw_ip} --dhcp-range=10.42.99.10,10.42.99.250,255.255.255.0,12h --dhcp-option=option:router,{gw_ip} --dhcp-option=6,{gw_ip},1.1.1.1 --dhcp-leasefile={run_dir}/dnsmasq.leases --pid-file={run_dir}/dnsmasq.pid --log-facility={run_dir}/dnsmasq.log </dev/null >/dev/null 2>&1

sysctl -w net.ipv4.ip_forward=1 >/dev/null
if command -v nft >/dev/null 2>&1; then
    nft delete table inet yanm_hotspot 2>/dev/null || true
    nft add table inet yanm_hotspot
    nft add chain inet yanm_hotspot postrouting '{{ type nat hook postrouting priority srcnat; policy accept; }}'
    nft add rule inet yanm_hotspot postrouting ip saddr {subnet} oifname "{sta_iface}" masquerade
    nft add chain inet yanm_hotspot forward '{{ type filter hook forward priority filter; policy accept; }}'
    nft add rule inet yanm_hotspot forward iifname "{ap}" oifname "{sta_iface}" accept
    nft add rule inet yanm_hotspot forward iifname "{sta_iface}" oifname "{ap}" ct state related,established accept
elif command -v iptables >/dev/null 2>&1; then
    iptables -t nat -C POSTROUTING -s {subnet} -o "{sta_iface}" -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -s {subnet} -o "{sta_iface}" -j MASQUERADE
    iptables -C FORWARD -i "{ap}" -o "{sta_iface}" -j ACCEPT 2>/dev/null || iptables -A FORWARD -i "{ap}" -o "{sta_iface}" -j ACCEPT
    iptables -C FORWARD -i "{sta_iface}" -o "{ap}" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || iptables -A FORWARD -i "{sta_iface}" -o "{ap}" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
fi
"#,
        nm_conf = VIRTUAL_AP_NM_UNMANAGED_CONF,
        ap = VIRTUAL_AP_IFACE,
        run_dir = VIRTUAL_AP_RUN_DIR,
        ip_cidr = VIRTUAL_AP_IP_CIDR,
        gw_ip = VIRTUAL_AP_GW_IP,
        subnet = VIRTUAL_AP_SUBNET,
    );

    match privilege.execute("sh", &["-c", &script]).await {
        Ok(_) => {}
        Err(e @ (PrivilegeError::AuthRequired | PrivilegeError::AuthFailed(_))) => {
            return Err(anyhow::Error::new(e));
        }
        Err(PrivilegeError::CommandFailed { code, stderr }) => {
            let hint = if band == "a" {
                " Note: many adapters (e.g. Intel iwlwifi) restrict 5 GHz concurrent AP; try connecting Wi-Fi to 2.4 GHz or uncheck Share Wi-Fi."
            } else {
                ""
            };
            return Err(anyhow!(
                "virtual AP failed (exit {code}): {}{hint}",
                stderr.trim()
            ));
        }
        Err(e) => return Err(anyhow::Error::new(e)),
    }

    if let Some(info) = query_virtual_ap_hotspot() {
        return Ok(info);
    }

    let (live_ch, live_freq) = read_iw_channel_freq(VIRTUAL_AP_IFACE);
    Ok(ActiveHotspotInfo {
        active_conn_path: VIRTUAL_AP_ACTIVE_PATH.to_string(),
        connection_name: "yanm-virtual-ap".to_string(),
        ssid: cfg.ssid.clone(),
        password: (!cfg.password.is_empty()).then(|| cfg.password.clone()),
        interface: VIRTUAL_AP_IFACE.to_string(),
        uplink_interface: Some(sta_iface.to_string()),
        uplink_ssid: sta_ssid,
        ip_address: Some(VIRTUAL_AP_IP_CIDR.to_string()),
        band: Some(band.to_string()),
        channel: live_ch.or(Some(channel)),
        frequency: live_freq,
        security,
        connected_clients: 0,
        is_virtual_ap: true,
    })
}

/// Stop concurrent virtual AP hotspot and clean up `yanm-ap0`, NAT rules, and NM unmanaged rule.
pub async fn stop_virtual_ap_hotspot(privilege: &PrivilegeManager) -> Result<()> {
    let uplink_opt = std::fs::read_to_string(Path::new(VIRTUAL_AP_RUN_DIR).join("state.json"))
        .ok()
        .and_then(|s| serde_json::from_str::<VirtualApState>(&s).ok())
        .and_then(|st| st.uplink_interface)
        .filter(|u| is_valid_iface_name(u));

    let ipt_cleanup = if let Some(uplink) = uplink_opt {
        format!(
            r#"iptables -t nat -D POSTROUTING -s {subnet} -o "{uplink}" -j MASQUERADE 2>/dev/null || true
    iptables -D FORWARD -i "{ap}" -o "{uplink}" -j ACCEPT 2>/dev/null || true
    iptables -D FORWARD -i "{uplink}" -o "{ap}" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || true"#,
            subnet = VIRTUAL_AP_SUBNET,
            ap = VIRTUAL_AP_IFACE
        )
    } else {
        String::new()
    };

    let script = format!(
        r#"if [ -f {run_dir}/hostapd.pid ]; then kill "$(cat {run_dir}/hostapd.pid)" 2>/dev/null || true; fi
if [ -f {run_dir}/dnsmasq.pid ]; then kill "$(cat {run_dir}/dnsmasq.pid)" 2>/dev/null || true; fi
if command -v nft >/dev/null 2>&1; then
    nft delete table inet yanm_hotspot 2>/dev/null || true
fi
if command -v iptables >/dev/null 2>&1; then
    {ipt_cleanup}
fi
iw dev {ap} del 2>/dev/null || true
rm -rf {run_dir} {nm_conf}
systemctl reload NetworkManager 2>/dev/null || true
"#,
        run_dir = VIRTUAL_AP_RUN_DIR,
        ap = VIRTUAL_AP_IFACE,
        nm_conf = VIRTUAL_AP_NM_UNMANAGED_CONF,
    );

    privilege
        .execute("sh", &["-c", &script])
        .await
        .map_err(anyhow::Error::new)?;
    Ok(())
}

/// Convert NM 0..=100 quality percentage to approximate dBm (-100 to -30 dBm).
pub fn strength_to_dbm(strength: u8) -> i32 {
    let clamped = strength.min(100) as i32;
    -100 + ((clamped * 70) / 100)
}

/// Map dBm to 0..=4 bar level.
pub fn dbm_to_bars(dbm: i32) -> u8 {
    match dbm {
        d if d >= -55 => 4,
        d if d >= -67 => 3,
        d if d >= -78 => 2,
        d if d >= -88 => 1,
        _ => 0,
    }
}

/// Classify NM AP `Flags`, `WpaFlags`, and `RsnFlags` bitmasks.
pub fn classify_security(privacy_flags: u32, wpa_flags: u32, rsn_flags: u32) -> WifiSecurity {
    // NM_802_11_AP_SEC_KEY_MGMT_802_1X = 0x200, SAE (WPA3) = 0x400
    const KEY_MGMT_802_1X: u32 = 0x200;
    const KEY_MGMT_SAE: u32 = 0x400;
    const AP_FLAGS_PRIVACY: u32 = 0x1;

    if (wpa_flags & KEY_MGMT_802_1X) != 0 || (rsn_flags & KEY_MGMT_802_1X) != 0 {
        WifiSecurity::Enterprise
    } else if (rsn_flags & KEY_MGMT_SAE) != 0 {
        WifiSecurity::Wpa3
    } else if rsn_flags != 0 || wpa_flags != 0 {
        WifiSecurity::Wpa2
    } else if (privacy_flags & AP_FLAGS_PRIVACY) != 0 {
        WifiSecurity::Wep
    } else {
        WifiSecurity::Open
    }
}

fn escape_wifi_qr_field(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if matches!(ch, '\\' | ';' | ',' | '"' | ':') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// Format standard ZXing Wi-Fi QR string: `WIFI:T:<AUTH>;S:<SSID>;P:<PASS>;H:<HIDDEN>;;`
pub fn wifi_qr_payload(
    ssid: &str,
    security: WifiSecurity,
    password: Option<&str>,
    hidden: bool,
) -> String {
    let auth = security.qr_auth_type();
    let s = escape_wifi_qr_field(ssid);
    let mut payload = format!("WIFI:T:{auth};S:{s};");
    if let Some(pw) = password.filter(|p| !p.is_empty() && security != WifiSecurity::Open) {
        payload.push_str("P:");
        payload.push_str(&escape_wifi_qr_field(pw));
        payload.push(';');
    }
    if hidden {
        payload.push_str("H:true;");
    }
    payload.push(';');
    payload
}

/// Render QR matrix into compact Unicode half-blocks (`▀`, `▄`, `█`, ` `) or ASCII (`##`, `  `).
pub fn render_qr_lines(payload: &str, ascii_only: bool) -> Result<Vec<String>> {
    let code = QrCode::with_error_correction_level(payload.as_bytes(), EcLevel::M)
        .context("failed to encode QR payload")?;
    let width = code.width();
    let colors = code.to_colors();
    let is_dark = |x: isize, y: isize| -> bool {
        if x < 0 || y < 0 || x >= width as isize || y >= width as isize {
            false // quiet zone is light
        } else {
            colors[y as usize * width + x as usize] == qrcode::Color::Dark
        }
    };

    let border = 1isize;
    let min = -border;
    let max = width as isize + border;
    let mut lines = Vec::new();

    if ascii_only {
        for y in min..max {
            let mut row = String::with_capacity(((max - min) * 2) as usize);
            for x in min..max {
                row.push_str(if is_dark(x, y) { "##" } else { "  " });
            }
            lines.push(row);
        }
    } else {
        let mut y = min;
        while y < max {
            let mut row = String::with_capacity((max - min) as usize);
            for x in min..max {
                let top = is_dark(x, y);
                let bottom = if y + 1 < max {
                    is_dark(x, y + 1)
                } else {
                    false
                };
                let ch = match (top, bottom) {
                    (true, true) => '█',
                    (true, false) => '▀',
                    (false, true) => '▄',
                    (false, false) => ' ',
                };
                row.push(ch);
            }
            lines.push(row);
            y += 2;
        }
    }
    Ok(lines)
}

pub fn portal_qr_lines(url: &str, ascii_only: bool) -> Result<Vec<String>> {
    render_qr_lines(url, ascii_only)
}

/// Deduplicate same-SSID BSSIDs: keep connected AP or strongest signal.
pub fn deduplicate_aps(aps: Vec<AccessPoint>) -> Vec<AccessPoint> {
    let mut map: HashMap<String, AccessPoint> = HashMap::new();
    for ap in aps {
        let key = if ap.hidden {
            format!("hidden:{}", ap.bssid)
        } else {
            ap.ssid.clone()
        };
        match map.get(&key) {
            Some(existing)
                if existing.connected || (!ap.connected && existing.strength >= ap.strength) => {}
            _ => {
                map.insert(key, ap);
            }
        }
    }
    let mut out: Vec<AccessPoint> = map.into_values().collect();
    out.sort_by(|a, b| {
        b.connected
            .cmp(&a.connected)
            .then_with(|| b.strength.cmp(&a.strength))
            .then_with(|| a.ssid.cmp(&b.ssid))
    });
    out
}

pub struct ZbusNmBackend {
    conn: Connection,
}

impl ZbusNmBackend {
    pub async fn connect_system() -> Result<Self> {
        let conn = Connection::system()
            .await
            .context("failed to connect to system D-Bus")?;
        Ok(Self { conn })
    }

    async fn get_prop<T>(&self, path: &str, iface: &str, prop: &str) -> Result<T>
    where
        T: TryFrom<OwnedValue>,
        T::Error: std::fmt::Display,
    {
        let reply: OwnedValue = self
            .conn
            .call_method(
                Some(NM_DEST),
                path,
                Some("org.freedesktop.DBus.Properties"),
                "Get",
                &(iface, prop),
            )
            .await
            .with_context(|| format!("D-Bus Get {iface}.{prop} on {path}"))?
            .body()
            .deserialize()?;
        T::try_from(reply).map_err(|e| anyhow!("property type mismatch for {prop}: {e}"))
    }
}

impl NetworkBackend for ZbusNmBackend {
    fn scan_wifi(&self) -> BoxFuture<'_, Result<Vec<AccessPoint>>> {
        Box::pin(async move {
            let devices: Vec<OwnedObjectPath> = self
                .conn
                .call_method(Some(NM_DEST), NM_PATH, Some(NM_IFACE), "GetDevices", &())
                .await
                .context("NetworkManager.GetDevices failed")?
                .body()
                .deserialize()?;

            let saved_ssids = self.list_saved_wifi_ssids().await;
            let mut results = Vec::new();
            for dev_path in devices {
                let dev_str = dev_path.as_str();
                let dev_type: u32 = self
                    .get_prop(dev_str, NM_DEV_IFACE, "DeviceType")
                    .await
                    .unwrap_or(0);
                if dev_type != NM_DEVICE_TYPE_WIFI {
                    continue;
                }
                let iface: String = self
                    .get_prop(dev_str, NM_DEV_IFACE, "Interface")
                    .await
                    .unwrap_or_default();
                let mode: u32 = self
                    .get_prop(dev_str, NM_WIFI_IFACE, "Mode")
                    .await
                    .unwrap_or(0);
                if iface == VIRTUAL_AP_IFACE || mode == NM_WIFI_MODE_AP {
                    continue;
                }

                // Best-effort trigger background rescan
                let empty_opts: HashMap<&str, Value<'_>> = HashMap::new();
                let _ = self
                    .conn
                    .call_method(
                        Some(NM_DEST),
                        dev_str,
                        Some(NM_WIFI_IFACE),
                        "RequestScan",
                        &(empty_opts,),
                    )
                    .await;

                let active_ap: String = self
                    .get_prop::<OwnedObjectPath>(dev_str, NM_WIFI_IFACE, "ActiveAccessPoint")
                    .await
                    .map(|p| p.to_string())
                    .unwrap_or_default();

                let active_conn: Option<String> = self
                    .get_prop::<OwnedObjectPath>(dev_str, NM_DEV_IFACE, "ActiveConnection")
                    .await
                    .ok()
                    .map(|p| p.to_string())
                    .filter(|p| p != "/" && !p.is_empty());

                let ap_paths: Vec<OwnedObjectPath> = self
                    .conn
                    .call_method(
                        Some(NM_DEST),
                        dev_str,
                        Some(NM_WIFI_IFACE),
                        "GetAllAccessPoints",
                        &(),
                    )
                    .await
                    .context("Device.Wireless.GetAllAccessPoints failed")?
                    .body()
                    .deserialize()?;

                for ap_path in ap_paths {
                    let ap_str = ap_path.as_str();
                    let ssid_bytes: Vec<u8> = self
                        .get_prop(ap_str, NM_AP_IFACE, "Ssid")
                        .await
                        .unwrap_or_default();
                    let hidden = ssid_bytes.is_empty();
                    let ssid = String::from_utf8_lossy(&ssid_bytes).into_owned();
                    let bssid: String = self
                        .get_prop(ap_str, NM_AP_IFACE, "HwAddress")
                        .await
                        .unwrap_or_default();
                    let strength: u8 = self
                        .get_prop(ap_str, NM_AP_IFACE, "Strength")
                        .await
                        .unwrap_or(0);
                    let frequency: u32 = self
                        .get_prop(ap_str, NM_AP_IFACE, "Frequency")
                        .await
                        .unwrap_or(0);
                    let flags: u32 = self
                        .get_prop(ap_str, NM_AP_IFACE, "Flags")
                        .await
                        .unwrap_or(0);
                    let wpa: u32 = self
                        .get_prop(ap_str, NM_AP_IFACE, "WpaFlags")
                        .await
                        .unwrap_or(0);
                    let rsn: u32 = self
                        .get_prop(ap_str, NM_AP_IFACE, "RsnFlags")
                        .await
                        .unwrap_or(0);

                    let connected =
                        !active_ap.is_empty() && active_ap != "/" && active_ap == ap_str;
                    let saved = !hidden && saved_ssids.contains(&ssid_bytes);
                    results.push(AccessPoint {
                        ssid,
                        bssid,
                        strength,
                        dbm: strength_to_dbm(strength),
                        frequency,
                        security: classify_security(flags, wpa, rsn),
                        connected,
                        saved,
                        hidden,
                        ap_path: ap_str.to_string(),
                        device_path: dev_str.to_string(),
                        active_conn_path: if connected { active_conn.clone() } else { None },
                    });
                }
            }

            Ok(deduplicate_aps(results))
        })
    }

    fn connect_wifi<'a>(
        &'a self,
        ap: &'a AccessPoint,
        password: Option<&'a str>,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            // Check existing saved connection matching SSID first when no new password supplied
            if password.is_none()
                && !ap.hidden
                && let Ok(saved) = self.find_saved_wifi_connection(&ap.ssid).await
            {
                let dev = OwnedObjectPath::try_from(ap.device_path.as_str())?;
                let spec = OwnedObjectPath::try_from(ap.ap_path.as_str())?;
                self.conn
                    .call_method(
                        Some(NM_DEST),
                        NM_PATH,
                        Some(NM_IFACE),
                        "ActivateConnection",
                        &(saved, dev, spec),
                    )
                    .await
                    .context("ActivateConnection failed")?;
                return Ok(());
            }

            let mut settings: HashMap<&str, HashMap<&str, Value<'_>>> = HashMap::new();

            let mut conn_sec = HashMap::new();
            conn_sec.insert("type", Value::from("802-11-wireless"));
            conn_sec.insert("id", Value::from(ap.ssid.as_str()));
            settings.insert("connection", conn_sec);

            let mut wifi_sec = HashMap::new();
            wifi_sec.insert("ssid", Value::from(ap.ssid.as_bytes().to_vec()));
            wifi_sec.insert("mode", Value::from("infrastructure"));
            if ap.hidden {
                wifi_sec.insert("hidden", Value::from(true));
            }
            settings.insert("802-11-wireless", wifi_sec);

            if let Some(pw) = password.filter(|p| !p.is_empty()) {
                let mut sec = HashMap::new();
                let key_mgmt = match ap.security {
                    WifiSecurity::Wpa3 => "sae",
                    WifiSecurity::Wep => "none",
                    _ => "wpa-psk",
                };
                sec.insert("key-mgmt", Value::from(key_mgmt));
                sec.insert("psk", Value::from(pw));
                settings.insert("802-11-wireless-security", sec);
            }

            let dev = OwnedObjectPath::try_from(ap.device_path.as_str())?;
            let spec = OwnedObjectPath::try_from(ap.ap_path.as_str())?;
            self.conn
                .call_method(
                    Some(NM_DEST),
                    NM_PATH,
                    Some(NM_IFACE),
                    "AddAndActivateConnection",
                    &(settings, dev, spec),
                )
                .await
                .context("AddAndActivateConnection failed")?;
            Ok(())
        })
    }

    fn disconnect_wifi<'a>(&'a self, ap: &'a AccessPoint) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            if let Some(active_path) = &ap.active_conn_path {
                let obj = OwnedObjectPath::try_from(active_path.as_str())?;
                self.conn
                    .call_method(
                        Some(NM_DEST),
                        NM_PATH,
                        Some(NM_IFACE),
                        "DeactivateConnection",
                        &(obj,),
                    )
                    .await
                    .context("DeactivateConnection failed")?;
            } else {
                self.conn
                    .call_method(
                        Some(NM_DEST),
                        ap.device_path.as_str(),
                        Some(NM_DEV_IFACE),
                        "Disconnect",
                        &(),
                    )
                    .await
                    .context("Device.Disconnect failed")?;
            }
            Ok(())
        })
    }

    fn check_portal(&self) -> BoxFuture<'_, Result<Option<String>>> {
        Box::pin(async move {
            let state: u32 = self
                .get_prop(NM_PATH, NM_IFACE, "Connectivity")
                .await
                .unwrap_or(0);
            if state == NM_CONNECTIVITY_PORTAL {
                let uri: String = self
                    .get_prop(NM_PATH, NM_IFACE, "ConnectivityCheckUri")
                    .await
                    .unwrap_or_default();
                let url = if uri.is_empty() {
                    "http://nmcheck.gnome.org/".to_string()
                } else {
                    uri
                };
                let _ = NM_ACTIVE_IFACE;
                Ok(Some(url))
            } else {
                Ok(None)
            }
        })
    }

    fn connect_enterprise<'a>(
        &'a self,
        ap: &'a AccessPoint,
        creds: &'a EnterpriseCredentials,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            validate_enterprise_creds(creds)?;

            let mut settings: HashMap<&str, HashMap<&str, Value<'_>>> = HashMap::new();

            let mut conn_sec = HashMap::new();
            conn_sec.insert("type", Value::from("802-11-wireless"));
            conn_sec.insert("id", Value::from(ap.ssid.as_str()));
            settings.insert("connection", conn_sec);

            let mut wifi_sec = HashMap::new();
            wifi_sec.insert("ssid", Value::from(ap.ssid.as_bytes().to_vec()));
            wifi_sec.insert("mode", Value::from("infrastructure"));
            if ap.hidden {
                wifi_sec.insert("hidden", Value::from(true));
            }
            settings.insert("802-11-wireless", wifi_sec);

            let mut wsec = HashMap::new();
            wsec.insert("key-mgmt", Value::from("wpa-eap"));
            settings.insert("802-11-wireless-security", wsec);

            let mut eap_sec = HashMap::new();
            eap_sec.insert("eap", Value::from(vec![creds.eap.as_nm_str()]));
            eap_sec.insert("identity", Value::from(creds.identity.as_str()));
            eap_sec.insert("password", Value::from(creds.password.as_str()));
            let p2 = if creds.phase2_auth.trim().is_empty() {
                "mschapv2"
            } else {
                creds.phase2_auth.trim()
            };
            eap_sec.insert("phase2-auth", Value::from(p2));
            settings.insert("802-1x", eap_sec);

            let dev = OwnedObjectPath::try_from(ap.device_path.as_str())?;
            let spec = OwnedObjectPath::try_from(ap.ap_path.as_str())?;
            self.conn
                .call_method(
                    Some(NM_DEST),
                    NM_PATH,
                    Some(NM_IFACE),
                    "AddAndActivateConnection",
                    &(settings, dev, spec),
                )
                .await
                .context("AddAndActivateConnection (802.1X) failed")?;
            Ok(())
        })
    }

    fn connect_hidden<'a>(
        &'a self,
        device_path: &'a str,
        ssid: &'a str,
        security: WifiSecurity,
        password: Option<&'a str>,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            if ssid.trim().is_empty() {
                return Err(anyhow!("hidden SSID cannot be empty"));
            }
            let ap = AccessPoint {
                ssid: ssid.to_string(),
                bssid: String::new(),
                strength: 0,
                dbm: -100,
                frequency: 0,
                security,
                connected: false,
                saved: false,
                hidden: true,
                ap_path: "/".to_string(),
                device_path: device_path.to_string(),
                active_conn_path: None,
            };
            self.connect_wifi(&ap, password).await
        })
    }

    fn start_hotspot<'a>(&'a self, cfg: &'a HotspotConfig) -> BoxFuture<'a, Result<String>> {
        Box::pin(async move {
            let info = self.start_hotspot_inner(cfg, None).await?;
            Ok(info.qr_payload())
        })
    }

    fn start_hotspot_with_privilege<'a>(
        &'a self,
        cfg: &'a HotspotConfig,
        privilege: &'a PrivilegeManager,
    ) -> BoxFuture<'a, Result<ActiveHotspotInfo>> {
        Box::pin(async move { self.start_hotspot_inner(cfg, Some(privilege)).await })
    }

    fn stop_hotspot<'a>(&'a self, active_conn_path: &'a str) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let obj = OwnedObjectPath::try_from(active_conn_path)?;
            self.conn
                .call_method(
                    Some(NM_DEST),
                    NM_PATH,
                    Some(NM_IFACE),
                    "DeactivateConnection",
                    &(obj,),
                )
                .await
                .context("DeactivateConnection (hotspot) failed")?;
            let _ = self.delete_existing_yanm_hotspot_profiles().await;
            Ok(())
        })
    }

    fn get_active_hotspot(&self) -> BoxFuture<'_, Result<Option<ActiveHotspotInfo>>> {
        Box::pin(async move { self.query_active_hotspot().await })
    }

    fn list_saved_profiles(&self) -> BoxFuture<'_, Result<Vec<SavedNmProfile>>> {
        Box::pin(async move {
            let paths: Vec<OwnedObjectPath> = self
                .conn
                .call_method(
                    Some(NM_DEST),
                    "/org/freedesktop/NetworkManager/Settings",
                    Some("org.freedesktop.NetworkManager.Settings"),
                    "ListConnections",
                    &(),
                )
                .await
                .context("Settings.ListConnections failed")?
                .body()
                .deserialize()?;

            let mut out = Vec::new();
            for path in paths {
                let Ok(reply) = self
                    .conn
                    .call_method(
                        Some(NM_DEST),
                        path.as_str(),
                        Some("org.freedesktop.NetworkManager.Settings.Connection"),
                        "GetSettings",
                        &(),
                    )
                    .await
                else {
                    continue;
                };
                let Ok(settings) = reply
                    .body()
                    .deserialize::<HashMap<String, HashMap<String, OwnedValue>>>()
                else {
                    continue;
                };

                let Some(conn) = settings.get("connection") else {
                    continue;
                };
                let uuid = get_str_prop(conn, "uuid").unwrap_or_default();
                let name = get_str_prop(conn, "id").unwrap_or_else(|| uuid.clone());
                let conn_type = get_str_prop(conn, "type").unwrap_or_default();
                let interface_name = get_str_prop(conn, "interface-name");
                let wifi_mode = settings
                    .get("802-11-wireless")
                    .and_then(|w| get_str_prop(w, "mode"));
                if wifi_mode.as_deref() == Some("ap") && name.starts_with("yanm-hotspot") {
                    continue;
                }

                let ssid = settings
                    .get("802-11-wireless")
                    .and_then(|w| w.get("ssid"))
                    .and_then(|v| v.try_clone().ok())
                    .and_then(|v| Vec::<u8>::try_from(v).ok())
                    .map(|b| String::from_utf8_lossy(&b).into_owned());

                let ipv4 = settings.get("ipv4");
                let ipv4_method = ipv4.and_then(|s| get_str_prop(s, "method"));
                let ipv4_gateway = ipv4.and_then(|s| get_str_prop(s, "gateway"));
                let ipv4_dns = ipv4
                    .and_then(|s| s.get("dns"))
                    .and_then(|v| v.try_clone().ok())
                    .and_then(|v| Vec::<u32>::try_from(v).ok())
                    .map(|list| {
                        list.into_iter()
                            .map(|raw| Ipv4Addr::from(u32::from_be(raw)).to_string())
                            .collect()
                    })
                    .unwrap_or_default();

                out.push(SavedNmProfile {
                    uuid,
                    name,
                    conn_type,
                    ssid,
                    interface_name,
                    ipv4_method,
                    ipv4_address: None,
                    ipv4_gateway,
                    ipv4_dns,
                });
            }
            Ok(out)
        })
    }

    fn detect_wifi_interface(&self) -> BoxFuture<'_, Result<Option<String>>> {
        Box::pin(async move {
            let Some(dev_path) = self.first_physical_wifi_device_path().await? else {
                return Ok(None);
            };
            let iface: String = self
                .get_prop(dev_path.as_str(), NM_DEV_IFACE, "Interface")
                .await
                .unwrap_or_default();
            Ok(if iface.is_empty() { None } else { Some(iface) })
        })
    }

    fn get_wifi_psk<'a>(
        &'a self,
        ssid: &'a str,
    ) -> BoxFuture<'a, Result<Option<Zeroizing<String>>>> {
        Box::pin(async move {
            let conn_path = self.find_saved_wifi_connection(ssid).await?;
            let secrets: HashMap<String, HashMap<String, OwnedValue>> = self
                .conn
                .call_method(
                    Some(NM_DEST),
                    conn_path.as_str(),
                    Some("org.freedesktop.NetworkManager.Settings.Connection"),
                    "GetSecrets",
                    &("802-11-wireless-security",),
                )
                .await
                .context("Connection.GetSecrets failed")?
                .body()
                .deserialize()?;
            let psk = secrets
                .get("802-11-wireless-security")
                .and_then(|sec| get_str_prop(sec, "psk"))
                .filter(|s| !s.is_empty())
                .map(Zeroizing::new);
            Ok(psk)
        })
    }
}

fn get_str_prop(map: &HashMap<String, OwnedValue>, key: &str) -> Option<String> {
    map.get(key)
        .and_then(|v| v.try_clone().ok())
        .and_then(|v| String::try_from(v).ok())
}

impl ZbusNmBackend {
    async fn wifi_devices(&self) -> Result<Vec<(OwnedObjectPath, String, u32, String)>> {
        let devices: Vec<OwnedObjectPath> = self
            .conn
            .call_method(Some(NM_DEST), NM_PATH, Some(NM_IFACE), "GetDevices", &())
            .await
            .context("NetworkManager.GetDevices failed")?
            .body()
            .deserialize()?;

        let mut out = Vec::new();
        for dev_path in devices {
            let dev_type: u32 = self
                .get_prop(dev_path.as_str(), NM_DEV_IFACE, "DeviceType")
                .await
                .unwrap_or(0);
            if dev_type != NM_DEVICE_TYPE_WIFI {
                continue;
            }
            let iface: String = self
                .get_prop(dev_path.as_str(), NM_DEV_IFACE, "Interface")
                .await
                .unwrap_or_default();
            let mode: u32 = self
                .get_prop(dev_path.as_str(), NM_WIFI_IFACE, "Mode")
                .await
                .unwrap_or(0);
            let active_ap: String = self
                .get_prop::<OwnedObjectPath>(dev_path.as_str(), NM_WIFI_IFACE, "ActiveAccessPoint")
                .await
                .map(|p| p.to_string())
                .unwrap_or_default();
            out.push((dev_path, iface, mode, active_ap));
        }
        Ok(out)
    }

    async fn first_physical_wifi_device_path(&self) -> Result<Option<OwnedObjectPath>> {
        let list = self.wifi_devices().await?;
        if let Some((p, _, _, _)) = list
            .iter()
            .find(|(_, iface, _, _)| iface != VIRTUAL_AP_IFACE)
        {
            return Ok(Some(p.clone()));
        }
        Ok(list.into_iter().next().map(|(p, _, _, _)| p))
    }

    async fn delete_existing_yanm_hotspot_profiles(&self) -> Result<()> {
        let paths: Vec<OwnedObjectPath> = self
            .conn
            .call_method(
                Some(NM_DEST),
                "/org/freedesktop/NetworkManager/Settings",
                Some("org.freedesktop.NetworkManager.Settings"),
                "ListConnections",
                &(),
            )
            .await?
            .body()
            .deserialize()?;

        for path in paths {
            let Ok(reply) = self
                .conn
                .call_method(
                    Some(NM_DEST),
                    path.as_str(),
                    Some("org.freedesktop.NetworkManager.Settings.Connection"),
                    "GetSettings",
                    &(),
                )
                .await
            else {
                continue;
            };
            let Ok(settings) = reply
                .body()
                .deserialize::<HashMap<String, HashMap<String, OwnedValue>>>()
            else {
                continue;
            };
            let id = settings
                .get("connection")
                .and_then(|c| get_str_prop(c, "id"));
            if id.as_deref() == Some(YANM_HOTSPOT_CONN_ID) {
                let _ = self
                    .conn
                    .call_method(
                        Some(NM_DEST),
                        path.as_str(),
                        Some("org.freedesktop.NetworkManager.Settings.Connection"),
                        "Delete",
                        &(),
                    )
                    .await;
            }
        }
        Ok(())
    }

    async fn sta_band_channel(
        &self,
        sta_iface: &str,
        ap_path: &str,
    ) -> (Option<String>, Option<u32>) {
        if !ap_path.is_empty()
            && ap_path != "/"
            && let Ok(freq) = self
                .get_prop::<u32>(ap_path, NM_AP_IFACE, "Frequency")
                .await
            && let Some((band, ch)) = freq_mhz_to_band_channel(freq)
        {
            return (Some(band.to_string()), Some(ch));
        }
        let (ch_opt, freq_opt) = read_iw_channel_freq(sta_iface);
        let band_opt = freq_opt
            .and_then(freq_mhz_to_band_channel)
            .map(|(b, _)| b.to_string());
        (band_opt, ch_opt)
    }

    async fn start_hotspot_inner(
        &self,
        cfg: &HotspotConfig,
        privilege: Option<&PrivilegeManager>,
    ) -> Result<ActiveHotspotInfo> {
        cfg.validate()?;

        let wifi_devs = self.wifi_devices().await?;
        if wifi_devs.is_empty() {
            return Err(anyhow!("no Wi-Fi device found for hotspot"));
        }

        let active_sta = wifi_devs
            .iter()
            .find(|(_, iface, mode, ap)| {
                iface != VIRTUAL_AP_IFACE && *mode != NM_WIFI_MODE_AP && !ap.is_empty() && ap != "/"
            })
            .cloned();
        let idle_physical = wifi_devs.iter().find(|(_, iface, mode, ap)| {
            iface != VIRTUAL_AP_IFACE && *mode != NM_WIFI_MODE_AP && (ap.is_empty() || ap == "/")
        });

        let mut forced_band = cfg.band.clone();
        let is_virtual_ap = false;
        let target_dev_path: OwnedObjectPath;
        let target_iface: String;

        if cfg.share_wifi {
            if let Some((dev_path, iface, _, _)) = idle_physical {
                target_dev_path = dev_path.clone();
                target_iface = iface.clone();
            } else if let Some((_, sta_iface, _, sta_ap)) = &active_sta {
                let cap = detect_ap_sta_capability();
                if !cap.supported {
                    return Err(anyhow!(
                        "Wi-Fi adapter '{sta_iface}' does not support simultaneous STA+AP; disable Share Wi-Fi for exclusive AP mode or use a second Wi-Fi adapter"
                    ));
                }
                let missing = missing_virtual_ap_packages();
                if !missing.is_empty() {
                    let install_hint = hotspot_install_hint(&missing);
                    return Err(anyhow::Error::new(MissingHotspotDepsError {
                        packages: missing,
                        install_hint,
                    }));
                }
                let priv_mgr =
                    privilege.ok_or_else(|| anyhow::Error::new(PrivilegeError::AuthRequired))?;

                if let Some((vap_path, _, _, _)) = wifi_devs
                    .iter()
                    .find(|(_, iface, _, _)| iface == VIRTUAL_AP_IFACE)
                {
                    let _ = self
                        .conn
                        .call_method(
                            Some(NM_DEST),
                            vap_path.as_str(),
                            Some("org.freedesktop.DBus.Properties"),
                            "Set",
                            &(NM_DEV_IFACE, "Managed", Value::from(false)),
                        )
                        .await;
                }

                let sta_ssid = if !sta_ap.is_empty() && sta_ap != "/" {
                    self.get_prop::<Vec<u8>>(sta_ap, NM_AP_IFACE, "Ssid")
                        .await
                        .ok()
                        .filter(|b| !b.is_empty())
                        .map(|b| String::from_utf8_lossy(&b).into_owned())
                } else {
                    None
                };

                let (b, ch) = self.sta_band_channel(sta_iface, sta_ap).await;
                let band = if cap.max_channels <= 1 || forced_band.is_none() {
                    b.unwrap_or_else(|| "bg".into())
                } else {
                    forced_band.clone().unwrap_or_else(|| "bg".into())
                };
                let channel = ch.unwrap_or(6);
                return start_virtual_ap_hotspot(
                    sta_iface, sta_ssid, cfg, &band, channel, priv_mgr,
                )
                .await;
            } else {
                let (dev_path, iface, _, _) = wifi_devs
                    .iter()
                    .find(|(_, iface, _, _)| iface != VIRTUAL_AP_IFACE)
                    .or_else(|| wifi_devs.first())
                    .cloned()
                    .ok_or_else(|| anyhow!("no Wi-Fi device found for hotspot"))?;
                target_dev_path = dev_path;
                target_iface = iface;
            }
        } else {
            let (dev_path, iface, _, _) = wifi_devs
                .iter()
                .find(|(_, iface, _, _)| iface != VIRTUAL_AP_IFACE)
                .or_else(|| wifi_devs.first())
                .cloned()
                .ok_or_else(|| anyhow!("no Wi-Fi device found for hotspot"))?;
            target_dev_path = dev_path;
            target_iface = iface;
        }

        let _ = self.delete_existing_yanm_hotspot_profiles().await;

        let mut settings: HashMap<&str, HashMap<&str, Value<'_>>> = HashMap::new();

        let mut conn_sec = HashMap::new();
        conn_sec.insert("type", Value::from("802-11-wireless"));
        conn_sec.insert("id", Value::from(YANM_HOTSPOT_CONN_ID));
        conn_sec.insert("interface-name", Value::from(target_iface.as_str()));
        conn_sec.insert("autoconnect", Value::from(false));
        settings.insert("connection", conn_sec);

        let mut wifi_sec = HashMap::new();
        wifi_sec.insert("ssid", Value::from(cfg.ssid.as_bytes().to_vec()));
        wifi_sec.insert("mode", Value::from("ap"));
        if let Some(band) = &forced_band {
            wifi_sec.insert("band", Value::from(band.as_str()));
        }
        settings.insert("802-11-wireless", wifi_sec);

        if !cfg.password.is_empty() {
            let mut wsec = HashMap::new();
            wsec.insert("key-mgmt", Value::from("wpa-psk"));
            wsec.insert("psk", Value::from(cfg.password.as_str()));
            wsec.insert("proto", Value::from(vec!["rsn"]));
            wsec.insert("pairwise", Value::from(vec!["ccmp"]));
            wsec.insert("group", Value::from(vec!["ccmp"]));
            settings.insert("802-11-wireless-security", wsec);
        }

        let mut ipv4 = HashMap::new();
        ipv4.insert("method", Value::from("shared"));
        settings.insert("ipv4", ipv4);

        let mut ipv6 = HashMap::new();
        ipv6.insert("method", Value::from("ignore"));
        settings.insert("ipv6", ipv6);

        let spec = OwnedObjectPath::try_from("/")?;
        let (_, active_conn_path): (OwnedObjectPath, OwnedObjectPath) = self
            .conn
            .call_method(
                Some(NM_DEST),
                NM_PATH,
                Some(NM_IFACE),
                "AddAndActivateConnection",
                &(settings, target_dev_path, spec),
            )
            .await
            .context("AddAndActivateConnection (hotspot) failed")?
            .body()
            .deserialize()?;

        // Wait briefly for NM shared IP4Config assignment (up to ~1s)
        for _ in 0..5 {
            if let Ok(Some(info)) = self.query_active_hotspot().await
                && info.ip_address.is_some()
            {
                return Ok(info);
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        if let Ok(Some(info)) = self.query_active_hotspot().await {
            return Ok(info);
        }

        let security = if cfg.password.is_empty() {
            WifiSecurity::Open
        } else {
            WifiSecurity::Wpa2
        };
        let (live_ch, live_freq) = read_iw_channel_freq(&target_iface);
        let uplink_interface = detect_default_route_interface().filter(|i| i != &target_iface);
        forced_band = forced_band.or_else(|| {
            live_freq
                .and_then(freq_mhz_to_band_channel)
                .map(|(b, _)| b.to_string())
        });
        Ok(ActiveHotspotInfo {
            active_conn_path: active_conn_path.to_string(),
            connection_name: YANM_HOTSPOT_CONN_ID.into(),
            ssid: cfg.ssid.clone(),
            password: (!cfg.password.is_empty()).then(|| cfg.password.clone()),
            interface: target_iface,
            uplink_interface,
            uplink_ssid: None,
            ip_address: None,
            band: forced_band,
            channel: live_ch,
            frequency: live_freq,
            security,
            connected_clients: 0,
            is_virtual_ap,
        })
    }

    async fn query_active_hotspot(&self) -> Result<Option<ActiveHotspotInfo>> {
        if let Some(mut info) = query_virtual_ap_hotspot() {
            if info.uplink_ssid.is_none()
                && let Ok(devs) = self.wifi_devices().await
            {
                for (_, dev_iface, mode, ap_path) in devs {
                    if dev_iface != info.interface
                        && mode != NM_WIFI_MODE_AP
                        && !ap_path.is_empty()
                        && ap_path != "/"
                        && let Ok(bytes) = self
                            .get_prop::<Vec<u8>>(&ap_path, NM_AP_IFACE, "Ssid")
                            .await
                        && !bytes.is_empty()
                    {
                        info.uplink_ssid = Some(String::from_utf8_lossy(&bytes).into_owned());
                        break;
                    }
                }
            }
            return Ok(Some(info));
        }

        let active_paths: Vec<OwnedObjectPath> = self
            .get_prop(NM_PATH, NM_IFACE, "ActiveConnections")
            .await
            .unwrap_or_default();

        for active_path in active_paths {
            let active_str = active_path.as_str();
            let Ok(settings_path) = self
                .get_prop::<OwnedObjectPath>(active_str, NM_ACTIVE_IFACE, "Connection")
                .await
            else {
                continue;
            };
            let Ok(reply) = self
                .conn
                .call_method(
                    Some(NM_DEST),
                    settings_path.as_str(),
                    Some("org.freedesktop.NetworkManager.Settings.Connection"),
                    "GetSettings",
                    &(),
                )
                .await
            else {
                continue;
            };
            let Ok(settings) = reply
                .body()
                .deserialize::<HashMap<String, HashMap<String, OwnedValue>>>()
            else {
                continue;
            };

            let Some(wifi) = settings.get("802-11-wireless") else {
                continue;
            };
            if get_str_prop(wifi, "mode").as_deref() != Some("ap") {
                continue;
            }

            let connection_name = settings
                .get("connection")
                .and_then(|c| get_str_prop(c, "id"))
                .unwrap_or_else(|| YANM_HOTSPOT_CONN_ID.into());
            let ssid = wifi
                .get("ssid")
                .and_then(|v| v.try_clone().ok())
                .and_then(|v| Vec::<u8>::try_from(v).ok())
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_default();
            let cfg_band = get_str_prop(wifi, "band");
            let cfg_channel = wifi
                .get("channel")
                .and_then(|v| v.try_clone().ok())
                .and_then(|v| u32::try_from(v).ok())
                .filter(|&c| c > 0);
            let has_sec = settings.contains_key("802-11-wireless-security");
            let security = if has_sec {
                WifiSecurity::Wpa2
            } else {
                WifiSecurity::Open
            };

            let password = if has_sec {
                self.conn
                    .call_method(
                        Some(NM_DEST),
                        settings_path.as_str(),
                        Some("org.freedesktop.NetworkManager.Settings.Connection"),
                        "GetSecrets",
                        &("802-11-wireless-security",),
                    )
                    .await
                    .ok()
                    .and_then(|r| {
                        r.body()
                            .deserialize::<HashMap<String, HashMap<String, OwnedValue>>>()
                            .ok()
                    })
                    .and_then(|sec_map| {
                        sec_map
                            .get("802-11-wireless-security")
                            .and_then(|s| get_str_prop(s, "psk"))
                    })
                    .filter(|s| !s.is_empty())
            } else {
                None
            };

            let devices: Vec<OwnedObjectPath> = self
                .get_prop(active_str, NM_ACTIVE_IFACE, "Devices")
                .await
                .unwrap_or_default();
            let interface = if let Some(dev) = devices.first() {
                self.get_prop::<String>(dev.as_str(), NM_DEV_IFACE, "Interface")
                    .await
                    .unwrap_or_default()
            } else {
                settings
                    .get("connection")
                    .and_then(|c| get_str_prop(c, "interface-name"))
                    .unwrap_or_default()
            };

            let ip_address = if let Ok(ip4_path) = self
                .get_prop::<OwnedObjectPath>(active_str, NM_ACTIVE_IFACE, "Ip4Config")
                .await
                && ip4_path.as_str() != "/"
            {
                self.get_prop::<Vec<HashMap<String, OwnedValue>>>(
                    ip4_path.as_str(),
                    NM_IP4_IFACE,
                    "AddressData",
                )
                .await
                .ok()
                .and_then(|addrs| {
                    addrs.into_iter().next().and_then(|entry| {
                        let addr = get_str_prop(&entry, "address")?;
                        let prefix = entry
                            .get("prefix")
                            .and_then(|v| v.try_clone().ok())
                            .and_then(|v| u32::try_from(v).ok())
                            .unwrap_or(24);
                        Some(format!("{addr}/{prefix}"))
                    })
                })
            } else {
                None
            };

            let (live_ch, live_freq) = if !interface.is_empty() {
                read_iw_channel_freq(&interface)
            } else {
                (None, None)
            };
            let connected_clients = if !interface.is_empty() {
                read_iw_station_count(&interface)
            } else {
                0
            };

            let uplink_interface = detect_default_route_interface().filter(|u| u != &interface);
            let mut uplink_ssid = None;
            if let Ok(devs) = self.wifi_devices().await {
                for (_, dev_iface, mode, ap_path) in devs {
                    if dev_iface != interface
                        && mode != NM_WIFI_MODE_AP
                        && !ap_path.is_empty()
                        && ap_path != "/"
                        && let Ok(bytes) = self
                            .get_prop::<Vec<u8>>(&ap_path, NM_AP_IFACE, "Ssid")
                            .await
                        && !bytes.is_empty()
                    {
                        uplink_ssid = Some(String::from_utf8_lossy(&bytes).into_owned());
                        break;
                    }
                }
            }

            let band = cfg_band.or_else(|| {
                live_freq
                    .and_then(freq_mhz_to_band_channel)
                    .map(|(b, _)| b.to_string())
            });
            let channel = live_ch.or(cfg_channel);
            let is_virtual_ap = interface == VIRTUAL_AP_IFACE || uplink_ssid.is_some();

            return Ok(Some(ActiveHotspotInfo {
                active_conn_path: active_str.to_string(),
                connection_name,
                ssid,
                password,
                interface,
                uplink_interface,
                uplink_ssid,
                ip_address,
                band,
                channel,
                frequency: live_freq,
                security,
                connected_clients,
                is_virtual_ap,
            }));
        }

        Ok(None)
    }

    async fn list_saved_wifi_profiles(&self) -> Result<Vec<(OwnedObjectPath, Vec<u8>)>> {
        let paths: Vec<OwnedObjectPath> = self
            .conn
            .call_method(
                Some(NM_DEST),
                "/org/freedesktop/NetworkManager/Settings",
                Some("org.freedesktop.NetworkManager.Settings"),
                "ListConnections",
                &(),
            )
            .await?
            .body()
            .deserialize()?;

        let mut profiles = Vec::new();
        for path in paths {
            let Ok(reply) = self
                .conn
                .call_method(
                    Some(NM_DEST),
                    path.as_str(),
                    Some("org.freedesktop.NetworkManager.Settings.Connection"),
                    "GetSettings",
                    &(),
                )
                .await
            else {
                continue;
            };
            let Ok(settings) = reply
                .body()
                .deserialize::<HashMap<String, HashMap<String, OwnedValue>>>()
            else {
                continue;
            };
            if let Some(raw_ssid) = settings
                .get("802-11-wireless")
                .and_then(|wifi| wifi.get("ssid"))
                && let Ok(cloned) = raw_ssid.try_clone()
                && let Ok(bytes) = Vec::<u8>::try_from(cloned)
            {
                profiles.push((path, bytes));
            }
        }
        Ok(profiles)
    }

    async fn list_saved_wifi_ssids(&self) -> HashSet<Vec<u8>> {
        self.list_saved_wifi_profiles()
            .await
            .map(|list| list.into_iter().map(|(_, ssid)| ssid).collect())
            .unwrap_or_default()
    }

    async fn find_saved_wifi_connection(&self, target_ssid: &str) -> Result<OwnedObjectPath> {
        let profiles = self.list_saved_wifi_profiles().await?;
        for (path, bytes) in profiles {
            if bytes == target_ssid.as_bytes() {
                return Ok(path);
            }
        }
        Err(anyhow!("no saved profile for {target_ssid}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct MockNmBackend {
        aps: Mutex<Vec<AccessPoint>>,
    }

    impl NetworkBackend for MockNmBackend {
        fn scan_wifi(&self) -> BoxFuture<'_, Result<Vec<AccessPoint>>> {
            let list = self.aps.lock().unwrap().clone();
            Box::pin(async move { Ok(deduplicate_aps(list)) })
        }

        fn connect_wifi<'a>(
            &'a self,
            ap: &'a AccessPoint,
            _password: Option<&'a str>,
        ) -> BoxFuture<'a, Result<()>> {
            let mut list = self.aps.lock().unwrap();
            for item in list.iter_mut() {
                item.connected = item.ap_path == ap.ap_path;
            }
            Box::pin(async { Ok(()) })
        }

        fn disconnect_wifi<'a>(&'a self, ap: &'a AccessPoint) -> BoxFuture<'a, Result<()>> {
            let mut list = self.aps.lock().unwrap();
            for item in list.iter_mut() {
                if item.ap_path == ap.ap_path {
                    item.connected = false;
                }
            }
            Box::pin(async { Ok(()) })
        }

        fn check_portal(&self) -> BoxFuture<'_, Result<Option<String>>> {
            Box::pin(async { Ok(None) })
        }
    }

    #[test]
    fn signal_dbm_and_bars_conversion() {
        assert_eq!(strength_to_dbm(100), -30);
        assert_eq!(strength_to_dbm(0), -100);
        assert_eq!(dbm_to_bars(-45), 4);
        assert_eq!(dbm_to_bars(-62), 3);
        assert_eq!(dbm_to_bars(-75), 2);
        assert_eq!(dbm_to_bars(-85), 1);
        assert_eq!(dbm_to_bars(-95), 0);
    }

    #[test]
    fn security_classification_handles_wpa2_wpa3_8021x() {
        assert_eq!(classify_security(0, 0, 0), WifiSecurity::Open);
        assert_eq!(classify_security(1, 0, 0), WifiSecurity::Wep);
        assert_eq!(classify_security(1, 0, 0x100), WifiSecurity::Wpa2);
        assert_eq!(classify_security(1, 0, 0x400), WifiSecurity::Wpa3);
        assert_eq!(classify_security(1, 0x200, 0), WifiSecurity::Enterprise);
    }

    #[test]
    fn qr_payload_escapes_special_chars_and_renders() {
        let payload = wifi_qr_payload("Cafe;Net:5G", WifiSecurity::Wpa2, Some("p@ss;1\\2"), false);
        assert_eq!(payload, r"WIFI:T:WPA;S:Cafe\;Net\:5G;P:p@ss\;1\\2;;");

        let unicode_qr = render_qr_lines(&payload, false).unwrap();
        let ascii_qr = render_qr_lines(&payload, true).unwrap();
        assert!(!unicode_qr.is_empty());
        assert!(ascii_qr.len() >= unicode_qr.len());
    }

    #[tokio::test]
    async fn mock_backend_scan_connect_disconnect() {
        let backend = MockNmBackend {
            aps: Mutex::new(vec![
                AccessPoint {
                    ssid: "HomeNet".into(),
                    bssid: "AA:BB:CC:00:00:01".into(),
                    strength: 55,
                    dbm: -61,
                    frequency: 2412,
                    security: WifiSecurity::Wpa2,
                    connected: false,
                    saved: false,
                    hidden: false,
                    ap_path: "/ap/1".into(),
                    device_path: "/dev/wlan0".into(),
                    active_conn_path: None,
                },
                AccessPoint {
                    ssid: "HomeNet".into(),
                    bssid: "AA:BB:CC:00:00:02".into(),
                    strength: 88,
                    dbm: -38,
                    frequency: 5180,
                    security: WifiSecurity::Wpa3,
                    connected: false,
                    saved: false,
                    hidden: false,
                    ap_path: "/ap/2".into(),
                    device_path: "/dev/wlan0".into(),
                    active_conn_path: None,
                },
            ]),
        };

        let scanned = backend.scan_wifi().await.unwrap();
        assert_eq!(scanned.len(), 1);
        assert_eq!(scanned[0].ap_path, "/ap/2");

        backend
            .connect_wifi(&scanned[0], Some("secret"))
            .await
            .unwrap();
        let after_conn = backend.scan_wifi().await.unwrap();
        assert!(after_conn[0].connected);

        backend.disconnect_wifi(&after_conn[0]).await.unwrap();
        let after_disc = backend.scan_wifi().await.unwrap();
        assert!(!after_disc[0].connected);
    }

    #[test]
    fn hotspot_config_validation_and_qr() {
        let bad_empty = HotspotConfig {
            ssid: "   ".into(),
            password: String::new(),
            band: None,
            share_wifi: true,
        };
        assert!(bad_empty.validate().is_err());

        let bad_short = HotspotConfig {
            ssid: "MyAP".into(),
            password: "short".into(),
            band: None,
            share_wifi: true,
        };
        assert!(bad_short.validate().is_err());

        let valid_open = HotspotConfig {
            ssid: "GuestAP".into(),
            password: String::new(),
            band: Some("bg".into()),
            share_wifi: true,
        };
        assert!(valid_open.validate().is_ok());
        assert_eq!(valid_open.qr_payload(), "WIFI:T:nopass;S:GuestAP;;");

        let valid_wpa2 = HotspotConfig {
            ssid: "YanmAP".into(),
            password: "strongpassword".into(),
            band: Some("a".into()),
            share_wifi: false,
        };
        assert!(valid_wpa2.validate().is_ok());
        assert_eq!(
            valid_wpa2.qr_payload(),
            "WIFI:T:WPA;S:YanmAP;P:strongpassword;;"
        );
    }

    #[test]
    fn freq_mac_and_iw_parsers_work() {
        assert_eq!(freq_mhz_to_band_channel(2412), Some(("bg", 1)));
        assert_eq!(freq_mhz_to_band_channel(2437), Some(("bg", 6)));
        assert_eq!(freq_mhz_to_band_channel(2472), Some(("bg", 13)));
        assert_eq!(freq_mhz_to_band_channel(2484), Some(("bg", 14)));
        assert_eq!(freq_mhz_to_band_channel(5180), Some(("a", 36)));
        assert_eq!(freq_mhz_to_band_channel(5745), Some(("a", 149)));
        assert_eq!(freq_mhz_to_band_channel(1000), None);

        let mac = derive_virtual_ap_mac("a8:6d:aa:1b:74:bb").unwrap();
        assert_ne!(mac, "a8:6d:aa:1b:74:bb");
        assert_eq!(mac, "aa:6d:aa:1b:74:ba");
        assert!(derive_virtual_ap_mac("invalid").is_none());

        let iwlwifi_iw = "\
\tvalid interface combinations:\n\
\t\t * #{ managed } <= 1, #{ P2P-client, P2P-GO } <= 1, #{ P2P-device } <= 1,\n\
\t\t   total <= 3, #channels <= 2\n\
\t\t * #{ managed } <= 1, #{ AP, P2P-client, P2P-GO } <= 1, #{ P2P-device } <= 1,\n\
\t\t   total <= 3, #channels <= 1\n\
\tHT Capability overrides:\n";
        assert_eq!(
            parse_ap_sta_concurrency(iwlwifi_iw),
            ApStaCapability {
                supported: true,
                max_channels: 1,
            }
        );

        let no_ap = "\
\tvalid interface combinations:\n\
\t\t * #{ managed } <= 1, #{ P2P-client } <= 1, total <= 2, #channels <= 1\n";
        assert_eq!(
            parse_ap_sta_concurrency(no_ap),
            ApStaCapability {
                supported: false,
                max_channels: 0,
            }
        );

        let station_out = "Station 11:22:33:44:55:66 (on yanm-ap0)\n\tinactive time:\t120 ms\nStation aa:bb:cc:dd:ee:ff (on yanm-ap0)\n";
        assert_eq!(count_station_clients(station_out), 2);

        let info_out = "Interface yanm-ap0\n\ttype AP\n\tchannel 13 (2472 MHz), width: 20 MHz\n";
        assert_eq!(parse_iw_info_channel_freq(info_out), (Some(13), Some(2472)));
    }

    #[tokio::test]
    async fn virtual_ap_ensure_and_remove_calls_mock_runner() {
        use crate::core::privilege::{BoxFuture as PrivFuture, CommandOutput, PrivilegedRunner};
        use std::sync::Arc;

        struct RecordingRunner {
            calls: Mutex<Vec<(String, Vec<String>)>>,
        }
        impl PrivilegedRunner for RecordingRunner {
            fn is_root(&self) -> bool {
                false
            }
            fn run_direct<'a>(
                &'a self,
                p: &'a str,
                a: &'a [&'a str],
            ) -> PrivFuture<'a, std::result::Result<CommandOutput, PrivilegeError>> {
                self.run_sudo("", p, a)
            }
            fn run_sudo<'a>(
                &'a self,
                _pw: &'a str,
                p: &'a str,
                a: &'a [&'a str],
            ) -> PrivFuture<'a, std::result::Result<CommandOutput, PrivilegeError>> {
                self.calls
                    .lock()
                    .unwrap()
                    .push((p.to_string(), a.iter().map(|s| s.to_string()).collect()));
                Box::pin(async {
                    Ok(CommandOutput {
                        status_code: 0,
                        stdout: String::new(),
                        stderr: String::new(),
                    })
                })
            }
        }

        let runner = Arc::new(RecordingRunner {
            calls: Mutex::new(Vec::new()),
        });
        let pm = PrivilegeManager::with_runner(Duration::from_secs(60), runner.clone());
        pm.cache_password(Zeroizing::new("pw".into()));

        assert!(
            ensure_virtual_ap_interface("bad;iface", "yanm-ap0", None, &pm)
                .await
                .is_err()
        );
        ensure_virtual_ap_interface("wlan0", "yanm-ap99", Some("a8:6d:aa:1b:74:bb"), &pm)
            .await
            .unwrap();
        // Removing non-existent interface is a clean no-op
        remove_virtual_ap_interface("yanm-ap99", &pm).await.unwrap();

        let calls = runner.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "sh");
        assert!(calls[0].1[1].contains("iw dev wlan0 interface add yanm-ap99 type __ap"));
    }

    #[test]
    fn enterprise_validation_and_portal_qr() {
        let missing_id = EnterpriseCredentials {
            eap: EapMethod::Peap,
            identity: "".into(),
            password: Zeroizing::new("pw".into()),
            phase2_auth: "mschapv2".into(),
        };
        assert!(validate_enterprise_creds(&missing_id).is_err());

        let valid_ttls = EnterpriseCredentials {
            eap: EapMethod::Ttls,
            identity: "user@corp.example".into(),
            password: Zeroizing::new("hunter2".into()),
            phase2_auth: "pap".into(),
        };
        assert!(validate_enterprise_creds(&valid_ttls).is_ok());

        let lines = portal_qr_lines("http://nmcheck.gnome.org/", true).unwrap();
        assert!(!lines.is_empty());

        let bad_newline = HotspotConfig {
            ssid: "Bad\nSSID".into(),
            password: String::new(),
            band: None,
            share_wifi: true,
        };
        assert!(bad_newline.validate().is_err());

        let conf_wpa = render_hostapd_conf("yanm-ap0", "MyAP", "secret123", "bg", 13);
        assert!(conf_wpa.contains("hw_mode=g\nchannel=13\n"));
        assert!(conf_wpa.contains("wpa=2\nwpa_passphrase=secret123\n"));

        let conf_open = render_hostapd_conf("yanm-ap0", "Open5G", "", "a", 36);
        assert!(conf_open.contains("hw_mode=a\nchannel=36\n"));
        assert!(!conf_open.contains("wpa="));
    }

    #[tokio::test]
    async fn virtual_ap_stop_calls_mock_runner_cleanly() {
        use crate::core::privilege::{BoxFuture as PrivFuture, CommandOutput, PrivilegedRunner};
        use std::sync::Arc;

        struct StopRunner {
            calls: Mutex<Vec<(String, Vec<String>)>>,
        }
        impl PrivilegedRunner for StopRunner {
            fn is_root(&self) -> bool {
                false
            }
            fn run_direct<'a>(
                &'a self,
                p: &'a str,
                a: &'a [&'a str],
            ) -> PrivFuture<'a, std::result::Result<CommandOutput, PrivilegeError>> {
                self.run_sudo("", p, a)
            }
            fn run_sudo<'a>(
                &'a self,
                _pw: &'a str,
                p: &'a str,
                a: &'a [&'a str],
            ) -> PrivFuture<'a, std::result::Result<CommandOutput, PrivilegeError>> {
                self.calls
                    .lock()
                    .unwrap()
                    .push((p.to_string(), a.iter().map(|s| s.to_string()).collect()));
                Box::pin(async {
                    Ok(CommandOutput {
                        status_code: 0,
                        stdout: String::new(),
                        stderr: String::new(),
                    })
                })
            }
        }

        let runner = Arc::new(StopRunner {
            calls: Mutex::new(Vec::new()),
        });
        let pm = PrivilegeManager::with_runner(Duration::from_secs(60), runner.clone());
        pm.cache_password(Zeroizing::new("pw".into()));
        stop_virtual_ap_hotspot(&pm).await.unwrap();

        let calls = runner.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "sh");
        assert!(calls[0].1[1].contains("iw dev yanm-ap0 del"));
        assert!(calls[0].1[1].contains("nft delete table inet yanm_hotspot"));
    }

    #[tokio::test]
    async fn package_manager_formats_and_installs_with_allowlist() {
        use crate::core::privilege::{BoxFuture as PrivFuture, CommandOutput, PrivilegedRunner};
        use std::sync::Arc;

        let pkgs = vec!["hostapd".to_string()];
        assert_eq!(
            PackageManager::Pacman.format_sudo_command(&pkgs),
            "sudo pacman -S --noconfirm --needed hostapd"
        );
        assert_eq!(
            PackageManager::Apt.format_sudo_command(&pkgs),
            "sudo apt-get install -y hostapd"
        );
        assert_eq!(
            PackageManager::Dnf.format_sudo_command(&pkgs),
            "sudo dnf install -y hostapd"
        );
        assert_eq!(
            PackageManager::Zypper.format_sudo_command(&pkgs),
            "sudo zypper --non-interactive install hostapd"
        );
        assert_eq!(
            PackageManager::Apk.format_sudo_command(&pkgs),
            "sudo apk add hostapd"
        );

        struct PkgRunner {
            calls: Mutex<Vec<(String, Vec<String>)>>,
        }
        impl PrivilegedRunner for PkgRunner {
            fn is_root(&self) -> bool {
                false
            }
            fn run_direct<'a>(
                &'a self,
                p: &'a str,
                a: &'a [&'a str],
            ) -> PrivFuture<'a, std::result::Result<CommandOutput, PrivilegeError>> {
                self.run_sudo("", p, a)
            }
            fn run_sudo<'a>(
                &'a self,
                _pw: &'a str,
                p: &'a str,
                a: &'a [&'a str],
            ) -> PrivFuture<'a, std::result::Result<CommandOutput, PrivilegeError>> {
                self.calls
                    .lock()
                    .unwrap()
                    .push((p.to_string(), a.iter().map(|s| s.to_string()).collect()));
                Box::pin(async {
                    Ok(CommandOutput {
                        status_code: 0,
                        stdout: String::new(),
                        stderr: String::new(),
                    })
                })
            }
        }

        let runner = Arc::new(PkgRunner {
            calls: Mutex::new(Vec::new()),
        });
        let pm = PrivilegeManager::with_runner(Duration::from_secs(60), runner.clone());
        pm.cache_password(Zeroizing::new("pw".into()));

        assert!(
            install_hotspot_packages_with_pm(PackageManager::Pacman, &["vim".to_string()], &pm)
                .await
                .is_err()
        );
        install_hotspot_packages_with_pm(PackageManager::Pacman, &pkgs, &pm)
            .await
            .unwrap();

        let calls = runner.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "pacman");
        assert_eq!(calls[0].1, vec!["-S", "--noconfirm", "--needed", "hostapd"]);
    }
}
