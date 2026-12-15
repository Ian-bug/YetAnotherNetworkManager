use anyhow::{Context, Result, anyhow};
use qrcode::{EcLevel, QrCode};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::Ipv4Addr;
use std::pin::Pin;
use zbus::Connection;
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};
use zeroize::Zeroizing;

const NM_DEST: &str = "org.freedesktop.NetworkManager";
const NM_PATH: &str = "/org/freedesktop/NetworkManager";
const NM_IFACE: &str = "org.freedesktop.NetworkManager";
const NM_DEV_IFACE: &str = "org.freedesktop.NetworkManager.Device";
const NM_WIFI_IFACE: &str = "org.freedesktop.NetworkManager.Device.Wireless";
const NM_AP_IFACE: &str = "org.freedesktop.NetworkManager.AccessPoint";
const NM_ACTIVE_IFACE: &str = "org.freedesktop.NetworkManager.Connection.Active";

const NM_DEVICE_TYPE_WIFI: u32 = 2;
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotspotConfig {
    pub ssid: String,
    pub password: String,
    pub band: Option<String>,
}

impl HotspotConfig {
    pub fn validate(&self) -> Result<()> {
        if self.ssid.trim().is_empty() {
            return Err(anyhow!("hotspot SSID cannot be empty"));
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
            cfg.validate()?;
            let dev_path = self
                .first_wifi_device_path()
                .await?
                .ok_or_else(|| anyhow!("no Wi-Fi device found for hotspot"))?;

            let mut settings: HashMap<&str, HashMap<&str, Value<'_>>> = HashMap::new();

            let mut conn_sec = HashMap::new();
            conn_sec.insert("type", Value::from("802-11-wireless"));
            conn_sec.insert("id", Value::from(format!("yanm-hotspot-{}", cfg.ssid)));
            conn_sec.insert("autoconnect", Value::from(false));
            settings.insert("connection", conn_sec);

            let mut wifi_sec = HashMap::new();
            wifi_sec.insert("ssid", Value::from(cfg.ssid.as_bytes().to_vec()));
            wifi_sec.insert("mode", Value::from("ap"));
            if let Some(band) = &cfg.band {
                wifi_sec.insert("band", Value::from(band.as_str()));
            }
            settings.insert("802-11-wireless", wifi_sec);

            if !cfg.password.is_empty() {
                let mut wsec = HashMap::new();
                wsec.insert("key-mgmt", Value::from("wpa-psk"));
                wsec.insert("psk", Value::from(cfg.password.as_str()));
                settings.insert("802-11-wireless-security", wsec);
            }

            let mut ipv4 = HashMap::new();
            ipv4.insert("method", Value::from("shared"));
            settings.insert("ipv4", ipv4);

            let mut ipv6 = HashMap::new();
            ipv6.insert("method", Value::from("ignore"));
            settings.insert("ipv6", ipv6);

            let spec = OwnedObjectPath::try_from("/")?;
            self.conn
                .call_method(
                    Some(NM_DEST),
                    NM_PATH,
                    Some(NM_IFACE),
                    "AddAndActivateConnection",
                    &(settings, dev_path, spec),
                )
                .await
                .context("AddAndActivateConnection (hotspot) failed")?;
            Ok(cfg.qr_payload())
        })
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
            let Some(dev_path) = self.first_wifi_device_path().await? else {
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
    async fn first_wifi_device_path(&self) -> Result<Option<OwnedObjectPath>> {
        let devices: Vec<OwnedObjectPath> = self
            .conn
            .call_method(Some(NM_DEST), NM_PATH, Some(NM_IFACE), "GetDevices", &())
            .await
            .context("NetworkManager.GetDevices failed")?
            .body()
            .deserialize()?;

        for dev_path in devices {
            let dev_type: u32 = self
                .get_prop(dev_path.as_str(), NM_DEV_IFACE, "DeviceType")
                .await
                .unwrap_or(0);
            if dev_type == NM_DEVICE_TYPE_WIFI {
                return Ok(Some(dev_path));
            }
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
        };
        assert!(bad_empty.validate().is_err());

        let bad_short = HotspotConfig {
            ssid: "MyAP".into(),
            password: "short".into(),
            band: None,
        };
        assert!(bad_short.validate().is_err());

        let valid_open = HotspotConfig {
            ssid: "GuestAP".into(),
            password: String::new(),
            band: Some("bg".into()),
        };
        assert!(valid_open.validate().is_ok());
        assert_eq!(valid_open.qr_payload(), "WIFI:T:nopass;S:GuestAP;;");

        let valid_wpa2 = HotspotConfig {
            ssid: "YanmAP".into(),
            password: "strongpassword".into(),
            band: Some("a".into()),
        };
        assert!(valid_wpa2.validate().is_ok());
        assert_eq!(
            valid_wpa2.qr_payload(),
            "WIFI:T:WPA;S:YanmAP;P:strongpassword;;"
        );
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
    }
}
