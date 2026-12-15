use crate::core::nm_dbus::{NetworkBackend, SavedNmProfile};
use crate::core::optimizer::{
    ApplyMode, ApplyReport, CustomSysctlParam, CustomTuningConfig, OptimizerPreset,
    apply_custom_tuning, apply_preset,
};
use crate::core::privilege::PrivilegeManager;
use crate::core::snapshot::SnapshotStore;
use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use tokio::sync::Mutex;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct YanmProfile {
    pub name: String,
    pub source: String,
    pub nm_uuid: Option<String>,
    pub connection_type: String,
    pub ssid: Option<String>,
    pub interface: Option<String>,
    pub ipv4_method: Option<String>,
    pub static_ip: Option<String>,
    pub gateway: Option<String>,
    #[serde(default)]
    pub dns: Vec<String>,
    pub optimizer_preset: Option<OptimizerPreset>,
    pub optimizer_mode: Option<ApplyMode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_sysctl: Vec<CustomSysctlParam>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disable_wifi_power_save: Option<bool>,
}

impl YanmProfile {
    pub fn from_nm(nm: SavedNmProfile) -> Self {
        Self {
            name: nm.name,
            source: "networkmanager".into(),
            nm_uuid: if nm.uuid.is_empty() {
                None
            } else {
                Some(nm.uuid)
            },
            connection_type: nm.conn_type,
            ssid: nm.ssid,
            interface: nm.interface_name,
            ipv4_method: nm.ipv4_method,
            static_ip: nm.ipv4_address,
            gateway: nm.ipv4_gateway,
            dns: nm.ipv4_dns,
            optimizer_preset: None,
            optimizer_mode: None,
            custom_sysctl: Vec::new(),
            disable_wifi_power_save: None,
        }
    }

    pub fn from_custom_tuning(name: String, tuning: &CustomTuningConfig, mode: ApplyMode) -> Self {
        Self {
            name,
            source: "user".into(),
            nm_uuid: None,
            connection_type: "optimizer".into(),
            ssid: None,
            interface: None,
            ipv4_method: None,
            static_ip: None,
            gateway: None,
            dns: Vec::new(),
            optimizer_preset: None,
            optimizer_mode: Some(mode),
            custom_sysctl: tuning.sysctl.clone(),
            disable_wifi_power_save: Some(tuning.disable_wifi_power_save),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportReport {
    pub imported: usize,
    pub skipped_existing: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileApplyResult {
    pub profile_name: String,
    pub optimizer_report: Option<ApplyReport>,
    pub nm_activated: bool,
}

pub fn default_profiles_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        return PathBuf::from(xdg).join("yanm/profiles");
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join(".config/yanm/profiles")
}

pub fn sanitize_profile_filename(name: &str) -> String {
    let mut slug = String::with_capacity(name.len());
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_') {
            slug.push(ch);
        } else if (ch.is_whitespace() || ch == '.') && !slug.ends_with('-') && !slug.is_empty() {
            slug.push('-');
        }
    }
    let trimmed = slug.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "profile".to_string()
    } else {
        trimmed
    }
}

pub struct ProfileStore {
    dir: PathBuf,
}

impl ProfileStore {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    pub fn default_store() -> Self {
        Self::new(default_profiles_dir())
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn path_for(&self, name: &str) -> PathBuf {
        self.dir
            .join(format!("{}.toml", sanitize_profile_filename(name)))
    }

    pub fn list(&self) -> Result<Vec<YanmProfile>> {
        if !self.dir.exists() {
            return Ok(Vec::new());
        }
        let mut paths: Vec<PathBuf> = fs::read_dir(&self.dir)
            .with_context(|| format!("failed to read profiles dir {}", self.dir.display()))?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("toml"))
            .collect();
        paths.sort();

        let mut profiles = Vec::new();
        for path in paths {
            if let Ok(text) = fs::read_to_string(&path)
                && let Ok(p) = toml::from_str::<YanmProfile>(&text)
            {
                profiles.push(p);
            }
        }
        Ok(profiles)
    }

    pub fn load(&self, name: &str) -> Result<YanmProfile> {
        let direct = self.path_for(name);
        if direct.exists() {
            let text = fs::read_to_string(&direct)
                .with_context(|| format!("failed reading profile {}", direct.display()))?;
            return toml::from_str(&text)
                .with_context(|| format!("invalid profile TOML {}", direct.display()));
        }
        self.list()?
            .into_iter()
            .find(|p| p.name.eq_ignore_ascii_case(name))
            .ok_or_else(|| anyhow!("profile '{name}' not found in {}", self.dir.display()))
    }

    pub fn save(&self, profile: &YanmProfile, overwrite: bool) -> Result<bool> {
        let path = self.path_for(&profile.name);
        if path.exists() && !overwrite {
            return Ok(false);
        }
        fs::create_dir_all(&self.dir)
            .with_context(|| format!("failed creating profiles dir {}", self.dir.display()))?;

        let toml_text = toml::to_string_pretty(profile).context("failed serializing profile")?;
        let tmp = self.dir.join(format!(
            ".{}.yanm-{}.tmp",
            sanitize_profile_filename(&profile.name),
            std::process::id()
        ));
        fs::write(&tmp, toml_text.as_bytes())
            .with_context(|| format!("failed writing temp profile {}", tmp.display()))?;
        fs::rename(&tmp, &path)
            .with_context(|| format!("failed replacing profile {}", path.display()))?;
        Ok(true)
    }

    pub async fn auto_import_from_nm(&self, backend: &dyn NetworkBackend) -> Result<ImportReport> {
        let nm_profiles = backend.list_saved_profiles().await?;
        let mut imported = 0usize;
        let mut skipped_existing = 0usize;

        for nm in nm_profiles {
            if nm.name.trim().is_empty() {
                continue;
            }
            let profile = YanmProfile::from_nm(nm);
            if self.save(&profile, false)? {
                imported += 1;
            } else {
                skipped_existing += 1;
            }
        }
        Ok(ImportReport {
            imported,
            skipped_existing,
        })
    }

    pub async fn apply_profile(
        &self,
        name: &str,
        backend: Option<&dyn NetworkBackend>,
        privilege: &PrivilegeManager,
        snapshots: Option<&Mutex<SnapshotStore>>,
    ) -> Result<ProfileApplyResult> {
        let profile = self.load(name)?;

        let detected_wifi = if profile.interface.is_none()
            && let Some(nm) = backend
        {
            nm.detect_wifi_interface().await.ok().flatten()
        } else {
            None
        };
        let wifi_iface = profile.interface.as_deref().or(detected_wifi.as_deref());

        let optimizer_report = if !profile.custom_sysctl.is_empty() {
            let mode = profile.optimizer_mode.unwrap_or(ApplyMode::Runtime);
            let cfg = CustomTuningConfig {
                name: profile.name.clone(),
                sysctl: profile.custom_sysctl.clone(),
                disable_wifi_power_save: profile.disable_wifi_power_save.unwrap_or(false),
            };
            Some(
                apply_custom_tuning(
                    &cfg,
                    profile.optimizer_preset,
                    mode,
                    wifi_iface,
                    privilege,
                    snapshots,
                )
                .await?,
            )
        } else if let Some(preset) = profile.optimizer_preset {
            let mode = profile.optimizer_mode.unwrap_or(ApplyMode::Runtime);
            Some(apply_preset(preset, mode, wifi_iface, privilege, snapshots).await?)
        } else {
            None
        };

        let mut nm_activated = false;
        if let (Some(ssid), Some(nm)) = (profile.ssid.as_deref(), backend) {
            let aps = nm.scan_wifi().await?;
            if let Some(ap) = aps.iter().find(|a| a.ssid == ssid) {
                nm.connect_wifi(ap, None).await?;
                nm_activated = true;
            }
        }

        Ok(ProfileApplyResult {
            profile_name: profile.name,
            optimizer_report,
            nm_activated,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::nm_dbus::{AccessPoint, BoxFuture, WifiSecurity};
    use crate::core::privilege::{
        BoxFuture as PrivFuture, CommandOutput, PrivilegeError, PrivilegedRunner,
    };
    use std::sync::{Arc, Mutex as StdMutex};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use zeroize::Zeroizing;

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn temp_profiles_dir(label: &str) -> TempDirGuard {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        TempDirGuard(
            std::env::temp_dir().join(format!("yanm-prof-{label}-{}-{nanos}", std::process::id())),
        )
    }

    struct MockBackend {
        saved: Vec<SavedNmProfile>,
        aps: Vec<AccessPoint>,
        connected: StdMutex<Vec<String>>,
    }

    impl NetworkBackend for MockBackend {
        fn scan_wifi(&self) -> BoxFuture<'_, Result<Vec<AccessPoint>>> {
            let aps = self.aps.clone();
            Box::pin(async move { Ok(aps) })
        }

        fn connect_wifi<'a>(
            &'a self,
            ap: &'a AccessPoint,
            _password: Option<&'a str>,
        ) -> BoxFuture<'a, Result<()>> {
            self.connected.lock().unwrap().push(ap.ssid.clone());
            Box::pin(async { Ok(()) })
        }

        fn disconnect_wifi<'a>(&'a self, _ap: &'a AccessPoint) -> BoxFuture<'a, Result<()>> {
            Box::pin(async { Ok(()) })
        }

        fn check_portal(&self) -> BoxFuture<'_, Result<Option<String>>> {
            Box::pin(async { Ok(None) })
        }

        fn list_saved_profiles(&self) -> BoxFuture<'_, Result<Vec<SavedNmProfile>>> {
            let saved = self.saved.clone();
            Box::pin(async move { Ok(saved) })
        }
    }

    struct OkRunner;
    impl PrivilegedRunner for OkRunner {
        fn is_root(&self) -> bool {
            false
        }
        fn run_direct<'a>(
            &'a self,
            _p: &'a str,
            _a: &'a [&'a str],
        ) -> PrivFuture<'a, std::result::Result<CommandOutput, PrivilegeError>> {
            Box::pin(async {
                Ok(CommandOutput {
                    status_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            })
        }
        fn run_sudo<'a>(
            &'a self,
            _pw: &'a str,
            _p: &'a str,
            _a: &'a [&'a str],
        ) -> PrivFuture<'a, std::result::Result<CommandOutput, PrivilegeError>> {
            Box::pin(async {
                Ok(CommandOutput {
                    status_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            })
        }
    }

    #[test]
    fn sanitize_filename_strips_path_traversal() {
        let clean = sanitize_profile_filename("../../etc/passwd");
        assert!(!clean.contains('/'));
        assert!(!clean.contains(".."));
        assert_eq!(clean, "etcpasswd");
    }

    #[tokio::test]
    async fn auto_import_never_overwrites_and_apply_runs_preset_plus_wifi() {
        let dir = temp_profiles_dir("import");
        let store = ProfileStore::new(dir.0.clone());

        let custom = YanmProfile {
            name: "Home-5G".into(),
            source: "user".into(),
            nm_uuid: Some("custom-uuid".into()),
            connection_type: "802-11-wireless".into(),
            ssid: Some("Home-5G".into()),
            interface: Some("wlan0".into()),
            ipv4_method: Some("auto".into()),
            static_ip: None,
            gateway: None,
            dns: vec!["1.1.1.1".into()],
            optimizer_preset: Some(OptimizerPreset::GamingLowLatency),
            optimizer_mode: Some(ApplyMode::Runtime),
            custom_sysctl: Vec::new(),
            disable_wifi_power_save: None,
        };
        assert!(store.save(&custom, true).unwrap());

        let backend = MockBackend {
            saved: vec![
                SavedNmProfile {
                    uuid: "nm-1".into(),
                    name: "Home-5G".into(),
                    conn_type: "802-11-wireless".into(),
                    ssid: Some("Home-5G".into()),
                    interface_name: None,
                    ipv4_method: Some("auto".into()),
                    ipv4_address: None,
                    ipv4_gateway: None,
                    ipv4_dns: vec![],
                },
                SavedNmProfile {
                    uuid: "nm-2".into(),
                    name: "Office-LAN".into(),
                    conn_type: "802-3-ethernet".into(),
                    ssid: None,
                    interface_name: Some("eth0".into()),
                    ipv4_method: Some("auto".into()),
                    ipv4_address: None,
                    ipv4_gateway: None,
                    ipv4_dns: vec!["8.8.8.8".into()],
                },
            ],
            aps: vec![AccessPoint {
                ssid: "Home-5G".into(),
                bssid: "00:11:22:33:44:55".into(),
                strength: 90,
                dbm: -37,
                frequency: 5180,
                security: WifiSecurity::Wpa3,
                connected: false,
                saved: true,
                hidden: false,
                ap_path: "/ap/1".into(),
                device_path: "/dev/wlan0".into(),
                active_conn_path: None,
            }],
            connected: StdMutex::new(Vec::new()),
        };

        let report = store.auto_import_from_nm(&backend).await.unwrap();
        assert_eq!(report.imported, 1);
        assert_eq!(report.skipped_existing, 1);

        // User-customized Home-5G profile stayed intact
        let loaded_home = store.load("Home-5G").unwrap();
        assert_eq!(loaded_home.source, "user");
        assert_eq!(
            loaded_home.optimizer_preset,
            Some(OptimizerPreset::GamingLowLatency)
        );
        assert_eq!(store.list().unwrap().len(), 2);

        let pm = PrivilegeManager::with_runner(Duration::from_secs(60), Arc::new(OkRunner));
        pm.cache_password(Zeroizing::new("pw".into()));
        let apply_res = store
            .apply_profile("Home-5G", Some(&backend), &pm, None)
            .await
            .unwrap();
        assert!(apply_res.nm_activated);
        assert!(apply_res.optimizer_report.is_some());
        assert_eq!(*backend.connected.lock().unwrap(), vec!["Home-5G"]);

        // Save and apply a custom-tuned optimizer profile
        let custom_tuning = CustomTuningConfig {
            name: "Low Latency Custom".into(),
            sysctl: vec![CustomSysctlParam {
                key: "net.ipv4.tcp_fastopen".into(),
                value: "3".into(),
            }],
            disable_wifi_power_save: true,
        };
        let custom_prof =
            YanmProfile::from_custom_tuning("MyCustom".into(), &custom_tuning, ApplyMode::Runtime);
        assert!(store.save(&custom_prof, true).unwrap());
        let loaded_custom = store.load("MyCustom").unwrap();
        assert_eq!(loaded_custom.custom_sysctl.len(), 1);
        assert_eq!(loaded_custom.disable_wifi_power_save, Some(true));

        let custom_res = store
            .apply_profile("MyCustom", Some(&backend), &pm, None)
            .await
            .unwrap();
        let rep = custom_res.optimizer_report.unwrap();
        assert_eq!(rep.label, "MyCustom");
        assert_eq!(
            rep.applied_sysctl,
            vec![("net.ipv4.tcp_fastopen".into(), "3".into())]
        );
    }
}
