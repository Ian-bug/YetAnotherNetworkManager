use crate::cli::{CliContext, map_privilege_hint};
use crate::core::diagnostics::{
    detect_default_route_interface, probe_three_hops, run_bufferbloat_test,
};
use crate::core::optimizer::{
    ApplyMode, OptimizerPreset, apply_preset, read_current_tuning_status, read_sysctl_key,
};
use crate::core::privilege::PrivilegeError;
use crate::core::profile::YanmProfile;
use crate::core::snapshot::{RiskLevel, SnapshotEntry, StateDiff, SysctlDiff};
use anyhow::Result;
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockoutContext {
    pub ssh_active: bool,
    pub default_route_iface: Option<String>,
    pub active_wifi_ssid: Option<String>,
}

impl LockoutContext {
    pub async fn detect_live(ctx: &CliContext) -> Self {
        let ssh_active =
            std::env::var_os("SSH_CONNECTION").is_some() || std::env::var_os("SSH_TTY").is_some();
        let default_route_iface = detect_default_route_interface();
        let active_wifi_ssid = if let Some(b) = &ctx.backend {
            b.scan_wifi()
                .await
                .ok()
                .and_then(|aps| aps.into_iter().find(|a| a.connected).map(|a| a.ssid))
        } else {
            None
        };
        Self {
            ssh_active,
            default_route_iface,
            active_wifi_ssid,
        }
    }
}

pub fn validate_sysctl_key(key: &str) -> std::result::Result<(), String> {
    crate::core::optimizer::validate_sysctl_key(key)
}

pub fn check_sysctl_lockout(
    key: &str,
    value: &str,
    ctx: &LockoutContext,
    force: bool,
) -> std::result::Result<(), String> {
    validate_sysctl_key(key)?;
    if force {
        return Ok(());
    }

    if ctx.ssh_active {
        if key == "net.ipv6.conf.all.disable_ipv6" && value.trim() == "1" {
            return Err("Anti-lockout guardrail: disabling IPv6 globally under active SSH is refused (pass force=true to override)".into());
        }
        if matches!(
            key,
            "net.ipv4.conf.all.disable_xfrm" | "net.ipv4.icmp_echo_ignore_all"
        ) && value.trim() == "1"
        {
            return Err(format!(
                "Anti-lockout guardrail: changing '{key}' under active SSH is refused (pass force=true to override)"
            ));
        }
        if let Some(iface) = &ctx.default_route_iface {
            let v4_prefix = format!("net.ipv4.conf.{iface}.");
            let v6_prefix = format!("net.ipv6.conf.{iface}.");
            if key.starts_with(&v4_prefix) || key.starts_with(&v6_prefix) {
                return Err(format!(
                    "Anti-lockout guardrail: modifying sysctl '{key}' on active default/SSH interface '{iface}' is refused (pass force=true to override)"
                ));
            }
        }
    }
    Ok(())
}

pub fn check_profile_lockout(
    profile: &YanmProfile,
    ctx: &LockoutContext,
    force: bool,
) -> std::result::Result<(), String> {
    if force {
        return Ok(());
    }
    if ctx.ssh_active {
        if let (Some(target_ssid), Some(active_ssid)) =
            (profile.ssid.as_deref(), ctx.active_wifi_ssid.as_deref())
            && target_ssid != active_ssid
        {
            return Err(format!(
                "Anti-lockout guardrail: profile '{}' switches Wi-Fi from active '{}' to '{}' under SSH (pass force=true to override)",
                profile.name, active_ssid, target_ssid
            ));
        }
        if let (Some(prof_iface), Some(def_iface)) = (
            profile.interface.as_deref(),
            ctx.default_route_iface.as_deref(),
        ) {
            let static_change =
                profile.ipv4_method.as_deref() == Some("manual") || profile.static_ip.is_some();
            if prof_iface == def_iface && static_change {
                return Err(format!(
                    "Anti-lockout guardrail: profile '{}' reconfigures static IP on active default/SSH interface '{def_iface}' (pass force=true to override)",
                    profile.name
                ));
            }
        }
    }
    for param in &profile.custom_sysctl {
        check_sysctl_lockout(&param.key, &param.value, ctx, force)?;
    }
    Ok(())
}

pub fn check_undo_lockout(
    entry: &SnapshotEntry,
    ctx: &LockoutContext,
    force: bool,
) -> std::result::Result<(), String> {
    if !force && ctx.ssh_active && entry.risk == RiskLevel::High {
        return Err(format!(
            "Anti-lockout guardrail: undoing high-risk snapshot #{} ('{}') under active SSH is refused (pass force=true to override)",
            entry.id, entry.description
        ));
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[allow(dead_code)]
    jsonrpc: Option<String>,
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

pub struct McpServer {
    ctx: CliContext,
    lockout_override: Option<LockoutContext>,
}

impl McpServer {
    pub fn new(ctx: CliContext) -> Self {
        Self {
            ctx,
            lockout_override: None,
        }
    }

    pub fn with_lockout_context(ctx: CliContext, lockout: LockoutContext) -> Self {
        Self {
            ctx,
            lockout_override: Some(lockout),
        }
    }

    async fn current_lockout(&self) -> LockoutContext {
        match &self.lockout_override {
            Some(c) => c.clone(),
            None => LockoutContext::detect_live(&self.ctx).await,
        }
    }

    pub async fn run_stdio(&self) -> Result<()> {
        let stdin = tokio::io::stdin();
        let mut stdout = tokio::io::stdout();
        let mut lines = BufReader::new(stdin).lines();

        while let Some(line) = lines.next_line().await? {
            if line.trim().is_empty() {
                continue;
            }
            if let Some(resp) = self.handle_line(&line).await {
                stdout.write_all(resp.as_bytes()).await?;
                stdout.write_all(b"\n").await?;
                stdout.flush().await?;
            }
        }
        Ok(())
    }

    pub async fn handle_line(&self, line: &str) -> Option<String> {
        let req: JsonRpcRequest = match serde_json::from_str(line) {
            Ok(r) => r,
            Err(e) => {
                return Some(json_rpc_err(
                    Value::Null,
                    -32700,
                    &format!("Parse error: {e}"),
                ));
            }
        };

        let Some(id) = req.id else {
            // JSON-RPC notifications have no id and expect no response
            return None;
        };

        match req.method.as_str() {
            "initialize" => Some(json_rpc_ok(
                id,
                json!({
                    "protocolVersion": "2024-11-05",
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": "yanm",
                        "version": env!("CARGO_PKG_VERSION"),
                    }
                }),
            )),
            "ping" => Some(json_rpc_ok(id, json!({}))),
            "tools/list" => Some(json_rpc_ok(id, json!({ "tools": tool_definitions() }))),
            "tools/call" => {
                let Some(name) = req.params.get("name").and_then(|v| v.as_str()) else {
                    return Some(json_rpc_err(
                        id,
                        -32602,
                        "Missing required 'name' parameter",
                    ));
                };
                let args = req
                    .params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let (payload, is_error) = self.dispatch_tool(name, args).await;
                let text = serde_json::to_string_pretty(&payload)
                    .unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}"));
                Some(json_rpc_ok(
                    id,
                    json!({
                        "content": [{ "type": "text", "text": text }],
                        "isError": is_error,
                    }),
                ))
            }
            other => Some(json_rpc_err(
                id,
                -32601,
                &format!("Method not found: {other}"),
            )),
        }
    }

    async fn dispatch_tool(&self, name: &str, args: Value) -> (Value, bool) {
        match name {
            "diagnose" => self.tool_diagnose(args).await,
            "list_profiles" => self.tool_list_profiles(),
            "apply_profile" => self.tool_apply_profile(args).await,
            "tune_sysctl" => self.tool_tune_sysctl(args).await,
            "undo" => self.tool_undo(args).await,
            _ => (json!({ "error": format!("Unknown tool: {name}") }), true),
        }
    }

    async fn tool_diagnose(&self, args: Value) -> (Value, bool) {
        let run_bloat = args
            .get("run_bufferbloat")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let hops = probe_three_hops(&*self.ctx.prober).await;
        let tuning = read_current_tuning_status();
        let bufferbloat = if run_bloat {
            match run_bufferbloat_test(
                Arc::clone(&self.ctx.prober),
                Duration::from_secs(5),
                Duration::from_millis(250),
            )
            .await
            {
                Ok(b) => json!(b),
                Err(e) => json!({ "error": e.to_string() }),
            }
        } else {
            Value::Null
        };

        (
            json!({
                "status": "ok",
                "default_interface": detect_default_route_interface(),
                "tuning": tuning,
                "hops": hops,
                "bufferbloat": bufferbloat,
            }),
            false,
        )
    }

    fn tool_list_profiles(&self) -> (Value, bool) {
        match self.ctx.profile_store.list() {
            Ok(profiles) => (
                json!({
                    "status": "ok",
                    "directory": self.ctx.profile_store.dir().display().to_string(),
                    "profiles": profiles,
                }),
                false,
            ),
            Err(e) => (json!({ "error": e.to_string() }), true),
        }
    }

    async fn tool_apply_profile(&self, args: Value) -> (Value, bool) {
        let Some(name) = args.get("name").and_then(|v| v.as_str()) else {
            return (
                json!({ "error": "Missing required string parameter 'name'" }),
                true,
            );
        };
        let force = args.get("force").and_then(|v| v.as_bool()).unwrap_or(false);

        let profile = match self.ctx.profile_store.load(name) {
            Ok(p) => p,
            Err(e) => return (json!({ "error": e.to_string() }), true),
        };
        let lockout = self.current_lockout().await;
        if let Err(msg) = check_profile_lockout(&profile, &lockout, force) {
            return (json!({ "error": msg, "guardrail": "anti_lockout" }), true);
        }

        match self
            .ctx
            .profile_store
            .apply_profile(
                name,
                self.ctx.backend.as_deref(),
                &self.ctx.privilege,
                Some(&self.ctx.snapshots),
            )
            .await
            .map_err(map_privilege_hint)
        {
            Ok(res) => (json!({ "status": "ok", "result": res }), false),
            Err(e) => (json!({ "error": e.to_string() }), true),
        }
    }

    async fn tool_tune_sysctl(&self, args: Value) -> (Value, bool) {
        let force = args.get("force").and_then(|v| v.as_bool()).unwrap_or(false);
        let mode = match args.get("mode").and_then(|v| v.as_str()) {
            Some("persistent") => ApplyMode::Persistent,
            Some("runtime") | None => ApplyMode::Runtime,
            Some(other) => {
                return (
                    json!({ "error": format!("Invalid mode '{other}': expected 'runtime' or 'persistent'") }),
                    true,
                );
            }
        };

        if let Some(preset_str) = args.get("preset").and_then(|v| v.as_str()) {
            let Some(preset) = OptimizerPreset::from_id(preset_str) else {
                return (
                    json!({ "error": format!("Unknown preset '{preset_str}': expected gaming, throughput, or cachyos") }),
                    true,
                );
            };
            let wifi_iface = if let Some(b) = &self.ctx.backend {
                b.detect_wifi_interface().await.ok().flatten()
            } else {
                None
            };
            match apply_preset(
                preset,
                mode,
                wifi_iface.as_deref(),
                &self.ctx.privilege,
                Some(&self.ctx.snapshots),
            )
            .await
            .map_err(map_privilege_hint)
            {
                Ok(rep) => return (json!({ "status": "ok", "report": rep }), false),
                Err(e) => return (json!({ "error": e.to_string() }), true),
            }
        }

        let (Some(key), Some(value)) = (
            args.get("key").and_then(|v| v.as_str()),
            args.get("value").and_then(|v| v.as_str()),
        ) else {
            return (
                json!({ "error": "Provide either 'preset' or both 'key' and 'value'" }),
                true,
            );
        };

        let lockout = self.current_lockout().await;
        if let Err(msg) = check_sysctl_lockout(key, value, &lockout, force) {
            return (json!({ "error": msg, "guardrail": "anti_lockout" }), true);
        }

        let before = read_sysctl_key(key);
        let arg = format!("{key}={value}");
        if let Err(e) = self.ctx.privilege.execute("sysctl", &["-w", &arg]).await {
            let msg = match e {
                PrivilegeError::AuthRequired | PrivilegeError::AuthFailed(_) => {
                    "privileged operation requires root; rerun with sudo yanm ...".to_string()
                }
                other => other.to_string(),
            };
            return (json!({ "error": msg }), true);
        }

        let diff = StateDiff {
            sysctl: vec![SysctlDiff {
                key: key.to_string(),
                before,
                after: Some(value.to_string()),
            }],
            ..Default::default()
        };
        let mut guard = self.ctx.snapshots.lock().await;
        if let Err(e) = guard.record(format!("MCP sysctl {key}={value}"), RiskLevel::Low, diff) {
            return (json!({ "error": e.to_string() }), true);
        }

        (
            json!({
                "status": "ok",
                "key": key,
                "value": value,
            }),
            false,
        )
    }

    async fn tool_undo(&self, args: Value) -> (Value, bool) {
        let force = args.get("force").and_then(|v| v.as_bool()).unwrap_or(false);
        let lockout = self.current_lockout().await;

        let mut guard = self.ctx.snapshots.lock().await;
        if !guard.can_undo() {
            return (
                json!({ "status": "noop", "message": "Nothing to undo" }),
                false,
            );
        }
        let target = &guard.entries()[guard.cursor() - 1];
        if let Err(msg) = check_undo_lockout(target, &lockout, force) {
            return (json!({ "error": msg, "guardrail": "anti_lockout" }), true);
        }

        match guard
            .undo(&*self.ctx.applier)
            .await
            .map_err(map_privilege_hint)
        {
            Ok(Some(entry)) => (
                json!({
                    "status": "ok",
                    "undone": entry,
                }),
                false,
            ),
            Ok(None) => (
                json!({ "status": "noop", "message": "Nothing to undo" }),
                false,
            ),
            Err(e) => (json!({ "error": e.to_string() }), true),
        }
    }
}

fn json_rpc_ok(id: Value, result: Value) -> String {
    serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    }))
    .unwrap_or_default()
}

fn json_rpc_err(id: Value, code: i32, message: &str) -> String {
    serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message },
    }))
    .unwrap_or_default()
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "diagnose",
            "description": "Measure 3-hop latency (Gateway, WAN, DNS), current kernel network tuning, and optional 5s bufferbloat test.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "run_bufferbloat": { "type": "boolean" }
                }
            }
        },
        {
            "name": "list_profiles",
            "description": "List portable yanm network/optimizer profiles.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        },
        {
            "name": "apply_profile",
            "description": "Apply a saved profile by name, with SSH/default-route anti-lockout protection.",
            "inputSchema": {
                "type": "object",
                "required": ["name"],
                "properties": {
                    "name": { "type": "string" },
                    "force": { "type": "boolean" }
                }
            }
        },
        {
            "name": "tune_sysctl",
            "description": "Apply a built-in optimizer preset (gaming, throughput, cachyos) or a validated net.* sysctl key/value.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "preset": { "type": "string", "enum": ["gaming", "throughput", "cachyos"] },
                    "mode": { "type": "string", "enum": ["runtime", "persistent"] },
                    "key": { "type": "string" },
                    "value": { "type": "string" },
                    "force": { "type": "boolean" }
                }
            }
        },
        {
            "name": "undo",
            "description": "Undo the most recent snapshot, refusing high-risk reverts over SSH unless force=true.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "force": { "type": "boolean" }
                }
            }
        }
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::test_helpers::{MockBackend, MockProber, MockRunner, TempDirGuard, temp_dir};
    use crate::core::nm_dbus::{AccessPoint, WifiSecurity};
    use crate::core::privilege::PrivilegeManager;
    use crate::core::profile::ProfileStore;
    use crate::core::snapshot::{DEFAULT_MAX_ENTRIES, SnapshotStore, SystemSnapshotApplier};
    use std::sync::Mutex as StdMutex;
    use tokio::sync::Mutex;
    use zeroize::Zeroizing;

    fn test_server(dir: &TempDirGuard, ssh_active: bool) -> McpServer {
        let backend = Arc::new(MockBackend {
            aps: vec![AccessPoint {
                ssid: "CurrentSsid".into(),
                bssid: "00:11:22:33:44:55".into(),
                strength: 90,
                dbm: -37,
                frequency: 5180,
                security: WifiSecurity::Wpa2,
                connected: true,
                saved: true,
                hidden: false,
                ap_path: "/ap/1".into(),
                device_path: "/dev/wlan0".into(),
                active_conn_path: Some("/active/1".into()),
            }],
            connected_calls: StdMutex::new(Vec::new()),
            hotspot: StdMutex::new(None),
        });
        let priv_mgr = Arc::new(PrivilegeManager::with_runner(
            Duration::from_secs(60),
            Arc::new(MockRunner),
        ));
        priv_mgr.cache_password(Zeroizing::new("pw".into()));
        let applier = Arc::new(SystemSnapshotApplier::new(Arc::clone(&priv_mgr)));
        let ctx = CliContext {
            backend: Some(backend),
            privilege: priv_mgr,
            snapshots: Arc::new(Mutex::new(SnapshotStore::in_memory(DEFAULT_MAX_ENTRIES))),
            applier,
            profile_store: ProfileStore::new(dir.0.clone()),
            prober: Arc::new(MockProber),
            password_prompter: None,
        };
        McpServer::with_lockout_context(
            ctx,
            LockoutContext {
                ssh_active,
                default_route_iface: Some("eth0".into()),
                active_wifi_ssid: Some("CurrentSsid".into()),
            },
        )
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn mcp_handshake_tools_list_and_english_json_under_cjk_locale() {
        let _lock = crate::tui::LOCALE_TEST_LOCK.lock().unwrap();
        let prev = rust_i18n::locale().to_string();
        rust_i18n::set_locale("zh-TW");

        let dir = temp_dir("mcp");
        let srv = test_server(&dir, false);

        // Notification yields None
        assert!(
            srv.handle_line(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
                .await
                .is_none()
        );

        let init_raw = srv
            .handle_line(r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#)
            .await
            .unwrap();
        let init: Value = serde_json::from_str(&init_raw).unwrap();
        assert_eq!(init["result"]["serverInfo"]["name"], "yanm");

        let list_raw = srv
            .handle_line(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
            .await
            .unwrap();
        let list: Value = serde_json::from_str(&list_raw).unwrap();
        let tools = list["result"]["tools"].as_array().unwrap();
        let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert_eq!(
            names,
            vec![
                "diagnose",
                "list_profiles",
                "apply_profile",
                "tune_sysctl",
                "undo"
            ]
        );

        let diag_raw = srv
            .handle_line(
                r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"diagnose","arguments":{}}}"#,
            )
            .await
            .unwrap();
        let diag_resp: Value = serde_json::from_str(&diag_raw).unwrap();
        assert_eq!(diag_resp["result"]["isError"], false);
        let text = diag_resp["result"]["content"][0]["text"].as_str().unwrap();
        let parsed: Value = serde_json::from_str(text).unwrap();
        assert_eq!(parsed["status"], "ok");
        assert_eq!(parsed["hops"]["wan"]["rtt_ms"], 10.0);

        rust_i18n::set_locale(&prev);
    }

    #[tokio::test]
    async fn mcp_anti_lockout_guardrails_block_and_allow_force() {
        let dir = temp_dir("guard");
        let srv = test_server(&dir, true);

        srv.ctx
            .profile_store
            .save(
                &YanmProfile {
                    name: "other-wifi".into(),
                    source: "user".into(),
                    nm_uuid: None,
                    connection_type: "802-11-wireless".into(),
                    ssid: Some("DifferentSsid".into()),
                    interface: Some("wlan0".into()),
                    ipv4_method: Some("auto".into()),
                    static_ip: None,
                    gateway: None,
                    dns: vec![],
                    optimizer_preset: None,
                    optimizer_mode: None,
                    custom_sysctl: Vec::new(),
                    disable_wifi_power_save: None,
                },
                true,
            )
            .unwrap();

        // Blocked profile switch under SSH
        let blocked_prof = srv
            .handle_line(r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"apply_profile","arguments":{"name":"other-wifi"}}}"#)
            .await
            .unwrap();
        let bp: Value = serde_json::from_str(&blocked_prof).unwrap();
        assert_eq!(bp["result"]["isError"], true);
        assert!(
            bp["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("Anti-lockout guardrail")
        );

        // Allowed with force=true
        let forced_prof = srv
            .handle_line(r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"apply_profile","arguments":{"name":"other-wifi","force":true}}}"#)
            .await
            .unwrap();
        let fp: Value = serde_json::from_str(&forced_prof).unwrap();
        assert_eq!(fp["result"]["isError"], false);

        // Non-net.* sysctl blocked
        let bad_sysctl = srv
            .handle_line(r#"{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"tune_sysctl","arguments":{"key":"kernel.hostname","value":"pwn"}}}"#)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&bad_sysctl).unwrap()["result"]["isError"],
            true
        );

        // Sysctl touching default/SSH interface eth0 blocked unless force=true
        let blocked_iface = srv
            .handle_line(r#"{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"tune_sysctl","arguments":{"key":"net.ipv4.conf.eth0.rp_filter","value":"1"}}}"#)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&blocked_iface).unwrap()["result"]["isError"],
            true
        );

        let forced_iface = srv
            .handle_line(r#"{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"tune_sysctl","arguments":{"key":"net.ipv4.conf.eth0.rp_filter","value":"1","force":true}}}"#)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&forced_iface).unwrap()["result"]["isError"],
            false
        );

        // High-risk undo blocked under SSH unless force=true
        {
            let mut store = srv.ctx.snapshots.lock().await;
            store
                .record(
                    "Drop eth0 route",
                    RiskLevel::High,
                    StateDiff {
                        sysctl: vec![SysctlDiff {
                            key: "net.ipv4.ip_forward".into(),
                            before: Some("1".into()),
                            after: Some("0".into()),
                        }],
                        ..Default::default()
                    },
                )
                .unwrap();
        }
        let blocked_undo = srv
            .handle_line(r#"{"jsonrpc":"2.0","id":15,"method":"tools/call","params":{"name":"undo","arguments":{}}}"#)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&blocked_undo).unwrap()["result"]["isError"],
            true
        );

        let forced_undo = srv
            .handle_line(r#"{"jsonrpc":"2.0","id":16,"method":"tools/call","params":{"name":"undo","arguments":{"force":true}}}"#)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&forced_undo).unwrap()["result"]["isError"],
            false
        );

        // Profile containing custom_sysctl touching default/SSH interface eth0 is blocked unless force=true
        srv.ctx
            .profile_store
            .save(
                &YanmProfile {
                    name: "custom-eth0".into(),
                    source: "user".into(),
                    nm_uuid: None,
                    connection_type: "optimizer".into(),
                    ssid: None,
                    interface: None,
                    ipv4_method: None,
                    static_ip: None,
                    gateway: None,
                    dns: vec![],
                    optimizer_preset: None,
                    optimizer_mode: Some(ApplyMode::Runtime),
                    custom_sysctl: vec![crate::core::optimizer::CustomSysctlParam {
                        key: "net.ipv4.conf.eth0.rp_filter".into(),
                        value: "1".into(),
                    }],
                    disable_wifi_power_save: None,
                },
                true,
            )
            .unwrap();

        let blocked_custom = srv
            .handle_line(r#"{"jsonrpc":"2.0","id":17,"method":"tools/call","params":{"name":"apply_profile","arguments":{"name":"custom-eth0"}}}"#)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&blocked_custom).unwrap()["result"]["isError"],
            true
        );

        let forced_custom = srv
            .handle_line(r#"{"jsonrpc":"2.0","id":18,"method":"tools/call","params":{"name":"apply_profile","arguments":{"name":"custom-eth0","force":true}}}"#)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&forced_custom).unwrap()["result"]["isError"],
            false
        );
    }
}
