pub mod app;
pub mod icons;
pub mod keymap;
pub mod theme;
pub mod views;

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::OnceLock;
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

pub const SUPPORTED_LOCALES: [&str; 4] = ["en", "zh-TW", "zh-CN", "ja"];

static USER_LOCALE_OVERRIDES: OnceLock<HashMap<String, HashMap<String, String>>> = OnceLock::new();

pub fn detect_initial_locale() -> &'static str {
    let raw = std::env::var("LC_ALL")
        .or_else(|_| std::env::var("LANG"))
        .unwrap_or_else(|_| "en".into())
        .to_ascii_lowercase();
    if raw.starts_with("zh_tw") || raw.starts_with("zh-tw") || raw.starts_with("zh_hk") {
        "zh-TW"
    } else if raw.starts_with("zh") {
        "zh-CN"
    } else if raw.starts_with("ja") {
        "ja"
    } else {
        "en"
    }
}

/// Lookup localized key, honoring `~/.config/yanm/locales/<locale>.toml` overrides before embedded `rust_i18n::t!`.
pub fn tr(key: &str) -> String {
    let locale = rust_i18n::locale();
    let overrides = USER_LOCALE_OVERRIDES.get_or_init(load_user_locale_overrides);
    if let Some(val) = overrides.get(&*locale).and_then(|m| m.get(key)) {
        return val.clone();
    }
    rust_i18n::t!(key).into_owned()
}

fn load_user_locale_overrides() -> HashMap<String, HashMap<String, String>> {
    let mut all = HashMap::new();
    let dir = std::env::var("XDG_CONFIG_HOME")
        .ok()
        .filter(|s| !s.is_empty())
        .map(|x| PathBuf::from(x).join("yanm/locales"))
        .or_else(|| {
            std::env::var("HOME")
                .ok()
                .map(|h| PathBuf::from(h).join(".config/yanm/locales"))
        });
    let Some(dir) = dir else { return all };
    let Ok(entries) = fs::read_dir(dir) else {
        return all;
    };

    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("toml") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if let Ok(text) = fs::read_to_string(&path) {
            if let Ok(val) = toml::from_str::<toml::Value>(&text) {
                let mut flat = HashMap::new();
                flatten_toml("", &val, &mut flat);
                all.insert(stem.to_string(), flat);
            }
        }
    }
    all
}

fn flatten_toml(prefix: &str, val: &toml::Value, out: &mut HashMap<String, String>) {
    match val {
        toml::Value::Table(tbl) => {
            for (k, v) in tbl {
                if k == "_version" {
                    continue;
                }
                let next = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                flatten_toml(&next, v, out);
            }
        }
        toml::Value::String(s) => {
            out.insert(prefix.to_string(), s.clone());
        }
        _ => {}
    }
}

/// Pad or truncate text to exact CJK-safe display columns using `unicode-width`.
pub fn fit_display_width(text: &str, target_cols: usize) -> String {
    if target_cols == 0 {
        return String::new();
    }
    let current = UnicodeWidthStr::width(text);
    if current <= target_cols {
        let mut out = String::with_capacity(text.len() + (target_cols - current));
        out.push_str(text);
        for _ in 0..(target_cols - current) {
            out.push(' ');
        }
        return out;
    }

    let mut out = String::new();
    let mut used = 0usize;
    let limit = target_cols.saturating_sub(1);
    for ch in text.chars() {
        let w = UnicodeWidthChar::width(ch).unwrap_or(0);
        if used + w > limit {
            break;
        }
        out.push(ch);
        used += w;
    }
    out.push('…');
    used += 1;
    while used < target_cols {
        out.push(' ');
        used += 1;
    }
    out
}

#[cfg(test)]
pub(crate) static LOCALE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cjk_display_width_alignment_is_exact() {
        let en = fit_display_width("HomeWiFi", 14);
        let cjk = fit_display_width("辦公室網路5G", 14);
        let long_cjk = fit_display_width("這是一個非常長的無線網路名稱測試", 14);

        assert_eq!(UnicodeWidthStr::width(en.as_str()), 14);
        assert_eq!(UnicodeWidthStr::width(cjk.as_str()), 14);
        assert_eq!(UnicodeWidthStr::width(long_cjk.as_str()), 14);
    }

    #[test]
    fn all_embedded_locales_resolve_keys() {
        let _guard = LOCALE_TEST_LOCK.lock().unwrap();
        let prev = rust_i18n::locale().to_string();
        for loc in SUPPORTED_LOCALES {
            rust_i18n::set_locale(loc);
            assert_ne!(tr("app.title"), "app.title", "missing app.title for {loc}");
            assert_ne!(
                tr("conn.connected"),
                "conn.connected",
                "missing conn.connected for {loc}"
            );
            assert_ne!(
                tr("sudo.title"),
                "sudo.title",
                "missing sudo.title for {loc}"
            );
            assert_ne!(
                tr("revert.title"),
                "revert.title",
                "missing revert.title for {loc}"
            );
            assert_ne!(
                tr("opt.live_title"),
                "opt.live_title",
                "missing opt.live_title for {loc}"
            );
            assert_ne!(
                tr("diag.hops_title"),
                "diag.hops_title",
                "missing diag.hops_title for {loc}"
            );
            assert_ne!(
                tr("hotspot.title"),
                "hotspot.title",
                "missing hotspot.title for {loc}"
            );
            assert_ne!(
                tr("enterprise.title"),
                "enterprise.title",
                "missing enterprise.title for {loc}"
            );
            assert_ne!(
                tr("hidden.title"),
                "hidden.title",
                "missing hidden.title for {loc}"
            );
        }
        rust_i18n::set_locale(&prev);
    }
}
