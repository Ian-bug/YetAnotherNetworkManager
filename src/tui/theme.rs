use anyhow::{Context, Result, anyhow};
use ratatui::style::Color;
use serde::Deserialize;
use std::fs;
use std::path::PathBuf;

const CATPPUCCIN_TOML: &str = include_str!("../../themes/catppuccin-mocha.toml");
const KANAGAWA_TOML: &str = include_str!("../../themes/kanagawa-dragon.toml");
const AMOLED_TOML: &str = include_str!("../../themes/amoled.toml");

#[derive(Debug, Deserialize)]
struct RawTheme {
    name: String,
    bg: String,
    surface: String,
    fg: String,
    muted: String,
    accent: String,
    success: String,
    warning: String,
    error: String,
    border: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Theme {
    pub name: String,
    pub bg: Color,
    pub surface: Color,
    pub fg: Color,
    pub muted: Color,
    pub accent: Color,
    pub success: Color,
    pub warning: Color,
    pub error: Color,
    pub border: Color,
}

pub fn parse_hex_color(s: &str) -> Result<Color> {
    let hex = s.trim().strip_prefix('#').unwrap_or(s.trim());
    if hex.len() != 6 {
        return Err(anyhow!("invalid hex color: {s}"));
    }
    let r = u8::from_str_radix(&hex[0..2], 16)?;
    let g = u8::from_str_radix(&hex[2..4], 16)?;
    let b = u8::from_str_radix(&hex[4..6], 16)?;
    Ok(Color::Rgb(r, g, b))
}

impl Theme {
    pub fn from_toml_str(src: &str) -> Result<Self> {
        let raw: RawTheme = toml::from_str(src).context("failed to parse theme TOML")?;
        Ok(Self {
            name: raw.name,
            bg: parse_hex_color(&raw.bg)?,
            surface: parse_hex_color(&raw.surface)?,
            fg: parse_hex_color(&raw.fg)?,
            muted: parse_hex_color(&raw.muted)?,
            accent: parse_hex_color(&raw.accent)?,
            success: parse_hex_color(&raw.success)?,
            warning: parse_hex_color(&raw.warning)?,
            error: parse_hex_color(&raw.error)?,
            border: parse_hex_color(&raw.border)?,
        })
    }

    pub fn ansi_auto() -> Self {
        Self {
            name: "ANSI 16 Auto".into(),
            bg: Color::Reset,
            surface: Color::Black,
            fg: Color::White,
            muted: Color::DarkGray,
            accent: Color::Cyan,
            success: Color::Green,
            warning: Color::Yellow,
            error: Color::Red,
            border: Color::Gray,
        }
    }

    pub fn load_all() -> Vec<Self> {
        let mut list = Vec::new();
        for builtin in [CATPPUCCIN_TOML, KANAGAWA_TOML, AMOLED_TOML] {
            if let Ok(t) = Self::from_toml_str(builtin) {
                list.push(t);
            }
        }
        list.push(Self::ansi_auto());

        if let Some(dir) = user_themes_dir() {
            if let Ok(entries) = fs::read_dir(dir) {
                let mut paths: Vec<PathBuf> = entries
                    .filter_map(|e| e.ok().map(|e| e.path()))
                    .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("toml"))
                    .collect();
                paths.sort();
                for path in paths {
                    if let Ok(content) = fs::read_to_string(&path) {
                        if let Ok(theme) = Self::from_toml_str(&content) {
                            list.push(theme);
                        }
                    }
                }
            }
        }

        // If terminal has no truecolor support, put ANSI 16 Auto first
        if !supports_truecolor() {
            if let Some(pos) = list.iter().position(|t| t.name == "ANSI 16 Auto") {
                let ansi = list.remove(pos);
                list.insert(0, ansi);
            }
        }
        list
    }
}

fn supports_truecolor() -> bool {
    let ct = std::env::var("COLORTERM").unwrap_or_default().to_ascii_lowercase();
    ct.contains("truecolor") || ct.contains("24bit")
}

fn user_themes_dir() -> Option<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        if !xdg.is_empty() {
            return Some(PathBuf::from(xdg).join("yanm/themes"));
        }
    }
    std::env::var("HOME")
        .ok()
        .map(|h| PathBuf::from(h).join(".config/yanm/themes"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_themes_parse_cleanly() {
        for raw in [CATPPUCCIN_TOML, KANAGAWA_TOML, AMOLED_TOML] {
            let theme = Theme::from_toml_str(raw).unwrap();
            assert!(!theme.name.is_empty());
        }
    }
}
