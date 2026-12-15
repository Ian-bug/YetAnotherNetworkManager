#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Icons {
    pub ascii: bool,
    pub wifi: &'static str,
    pub lock: &'static str,
    pub unlock: &'static str,
    pub connected: &'static str,
    pub qr: &'static str,
}

impl Icons {
    pub fn detect(force_ascii: bool) -> Self {
        let term = std::env::var("TERM").unwrap_or_default();
        let lang = std::env::var("LC_ALL")
            .or_else(|_| std::env::var("LANG"))
            .unwrap_or_default()
            .to_ascii_lowercase();
        let is_raw_tty = term == "linux" || term == "dumb" || term.is_empty();
        let utf8 = lang.contains("utf-8") || lang.contains("utf8") || lang.is_empty();
        if force_ascii || is_raw_tty || !utf8 {
            Self::ascii()
        } else {
            Self::nerd()
        }
    }

    pub const fn nerd() -> Self {
        Self {
            ascii: false,
            wifi: "󰤨",
            lock: "󰌾",
            unlock: "󰿆",
            connected: "●",
            qr: "󰐲",
        }
    }

    pub const fn ascii() -> Self {
        Self {
            ascii: true,
            wifi: "[W]",
            lock: "[*]",
            unlock: "[ ]",
            connected: "*",
            qr: "[QR]",
        }
    }

    pub fn signal_bars(self, bars: u8) -> &'static str {
        if self.ascii {
            match bars {
                4 => "[####]",
                3 => "[###.]",
                2 => "[##..]",
                1 => "[#...]",
                _ => "[....]",
            }
        } else {
            match bars {
                4 => "▂▄▆█",
                3 => "▂▄▆_",
                2 => "▂▄__",
                1 => "▂___",
                _ => "____",
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_and_unicode_bars_match_levels() {
        assert_eq!(Icons::ascii().signal_bars(4), "[####]");
        assert_eq!(Icons::ascii().signal_bars(0), "[....]");
        assert_eq!(Icons::nerd().signal_bars(3), "▂▄▆_");
    }
}
