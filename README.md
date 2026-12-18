# yanm — Yet Another Network Manager

[![CI](https://github.com/Ian-bug/YetAnotherNetworkManager/actions/workflows/ci.yml/badge.svg)](https://github.com/Ian-bug/YetAnotherNetworkManager/actions/workflows/ci.yml)

A single-binary Linux network manager, sysctl/qdisc optimizer, 3-hop & bufferbloat diagnostic tool, and stdio MCP server written in Rust. Designed for both beginners and power users on desktop and headless SSH environments.

## Features

- **Direct NetworkManager Control (`zbus`)**: Communicates directly with `org.freedesktop.NetworkManager` over D-Bus without shelling out to `nmcli`.
  - Live Wi-Fi scanning with dBm signal readings and visual signal bars
  - Automatic reuse of saved NetworkManager Wi-Fi profiles (no unnecessary password re-prompts)
  - WPA2/WPA3, Hidden SSID (`c`), 802.1X Enterprise (PEAP/TTLS), and one-click Wi-Fi Hotspot (AP mode + NAT sharing)
  - Captive Portal detection (`Connectivity == Portal`) with browser launch on desktop and terminal QR code on headless sessions
  - Terminal Wi-Fi QR code export (`WIFI:T:...;S:...;P:...;;`) retrieving saved PSKs via `GetSecrets` into `Zeroizing` memory
- **Network & CachyOS Optimizer**:
  - **Gaming / Low-Latency**: BBR, `fq_codel`, Wi-Fi `power_save off` via `iw`, tight TCP keepalive, low `tcp_notsent_lowat`
  - **High-Throughput**: BBR, `fq`, 16 MiB `rmem_max`/`wmem_max`, TCP Fast Open (`net.ipv4.tcp_fastopen = 3`)
  - **CachyOS Preset**: BBR, `cake` (with automatic `fq_codel` fallback if unavailable), tuned socket buffers & backlog, MTU probing
  - **Runtime vs. Persistent**: Test live with batched `sysctl -w` or persist atomically to `/etc/sysctl.d/99-yanm.conf`
- **Portable Profiles & Auto-Import**: Auto-imports existing NetworkManager connections into `~/.config/yanm/profiles/*.toml` on first launch without overwriting existing user profiles or storing secrets.
- **Compressed Diff Snapshots & 15s Safe Revert**:
  - Stores only targeted diffs (`nm_connections`, changed `sysctl` keys, `/etc/sysctl.d/99-yanm.conf`) gzip-compressed in `~/.local/share/yanm/snapshots.db` (200-entry ring cap, `< 1 MB`).
  - Full `undo` / `redo` traversal.
  - High-risk mutations (e.g., disconnecting active Wi-Fi) trigger a 15-second confirmation countdown and auto-revert if unconfirmed.
- **In-App & Headless Privilege Escalation**:
  - **TUI**: Masked `Zeroizing<String>` password modal with 5-minute TTL cache and `sudo -S` worker (works over SSH with no GUI polkit agent).
  - **CLI**: `yay`-style interactive TTY `sudo -S` prompt on `stderr` (keeps `--json` stdout clean).
  - **MCP (`--mcp`)**: Desktop polkit (`pkexec`) fallback when non-interactive, or run under `sudo`.
- **3-Hop & Bufferbloat Diagnostics**: Live Gateway, WAN (`1.1.1.1`/`8.8.8.8`), and DNS latency bar plus on-demand 5-second loaded vs. idle Bufferbloat grading (`A+` to `F`).
- **Keyboard & Full Mouse TUI, Rounded Borders, Themes & i18n**:
  - Persistent beginner footer hints + global Vim navigation (`j/k`, `gg/G`, `/` fuzzy filter, `?` help)
  - Full mouse click & scroll support across tabs, header theme/language/hop badges, table rows, clickable footer & control-bar shortcut hints, right-click Wi-Fi QR, and modal fields/buttons
  - Rounded Unicode box borders (`╭╮╰╯`) with automatic plain-border & ASCII glyph fallback (`--ascii` / raw TTYs)
  - Built-in Catppuccin Mocha, Kanagawa Dragon, pure black AMOLED, ANSI 16-color auto-detect, and `~/.config/yanm/themes/*.toml`
  - Hot-switchable locales (`en`, `zh-TW`, `zh-CN`, `ja`) with `~/.config/yanm/locales/*.toml` overrides and `unicode-width` CJK column alignment

## Requirements

- Linux with NetworkManager (`org.freedesktop.NetworkManager` on system D-Bus)
- `sudo` (plus optional `polkit`/`pkexec` for desktop MCP), `iw`, `sysctl`, `ping`
- Rust stable toolchain (Edition 2024) to build from source

## Build & Install

### Prebuilt Binaries (Linux `x86_64` & `aarch64`)

Download the latest release archive from [GitHub Releases](https://github.com/Ian-bug/YetAnotherNetworkManager/releases):

```bash
tar -xzf yanm-v0.2.1-x86_64-unknown-linux-gnu.tar.gz
install -Dm755 yanm ~/.local/bin/yanm
```

### Arch / CachyOS (AUR)

AUR packaging files live in [`packaging/aur/`](packaging/aur/) (AUR publication is pending while `aur.archlinux.org` new account registration is temporarily closed — see [`TODO.md`](TODO.md)):

```bash
# Fastest local install (prebuilt binary from GitHub Releases):
cd packaging/aur/yanm-bin && makepkg -si

# Or build from source via PKGBUILD:
cd packaging/aur/yanm-git && makepkg -si

# Once published to AUR:
paru -S yanm-bin   # or: yay -S yanm-bin / paru -S yanm-git
```

### From Source

```bash
git clone https://github.com/Ian-bug/YetAnotherNetworkManager.git
cd YetAnotherNetworkManager
cargo build --release
install -Dm755 target/release/yanm ~/.local/bin/yanm
```

## Usage

### Interactive TUI

```bash
yanm          # Launch TUI (auto-detects Nerd Font & locale)
yanm --ascii  # Force ASCII glyphs for raw TTYs
```

| Key | Action |
|---|---|
| `j` / `k` or `↑` / `↓` | Move selection |
| `gg` / `G` or `Home` / `End` | Jump to top / bottom |
| `Tab` / `Shift+Tab` or `1`-`4` | Switch tabs (Connections, Optimizer, Diagnostics, History) |
| `/` | Fuzzy SSID filter |
| `Enter` | Connect/Disconnect (Tab 1), Apply Runtime (Tab 2), Run Bufferbloat (Tab 3) |
| `s` / `F5` | Rescan Wi-Fi (Tab 1) or refresh 3-hop probe (Tab 3) |
| `q` | Show Wi-Fi / Captive Portal QR modal |
| `c` | Connect to Hidden SSID |
| `H` | Start Wi-Fi Hotspot (AP + NAT) |
| `P` | Apply selected optimizer preset persistently (`/etc/sysctl.d/99-yanm.conf`) |
| `b` | Run 5-second Bufferbloat load test |
| `u` / `r` | Undo / Redo snapshot |
| `t` / `L` | Cycle theme / Switch language (`en`, `zh-TW`, `zh-CN`, `ja`) |
| `?` / `F1` | Toggle help overlay |
| `Q` / `Esc` / `Ctrl+C` | Quit |

**Mouse Controls:**

| Mouse Action | Behavior |
|---|---|
| `Left Click` on Tabs / Header `Theme` / `Locale` / `GW WAN DNS` | Switch tabs, cycle theme/language, or jump to Diagnostics & probe |
| `Left Click` on Footer / Optimizer / History / Hotspot / Modal hints | Trigger any displayed shortcut button directly (auto-switching tabs when needed) |
| `Left Click` on Row | Select item; click highlighted row again (or double-click preset) to connect/disconnect, toggle/edit parameter, or apply preset |
| `Right Click` on Wi-Fi Row / Modal | Open Wi-Fi QR code modal / dismiss open modal or exit parameter focus |
| `Scroll Wheel` | Scroll lists, switch tabs when hovering header, or scroll hovered Optimizer pane / modal fields |

### Headless CLI

```bash
yanm status --json
yanm profile list [--json]
yanm profile apply <name> [--json]
yanm undo [--json]
yanm redo [--json]
yanm wifi qr [--ssid <SSID>] [--ascii]
```

### MCP Server (`--mcp`)

Runs a stdio JSON-RPC 2.0 MCP server returning structured English JSON regardless of system locale, protected by SSH/default-route anti-lockout guardrails.

```json
{
  "mcpServers": {
    "yanm": {
      "command": "/home/<user>/.local/bin/yanm",
      "args": ["--mcp"]
    }
  }
}
```

Exposed tools:
- `diagnose` (`{ run_bufferbloat?: boolean }`)
- `list_profiles` (`{}`)
- `apply_profile` (`{ name: string, force?: boolean }`)
- `tune_sysctl` (`{ preset?: "gaming"|"throughput"|"cachyos", mode?: "runtime"|"persistent", key?: string, value?: string, force?: boolean }`)
- `undo` (`{ force?: boolean }`)

## Architecture & Development

`src/core/` holds zero terminal, TUI (`ratatui`, `crossterm`), or CLI (`clap`) dependencies so TUI, CLI, and MCP share one engine:

```text
yanm/
├── Cargo.toml
├── AGENTS.md
├── locales/               # en, zh-TW, zh-CN, ja (rust-i18n v1 format)
├── themes/                # catppuccin-mocha, kanagawa-dragon, amoled
└── src/
    ├── main.rs            # Entry router: TUI (default) | CLI | MCP (--mcp)
    ├── core/              # Pure engine (nm_dbus, optimizer, profile, snapshot, privilege, diagnostics)
    ├── tui/               # ratatui/crossterm UI, dual-mode keymap, themes, icons, views
    ├── cli/               # clap subcommands + yay-style interactive sudo prompt
    └── mcp/               # Stdio JSON-RPC 2.0 server + anti-lockout guardrails
```

Run checks locally:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --all-targets --locked
```

## License

MIT — see [LICENSE](LICENSE).
