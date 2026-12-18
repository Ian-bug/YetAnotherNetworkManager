# AGENTS.md — `yanm` (Yet Another Network Manager)

## Repository Map
- `src/core/` — Pure async engine shared by all frontends:
  - `nm_dbus.rs`: Direct `zbus` NetworkManager client (`org.freedesktop.NetworkManager`), Wi-Fi scan/connect/disconnect, saved-profile lookup, 802.1X PEAP/TTLS, Hidden SSID, Hotspot AP+NAT, Captive Portal check, `GetSecrets` PSK export, ZXing Wi-Fi QR formatting/rendering.
  - `optimizer.rs`: `GamingLowLatency`, `HighThroughput`, and `CachyOs` presets (`cake` -> `fq_codel` fallback), batched `sysctl -w`, `iw dev <iface> set power_save off`, atomic `/etc/sysctl.d/99-yanm.conf` persistence.
  - `profile.rs`: Portable `~/.config/yanm/profiles/*.toml` store and non-destructive first-launch NM auto-import.
  - `snapshot.rs`: Minimal gzip-compressed diffs in `~/.local/share/yanm/snapshots.db` (200-entry ring cap, `< 1 MB`), `undo`/`redo`, 15-second `SafeRevertGuard`, batched sysctl replay.
  - `privilege.rs`: `Zeroizing<String>` 5-minute TTL cache with active expiry wipe, `sudo -S -k` runner, atomic root file writer, optional desktop `pkexec` fallback (disabled by default).
  - `diagnostics.rs`: `/proc/net/route` default gateway/interface parser, concurrent 3-hop probe (Gateway/WAN/DNS), and 5-second Bufferbloat load test (`A+`–`F`).
- `src/tui/` — `ratatui`/`crossterm` UI (`app.rs`, `keymap.rs`, `theme.rs`, `icons.rs`, `views/mod.rs`, `mod.rs`).
- `src/cli/` — `clap` subcommands (`profile`, `undo`, `redo`, `wifi qr`, `status --json`) and `yay`-style interactive TTY `sudo -S` prompting on `stderr`.
- `src/mcp/` — Stdio JSON-RPC 2.0 server (`--mcp`) with SSH/default-route anti-lockout guardrails.
- `locales/` — Embedded `en`, `zh-TW`, `zh-CN`, `ja` translations.
- `themes/` — Built-in Catppuccin Mocha, Kanagawa Dragon, and AMOLED themes.

## Architecture & Privilege Boundaries
- `src/core/` MUST hold zero `ratatui`, `crossterm`, or `clap` dependencies.
- All NetworkManager operations MUST use `zbus` directly, never shell out to `nmcli`.
- Keep privilege escalation mode-specific:
  - **TUI**: In-app masked `Zeroizing` modal + `sudo -S` cache (never invoke `pkexec`).
  - **CLI**: Interactive `yay`-style TTY `sudo -S` prompt on `stderr` (never use polkit in CLI; keep `--json` stdout clean).
  - **MCP (`--mcp`)**: Non-interactive stdio; desktop `pkexec` fallback is enabled only in `CliContext::live_mcp`, and `stdout` MUST emit only JSON-RPC frames.
- Batch `sysctl -w` arguments into a single `PrivilegeManager::execute("sysctl", ...)` call to avoid repeated auth prompts.

## Localization & Terminal Layout Rules
- `locales/*.toml` MUST use `rust-i18n` v1 per-file format (do NOT add `_version = 2`, which breaks leaf key resolution).
- Keep technical terms paired in CJK locales (e.g., `擁塞控制 (BBR)`, `緩衝膨脹 (Bufferbloat)`).
- Measure and pad/truncate terminal table cells with `unicode-width` (`fit_display_width` in `src/tui/mod.rs`) so CJK strings align cleanly.
- Tests that mutate global `rust_i18n::set_locale(...)` MUST hold `crate::tui::LOCALE_TEST_LOCK`.

## Safety, MCP Guardrails & Testing Rules
- Never mutate host network state, live NetworkManager connections, `/etc/sysctl.d/`, or user `~/.config/yanm` / `~/.local/share/yanm` during `cargo test`.
- Use the mockable traits (`NetworkBackend`, `PrivilegedRunner`, `SnapshotApplier`, `DiagnosticProber`), `SnapshotStore::in_memory`, `App::new_in_memory`, and unique temp paths cleaned up on `Drop`.
- Never commit secrets, real SSID PSKs, `*.db` files, or `/etc/sysctl.d/99-yanm.conf`.
- MCP tools (`apply_profile`, `tune_sysctl`, `undo`) MUST always return English JSON and enforce SSH/default-route anti-lockout checks (`LockoutContext`) unless `force: true` is explicitly passed.

## Verification Checklist (Matches CI)
Run before committing or opening a PR:
```bash
! grep -rnE 'ratatui|crossterm|clap' src/core/
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --all-targets --locked
cargo build --release --locked
```

## Release Rules
- Every tagged release MUST include complete changelog notes and `SHA256` checksums (auto-generated from commits by `.github/workflows/release.yml`, and enriched via `gh release edit <tag>` when summarizing user-facing highlights).
