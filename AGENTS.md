# AGENTS.md — `yanm` (Yet Another Network Manager)

## Architecture Boundaries
- `src/core/` holds zero terminal, TUI (`ratatui`, `crossterm`), or CLI (`clap`) dependencies.
- `src/tui/`, `src/cli/`, and `src/mcp/` consume `src/core/` APIs.
- NetworkManager integration uses `zbus` directly (`org.freedesktop.NetworkManager`), never `nmcli`.

## Safety & Testing Rules
- Never mutate host network state, live NetworkManager connections, or `/etc/sysctl.d/` during `cargo test`.
- Mock D-Bus proxies and privileged execution traits in unit tests.
- Never commit secrets, real SSID credentials, `*.db` snapshots, or local configuration overrides.
- Measure terminal string widths with `unicode-width` so CJK locales (`zh-TW`, `zh-CN`, `ja`) align cleanly.

## Phased Delivery
1. **Phase 1**: Workspace, locales, themes, `core/nm_dbus.rs` (Wi-Fi scan, connect/disconnect, signal bars, Wi-Fi QR payload), `tui/` shell (dual-mode keymap, themes, ASCII fallback, hot i18n, QR modal).
2. **Phase 2**: `core/privilege.rs` (`Zeroizing` TTL cache + `sudo -S`) & `core/snapshot.rs` (diff DB, undo/redo, 15s revert).
3. **Phase 3**: `core/optimizer.rs`, `core/profile.rs`, 802.1X/Hotspot/Portal, `core/diagnostics.rs`.
4. **Phase 4**: `cli/` subcommands & `mcp/` JSON-RPC server with SSH anti-lockout guardrails.
