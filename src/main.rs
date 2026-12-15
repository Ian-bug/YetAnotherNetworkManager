pub mod cli;
pub mod core;
pub mod mcp;
pub mod tui;

use crate::cli::CliContext;
use crate::core::nm_dbus::{NetworkBackend, ZbusNmBackend};
use anyhow::Result;
use clap::Parser;
use std::sync::Arc;

rust_i18n::i18n!("locales", fallback = "en");

#[derive(Debug, Parser)]
#[command(name = "yanm", version, about = "Yet Another Network Manager")]
struct Args {
    /// Force ASCII glyphs instead of Nerd Font / Unicode symbols
    #[arg(long)]
    ascii: bool,

    /// Run JSON-RPC MCP server over stdio
    #[arg(long)]
    mcp: bool,

    #[command(subcommand)]
    command: Option<cli::CliCommand>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();

    let backend: Option<Arc<dyn NetworkBackend>> = match ZbusNmBackend::connect_system().await {
        Ok(b) => Some(Arc::new(b)),
        Err(_) => None,
    };

    if args.mcp {
        let ctx = CliContext::live_mcp(backend);
        return mcp::McpServer::new(ctx).run_stdio().await;
    }

    if let Some(cmd) = args.command {
        let ctx = CliContext::live(backend);
        let output = cli::execute(cmd, args.ascii, &ctx).await?;
        println!("{output}");
        return Ok(());
    }

    rust_i18n::set_locale(tui::detect_initial_locale());
    tui::app::run_tui(backend, args.ascii).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{CliCommand, ProfileCmd, WifiCmd};

    #[test]
    fn clap_parses_all_phase4_routes() {
        let tui_args = Args::try_parse_from(["yanm"]).unwrap();
        assert!(!tui_args.mcp);
        assert!(tui_args.command.is_none());

        let mcp_args = Args::try_parse_from(["yanm", "--mcp"]).unwrap();
        assert!(mcp_args.mcp);

        let prof_args =
            Args::try_parse_from(["yanm", "profile", "apply", "gaming"]).unwrap();
        assert!(matches!(
            prof_args.command,
            Some(CliCommand::Profile {
                cmd: ProfileCmd::Apply { .. }
            })
        ));

        let undo_args = Args::try_parse_from(["yanm", "undo"]).unwrap();
        assert!(matches!(undo_args.command, Some(CliCommand::Undo { .. })));

        let redo_args = Args::try_parse_from(["yanm", "redo"]).unwrap();
        assert!(matches!(redo_args.command, Some(CliCommand::Redo { .. })));

        let qr_args = Args::try_parse_from(["yanm", "wifi", "qr", "--ascii"]).unwrap();
        assert!(matches!(
            qr_args.command,
            Some(CliCommand::Wifi {
                cmd: WifiCmd::Qr { ascii: true, .. }
            })
        ));

        let status_args = Args::try_parse_from(["yanm", "status", "--json"]).unwrap();
        assert!(matches!(
            status_args.command,
            Some(CliCommand::Status { json: true })
        ));
    }
}
