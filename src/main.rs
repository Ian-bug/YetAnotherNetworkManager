pub mod cli;
pub mod core;
pub mod mcp;
pub mod tui;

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

    /// Run JSON-RPC MCP server over stdio (Phase 4)
    #[arg(long)]
    mcp: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    rust_i18n::set_locale(tui::detect_initial_locale());

    if args.mcp {
        anyhow::bail!("MCP server arrives in Phase 4");
    }

    let backend: Option<Arc<dyn NetworkBackend>> = match ZbusNmBackend::connect_system().await {
        Ok(b) => Some(Arc::new(b)),
        Err(_) => None,
    };

    tui::app::run_tui(backend, args.ascii).await
}
