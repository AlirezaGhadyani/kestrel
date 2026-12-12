use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use kestrel_core::ipc::DaemonRequest;
use kestrel_core::parsers::parse_profile;
use kestrel_core::EngineKind;
use kestrel_daemon::client::send_or_local;
use kestrel_daemon::TunnelManager;
use uuid::Uuid;

#[derive(Copy, Clone, ValueEnum)]
enum EngineArg {
    SingBox,
    OpenVpn,
}

impl From<EngineArg> for EngineKind {
    fn from(arg: EngineArg) -> Self {
        match arg {
            EngineArg::SingBox => EngineKind::SingBox,
            EngineArg::OpenVpn => EngineKind::OpenVpn,
        }
    }
}

#[derive(Parser)]
#[command(
    name = "kestrel",
    version,
    about = "Kestrel — Parallel multi-VPN & split-tunnel orchestrator"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Check platform, privilege, and sing-box/openvpn binary health
    Health,
    /// Import a .conf, .ovpn, vless://, vmess://, trojan://, ss://, or JSON profile
    Import {
        /// File path or URI string
        source: String,
        /// Optional profile name override
        #[arg(short, long)]
        name: Option<String>,
    },
    /// List saved profiles
    List,
    /// Connect one or more profiles in parallel
    Up {
        /// Profile UUIDs to connect simultaneously
        profile_ids: Vec<Uuid>,
    },
    /// Disconnect a profile
    Down { profile_id: Uuid },
    /// Show active parallel tunnels and compiled routing plan
    Status,
    /// Check bundled/managed engine versions against upstream releases
    CheckUpdates,
    /// Download and install an updated engine (sing-box or openvpn)
    UpdateEngine {
        #[arg(value_enum)]
        engine: EngineArg,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let mgr = TunnelManager::with_default_paths()?;

    match cli.command {
        Commands::Health => {
            let resp = send_or_local(&mgr, DaemonRequest::GetHealth).await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        Commands::Import { source, name } => {
            let path = PathBuf::from(&source);
            let raw = if path.exists() {
                std::fs::read_to_string(&path)?
            } else {
                source
            };
            let profile = parse_profile(name.as_deref(), &raw)?;
            let resp =
                send_or_local(&mgr, DaemonRequest::UpsertProfile { profile: Box::new(profile) })
                    .await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        Commands::List => {
            let resp = send_or_local(&mgr, DaemonRequest::ListProfiles).await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        Commands::Up { profile_ids } => {
            for id in profile_ids {
                let resp = send_or_local(
                    &mgr,
                    DaemonRequest::Connect {
                        profile_id: id,
                        username: None,
                        password: None,
                    },
                )
                .await?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
            }
        }
        Commands::Down { profile_id } => {
            let resp = send_or_local(&mgr, DaemonRequest::Disconnect { profile_id }).await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        Commands::Status => {
            let status = send_or_local(&mgr, DaemonRequest::GetStatus).await?;
            let plan = send_or_local(&mgr, DaemonRequest::PreviewRoutingPlan).await?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "active_tunnels": status,
                    "routing_plan": plan
                }))?
            );
        }
        Commands::CheckUpdates => {
            let resp = send_or_local(&mgr, DaemonRequest::CheckEngineUpdates).await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        Commands::UpdateEngine { engine } => {
            let resp = send_or_local(
                &mgr,
                DaemonRequest::UpdateEngine {
                    engine: engine.into(),
                },
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
    }

    Ok(())
}
