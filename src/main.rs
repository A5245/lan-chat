use std::net::Ipv4Addr;
use std::sync::{Arc, RwLock};

use anyhow::Context;
use clap::Parser;
use tokio::sync::{mpsc, watch};

use lan_chat::config::AppConfig;
use lan_chat::discovery::detect_primary_display_ip;
use lan_chat::hub::{ChatHub, HubParams};
use lan_chat::identity::{generate_random_username, NodeIdentity};
use lan_chat::net::listener::run_inbound_listener;
use lan_chat::net::socket::bind_listener_in_range;
use lan_chat::protocol::sanitize_username;
use lan_chat::ui::{install_terminal_panic_hook, run_minimal_ui};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let config = AppConfig::parse();

    let username = match &config.name {
        Some(custom) => sanitize_username(custom),
        None => generate_random_username(),
    };

    let identity =
        Arc::new(NodeIdentity::generate(&config.secret).context("生成节点 Noise 密钥身份失败")?);

    let (listener, listen_port) =
        bind_listener_in_range(Ipv4Addr::UNSPECIFIED, config.port, config.port_span).with_context(
            || {
                format!(
                    "无法在端口区间 {}..={} 绑定 TCP 监听套接字",
                    config.port,
                    config
                        .port
                        .saturating_add(config.port_span.saturating_sub(1))
                )
            },
        )?;

    let display_ip = detect_primary_display_ip(config.interface.as_deref());
    let listen_endpoint = format!("{display_ip}:{listen_port}");

    install_terminal_panic_hook();

    let shared_username = Arc::new(RwLock::new(username.clone()));
    let (verified_tx, verified_rx) = mpsc::channel(128);
    let (ui_cmd_tx, ui_cmd_rx) = mpsc::channel(128);
    let (hub_evt_tx, hub_evt_rx) = mpsc::channel(512);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // 跨平台系统信号监听（Windows/Unix Ctrl+C 及 Unix SIGTERM），确保外部终止时优雅恢复终端状态
    spawn_os_signal_watcher(shutdown_tx.clone());

    let listener_handle = tokio::spawn(run_inbound_listener(
        listener,
        listen_port,
        Arc::clone(&identity),
        Arc::clone(&shared_username),
        verified_tx.clone(),
        shutdown_rx.clone(),
    ));

    let hub = ChatHub::new(HubParams {
        config,
        identity,
        local_listen_port: listen_port,
        shared_username,
        verified_tx,
        verified_rx,
        ui_cmd_rx,
        hub_evt_tx,
        shutdown_tx: shutdown_tx.clone(),
    });
    let hub_handle = tokio::spawn(hub.run());

    let ui_res = run_minimal_ui(
        username,
        listen_endpoint,
        ui_cmd_tx,
        hub_evt_rx,
        shutdown_rx,
    )
    .await
    .context("极简终端界面初始化或运行失败（请在交互式终端中运行）");

    let _ = shutdown_tx.send(true);
    let _ = hub_handle.await;
    let _ = listener_handle.await;

    ui_res
}

fn spawn_os_signal_watcher(shutdown_tx: watch::Sender<bool>) {
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            let mut sigterm = signal(SignalKind::terminate()).ok();
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = async {
                    match &mut sigterm {
                        Some(s) => { let _ = s.recv().await; }
                        None => std::future::pending::<()>().await,
                    }
                } => {}
            }
        }

        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }

        let _ = shutdown_tx.send(true);
    });
}
