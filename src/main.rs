use std::net::Ipv4Addr;
use std::sync::{Arc, RwLock};

use anyhow::Context;
use clap::Parser;
use tokio::sync::{mpsc, watch};

use lan_chat::config::AppConfig;
use lan_chat::discovery::{
    list_interface_candidates, resolve_configured_interfaces, select_display_ip, LocalInterface,
};
use lan_chat::hub::{ChatHub, HubParams};
use lan_chat::identity::{generate_random_username, NodeIdentity};
use lan_chat::net::listener::run_inbound_listener;
use lan_chat::net::socket::bind_listener_in_range;
use lan_chat::protocol::sanitize_username;
use lan_chat::ui::selector::InterfaceSelectorState;
use lan_chat::ui::{install_terminal_panic_hook, TerminalSession};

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

    install_terminal_panic_hook();

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    spawn_os_signal_watcher(shutdown_tx.clone());

    let mut term =
        TerminalSession::enter().context("极简终端界面初始化失败（请在交互式终端中运行）")?;

    // 决定本次会话启用的探测网口：若未传 --cidr / --interface / --auto，则在进入聊天室前展示多选网口与网段识别页
    let selected_interfaces: Vec<LocalInterface> = if !config.cidr.is_empty() {
        Vec::new()
    } else if !config.interface.is_empty() || config.auto {
        resolve_configured_interfaces(&config.interface)
    } else {
        let candidates = list_interface_candidates();
        let mut selector = InterfaceSelectorState::new(
            username.clone(),
            listen_port,
            config.port,
            config.port_span,
            !config.no_loopback,
            candidates,
        );
        match term
            .select_interfaces(&mut selector, &mut shutdown_rx)
            .await?
        {
            Some(chosen) => chosen,
            None => return Ok(()),
        }
    };

    let display_ip = select_display_ip(&selected_interfaces);
    let listen_endpoint = format!("{display_ip}:{listen_port}");
    let startup_note = build_startup_subnet_note(&config, &selected_interfaces);

    let shared_username = Arc::new(RwLock::new(username.clone()));
    let (verified_tx, verified_rx) = mpsc::channel(128);
    let (ui_cmd_tx, ui_cmd_rx) = mpsc::channel(128);
    let (hub_evt_tx, hub_evt_rx) = mpsc::channel(512);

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
        selected_interfaces,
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

    let ui_res = term
        .run_chat_loop(
            username,
            listen_endpoint,
            Some(startup_note),
            ui_cmd_tx,
            hub_evt_rx,
            shutdown_rx,
        )
        .await;

    let _ = shutdown_tx.send(true);
    let _ = hub_handle.await;
    let _ = listener_handle.await;

    ui_res
}

fn build_startup_subnet_note(config: &AppConfig, selected: &[LocalInterface]) -> String {
    if !config.cidr.is_empty() {
        return format!("已启用手动探测网段: {}", config.cidr.join(", "));
    }
    if selected.is_empty() {
        return "未勾选外部局域网口，当前仅使用本机回环与入站监听".to_string();
    }
    let items: Vec<String> = selected
        .iter()
        .map(|i| {
            let (cidr, _, _) = i.scan_subnet_summary();
            format!("{} -> {}", i.name, cidr)
        })
        .collect();
    format!("已选探测网口与识别网段: {}", items.join(" | "))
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
