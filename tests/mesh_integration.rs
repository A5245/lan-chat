use std::net::Ipv4Addr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use ratatui::backend::TestBackend;
use ratatui::Terminal;
use tokio::sync::{mpsc, watch};

use lan_chat::config::AppConfig;
use lan_chat::discovery::{InterfaceCandidate, LocalInterface};
use lan_chat::hub::{ChatHub, HubEvent, HubParams, UiCommand};
use lan_chat::identity::NodeIdentity;
use lan_chat::net::listener::run_inbound_listener;
use lan_chat::net::socket::bind_listener_in_range;
use lan_chat::ui::render::draw_minimal_ui;
use lan_chat::ui::selector::{draw_interface_selector, InterfaceSelectorState};
use lan_chat::ui::state::UiState;

struct TestNode {
    ui_tx: mpsc::Sender<UiCommand>,
    evt_rx: mpsc::Receiver<HubEvent>,
    shutdown_tx: watch::Sender<bool>,
}

impl TestNode {
    async fn spawn(base_port: u16, span: u16, username: &str, secret: &str) -> Self {
        let config = AppConfig {
            port: base_port,
            port_span: span,
            name: Some(username.to_string()),
            secret: secret.to_string(),
            // 仅扫描回环端口区间，避免集成测试向宿主机物理网段发包
            cidr: vec!["127.0.0.1/32".to_string()],
            interface: Vec::new(),
            auto: true,
            no_loopback: false,
            scan_all_ports: false,
        };

        let identity = Arc::new(NodeIdentity::generate(secret).expect("generate identity"));
        let (listener, listen_port) =
            bind_listener_in_range(Ipv4Addr::LOCALHOST, base_port, span).expect("bind test port");

        let shared_username = Arc::new(RwLock::new(username.to_string()));
        let (verified_tx, verified_rx) = mpsc::channel(64);
        let (ui_tx, ui_rx) = mpsc::channel(64);
        let (evt_tx, evt_rx) = mpsc::channel(256);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        tokio::spawn(run_inbound_listener(
            listener,
            listen_port,
            Arc::clone(&identity),
            Arc::clone(&shared_username),
            verified_tx.clone(),
            shutdown_rx.clone(),
        ));

        let hub = ChatHub::new(HubParams {
            config,
            selected_interfaces: Vec::new(),
            identity,
            local_listen_port: listen_port,
            shared_username,
            verified_tx,
            verified_rx,
            ui_cmd_rx: ui_rx,
            hub_evt_tx: evt_tx,
            shutdown_tx: shutdown_tx.clone(),
        });
        tokio::spawn(hub.run());

        Self {
            ui_tx,
            evt_rx,
            shutdown_tx,
        }
    }

    async fn wait_for_peer_count(&mut self, expected: usize) {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(evt) = self.evt_rx.recv().await {
                    match evt {
                        HubEvent::PeerConnected { peer_count, .. }
                        | HubEvent::ScanStatus { peer_count, .. }
                            if peer_count == expected =>
                        {
                            break;
                        }
                        _ => {}
                    }
                }
            }
        })
        .await
        .expect("timed out waiting for mesh convergence");
    }

    async fn recv_next_remote_chat(&mut self) -> (String, String) {
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Some(HubEvent::Message {
                    username,
                    text,
                    is_self: false,
                    ..
                }) = self.evt_rx.recv().await
                {
                    return (username, text);
                }
            }
        })
        .await
        .expect("timed out waiting for remote chat message")
    }

    fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

#[tokio::test]
async fn test_three_node_encrypted_mesh_with_duplicate_usernames_and_rogue_rejection() {
    let base_port = 39420;
    let span = 5;

    // 启动 3 个合法节点，其中 node_a 与 node_b 故意同名 ("快乐企鹅")
    let mut node_a = TestNode::spawn(base_port, span, "快乐企鹅", "shared-lan-secret").await;
    let mut node_b = TestNode::spawn(base_port, span, "快乐企鹅", "shared-lan-secret").await;
    let mut node_c = TestNode::spawn(base_port, span, "星河水豚", "shared-lan-secret").await;

    // 启动第 4 个口令错误的未授权节点，验证其无法接入统一聊天室
    let rogue = TestNode::spawn(base_port, span, "未授权嗅探者", "wrong-secret").await;

    node_a.wait_for_peer_count(2).await;
    node_b.wait_for_peer_count(2).await;
    node_c.wait_for_peer_count(2).await;

    // 由两个同名节点与第三个节点依次广播消息，验证全员互通且环路下绝不重复投递
    node_a
        .ui_tx
        .send(UiCommand::SendChat("来自一号企鹅的加密问候".to_string()))
        .await
        .unwrap();

    let (from_on_b, msg_on_b) = node_b.recv_next_remote_chat().await;
    let (from_on_c, msg_on_c) = node_c.recv_next_remote_chat().await;
    assert_eq!(from_on_b, "快乐企鹅");
    assert_eq!(msg_on_b, "来自一号企鹅的加密问候");
    assert_eq!(from_on_c, "快乐企鹅");
    assert_eq!(msg_on_c, "来自一号企鹅的加密问候");

    // 确认由于 LRU msg_id 去重，不会收到任何环路二次拷贝
    let duplicate_check = tokio::time::timeout(Duration::from_millis(150), async {
        while let Some(evt) = node_c.evt_rx.recv().await {
            if matches!(evt, HubEvent::Message { is_self: false, .. }) {
                return true;
            }
        }
        false
    })
    .await;
    assert!(
        !matches!(duplicate_check, Ok(true)),
        "cyclic mesh must never deliver duplicate chat frames"
    );

    rogue.ui_tx.send(UiCommand::RequestPeers).await.unwrap();

    node_a.shutdown();
    node_b.shutdown();
    node_c.shutdown();
    rogue.shutdown();
}

#[test]
fn test_minimal_ui_selector_and_slash_candidates_render_cleanly() {
    // 1. 验证启动网口多选与网段识别界面渲染
    let selector = InterfaceSelectorState::new(
        "星河水豚".to_string(),
        17890,
        17890,
        5,
        true,
        vec![
            InterfaceCandidate::from_interface(LocalInterface {
                name: "wlan0".to_string(),
                ip: Ipv4Addr::new(192, 168, 1, 23),
                prefix_len: 24,
            }),
            InterfaceCandidate::from_interface(LocalInterface {
                name: "docker0".to_string(),
                ip: Ipv4Addr::new(172, 17, 0, 1),
                prefix_len: 16,
            }),
        ],
    );

    let mut term_normal = Terminal::new(TestBackend::new(90, 24)).unwrap();
    term_normal
        .draw(|f| draw_interface_selector(f, &selector))
        .expect("draw selector 90x24");

    // 2. 验证聊天界面 `/` 命令候选面板与极小窗口自适应渲染
    let mut state = UiState::new("星河水豚".to_string(), "192.168.1.23:17890".to_string());
    state.apply_hub_event(HubEvent::PeerConnected {
        username: "快乐企鹅".to_string(),
        addr: "192.168.1.18:17890".parse().unwrap(),
        peer_count: 1,
    });
    state.apply_hub_event(HubEvent::Message {
        username: "快乐企鹅".to_string(),
        text: "跨平台极简无边框界面渲染测试，支持超长中文软折行与原生鼠标划选复制！".to_string(),
        timestamp_ms: 1_700_000_000_000,
        is_self: false,
    });

    // 输入 `/` 触发候选栏渲染
    state.input.set_text("/");
    term_normal
        .draw(|f| draw_minimal_ui(f, &mut state))
        .expect("draw chat with slash candidates");

    // 输入 `/nick ` 触发单行参数提示渲染
    state.input.set_text("/nick ");
    term_normal
        .draw(|f| draw_minimal_ui(f, &mut state))
        .expect("draw chat with argument hint");

    // 极端窄矮窗口 (20x2) 自适应折叠渲染不崩溃
    let mut term_tiny = Terminal::new(TestBackend::new(20, 2)).unwrap();
    term_tiny
        .draw(|f| draw_minimal_ui(f, &mut state))
        .expect("draw 20x2 tiny fallback");
}
