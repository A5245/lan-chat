use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use lru::LruCache;
use rand::RngCore;
use tokio::sync::{mpsc, watch};

use crate::config::{AppConfig, DEFAULT_CHAT_TTL, ISOLATED_RESCAN_INTERVAL, MAX_ACTIVE_PEERS};
use crate::crypto::HandshakeRole;
use crate::discovery::{
    build_scan_targets, is_usable_lan_ipv4, run_port_scan, spawn_direct_connect, LocalInterface,
    VerifiedConnection,
};
use crate::identity::{NodeId, NodeIdentity};
use crate::net::session::{spawn_peer_session, SessionEvent, SessionHandle};
use crate::protocol::{sanitize_chat_text, sanitize_username, Frame, PeerEndpoint, MAX_PEX_PEERS};

const SEEN_MSG_LRU_CAPACITY: usize = 4096;
const PEX_DIAL_COOLDOWN: Duration = Duration::from_secs(5);
const RECENT_CHAT_REPLAY_WINDOW: Duration = Duration::from_secs(3);
const MAX_RECENT_CHAT_BUFFER: usize = 32;

/// 供 `/peers` 内联展示的节点快照
#[derive(Debug, Clone)]
pub struct PeerInfo {
    pub node_id: NodeId,
    pub username: String,
    pub listen_addr: SocketAddr,
    pub role: HandshakeRole,
}

/// UI 发往 `ChatHub` 的控制与业务指令
#[derive(Debug, Clone)]
pub enum UiCommand {
    SendChat(String),
    UpdateNick(String),
    TriggerScan,
    RequestPeers,
    RequestNetInfo,
    Shutdown,
}

/// `ChatHub` 推送至极简 UI 的状态与消息事件
#[derive(Debug, Clone)]
pub enum HubEvent {
    Message {
        username: String,
        text: String,
        timestamp_ms: u64,
        is_self: bool,
    },
    PeerConnected {
        username: String,
        addr: SocketAddr,
        peer_count: usize,
    },
    PeerDisconnected {
        username: String,
        addr: SocketAddr,
        peer_count: usize,
    },
    ScanStatus {
        scanning: bool,
        peer_count: usize,
    },
    PeerList(Vec<PeerInfo>),
    NicknameChanged {
        new_username: String,
    },
    SystemInfo(String),
}

struct ActivePeer {
    conn_seq: u64,
    username: String,
    listen_addr: SocketAddr,
    role: HandshakeRole,
    conn_rank: (bool, u128),
    handle: SessionHandle,
}

enum InternalEvent {
    ScanFinished {
        newly_connected: usize,
        manual: bool,
    },
}

/// 确定性双向并发建连冲突裁决函数：
/// 两端无需额外通信，统一保留 `InitiatorNodeId < ResponderNodeId` 的连接
pub fn is_preferred_connection(local_id: NodeId, peer_id: NodeId, role: HandshakeRole) -> bool {
    match role {
        HandshakeRole::Initiator => local_id < peer_id,
        HandshakeRole::Responder => peer_id < local_id,
    }
}

pub fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// 去中心化聊天网格核心状态机 Actor（单协程无锁管理所有连接、去重、PEX 与消息洪泛）
pub struct ChatHub {
    config: AppConfig,
    selected_interfaces: Vec<LocalInterface>,
    identity: Arc<NodeIdentity>,
    local_listen_port: u16,
    shared_username: Arc<RwLock<String>>,
    peers: HashMap<NodeId, ActivePeer>,
    seen_messages: LruCache<[u8; 16], ()>,
    recent_chats: VecDeque<(Instant, Frame)>,
    in_flight_dials: Arc<Mutex<HashSet<SocketAddr>>>,
    recent_pex_dials: HashMap<NodeId, Instant>,
    next_conn_seq: u64,
    scanning: bool,
    verified_tx: mpsc::Sender<VerifiedConnection>,
    verified_rx: mpsc::Receiver<VerifiedConnection>,
    session_tx: mpsc::Sender<SessionEvent>,
    session_rx: mpsc::Receiver<SessionEvent>,
    internal_tx: mpsc::Sender<InternalEvent>,
    internal_rx: mpsc::Receiver<InternalEvent>,
    ui_cmd_rx: mpsc::Receiver<UiCommand>,
    hub_evt_tx: mpsc::Sender<HubEvent>,
    shutdown_tx: watch::Sender<bool>,
}

/// 初始化 `ChatHub` 所需的装配参数与通信通道
pub struct HubParams {
    pub config: AppConfig,
    pub selected_interfaces: Vec<LocalInterface>,
    pub identity: Arc<NodeIdentity>,
    pub local_listen_port: u16,
    pub shared_username: Arc<RwLock<String>>,
    pub verified_tx: mpsc::Sender<VerifiedConnection>,
    pub verified_rx: mpsc::Receiver<VerifiedConnection>,
    pub ui_cmd_rx: mpsc::Receiver<UiCommand>,
    pub hub_evt_tx: mpsc::Sender<HubEvent>,
    pub shutdown_tx: watch::Sender<bool>,
}

impl ChatHub {
    pub fn new(params: HubParams) -> Self {
        let (session_tx, session_rx) = mpsc::channel(512);
        let (internal_tx, internal_rx) = mpsc::channel(32);
        let cap = NonZeroUsize::new(SEEN_MSG_LRU_CAPACITY).expect("non-zero LRU capacity");

        Self {
            config: params.config,
            selected_interfaces: params.selected_interfaces,
            identity: params.identity,
            local_listen_port: params.local_listen_port,
            shared_username: params.shared_username,
            peers: HashMap::new(),
            seen_messages: LruCache::new(cap),
            recent_chats: VecDeque::with_capacity(MAX_RECENT_CHAT_BUFFER),
            in_flight_dials: Arc::new(Mutex::new(HashSet::new())),
            recent_pex_dials: HashMap::new(),
            next_conn_seq: 1,
            scanning: false,
            verified_tx: params.verified_tx,
            verified_rx: params.verified_rx,
            session_tx,
            session_rx,
            internal_tx,
            internal_rx,
            ui_cmd_rx: params.ui_cmd_rx,
            hub_evt_tx: params.hub_evt_tx,
            shutdown_tx: params.shutdown_tx,
        }
    }

    pub async fn run(mut self) {
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        let mut rescan_ticker = tokio::time::interval(ISOLATED_RESCAN_INTERVAL);
        rescan_ticker.tick().await;

        // 启动后立即发起首轮后台内网端口探测
        self.start_background_scan(false);

        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                maybe_cmd = self.ui_cmd_rx.recv() => {
                    match maybe_cmd {
                        Some(cmd) => {
                            if self.handle_ui_command(cmd) {
                                break;
                            }
                        }
                        None => break,
                    }
                }
                Some(verified) = self.verified_rx.recv() => {
                    self.handle_verified_connection(verified);
                }
                Some(sess_evt) = self.session_rx.recv() => {
                    self.handle_session_event(sess_evt);
                }
                Some(internal) = self.internal_rx.recv() => {
                    match internal {
                        InternalEvent::ScanFinished { newly_connected, manual } => {
                            self.scanning = false;
                            let count = self.peers.len();
                            let _ = self.hub_evt_tx.try_send(HubEvent::ScanStatus {
                                scanning: false,
                                peer_count: count,
                            });
                            if manual {
                                let msg = if newly_connected > 0 {
                                    format!("端口探测完成，新连接 {newly_connected} 个节点（当前共 {count} 个在线）")
                                } else {
                                    format!("端口探测完成，未发现新节点（当前共 {count} 个在线）")
                                };
                                let _ = self.hub_evt_tx.try_send(HubEvent::SystemInfo(msg));
                            }
                        }
                    }
                }
                _ = rescan_ticker.tick() => {
                    // 仅在孤岛状态（0 个邻居）下低频自动重扫，避免持续内网扫描噪音
                    if self.peers.is_empty() && !self.scanning {
                        self.start_background_scan(false);
                    }
                    // 顺便清理过期的 PEX 拨号冷却记录
                    let now = Instant::now();
                    self.recent_pex_dials.retain(|_, ts| now.duration_since(*ts) < PEX_DIAL_COOLDOWN * 2);
                }
            }
        }

        // 优雅关闭所有活跃加密会话
        for peer in self.peers.values() {
            peer.handle.close();
        }
        let _ = self.shutdown_tx.send(true);
    }

    /// 返回 `true` 表示请求退出主循环
    fn handle_ui_command(&mut self, cmd: UiCommand) -> bool {
        match cmd {
            UiCommand::SendChat(raw_text) => {
                let text = sanitize_chat_text(&raw_text);
                if text.trim().is_empty() {
                    return false;
                }
                let username = self.current_username();
                let mut msg_id = [0u8; 16];
                rand::thread_rng().fill_bytes(&mut msg_id);
                let timestamp_ms = current_unix_ms();

                self.seen_messages.put(msg_id, ());

                let _ = self.hub_evt_tx.try_send(HubEvent::Message {
                    username: username.clone(),
                    text: text.clone(),
                    timestamp_ms,
                    is_self: true,
                });

                let frame = Frame::Chat {
                    msg_id,
                    sender_id: self.identity.node_id,
                    username,
                    text,
                    timestamp_ms,
                    ttl: DEFAULT_CHAT_TTL,
                };

                self.record_recent_chat(frame.clone());
                for peer in self.peers.values() {
                    peer.handle.send(frame.clone());
                }
            }
            UiCommand::UpdateNick(raw_nick) => {
                let new_nick = sanitize_username(&raw_nick);
                if let Ok(mut guard) = self.shared_username.write() {
                    *guard = new_nick.clone();
                }
                let update_frame = Frame::NicknameUpdate {
                    username: new_nick.clone(),
                };
                for peer in self.peers.values() {
                    peer.handle.send(update_frame.clone());
                }
                let _ = self.hub_evt_tx.try_send(HubEvent::NicknameChanged {
                    new_username: new_nick.clone(),
                });
                let _ = self.hub_evt_tx.try_send(HubEvent::SystemInfo(format!(
                    "已将本地昵称更新为 @{new_nick}"
                )));
            }
            UiCommand::TriggerScan => {
                if self.scanning {
                    let _ = self
                        .hub_evt_tx
                        .try_send(HubEvent::SystemInfo("端口探测正在进行中...".to_string()));
                } else {
                    self.start_background_scan(true);
                }
            }
            UiCommand::RequestPeers => {
                let mut list: Vec<PeerInfo> = self
                    .peers
                    .iter()
                    .map(|(&node_id, p)| PeerInfo {
                        node_id,
                        username: p.username.clone(),
                        listen_addr: p.listen_addr,
                        role: p.role,
                    })
                    .collect();
                list.sort_by_key(|p| p.listen_addr);
                let _ = self.hub_evt_tx.try_send(HubEvent::PeerList(list));
            }
            UiCommand::RequestNetInfo => {
                let summary = self.format_net_info_summary();
                let _ = self.hub_evt_tx.try_send(HubEvent::SystemInfo(summary));
            }
            UiCommand::Shutdown => {
                let _ = self.shutdown_tx.send(true);
                return true;
            }
        }
        false
    }

    fn start_background_scan(&mut self, manual: bool) {
        self.scanning = true;
        let _ = self.hub_evt_tx.try_send(HubEvent::ScanStatus {
            scanning: true,
            peer_count: self.peers.len(),
        });

        let targets = build_scan_targets(
            &self.config,
            &self.selected_interfaces,
            self.local_listen_port,
        );
        let skip: HashSet<SocketAddr> = self.peers.values().map(|p| p.listen_addr).collect();
        let in_flight = Arc::clone(&self.in_flight_dials);
        let identity = Arc::clone(&self.identity);
        let listen_port = self.local_listen_port;
        let shared_username = Arc::clone(&self.shared_username);
        let verified_tx = self.verified_tx.clone();
        let internal_tx = self.internal_tx.clone();

        tokio::spawn(async move {
            let newly_connected = run_port_scan(
                targets,
                skip,
                in_flight,
                identity,
                listen_port,
                shared_username,
                verified_tx,
            )
            .await;
            let _ = internal_tx
                .send(InternalEvent::ScanFinished {
                    newly_connected,
                    manual,
                })
                .await;
        });
    }

    fn handle_verified_connection(&mut self, verified: VerifiedConnection) {
        let outcome = verified.outcome;
        let peer_id = outcome.peer_id;

        if peer_id == self.identity.node_id {
            return;
        }

        let listen_addr = SocketAddr::new(verified.remote_ip, outcome.peer_listen_port);
        let incoming_rank = outcome.conn_rank;

        if let Some(existing) = self.peers.get(&peer_id) {
            // 严格全序裁决：双端一致保留 `(initiator_id < responder_id, initiator_tie_nonce)` 最大的唯一连接
            if incoming_rank <= existing.conn_rank {
                return;
            }
            existing.handle.close();
            let seq = self.alloc_conn_seq();
            let handle = spawn_peer_session(
                peer_id,
                seq,
                outcome.reader,
                outcome.writer,
                self.session_tx.clone(),
            );
            let pex = self.build_pex_frame(peer_id, listen_addr.ip());
            handle.send(pex);
            // 补发裁决切换瞬间可能处于飞行途中的近 3 秒消息（对端 LRU 自动幂等去重）
            self.replay_recent_chats_to(&handle);

            self.peers.insert(
                peer_id,
                ActivePeer {
                    conn_seq: seq,
                    username: outcome.peer_username,
                    listen_addr,
                    role: outcome.role,
                    conn_rank: incoming_rank,
                    handle,
                },
            );
            return;
        }

        if self.peers.len() >= MAX_ACTIVE_PEERS {
            return;
        }

        let seq = self.alloc_conn_seq();
        let username = outcome.peer_username;
        let handle = spawn_peer_session(
            peer_id,
            seq,
            outcome.reader,
            outcome.writer,
            self.session_tx.clone(),
        );
        self.replay_recent_chats_to(&handle);

        self.peers.insert(
            peer_id,
            ActivePeer {
                conn_seq: seq,
                username: username.clone(),
                listen_addr,
                role: outcome.role,
                conn_rank: incoming_rank,
                handle,
            },
        );

        // 1. 向新节点发送已知在线节点表 (PEX)
        if let Some(new_peer) = self.peers.get(&peer_id) {
            let pex_to_new = self.build_pex_frame(peer_id, listen_addr.ip());
            new_peer.handle.send(pex_to_new);
        }

        // 2. 向其余已连接节点增量广播包含该新节点的 PEX，加速全网收敛
        let other_ids: Vec<(NodeId, IpAddr)> = self
            .peers
            .iter()
            .filter(|(&id, _)| id != peer_id)
            .map(|(&id, p)| (id, p.listen_addr.ip()))
            .collect();

        for (other_id, other_ip) in other_ids {
            let pex = self.build_pex_frame(other_id, other_ip);
            if let Some(target_peer) = self.peers.get(&other_id) {
                target_peer.handle.send(pex);
            }
        }

        let _ = self.hub_evt_tx.try_send(HubEvent::PeerConnected {
            username,
            addr: listen_addr,
            peer_count: self.peers.len(),
        });
    }

    fn handle_session_event(&mut self, event: SessionEvent) {
        match event {
            SessionEvent::Closed { peer_id, conn_seq } => {
                // 仅当关闭的序号等于当前活跃连接序号时才移除并通知 UI（忽略被裁决替换掉的旧连接退出事件）
                let should_remove = self
                    .peers
                    .get(&peer_id)
                    .map(|p| p.conn_seq == conn_seq)
                    .unwrap_or(false);

                if should_remove {
                    if let Some(removed) = self.peers.remove(&peer_id) {
                        let _ = self.hub_evt_tx.try_send(HubEvent::PeerDisconnected {
                            username: removed.username,
                            addr: removed.listen_addr,
                            peer_count: self.peers.len(),
                        });
                    }
                }
            }
            SessionEvent::FrameReceived {
                peer_id,
                conn_seq,
                frame,
            } => {
                let is_current = self
                    .peers
                    .get(&peer_id)
                    .map(|p| p.conn_seq == conn_seq)
                    .unwrap_or(false);
                if !is_current {
                    return;
                }

                match frame {
                    Frame::Chat {
                        msg_id,
                        sender_id,
                        username,
                        text,
                        timestamp_ms,
                        ttl,
                    } => {
                        if sender_id == self.identity.node_id
                            || self.seen_messages.contains(&msg_id)
                        {
                            return;
                        }
                        self.seen_messages.put(msg_id, ());

                        let _ = self.hub_evt_tx.try_send(HubEvent::Message {
                            username: username.clone(),
                            text: text.clone(),
                            timestamp_ms,
                            is_self: false,
                        });

                        // 受控洪泛转发给其余邻居（保障非全互联或单向防火墙拓扑下全员互通）
                        if ttl > 1 {
                            let forward = Frame::Chat {
                                msg_id,
                                sender_id,
                                username,
                                text,
                                timestamp_ms,
                                ttl: ttl - 1,
                            };
                            self.record_recent_chat(forward.clone());
                            for (&target_id, peer) in &self.peers {
                                if target_id != peer_id && target_id != sender_id {
                                    peer.handle.send(forward.clone());
                                }
                            }
                        }
                    }
                    Frame::PeerExchange { peers } => {
                        let Some(sender_ip) = self.peers.get(&peer_id).map(|p| p.listen_addr.ip())
                        else {
                            return;
                        };
                        self.handle_incoming_pex(sender_ip, peers);
                    }
                    Frame::NicknameUpdate { username } => {
                        if let Some(peer) = self.peers.get_mut(&peer_id) {
                            let old_name = std::mem::replace(&mut peer.username, username.clone());
                            if old_name != username {
                                let _ = self.hub_evt_tx.try_send(HubEvent::SystemInfo(format!(
                                    "节点 @{old_name} 更名为 @{username}"
                                )));
                            }
                        }
                    }
                    Frame::Hello { .. } | Frame::Ping(_) | Frame::Pong(_) => {}
                }
            }
        }
    }

    fn handle_incoming_pex(&mut self, sender_ip: IpAddr, endpoints: Vec<PeerEndpoint>) {
        let now = Instant::now();
        for ep in endpoints {
            if self.peers.len() >= MAX_ACTIVE_PEERS {
                break;
            }
            if ep.node_id == self.identity.node_id || self.peers.contains_key(&ep.node_id) {
                continue;
            }
            if ep.listen_port == 0 {
                continue;
            }

            // 安全校验：仅当来源节点本身位于回环地址时才允许拨号 127.0.0.1，防止远端恶意诱导扫描本机服务
            let valid_ip = match ep.ip {
                IpAddr::V4(v4) if v4.is_loopback() => sender_ip.is_loopback(),
                IpAddr::V4(v4) => is_usable_lan_ipv4(v4),
                IpAddr::V6(_) => false,
            };
            if !valid_ip {
                continue;
            }

            if let Some(&last_dial) = self.recent_pex_dials.get(&ep.node_id) {
                if now.duration_since(last_dial) < PEX_DIAL_COOLDOWN {
                    continue;
                }
            }
            self.recent_pex_dials.insert(ep.node_id, now);

            let target = SocketAddr::new(ep.ip, ep.listen_port);
            spawn_direct_connect(
                target,
                Arc::clone(&self.in_flight_dials),
                Arc::clone(&self.identity),
                self.local_listen_port,
                Arc::clone(&self.shared_username),
                self.verified_tx.clone(),
            );
        }
    }

    fn build_pex_frame(&self, recipient_id: NodeId, recipient_ip: IpAddr) -> Frame {
        let allow_loopback = recipient_ip.is_loopback();
        let peers: Vec<PeerEndpoint> = self
            .peers
            .iter()
            .filter(|(&id, p)| {
                id != recipient_id && (allow_loopback || !p.listen_addr.ip().is_loopback())
            })
            .take(MAX_PEX_PEERS)
            .map(|(&node_id, p)| PeerEndpoint {
                ip: p.listen_addr.ip(),
                listen_port: p.listen_addr.port(),
                node_id,
            })
            .collect();

        Frame::PeerExchange { peers }
    }

    fn record_recent_chat(&mut self, frame: Frame) {
        let now = Instant::now();
        while let Some((ts, _)) = self.recent_chats.front() {
            if now.duration_since(*ts) > RECENT_CHAT_REPLAY_WINDOW {
                self.recent_chats.pop_front();
            } else {
                break;
            }
        }
        if self.recent_chats.len() >= MAX_RECENT_CHAT_BUFFER {
            self.recent_chats.pop_front();
        }
        self.recent_chats.push_back((now, frame));
    }

    fn replay_recent_chats_to(&mut self, handle: &SessionHandle) {
        let now = Instant::now();
        while let Some((ts, _)) = self.recent_chats.front() {
            if now.duration_since(*ts) > RECENT_CHAT_REPLAY_WINDOW {
                self.recent_chats.pop_front();
            } else {
                break;
            }
        }
        for (_, frame) in &self.recent_chats {
            handle.send(frame.clone());
        }
    }

    fn alloc_conn_seq(&mut self) -> u64 {
        let seq = self.next_conn_seq;
        self.next_conn_seq = self.next_conn_seq.wrapping_add(1);
        seq
    }

    fn current_username(&self) -> String {
        self.shared_username
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| "匿名节点".to_string())
    }

    fn format_net_info_summary(&self) -> String {
        if !self.config.cidr.is_empty() {
            return format!(
                "监听端口 {} | 手动指定探测网段: {}",
                self.local_listen_port,
                self.config.cidr.join(", ")
            );
        }
        if self.selected_interfaces.is_empty() {
            let lo = if self.config.no_loopback {
                "已禁用"
            } else {
                "已启用"
            };
            return format!(
                "监听端口 {} | 未启用外部局域网口（本机回环探测: {lo}）",
                self.local_listen_port
            );
        }
        let parts: Vec<String> = self
            .selected_interfaces
            .iter()
            .map(|iface| {
                let (cidr, _, _) = iface.scan_subnet_summary();
                format!("{}({} -> {})", iface.name, iface.ip, cidr)
            })
            .collect();
        format!(
            "监听端口 {} | 已启用探测网口: {}",
            self.local_listen_port,
            parts.join(", ")
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tie_breaking_symmetry() {
        let id_small = NodeId([0x10; 32]);
        let id_large = NodeId([0x90; 32]);

        // 连接 1: small 主动连向 large -> 两端均判定为 true (保留)
        assert!(is_preferred_connection(
            id_small,
            id_large,
            HandshakeRole::Initiator
        ));
        assert!(is_preferred_connection(
            id_large,
            id_small,
            HandshakeRole::Responder
        ));

        // 连接 2: large 主动连向 small -> 两端均判定为 false (关闭)
        assert!(!is_preferred_connection(
            id_large,
            id_small,
            HandshakeRole::Initiator
        ));
        assert!(!is_preferred_connection(
            id_small,
            id_large,
            HandshakeRole::Responder
        ));
    }
}
