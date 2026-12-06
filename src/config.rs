use std::time::Duration;

use clap::Parser;

/// 默认起始监听端口（非特权高位端口，三端均无需管理员权限）
pub const DEFAULT_BASE_PORT: u16 = 17890;

/// 默认单机端口顺延与本机探测区间长度 (17890..=17894)
pub const DEFAULT_PORT_SPAN: u16 = 5;

/// 默认内置房间口令（零配置开箱即用，可通过 --secret 覆盖）
pub const DEFAULT_ROOM_SECRET: &str = "lcht-default-lan-room-v1";

/// Noise 协议套件名称（纯 Rust：X25519 + ChaCha20-Poly1305 + BLAKE2s + PSK）
pub const NOISE_PATTERN: &str = "Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s";

/// 平台自适应默认扫描并发度（避免 Windows 半开限流与 macOS 256 句柄上限）
#[cfg(windows)]
pub const DEFAULT_SCAN_CONCURRENCY: usize = 48;
#[cfg(not(windows))]
pub const DEFAULT_SCAN_CONCURRENCY: usize = 64;

/// 单次 TCP 端口探测连接超时
pub const CONNECT_TIMEOUT: Duration = Duration::from_millis(200);

/// 加密握手与首包交换总超时（快速剔除非本工具服务端口）
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_millis(800);

/// 会话心跳发送间隔
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);

/// 会话失联判定超时
pub const SESSION_TIMEOUT: Duration = Duration::from_secs(45);

/// 孤岛状态（0 个在线邻居）后台自动重扫间隔
pub const ISOLATED_RESCAN_INTERVAL: Duration = Duration::from_secs(15);

/// 活跃节点最大连接上限（保护句柄资源）
pub const MAX_ACTIVE_PEERS: usize = 64;

/// 聊天消息洪泛默认最大跳数
pub const DEFAULT_CHAT_TTL: u8 = 8;

/// 命令行参数配置
#[derive(Debug, Clone, Parser)]
#[command(
    name = "lan-chat",
    version,
    about = "极简跨平台内网加密通信工具（自动端口探测 · 去中心化统一群聊）"
)]
pub struct AppConfig {
    /// 首选监听与远端探测主端口
    #[arg(short, long, default_value_t = DEFAULT_BASE_PORT)]
    pub port: u16,

    /// 单机端口顺延与回环探测的端口数量
    #[arg(long, default_value_t = DEFAULT_PORT_SPAN)]
    pub port_span: u16,

    /// 自定义显示昵称（省略则本地随机生成，允许重名）
    #[arg(short, long)]
    pub name: Option<String>,

    /// 房间加密口令（仅口令一致的节点可完成握手加入聊天）
    #[arg(short, long, default_value = DEFAULT_ROOM_SECRET)]
    pub secret: String,

    /// 手动指定扫描的 IPv4 网段（如 192.168.1.0/24，可多次指定）
    #[arg(short, long)]
    pub cidr: Vec<String>,

    /// 仅使用名称包含指定关键字的网卡进行网段发现（可多次指定，指定后跳过交互选择）
    #[arg(short, long)]
    pub interface: Vec<String>,

    /// 跳过启动时的网口多选界面，自动选用所有识别到的物理局域网网卡
    #[arg(long, default_value_t = false)]
    pub auto: bool,

    /// 禁用对本机 127.0.0.1 端口区间的探测
    #[arg(long, default_value_t = false)]
    pub no_loopback: bool,

    /// 远端局域网 IP 也扫描整个 port_span 区间（默认远端仅扫主端口以提高速度）
    #[arg(long, default_value_t = false)]
    pub scan_all_ports: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            port: DEFAULT_BASE_PORT,
            port_span: DEFAULT_PORT_SPAN,
            name: None,
            secret: DEFAULT_ROOM_SECRET.to_string(),
            cidr: Vec::new(),
            interface: Vec::new(),
            auto: false,
            no_loopback: false,
            scan_all_ports: false,
        }
    }
}
