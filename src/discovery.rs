use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::str::FromStr;
use std::sync::{Arc, Mutex, RwLock};

use if_addrs::IfAddr;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Semaphore};
use tokio::task::JoinSet;

use crate::config::{AppConfig, CONNECT_TIMEOUT, DEFAULT_SCAN_CONCURRENCY, HANDSHAKE_TIMEOUT};
use crate::crypto::{handshake_tcp, HandshakeOutcome, HandshakeRole};
use crate::identity::NodeIdentity;
use crate::net::socket::configure_stream;

/// 完成加密认证后移交给 `ChatHub` 的连接封装
pub struct VerifiedConnection {
    pub remote_ip: IpAddr,
    pub outcome: HandshakeOutcome<OwnedReadHalf, OwnedWriteHalf>,
}

/// 本机已识别的有效 IPv4 子网接口信息
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalInterface {
    pub name: String,
    pub ip: Ipv4Addr,
    pub prefix_len: u8,
}

impl LocalInterface {
    /// 计算该网口对应的实际扫描网段 CIDR、探测主机数以及是否由大网段裁剪而来
    pub fn scan_subnet_summary(&self) -> (String, usize, bool) {
        let clamped_prefix = self.prefix_len.clamp(24, 32);
        let clamped = self.prefix_len < 24;
        if clamped_prefix == 32 {
            return (format!("{}/32", self.ip), 1, clamped);
        }
        if clamped_prefix == 31 {
            let base = Ipv4Addr::from(u32::from(self.ip) & !1u32);
            return (format!("{base}/31"), 2, clamped);
        }
        let host_bits = 32 - clamped_prefix;
        let mask = !0u32 << host_bits;
        let network = Ipv4Addr::from(u32::from(self.ip) & mask);
        let host_count = ((1u32 << host_bits) - 2) as usize;
        (format!("{network}/{clamped_prefix}"), host_count, clamped)
    }
}

/// 启动时供用户多选勾选的网口候选条目
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceCandidate {
    pub iface: LocalInterface,
    pub is_virtual: bool,
    pub scan_cidr: String,
    pub host_count: usize,
    pub clamped_from_large: bool,
    pub selected: bool,
}

impl InterfaceCandidate {
    pub fn from_interface(iface: LocalInterface) -> Self {
        let is_virtual = is_virtual_interface_name(&iface.name);
        let (scan_cidr, host_count, clamped_from_large) = iface.scan_subnet_summary();
        Self {
            iface,
            is_virtual,
            scan_cidr,
            host_count,
            clamped_from_large,
            selected: !is_virtual,
        }
    }
}

/// 判断网卡名是否属于三端常见的容器网桥、VPN 隧道或系统虚拟接口
pub fn is_virtual_interface_name(name: &str) -> bool {
    let lower = name.to_lowercase();
    const VIRTUAL_KEYWORDS: &[&str] = &[
        // Linux 容器与隧道
        "docker",
        "br-",
        "veth",
        "virbr",
        "tun",
        "tap",
        "wg",
        "tailscale",
        "cni",
        "flannel",
        "calico",
        "podman",
        "lxc",
        // macOS 特有虚拟与无线点对点接口
        "awdl",
        "llw",
        "utun",
        "gif",
        "stf",
        "anpi",
        "bridge",
        // Windows 虚拟交换机与隧道适配器
        "vethernet",
        "wsl",
        "vmware",
        "vmnet",
        "virtualbox",
        "vboxnet",
        "hyper-v",
        "tap-windows",
        "wintun",
        "teredo",
        "isatap",
        "loopback",
        "npcap",
    ];

    VIRTUAL_KEYWORDS.iter().any(|kw| lower.contains(kw))
}

/// 判断 IPv4 地址是否可用于局域网扫描（排除回环、链路本地 169.254.x.x、多播、未指定地址）
pub fn is_usable_lan_ipv4(ip: Ipv4Addr) -> bool {
    !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_unspecified()
        && !ip.is_broadcast()
        && !ip.is_multicast()
}

/// 将 IPv4 子网掩码转换为前缀长度 (0..=32)
pub fn netmask_to_prefix(mask: Ipv4Addr) -> u8 {
    u32::from(mask).leading_ones() as u8
}

/// 枚举本机全部可用于探测的外部 IPv4 网口候选（物理网卡排前且默认勾选，虚拟/隧道网卡排后默认不勾选）
pub fn list_interface_candidates() -> Vec<InterfaceCandidate> {
    let (raw_ifaces, _) = enumerate_all_ipv4_interfaces();
    let mut candidates: Vec<InterfaceCandidate> = raw_ifaces
        .into_iter()
        .map(InterfaceCandidate::from_interface)
        .collect();
    candidates.sort_by(|a, b| {
        a.is_virtual
            .cmp(&b.is_virtual)
            .then_with(|| a.iface.name.cmp(&b.iface.name))
            .then_with(|| a.iface.ip.cmp(&b.iface.ip))
    });
    candidates
}

/// 根据命令行 `--interface` 过滤条件解析默认启用的网口列表（未传过滤条件时自动选用全部物理网卡）
pub fn resolve_configured_interfaces(filters: &[String]) -> Vec<LocalInterface> {
    let candidates = list_interface_candidates();
    if filters.is_empty() {
        return candidates
            .into_iter()
            .filter(|c| !c.is_virtual)
            .map(|c| c.iface)
            .collect();
    }

    let lower_filters: Vec<String> = filters.iter().map(|f| f.to_lowercase()).collect();
    candidates
        .into_iter()
        .filter(|c| {
            let lower_name = c.iface.name.to_lowercase();
            lower_filters.iter().any(|flt| lower_name.contains(flt))
        })
        .map(|c| c.iface)
        .collect()
}

fn enumerate_all_ipv4_interfaces() -> (Vec<LocalInterface>, HashSet<Ipv4Addr>) {
    let mut usable = Vec::new();
    let mut seen_pairs = HashSet::new();
    let mut all_local_ips = HashSet::from([Ipv4Addr::LOCALHOST]);

    let Ok(addrs) = if_addrs::get_if_addrs() else {
        return (usable, all_local_ips);
    };

    for iface in addrs {
        let IfAddr::V4(ref v4) = iface.addr else {
            continue;
        };
        let ip = v4.ip;
        all_local_ips.insert(ip);

        if iface.is_loopback() || !is_usable_lan_ipv4(ip) {
            continue;
        }
        if !seen_pairs.insert((iface.name.clone(), ip)) {
            continue;
        }

        let prefix_len = netmask_to_prefix(v4.netmask);
        usable.push(LocalInterface {
            name: iface.name,
            ip,
            prefix_len,
        });
    }

    (usable, all_local_ips)
}

/// 获取用于顶栏展示的首选本机局域网 IP（优先取已选网口首项，否则回退至 127.0.0.1）
pub fn select_display_ip(selected_ifaces: &[LocalInterface]) -> Ipv4Addr {
    selected_ifaces
        .first()
        .map(|i| i.ip)
        .unwrap_or(Ipv4Addr::LOCALHOST)
}

/// 根据参考 IP 与前缀长度展开待探测主机列表
/// - `min_prefix = 24`: 自动网卡扫描时将 `/16`、`/8` 等大网段裁剪至相邻 `/24`（254 台主机）
/// - `min_prefix = 22`: 用户手动指定 `--cidr` 时最多允许单网段 `/22`（1022 台主机）
pub fn expand_ipv4_hosts(ip: Ipv4Addr, prefix_len: u8, min_prefix: u8) -> Vec<Ipv4Addr> {
    let clamped_prefix = prefix_len.clamp(min_prefix, 32);
    if clamped_prefix == 32 {
        return vec![ip];
    }
    if clamped_prefix == 31 {
        let raw = u32::from(ip);
        let base = raw & !1u32;
        return vec![Ipv4Addr::from(base), Ipv4Addr::from(base | 1)];
    }

    let host_bits = 32 - clamped_prefix;
    let mask = !0u32 << host_bits;
    let network = u32::from(ip) & mask;
    let broadcast = network | !mask;

    ((network + 1)..broadcast).map(Ipv4Addr::from).collect()
}

/// 解析形如 `192.168.1.0/24` 或单个 IP `192.168.1.50` 的目标字符串
pub fn parse_cidr_targets(cidr: &str) -> anyhow::Result<Vec<Ipv4Addr>> {
    if let Some((ip_str, prefix_str)) = cidr.split_once('/') {
        let ip = Ipv4Addr::from_str(ip_str.trim())?;
        let prefix: u8 = prefix_str.trim().parse()?;
        if prefix > 32 {
            anyhow::bail!("invalid IPv4 prefix /{prefix}");
        }
        Ok(expand_ipv4_hosts(ip, prefix, 22))
    } else {
        let ip = Ipv4Addr::from_str(cidr.trim())?;
        Ok(vec![ip])
    }
}

/// 生成单轮扫描的完整有序目标集合（基于已选网口或 `--cidr` 展开，去重并排除自身监听地址）
pub fn build_scan_targets(
    config: &AppConfig,
    selected_ifaces: &[LocalInterface],
    local_listen_port: u16,
) -> Vec<SocketAddr> {
    let (_, mut all_local_ips) = enumerate_all_ipv4_interfaces();
    for iface in selected_ifaces {
        all_local_ips.insert(iface.ip);
    }
    let mut targets = Vec::new();
    let mut seen = HashSet::new();

    let span = config.port_span.max(1);
    let loopback_ports: Vec<u16> = (0..span)
        .filter_map(|off| config.port.checked_add(off))
        .collect();

    // 1. 本机 127.0.0.1 多端口探测（方便单台电脑多终端窗口直接加入同一群聊）
    if !config.no_loopback {
        for &port in &loopback_ports {
            if port == local_listen_port {
                continue;
            }
            let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
            if seen.insert(addr) {
                targets.push(addr);
            }
        }
    }

    // 2. 确定局域网远端主机列表（手动 --cidr 优先，否则使用用户勾选的网口识别网段）
    let mut lan_hosts = Vec::new();
    if !config.cidr.is_empty() {
        for cidr in &config.cidr {
            if let Ok(hosts) = parse_cidr_targets(cidr) {
                lan_hosts.extend(hosts);
            }
        }
    } else {
        for iface in selected_ifaces {
            lan_hosts.extend(expand_ipv4_hosts(iface.ip, iface.prefix_len, 24));
        }
    }

    let remote_ports: Vec<u16> = if config.scan_all_ports {
        loopback_ports
    } else {
        vec![config.port]
    };

    for host in lan_hosts {
        for &port in &remote_ports {
            if all_local_ips.contains(&host) && port == local_listen_port {
                continue;
            }
            let addr = SocketAddr::V4(SocketAddrV4::new(host, port));
            if seen.insert(addr) {
                targets.push(addr);
            }
        }
    }

    targets
}

struct DialGuard {
    target: SocketAddr,
    set: Arc<Mutex<HashSet<SocketAddr>>>,
}

impl DialGuard {
    fn try_claim(set: &Arc<Mutex<HashSet<SocketAddr>>>, target: SocketAddr) -> Option<Self> {
        let mut guard = set.lock().ok()?;
        if !guard.insert(target) {
            return None;
        }
        Some(Self {
            target,
            set: Arc::clone(set),
        })
    }
}

impl Drop for DialGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.set.lock() {
            guard.remove(&self.target);
        }
    }
}

/// 对目标地址列表执行一次信号量限流的异步并发探测与加密握手
/// 返回本次探测中新成功建立加密握手的节点数量
pub async fn run_port_scan(
    targets: Vec<SocketAddr>,
    skip_endpoints: HashSet<SocketAddr>,
    in_flight_dials: Arc<Mutex<HashSet<SocketAddr>>>,
    identity: Arc<NodeIdentity>,
    local_listen_port: u16,
    shared_username: Arc<RwLock<String>>,
    verified_tx: mpsc::Sender<VerifiedConnection>,
) -> usize {
    let semaphore = Arc::new(Semaphore::new(DEFAULT_SCAN_CONCURRENCY));
    let mut join_set = JoinSet::new();

    for target in targets {
        if skip_endpoints.contains(&target) {
            continue;
        }
        let Some(dial_guard) = DialGuard::try_claim(&in_flight_dials, target) else {
            continue;
        };

        let sem = Arc::clone(&semaphore);
        let id = Arc::clone(&identity);
        let name_lock = Arc::clone(&shared_username);
        let tx = verified_tx.clone();

        join_set.spawn(async move {
            let _dial_guard = dial_guard;
            let Ok(_permit) = sem.acquire_owned().await else {
                return false;
            };

            let Ok(Ok(stream)) =
                tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(target)).await
            else {
                return false;
            };
            // 连接建立后释放扫描并发许可，握手本身受 800ms 超时约束
            drop(_permit);

            configure_stream(&stream);
            let remote_ip = stream.peer_addr().map(|a| a.ip()).unwrap_or(target.ip());
            let current_name = name_lock
                .read()
                .map(|g| g.clone())
                .unwrap_or_else(|_| "匿名节点".to_string());

            match handshake_tcp(
                stream,
                HandshakeRole::Initiator,
                &id,
                local_listen_port,
                &current_name,
                HANDSHAKE_TIMEOUT,
            )
            .await
            {
                Ok(outcome) => tx
                    .send(VerifiedConnection { remote_ip, outcome })
                    .await
                    .is_ok(),
                Err(_) => false,
            }
        });
    }

    let mut found = 0usize;
    while let Some(res) = join_set.join_next().await {
        if matches!(res, Ok(true)) {
            found += 1;
        }
    }
    found
}

/// 针对 PEX 发现的单个未知节点异步发起定向加密连接
pub fn spawn_direct_connect(
    target: SocketAddr,
    in_flight_dials: Arc<Mutex<HashSet<SocketAddr>>>,
    identity: Arc<NodeIdentity>,
    local_listen_port: u16,
    shared_username: Arc<RwLock<String>>,
    verified_tx: mpsc::Sender<VerifiedConnection>,
) {
    let Some(dial_guard) = DialGuard::try_claim(&in_flight_dials, target) else {
        return;
    };

    tokio::spawn(async move {
        let _dial_guard = dial_guard;
        let Ok(Ok(stream)) =
            tokio::time::timeout(CONNECT_TIMEOUT * 2, TcpStream::connect(target)).await
        else {
            return;
        };
        configure_stream(&stream);
        let remote_ip = stream.peer_addr().map(|a| a.ip()).unwrap_or(target.ip());
        let current_name = shared_username
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| "匿名节点".to_string());

        if let Ok(outcome) = handshake_tcp(
            stream,
            HandshakeRole::Initiator,
            &identity,
            local_listen_port,
            &current_name,
            HANDSHAKE_TIMEOUT,
        )
        .await
        {
            let _ = verified_tx
                .send(VerifiedConnection { remote_ip, outcome })
                .await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cross_platform_virtual_interface_filtering() {
        // Linux 虚拟网卡过滤
        assert!(is_virtual_interface_name("docker0"));
        assert!(is_virtual_interface_name("veth9a12bc"));
        assert!(is_virtual_interface_name("br-8f1203"));
        assert!(is_virtual_interface_name("tun0"));
        assert!(is_virtual_interface_name("tailscale0"));

        // macOS 系统虚拟接口过滤
        assert!(is_virtual_interface_name("awdl0"));
        assert!(is_virtual_interface_name("llw0"));
        assert!(is_virtual_interface_name("utun3"));

        // Windows 虚拟交换机过滤
        assert!(is_virtual_interface_name("vEthernet (WSL)"));
        assert!(is_virtual_interface_name("VMware Network Adapter VMnet8"));
        assert!(is_virtual_interface_name("VirtualBox Host-Only Network"));

        // 三端真实物理网卡（包括中文 Windows 友好名称）必须保留
        assert!(!is_virtual_interface_name("eth0"));
        assert!(!is_virtual_interface_name("enp3s0"));
        assert!(!is_virtual_interface_name("wlan0"));
        assert!(!is_virtual_interface_name("en0"));
        assert!(!is_virtual_interface_name("Ethernet"));
        assert!(!is_virtual_interface_name("WLAN"));
        assert!(!is_virtual_interface_name("以太网"));
        assert!(!is_virtual_interface_name("本地连接"));
    }

    #[test]
    fn test_subnet_clamping_for_large_networks() {
        // /16 大企业内网自动裁剪至本机相邻 /24 (254 个主机)
        let hosts = expand_ipv4_hosts(Ipv4Addr::new(10, 20, 30, 55), 16, 24);
        assert_eq!(hosts.len(), 254);
        assert_eq!(hosts.first().copied(), Some(Ipv4Addr::new(10, 20, 30, 1)));
        assert_eq!(hosts.last().copied(), Some(Ipv4Addr::new(10, 20, 30, 254)));

        // /29 小子网保留精确的 6 个可用主机
        let small = expand_ipv4_hosts(Ipv4Addr::new(192, 168, 1, 10), 29, 24);
        assert_eq!(small.len(), 6);
        assert_eq!(small.first().copied(), Some(Ipv4Addr::new(192, 168, 1, 9)));
        assert_eq!(small.last().copied(), Some(Ipv4Addr::new(192, 168, 1, 14)));
    }

    #[test]
    fn test_loopback_self_port_excluded() {
        let cfg = AppConfig {
            port: 17890,
            port_span: 5,
            cidr: vec!["192.168.99.10/32".to_string()],
            ..Default::default()
        };
        let targets = build_scan_targets(&cfg, &[], 17891);
        assert!(
            !targets.contains(&SocketAddr::from(([127, 0, 0, 1], 17891))),
            "must exclude own loopback listen port"
        );
        assert!(targets.contains(&SocketAddr::from(([127, 0, 0, 1], 17890))));
        assert!(targets.contains(&SocketAddr::from(([127, 0, 0, 1], 17892))));
        assert!(targets.contains(&SocketAddr::from(([192, 168, 99, 10], 17890))));
    }
}
