use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpListener, TcpStream};

/// 跨平台安全绑定单个 IPv4 TCP 监听端口：
/// - Unix (Linux / macOS): 启用 `SO_REUSEADDR` 以复用 `TIME_WAIT` 端口（活跃监听仍正常返回 `AddrInUse`）
/// - Windows: 禁用 `SO_REUSEADDR` 以防止多进程劫持同一活跃端口，确保多实例自动顺延生效
pub fn bind_tcp_listener(ip: Ipv4Addr, port: u16) -> io::Result<TcpListener> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;

    #[cfg(unix)]
    socket.set_reuse_address(true)?;

    #[cfg(windows)]
    socket.set_reuse_address(false)?;

    socket.set_nonblocking(true)?;
    let addr = SocketAddr::V4(SocketAddrV4::new(ip, port));
    socket.bind(&addr.into())?;
    socket.listen(128)?;

    let std_listener: std::net::TcpListener = socket.into();
    TcpListener::from_std(std_listener)
}

/// 在 `[base_port, base_port + span)` 区间内依次尝试绑定首个可用端口
pub fn bind_listener_in_range(
    ip: Ipv4Addr,
    base_port: u16,
    span: u16,
) -> io::Result<(TcpListener, u16)> {
    let count = span.max(1);
    let mut last_err = None;

    for offset in 0..count {
        let Some(port) = base_port.checked_add(offset) else {
            break;
        };
        match bind_tcp_listener(ip, port) {
            Ok(listener) => {
                let actual_port = listener.local_addr()?.port();
                return Ok((listener, actual_port));
            }
            Err(err) => {
                last_err = Some(err);
            }
        }
    }

    Err(last_err
        .unwrap_or_else(|| io::Error::new(io::ErrorKind::AddrInUse, "no available port in range")))
}

/// 为已建立的 TCP 连接启用低延迟参数 (`TCP_NODELAY`)
pub fn configure_stream(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_bind_fallback_to_next_port() {
        // 使用端口 0 先由内核分配一个高端口，再测试同端口占用顺延
        let (first, bound_port) =
            bind_listener_in_range(Ipv4Addr::LOCALHOST, 29180, 5).expect("bind first listener");
        let (_second, second_port) = bind_listener_in_range(Ipv4Addr::LOCALHOST, bound_port, 5)
            .expect("bind second listener with fallback");

        assert!(
            second_port > bound_port,
            "second instance must advance past occupied port ({bound_port} -> {second_port})"
        );
        drop(first);
    }
}
