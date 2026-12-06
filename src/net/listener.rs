use std::sync::{Arc, RwLock};

use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch, Semaphore};

use crate::config::HANDSHAKE_TIMEOUT;
use crate::crypto::{handshake_tcp, HandshakeRole};
use crate::discovery::VerifiedConnection;
use crate::identity::NodeIdentity;
use crate::net::socket::configure_stream;

const MAX_CONCURRENT_INBOUND_HANDSHAKES: usize = 32;

/// 持续监听入站 TCP 连接，完成限流加密握手后移交至 `ChatHub`
pub async fn run_inbound_listener(
    listener: TcpListener,
    local_listen_port: u16,
    identity: Arc<NodeIdentity>,
    shared_username: Arc<RwLock<String>>,
    verified_tx: mpsc::Sender<VerifiedConnection>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let handshake_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_INBOUND_HANDSHAKES));

    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            accept_res = listener.accept() => {
                let Ok((stream, peer_addr)) = accept_res else {
                    continue;
                };
                configure_stream(&stream);

                let Ok(permit) = Arc::clone(&handshake_sem).try_acquire_owned() else {
                    // 入站半连接过多时直接丢弃保护进程资源
                    drop(stream);
                    continue;
                };

                let id = Arc::clone(&identity);
                let name_lock = Arc::clone(&shared_username);
                let tx = verified_tx.clone();

                tokio::spawn(async move {
                    let _permit = permit;
                    let current_name = name_lock
                        .read()
                        .map(|g| g.clone())
                        .unwrap_or_else(|_| "匿名节点".to_string());

                    if let Ok(outcome) = handshake_tcp(
                        stream,
                        HandshakeRole::Responder,
                        &id,
                        local_listen_port,
                        &current_name,
                        HANDSHAKE_TIMEOUT,
                    )
                    .await
                    {
                        let _ = tx
                            .send(VerifiedConnection {
                                remote_ip: peer_addr.ip(),
                                outcome,
                            })
                            .await;
                    }
                });
            }
        }
    }
}
