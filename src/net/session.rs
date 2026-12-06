use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::{mpsc, watch};

use crate::config::{HEARTBEAT_INTERVAL, SESSION_TIMEOUT};
use crate::crypto::{EncryptedReader, EncryptedWriter};
use crate::identity::NodeId;
use crate::protocol::Frame;

const OUTBOUND_QUEUE_CAPACITY: usize = 256;

/// 单条加密会话向 `ChatHub` 上报的事件
#[derive(Debug)]
pub enum SessionEvent {
    FrameReceived {
        peer_id: NodeId,
        conn_seq: u64,
        frame: Frame,
    },
    Closed {
        peer_id: NodeId,
        conn_seq: u64,
    },
}

/// 由 `ChatHub` 持有的单连接控制句柄
pub struct SessionHandle {
    outbound_tx: mpsc::Sender<Frame>,
    cancel_tx: watch::Sender<bool>,
}

impl SessionHandle {
    /// 非阻塞入队待发送报文（若慢节点队列满则丢弃单帧，绝不反压拖死全局聊天室）
    pub fn send(&self, frame: Frame) -> bool {
        self.outbound_tx.try_send(frame).is_ok()
    }

    /// 主动通知读写协程立即优雅关闭
    pub fn close(&self) {
        let _ = self.cancel_tx.send(true);
    }
}

impl Drop for SessionHandle {
    fn drop(&mut self) {
        let _ = self.cancel_tx.send(true);
    }
}

/// 启动读写完全分离的单节点加密会话任务（天然规避半包 `select!` 取消安全隐患，并自带 Ping/Pong 保活）
pub fn spawn_peer_session(
    peer_id: NodeId,
    conn_seq: u64,
    mut reader: EncryptedReader<OwnedReadHalf>,
    mut writer: EncryptedWriter<OwnedWriteHalf>,
    event_tx: mpsc::Sender<SessionEvent>,
) -> SessionHandle {
    let (outbound_tx, mut outbound_rx) = mpsc::channel::<Frame>(OUTBOUND_QUEUE_CAPACITY);
    let (cancel_tx, cancel_rx) = watch::channel(false);

    let pong_tx = outbound_tx.clone();
    let mut reader_cancel = cancel_rx.clone();
    let writer_cancel_from_reader = cancel_tx.clone();

    // 独立写入协程：负责发送业务帧与定时 Ping
    tokio::spawn(async move {
        let mut cancel_rx = cancel_rx;
        let mut ping_seq = 1u64;
        let mut ticker = tokio::time::interval(HEARTBEAT_INTERVAL);
        // 首次 tick 立即返回，跳过以免刚建连立刻重复发包
        ticker.tick().await;

        loop {
            tokio::select! {
                changed = cancel_rx.changed() => {
                    if changed.is_err() || *cancel_rx.borrow() {
                        break;
                    }
                }
                maybe_frame = outbound_rx.recv() => {
                    let Some(frame) = maybe_frame else {
                        break;
                    };
                    if writer.send_frame(&frame).await.is_err() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    let ping = Frame::Ping(ping_seq);
                    ping_seq = ping_seq.wrapping_add(1);
                    if writer.send_frame(&ping).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    // 独立读取协程：独占 `EncryptedReader`，通过超时包裹实现无感空闲死连接检测
    tokio::spawn(async move {
        loop {
            tokio::select! {
                changed = reader_cancel.changed() => {
                    if changed.is_err() || *reader_cancel.borrow() {
                        break;
                    }
                }
                read_res = tokio::time::timeout(SESSION_TIMEOUT, reader.recv_frame()) => {
                    match read_res {
                        Ok(Ok(Frame::Ping(nonce))) => {
                            let _ = pong_tx.try_send(Frame::Pong(nonce));
                        }
                        Ok(Ok(Frame::Pong(_))) => {
                            // 收到 Pong 本身已刷新 SESSION_TIMEOUT 计时器
                        }
                        Ok(Ok(frame)) => {
                            if event_tx
                                .send(SessionEvent::FrameReceived {
                                    peer_id,
                                    conn_seq,
                                    frame,
                                })
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        Ok(Err(_)) | Err(_) => {
                            break;
                        }
                    }
                }
            }
        }

        let _ = writer_cancel_from_reader.send(true);
        let _ = event_tx
            .send(SessionEvent::Closed { peer_id, conn_seq })
            .await;
    });

    SessionHandle {
        outbound_tx,
        cancel_tx,
    }
}
