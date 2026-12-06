use std::io;
use std::sync::Arc;
use std::time::Duration;

use rand::Rng;
use snow::{HandshakeState, StatelessTransportState};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;

use crate::config::NOISE_PATTERN;
use crate::identity::{NodeId, NodeIdentity};
use crate::protocol::{
    sanitize_username, Frame, ProtocolError, MAGIC_PROLOGUE, MAX_NOISE_PACKET_LEN,
    MAX_PLAINTEXT_FRAME_LEN,
};

const MAX_HANDSHAKE_MSG_LEN: usize = 512;

/// 连接发起角色（用于双向并发建连确定性裁决）
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum HandshakeRole {
    Initiator,
    Responder,
}

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("connection closed cleanly")]
    ConnectionClosed,
    #[error("handshake timed out")]
    Timeout,
    #[error("unrecognized protocol magic or version")]
    InvalidMagic,
    #[error("invalid packet length: {0}")]
    InvalidPacketLength(usize),
    #[error("Noise crypto error: {0}")]
    Noise(#[from] snow::Error),
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),
    #[error("detected self-connection")]
    SelfConnection,
    #[error("missing peer static public key")]
    MissingRemotePublicKey,
    #[error("unexpected first frame after handshake")]
    UnexpectedFirstFrame,
    #[error("transport nonce exhausted")]
    NonceExhausted,
}

/// 完成双向加密认证与 Hello 交换后的流输出信息
pub struct HandshakeOutcome<R, W> {
    pub peer_id: NodeId,
    pub peer_listen_port: u16,
    pub peer_username: String,
    pub role: HandshakeRole,
    /// 双端完全一致的连接裁决全序键 `(initiator_id < responder_id, initiator_tie_nonce)`
    pub conn_rank: (bool, u128),
    pub reader: EncryptedReader<R>,
    pub writer: EncryptedWriter<W>,
}

/// 独立的无锁加密读取半部（天然满足 `tokio::select!` 之外的独占读取协程，无半包取消风险）
pub struct EncryptedReader<R> {
    reader: R,
    transport: Arc<StatelessTransportState>,
    rx_nonce: u64,
    cipher_buf: Vec<u8>,
    plain_buf: Vec<u8>,
}

impl<R: AsyncRead + Unpin> EncryptedReader<R> {
    pub fn new(reader: R, transport: Arc<StatelessTransportState>) -> Self {
        Self {
            reader,
            transport,
            rx_nonce: 0,
            cipher_buf: vec![0u8; MAX_NOISE_PACKET_LEN],
            plain_buf: vec![0u8; MAX_NOISE_PACKET_LEN],
        }
    }

    pub async fn recv_frame(&mut self) -> Result<Frame, CryptoError> {
        let mut len_buf = [0u8; 2];
        match self.reader.read_exact(&mut len_buf).await {
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(CryptoError::ConnectionClosed);
            }
            Err(err) => return Err(CryptoError::Io(err)),
        }

        let packet_len = u16::from_be_bytes(len_buf) as usize;
        if !(16..=MAX_NOISE_PACKET_LEN).contains(&packet_len) {
            return Err(CryptoError::InvalidPacketLength(packet_len));
        }

        self.reader
            .read_exact(&mut self.cipher_buf[..packet_len])
            .await?;

        let plain_len = self.transport.read_message(
            self.rx_nonce,
            &self.cipher_buf[..packet_len],
            &mut self.plain_buf,
        )?;

        self.rx_nonce = self
            .rx_nonce
            .checked_add(1)
            .ok_or(CryptoError::NonceExhausted)?;

        let frame = Frame::decode(&self.plain_buf[..plain_len])?;
        Ok(frame)
    }
}

/// 独立的无锁加密写入半部
pub struct EncryptedWriter<W> {
    writer: W,
    transport: Arc<StatelessTransportState>,
    tx_nonce: u64,
    cipher_buf: Vec<u8>,
}

impl<W: AsyncWrite + Unpin> EncryptedWriter<W> {
    pub fn new(writer: W, transport: Arc<StatelessTransportState>) -> Self {
        Self {
            writer,
            transport,
            tx_nonce: 0,
            cipher_buf: vec![0u8; MAX_NOISE_PACKET_LEN],
        }
    }

    pub async fn send_frame(&mut self, frame: &Frame) -> Result<(), CryptoError> {
        let plain = frame.encode()?;
        if plain.len() > MAX_PLAINTEXT_FRAME_LEN {
            return Err(CryptoError::InvalidPacketLength(plain.len()));
        }

        let cipher_len =
            self.transport
                .write_message(self.tx_nonce, &plain, &mut self.cipher_buf)?;

        self.tx_nonce = self
            .tx_nonce
            .checked_add(1)
            .ok_or(CryptoError::NonceExhausted)?;

        let len_bytes = (cipher_len as u16).to_be_bytes();
        self.writer.write_all(&len_bytes).await?;
        self.writer
            .write_all(&self.cipher_buf[..cipher_len])
            .await?;
        self.writer.flush().await?;
        Ok(())
    }
}

/// 在真实 TCP 连接上执行带超时的魔数校验、Noise_XXpsk3 握手以及首包 Hello 互换
pub async fn handshake_tcp(
    mut stream: TcpStream,
    role: HandshakeRole,
    identity: &NodeIdentity,
    local_listen_port: u16,
    local_username: &str,
    timeout_dur: Duration,
) -> Result<HandshakeOutcome<OwnedReadHalf, OwnedWriteHalf>, CryptoError> {
    tokio::time::timeout(timeout_dur, async move {
        let (peer_id, transport) = run_noise_handshake(&mut stream, role, identity).await?;
        let transport = Arc::new(transport);
        let (read_half, write_half) = stream.into_split();
        let mut reader = EncryptedReader::new(read_half, Arc::clone(&transport));
        let mut writer = EncryptedWriter::new(write_half, transport);

        let (peer_listen_port, peer_username, initiator_nonce) = exchange_hello(
            &mut reader,
            &mut writer,
            role,
            local_listen_port,
            local_username,
        )
        .await?;
        let is_preferred = match role {
            HandshakeRole::Initiator => identity.node_id < peer_id,
            HandshakeRole::Responder => peer_id < identity.node_id,
        };

        Ok(HandshakeOutcome {
            peer_id,
            peer_listen_port,
            peer_username,
            role,
            conn_rank: (is_preferred, initiator_nonce),
            reader,
            writer,
        })
    })
    .await
    .map_err(|_| CryptoError::Timeout)?
}

/// 通用流握手入口（便于使用内存 `tokio::io::duplex` 执行高覆盖率单元测试）
pub async fn handshake_generic<S>(
    mut stream: S,
    role: HandshakeRole,
    identity: &NodeIdentity,
    local_listen_port: u16,
    local_username: &str,
    timeout_dur: Duration,
) -> Result<HandshakeOutcome<tokio::io::ReadHalf<S>, tokio::io::WriteHalf<S>>, CryptoError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    tokio::time::timeout(timeout_dur, async move {
        let (peer_id, transport) = run_noise_handshake(&mut stream, role, identity).await?;
        let transport = Arc::new(transport);
        let (read_half, write_half) = tokio::io::split(stream);
        let mut reader = EncryptedReader::new(read_half, Arc::clone(&transport));
        let mut writer = EncryptedWriter::new(write_half, transport);

        let (peer_listen_port, peer_username, initiator_nonce) = exchange_hello(
            &mut reader,
            &mut writer,
            role,
            local_listen_port,
            local_username,
        )
        .await?;
        let is_preferred = match role {
            HandshakeRole::Initiator => identity.node_id < peer_id,
            HandshakeRole::Responder => peer_id < identity.node_id,
        };

        Ok(HandshakeOutcome {
            peer_id,
            peer_listen_port,
            peer_username,
            role,
            conn_rank: (is_preferred, initiator_nonce),
            reader,
            writer,
        })
    })
    .await
    .map_err(|_| CryptoError::Timeout)?
}

async fn run_noise_handshake<S>(
    stream: &mut S,
    role: HandshakeRole,
    identity: &NodeIdentity,
) -> Result<(NodeId, StatelessTransportState), CryptoError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // 1. 交换 5 字节明文协议前导头，毫秒级过滤非本工具端口（如 HTTP / SSH / SMB）
    let mut remote_magic = [0u8; 5];
    match role {
        HandshakeRole::Initiator => {
            stream.write_all(MAGIC_PROLOGUE).await?;
            stream.flush().await?;
            stream.read_exact(&mut remote_magic).await?;
            if &remote_magic != MAGIC_PROLOGUE {
                return Err(CryptoError::InvalidMagic);
            }
        }
        HandshakeRole::Responder => {
            stream.read_exact(&mut remote_magic).await?;
            if &remote_magic != MAGIC_PROLOGUE {
                return Err(CryptoError::InvalidMagic);
            }
            stream.write_all(MAGIC_PROLOGUE).await?;
            stream.flush().await?;
        }
    }

    // 2. 构建 Noise_XXpsk3 状态机（将 MAGIC_PROLOGUE 绑定至握手哈希防降级篡改）
    let builder = snow::Builder::new(NOISE_PATTERN.parse()?)
        .local_private_key(identity.private_key())
        .prologue(MAGIC_PROLOGUE)
        .psk(3, identity.psk());

    let hs = match role {
        HandshakeRole::Initiator => {
            let mut state = builder.build_initiator()?;
            // -> e
            write_handshake_msg(stream, &mut state).await?;
            // <- e, ee, s, es
            read_handshake_msg(stream, &mut state).await?;
            // 提前校验防自连
            let remote_id = extract_peer_id(&state)?;
            if remote_id == identity.node_id {
                return Err(CryptoError::SelfConnection);
            }
            // -> s, se, psk
            write_handshake_msg(stream, &mut state).await?;
            state
        }
        HandshakeRole::Responder => {
            let mut state = builder.build_responder()?;
            // -> e
            read_handshake_msg(stream, &mut state).await?;
            // <- e, ee, s, es
            write_handshake_msg(stream, &mut state).await?;
            // -> s, se, psk (此处直接校验房间口令 PSK 与对端静态公钥)
            read_handshake_msg(stream, &mut state).await?;
            state
        }
    };

    let peer_id = extract_peer_id(&hs)?;
    if peer_id == identity.node_id {
        return Err(CryptoError::SelfConnection);
    }

    let transport = hs.into_stateless_transport_mode()?;
    Ok((peer_id, transport))
}

fn extract_peer_id(hs: &HandshakeState) -> Result<NodeId, CryptoError> {
    let raw = hs
        .get_remote_static()
        .ok_or(CryptoError::MissingRemotePublicKey)?;
    NodeId::from_slice(raw).ok_or(CryptoError::MissingRemotePublicKey)
}

async fn write_handshake_msg<S>(stream: &mut S, hs: &mut HandshakeState) -> Result<(), CryptoError>
where
    S: AsyncWrite + Unpin,
{
    let mut buf = [0u8; MAX_HANDSHAKE_MSG_LEN];
    let len = hs.write_message(&[], &mut buf)?;
    stream.write_all(&(len as u16).to_be_bytes()).await?;
    stream.write_all(&buf[..len]).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_handshake_msg<S>(stream: &mut S, hs: &mut HandshakeState) -> Result<(), CryptoError>
where
    S: AsyncRead + Unpin,
{
    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf).await?;
    let len = u16::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_HANDSHAKE_MSG_LEN {
        return Err(CryptoError::InvalidPacketLength(len));
    }
    let mut buf = [0u8; MAX_HANDSHAKE_MSG_LEN];
    let mut out = [0u8; MAX_HANDSHAKE_MSG_LEN];
    stream.read_exact(&mut buf[..len]).await?;
    hs.read_message(&buf[..len], &mut out)?;
    Ok(())
}

async fn exchange_hello<R, W>(
    reader: &mut EncryptedReader<R>,
    writer: &mut EncryptedWriter<W>,
    role: HandshakeRole,
    local_listen_port: u16,
    local_username: &str,
) -> Result<(u16, String, u128), CryptoError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let local_nonce: u128 = rand::thread_rng().gen();
    let hello = Frame::Hello {
        listen_port: local_listen_port,
        username: sanitize_username(local_username),
        tie_nonce: local_nonce,
    };

    let ((), incoming) = tokio::try_join!(writer.send_frame(&hello), reader.recv_frame())?;
    match incoming {
        Frame::Hello {
            listen_port,
            username,
            tie_nonce: remote_nonce,
        } => {
            let agreed_initiator_nonce = match role {
                HandshakeRole::Initiator => local_nonce,
                HandshakeRole::Responder => remote_nonce,
            };
            Ok((
                listen_port,
                sanitize_username(&username),
                agreed_initiator_nonce,
            ))
        }
        _ => Err(CryptoError::UnexpectedFirstFrame),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_noise_handshake_and_bidirectional_frames() {
        let alice_id = NodeIdentity::generate("shared-room-key").unwrap();
        let bob_id = NodeIdentity::generate("shared-room-key").unwrap();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);

        let alice_id_clone = alice_id.clone();
        let bob_id_clone = bob_id.clone();

        let (alice_res, bob_res) = tokio::join!(
            handshake_generic(
                client_io,
                HandshakeRole::Initiator,
                &alice_id_clone,
                17890,
                "星河水豚",
                Duration::from_secs(2),
            ),
            handshake_generic(
                server_io,
                HandshakeRole::Responder,
                &bob_id_clone,
                17891,
                "快乐企鹅",
                Duration::from_secs(2),
            )
        );

        let mut alice = alice_res.expect("alice handshake");
        let mut bob = bob_res.expect("bob handshake");

        assert_eq!(alice.peer_id, bob_id.node_id);
        assert_eq!(bob.peer_id, alice_id.node_id);
        assert_eq!(alice.peer_listen_port, 17891);
        assert_eq!(bob.peer_listen_port, 17890);
        assert_eq!(alice.peer_username, "快乐企鹅");
        assert_eq!(bob.peer_username, "星河水豚");

        // 测试双向并发加密收发多帧
        let msg_a = Frame::Chat {
            msg_id: [1u8; 16],
            sender_id: alice_id.node_id,
            username: "星河水豚".to_string(),
            text: "Hello encrypted LAN!".to_string(),
            timestamp_ms: 12345,
            ttl: 8,
        };
        let msg_b = Frame::Ping(42);

        alice.writer.send_frame(&msg_a).await.unwrap();
        bob.writer.send_frame(&msg_b).await.unwrap();

        let recv_by_bob = bob.reader.recv_frame().await.unwrap();
        let recv_by_alice = alice.reader.recv_frame().await.unwrap();

        assert_eq!(recv_by_bob, msg_a);
        assert_eq!(recv_by_alice, msg_b);
    }

    #[tokio::test]
    async fn test_mismatched_psk_rejected_by_both_sides() {
        let alice_id = NodeIdentity::generate("secret-room-A").unwrap();
        let bob_id = NodeIdentity::generate("secret-room-B").unwrap();
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);

        let (alice_res, bob_res) = tokio::join!(
            handshake_generic(
                client_io,
                HandshakeRole::Initiator,
                &alice_id,
                17890,
                "Alice",
                Duration::from_millis(500),
            ),
            handshake_generic(
                server_io,
                HandshakeRole::Responder,
                &bob_id,
                17891,
                "Bob",
                Duration::from_millis(500),
            )
        );

        assert!(
            alice_res.is_err(),
            "initiator must fail when PSK mismatches"
        );
        assert!(bob_res.is_err(), "responder must fail when PSK mismatches");
    }

    #[tokio::test]
    async fn test_non_chat_service_banner_fast_reject() {
        let alice_id = NodeIdentity::generate("default").unwrap();
        let (client_io, mut fake_http_server) = tokio::io::duplex(4096);

        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; 5];
            let _ = fake_http_server.read_exact(&mut buf).await;
            let _ = fake_http_server
                .write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                .await;
        });

        let res = handshake_generic(
            client_io,
            HandshakeRole::Initiator,
            &alice_id,
            17890,
            "Scanner",
            Duration::from_millis(500),
        )
        .await;

        let _ = server_task.await;
        assert!(matches!(res, Err(CryptoError::InvalidMagic)));
    }

    #[tokio::test]
    async fn test_self_connection_rejected() {
        let same_id = NodeIdentity::generate("default").unwrap();
        let same_id_clone = same_id.clone();
        let (io_a, io_b) = tokio::io::duplex(16 * 1024);

        let (res_a, res_b) = tokio::join!(
            handshake_generic(
                io_a,
                HandshakeRole::Initiator,
                &same_id,
                17890,
                "Self",
                Duration::from_millis(500),
            ),
            handshake_generic(
                io_b,
                HandshakeRole::Responder,
                &same_id_clone,
                17890,
                "Self",
                Duration::from_millis(500),
            )
        );

        assert!(res_a.is_err());
        assert!(res_b.is_err());
    }
}
