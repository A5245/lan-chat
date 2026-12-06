use std::net::IpAddr;

use bincode::Options;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::identity::NodeId;

/// 握手前导魔数与协议版本 ("LCHT" + v1)，用于快速识别并过滤非本工具端口并绑定至 Noise Prologue
pub const MAGIC_PROLOGUE: &[u8; 5] = b"LCHT\x01";

/// 单条序列化明文最大字节数 (32 KiB)，确保加密后远低于 Noise 单包上限 (65535B)
pub const MAX_PLAINTEXT_FRAME_LEN: usize = 32 * 1024;

/// 加密传输帧最大字节数（32 KiB 明文 + 16B Poly1305 Tag + 余量）
pub const MAX_NOISE_PACKET_LEN: usize = MAX_PLAINTEXT_FRAME_LEN + 64;

/// 单条聊天消息最大字符数限制
pub const MAX_CHAT_CHARS: usize = 4096;

/// 昵称最大字符数限制
pub const MAX_USERNAME_CHARS: usize = 32;

/// 单次 PEX 最多携带节点数
pub const MAX_PEX_PEERS: usize = 128;

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("frame exceeds maximum plaintext size ({0} bytes)")]
    FrameTooLarge(usize),
    #[error("serialization failed: {0}")]
    Codec(#[from] bincode::Error),
}

/// 节点交换 (PEX) 中的可连接端点描述
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct PeerEndpoint {
    pub ip: IpAddr,
    pub listen_port: u16,
    pub node_id: NodeId,
}

/// 加密通道内传输的业务报文定义
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Frame {
    /// 握手完成后的首包元数据交换（携带发起方随机裁决随机数以构成严格全序去重）
    Hello {
        listen_port: u16,
        username: String,
        tie_nonce: u128,
    },
    /// 运行时动态修改显示昵称通知
    NicknameUpdate { username: String },
    /// 节点交换列表，辅助网格拓扑收敛
    PeerExchange { peers: Vec<PeerEndpoint> },
    /// 统一聊天室广播消息（携带随机 msg_id 与 ttl 防环）
    Chat {
        msg_id: [u8; 16],
        sender_id: NodeId,
        username: String,
        text: String,
        timestamp_ms: u64,
        ttl: u8,
    },
    /// 保活探测请求
    Ping(u64),
    /// 保活探测响应
    Pong(u64),
}

fn bincode_options() -> impl Options {
    bincode::DefaultOptions::new()
        .with_limit(MAX_PLAINTEXT_FRAME_LEN as u64)
        .with_fixint_encoding()
        .allow_trailing_bytes()
}

impl Frame {
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        let bytes = bincode_options().serialize(self)?;
        if bytes.len() > MAX_PLAINTEXT_FRAME_LEN {
            return Err(ProtocolError::FrameTooLarge(bytes.len()));
        }
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() > MAX_PLAINTEXT_FRAME_LEN {
            return Err(ProtocolError::FrameTooLarge(bytes.len()));
        }
        let mut frame: Self = bincode_options().deserialize(bytes)?;
        frame.sanitize();
        Ok(frame)
    }

    /// 对远端传入的字符串与列表长度做防御性清洗（剔除控制字符、截断超长文本）
    pub fn sanitize(&mut self) {
        match self {
            Frame::Hello { username, .. } | Frame::NicknameUpdate { username } => {
                *username = sanitize_username(username);
            }
            Frame::PeerExchange { peers } => {
                peers.truncate(MAX_PEX_PEERS);
            }
            Frame::Chat { username, text, .. } => {
                *username = sanitize_username(username);
                *text = sanitize_chat_text(text);
            }
            Frame::Ping(_) | Frame::Pong(_) => {}
        }
    }
}

/// 清洗昵称：去除换行/控制字符，限制最大字符数，若为空则回退为“匿名节点”
pub fn sanitize_username(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_USERNAME_CHARS)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "匿名节点".to_string()
    } else {
        trimmed.to_string()
    }
}

/// 清洗聊天正文：保留普通可打印字符与制表符，去除终端转义控制序列（防 ANSI 注入）
pub fn sanitize_chat_text(raw: &str) -> String {
    raw.chars()
        .filter(|&c| c == '\t' || !c.is_control())
        .take(MAX_CHAT_CHARS)
        .collect()
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn test_frame_roundtrip_and_sanitization() {
        let raw_frame = Frame::Chat {
            msg_id: [7u8; 16],
            sender_id: NodeId([9u8; 32]),
            username: "快乐企鹅\x1b[31m\n".to_string(),
            text: "你好世界\x07\x1b[2J".to_string(),
            timestamp_ms: 1_700_000_000_000,
            ttl: 8,
        };

        let encoded = raw_frame.encode().expect("encode frame");
        let decoded = Frame::decode(&encoded).expect("decode frame");

        match decoded {
            Frame::Chat { username, text, .. } => {
                assert_eq!(username, "快乐企鹅[31m");
                assert_eq!(text, "你好世界[2J");
            }
            other => panic!("unexpected frame variant: {other:?}"),
        }
    }

    #[test]
    fn test_pex_roundtrip() {
        let pex = Frame::PeerExchange {
            peers: vec![PeerEndpoint {
                ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)),
                listen_port: 17890,
                node_id: NodeId([3u8; 32]),
            }],
        };
        let bytes = pex.encode().expect("encode pex");
        let decoded = Frame::decode(&bytes).expect("decode pex");
        assert_eq!(decoded, pex);
    }
}
