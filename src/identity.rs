use std::fmt;

use blake2::{Blake2s256, Digest};
use rand::seq::SliceRandom;
use serde::{Deserialize, Serialize};

use crate::config::NOISE_PATTERN;

const ADJECTIVES: &[&str] = &[
    "星河", "极速", "微风", "量子", "暗夜", "晴空", "疾风", "琥珀", "冰川", "赤焰", "迷雾", "闪电",
    "云端", "深海", "森林", "追光", "澄澈", "幻影", "破晓", "静谧",
];

const ANIMALS: &[&str] = &[
    "水豚",
    "企鹅",
    "猎鹰",
    "山猫",
    "树懒",
    "白熊",
    "蓝鲸",
    "雪豹",
    "松鼠",
    "海獭",
    "猫头鹰",
    "银狐",
    "浣熊",
    "刺猬",
    "飞鱼",
    "麋鹿",
    "海豚",
    "游隼",
    "白鹭",
    "云雀",
];

/// 节点唯一密码学路由身份（32 字节 X25519 静态公钥）
/// 与用户显示昵称彻底解耦，用于连接冲突裁决、节点交换和防自连
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct NodeId(pub [u8; 32]);

impl NodeId {
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 32 {
            return None;
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(bytes);
        Some(Self(arr))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// 返回前 4 字节的十六进制短指纹（仅用于 `/peers` 诊断展示）
    pub fn short_hex(&self) -> String {
        format!(
            "{:02x}{:02x}{:02x}{:02x}",
            self.0[0], self.0[1], self.0[2], self.0[3]
        )
    }
}

impl fmt::Debug for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NodeId({})", self.short_hex())
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.short_hex())
    }
}

/// 本机运行时密钥身份
#[derive(Clone)]
pub struct NodeIdentity {
    pub node_id: NodeId,
    private_key: Vec<u8>,
    psk: [u8; 32],
}

impl NodeIdentity {
    /// 生成新的内存临时 X25519 密钥对并派生房间 PSK
    pub fn generate(room_secret: &str) -> anyhow::Result<Self> {
        let builder = snow::Builder::new(NOISE_PATTERN.parse()?);
        let keypair = builder.generate_keypair()?;
        let node_id = NodeId::from_slice(&keypair.public)
            .ok_or_else(|| anyhow::anyhow!("generated public key length mismatch"))?;
        let psk = derive_psk(room_secret);

        Ok(Self {
            node_id,
            private_key: keypair.private,
            psk,
        })
    }

    pub fn private_key(&self) -> &[u8] {
        &self.private_key
    }

    pub fn psk(&self) -> &[u8; 32] {
        &self.psk
    }
}

/// 通过 BLAKE2s-256 将任意长度房间口令派生为 32 字节 Noise PSK
pub fn derive_psk(secret: &str) -> [u8; 32] {
    let mut hasher = Blake2s256::new();
    hasher.update(b"LCHT-NOISE-PSK-V1:");
    hasher.update(secret.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// 本地随机生成易读中文昵称（无需全局唯一性校验，支持重名）
pub fn generate_random_username() -> String {
    let mut rng = rand::thread_rng();
    let adj = ADJECTIVES.choose(&mut rng).copied().unwrap_or("极速");
    let animal = ANIMALS.choose(&mut rng).copied().unwrap_or("水豚");
    format!("{adj}{animal}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_identity_and_psk_determinism() {
        let id1 = NodeIdentity::generate("room-alpha").expect("generate id1");
        let id2 = NodeIdentity::generate("room-alpha").expect("generate id2");
        let id3 = NodeIdentity::generate("room-beta").expect("generate id3");

        assert_ne!(
            id1.node_id, id2.node_id,
            "ephemeral node IDs must be unique"
        );
        assert_eq!(
            id1.psk(),
            id2.psk(),
            "same secret must derive identical PSK"
        );
        assert_ne!(
            id1.psk(),
            id3.psk(),
            "different secrets must derive different PSKs"
        );
    }

    #[test]
    fn test_generate_random_username_non_empty() {
        for _ in 0..20 {
            let name = generate_random_username();
            assert!(!name.is_empty());
            assert!(name.chars().count() >= 3);
        }
    }
}
