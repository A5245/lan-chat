use std::collections::VecDeque;

use chrono::{Local, TimeZone};
use unicode_width::UnicodeWidthChar;

use crate::crypto::HandshakeRole;
use crate::hub::{current_unix_ms, HubEvent, PeerInfo};
use crate::protocol::MAX_CHAT_CHARS;
use crate::ui::completion::{compute_slash_hint, SlashHintView};

const MAX_HISTORY_ENTRIES: usize = 2000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChatEntryKind {
    Chat {
        username: String,
        text: String,
        is_self: bool,
    },
    System(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatEntry {
    pub time_str: String,
    pub kind: ChatEntryKind,
}

/// 支持 UTF-8 / 中文宽字符对齐与单行水平滚动的输入缓冲区
#[derive(Debug, Default, Clone)]
pub struct InputBuffer {
    chars: Vec<char>,
    cursor: usize,
}

impl InputBuffer {
    pub fn is_empty(&self) -> bool {
        self.chars.is_empty()
    }

    pub fn as_string(&self) -> String {
        self.chars.iter().collect()
    }

    pub fn set_text(&mut self, text: &str) {
        self.chars = text
            .chars()
            .filter(|c| !c.is_control())
            .take(MAX_CHAT_CHARS)
            .collect();
        self.cursor = self.chars.len();
    }

    pub fn insert_char(&mut self, ch: char) {
        if ch.is_control() || self.chars.len() >= MAX_CHAT_CHARS {
            return;
        }
        self.chars.insert(self.cursor, ch);
        self.cursor += 1;
    }

    pub fn backspace(&mut self) {
        if self.cursor > 0 {
            self.cursor -= 1;
            self.chars.remove(self.cursor);
        }
    }

    pub fn delete(&mut self) {
        if self.cursor < self.chars.len() {
            self.chars.remove(self.cursor);
        }
    }

    pub fn move_left(&mut self) {
        if self.cursor > 0 {
            self.cursor -= 1;
        }
    }

    pub fn move_right(&mut self) {
        if self.cursor < self.chars.len() {
            self.cursor += 1;
        }
    }

    pub fn move_home(&mut self) {
        self.cursor = 0;
    }

    pub fn move_end(&mut self) {
        self.cursor = self.chars.len();
    }

    pub fn clear(&mut self) {
        self.chars.clear();
        self.cursor = 0;
    }

    pub fn kill_to_start(&mut self) {
        if self.cursor > 0 {
            self.chars.drain(0..self.cursor);
            self.cursor = 0;
        }
    }

    pub fn delete_prev_word(&mut self) {
        while self.cursor > 0 && self.chars[self.cursor - 1].is_whitespace() {
            self.cursor -= 1;
            self.chars.remove(self.cursor);
        }
        while self.cursor > 0 && !self.chars[self.cursor - 1].is_whitespace() {
            self.cursor -= 1;
            self.chars.remove(self.cursor);
        }
    }

    pub fn take(&mut self) -> String {
        let out: String = self.chars.drain(..).collect();
        self.cursor = 0;
        out
    }

    /// 计算适应 `available_cols` 终端列宽的可见子串以及光标相对列偏移
    pub fn visible_window(&self, available_cols: usize) -> (String, u16) {
        if available_cols == 0 {
            return (String::new(), 0);
        }

        // 为光标本身预留至少 1 列空间
        let max_prefix_cols = available_cols.saturating_sub(1);

        let mut start_idx = self.cursor;
        let mut prefix_cols = 0usize;
        while start_idx > 0 {
            let w = char_display_width(self.chars[start_idx - 1]);
            if prefix_cols + w > max_prefix_cols {
                break;
            }
            start_idx -= 1;
            prefix_cols += w;
        }

        let mut rendered = String::new();
        let mut used_cols = 0usize;
        for &ch in &self.chars[start_idx..] {
            let w = char_display_width(ch);
            if used_cols + w > available_cols {
                break;
            }
            rendered.push(ch);
            used_cols += w;
        }

        (rendered, prefix_cols as u16)
    }
}

pub fn char_display_width(ch: char) -> usize {
    UnicodeWidthChar::width(ch).unwrap_or(0)
}

pub fn format_timestamp_hm(timestamp_ms: u64) -> String {
    let secs = (timestamp_ms / 1000) as i64;
    match Local.timestamp_opt(secs, 0).single() {
        Some(dt) => dt.format("%H:%M").to_string(),
        None => Local::now().format("%H:%M").to_string(),
    }
}

/// 与终端设备完全解耦的极简 UI 视图状态
pub struct UiState {
    pub username: String,
    pub listen_endpoint: String,
    pub peer_count: usize,
    pub scanning: bool,
    pub entries: VecDeque<ChatEntry>,
    pub input: InputBuffer,
    pub candidate_index: usize,
    pub tab_cycle_prefix: Option<String>,
    pub scroll_from_bottom: usize,
    pub unread_while_scrolled: usize,
}

impl UiState {
    pub fn new(username: String, listen_endpoint: String) -> Self {
        let mut state = Self {
            username,
            listen_endpoint,
            peer_count: 0,
            scanning: true,
            entries: VecDeque::with_capacity(128),
            input: InputBuffer::default(),
            candidate_index: 0,
            tab_cycle_prefix: None,
            scroll_from_bottom: 0,
            unread_while_scrolled: 0,
        };
        state.push_system("已启用 Noise 加密通信，正在探测内网节点（输入 / 触发命令补全与候选）");
        state
    }

    /// 重置命令补全选择状态（在普通文本编辑后调用）
    pub fn reset_completion_state(&mut self) {
        self.candidate_index = 0;
        self.tab_cycle_prefix = None;
    }

    /// 获取当前输入框对应的斜杠命令候选或参数提示视图
    pub fn slash_hint_view(&self) -> SlashHintView {
        let raw = self.input.as_string();
        compute_slash_hint(&raw, self.tab_cycle_prefix.as_deref(), self.candidate_index)
    }

    pub fn push_system(&mut self, msg: impl Into<String>) {
        self.push_entry(ChatEntry {
            time_str: format_timestamp_hm(current_unix_ms()),
            kind: ChatEntryKind::System(msg.into()),
        });
    }

    fn push_entry(&mut self, entry: ChatEntry) {
        if self.entries.len() >= MAX_HISTORY_ENTRIES {
            self.entries.pop_front();
        }
        let is_self_chat = matches!(entry.kind, ChatEntryKind::Chat { is_self: true, .. });
        self.entries.push_back(entry);

        if self.scroll_from_bottom > 0 && !is_self_chat {
            self.scroll_from_bottom = self.scroll_from_bottom.saturating_add(1);
            self.unread_while_scrolled = self.unread_while_scrolled.saturating_add(1);
        }
    }

    pub fn scroll_up(&mut self, lines: usize) {
        self.scroll_from_bottom = self.scroll_from_bottom.saturating_add(lines);
    }

    pub fn scroll_down(&mut self, lines: usize) {
        self.scroll_from_bottom = self.scroll_from_bottom.saturating_sub(lines);
        if self.scroll_from_bottom == 0 {
            self.unread_while_scrolled = 0;
        }
    }

    pub fn snap_to_bottom(&mut self) {
        self.scroll_from_bottom = 0;
        self.unread_while_scrolled = 0;
    }

    pub fn clear_history(&mut self) {
        self.entries.clear();
        self.snap_to_bottom();
    }

    pub fn apply_hub_event(&mut self, event: HubEvent) {
        match event {
            HubEvent::Message {
                username,
                text,
                timestamp_ms,
                is_self,
            } => {
                if is_self {
                    self.snap_to_bottom();
                }
                self.push_entry(ChatEntry {
                    time_str: format_timestamp_hm(timestamp_ms),
                    kind: ChatEntryKind::Chat {
                        username,
                        text,
                        is_self,
                    },
                });
            }
            HubEvent::PeerConnected {
                username,
                addr,
                peer_count,
            } => {
                self.peer_count = peer_count;
                self.push_system(format!("* 已加密连接 @{username} ({addr})"));
            }
            HubEvent::PeerDisconnected {
                username,
                addr,
                peer_count,
            } => {
                self.peer_count = peer_count;
                self.push_system(format!("* 节点离线 @{username} ({addr})"));
            }
            HubEvent::ScanStatus {
                scanning,
                peer_count,
            } => {
                self.scanning = scanning;
                self.peer_count = peer_count;
            }
            HubEvent::NicknameChanged { new_username } => {
                self.username = new_username;
            }
            HubEvent::PeerList(peers) => {
                self.format_peer_list(&peers);
            }
            HubEvent::SystemInfo(info) => {
                self.push_system(format!("* {info}"));
            }
        }
    }

    fn format_peer_list(&mut self, peers: &[PeerInfo]) {
        if peers.is_empty() {
            self.push_system("* 当前暂无直连节点（输入 /scan 立即重新探测）");
            return;
        }
        self.push_system(format!("* 当前已加密直连节点 ({}):", peers.len()));
        for p in peers {
            let dir = match p.role {
                HandshakeRole::Initiator => "出站",
                HandshakeRole::Responder => "入站",
            };
            self.push_system(format!(
                "  · @{}  {}  [id:{} · {}]",
                p.username,
                p.listen_addr,
                p.node_id.short_hex(),
                dir
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cjk_input_editing_and_horizontal_scroll() {
        let mut buf = InputBuffer::default();
        for ch in "你好世界Rust内网聊天".chars() {
            buf.insert_char(ch);
        }

        // 在仅有 10 列宽度的窄视口下，光标不能越界，且可见子串总宽度 <= 10
        let (vis, cursor_col) = buf.visible_window(10);
        let width: usize = vis.chars().map(char_display_width).sum();
        assert!(width <= 10);
        assert!(cursor_col < 10);

        buf.move_left();
        buf.move_left();
        buf.backspace(); // 删除 '网'
        assert_eq!(buf.take(), "你好世界Rust内聊天");
        assert!(buf.is_empty());
    }

    #[test]
    fn test_scroll_lock_and_unread_counter() {
        let mut state = UiState::new("极速水豚".to_string(), "127.0.0.1:17890".to_string());
        state.scroll_up(3);
        assert_eq!(state.scroll_from_bottom, 3);

        state.apply_hub_event(HubEvent::Message {
            username: "快乐企鹅".to_string(),
            text: "新消息".to_string(),
            timestamp_ms: 1_700_000_000_000,
            is_self: false,
        });
        assert_eq!(state.unread_while_scrolled, 1);
        assert_eq!(state.scroll_from_bottom, 4);

        state.snap_to_bottom();
        assert_eq!(state.unread_while_scrolled, 0);
        assert_eq!(state.scroll_from_bottom, 0);
    }
}
