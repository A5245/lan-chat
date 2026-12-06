use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;
use unicode_width::UnicodeWidthStr;

use crate::discovery::{list_interface_candidates, InterfaceCandidate, LocalInterface};
use crate::ui::state::char_display_width;

/// 启动网口多选器交互动作结果
#[derive(Debug, PartialEq, Eq)]
pub enum SelectorAction {
    Noop,
    Redraw,
    Confirm(Vec<LocalInterface>),
    Cancel,
}

/// 启动时多选网口与网段识别状态机
#[derive(Debug, Clone)]
pub struct InterfaceSelectorState {
    pub username: String,
    pub listen_port: u16,
    pub port_span: u16,
    pub base_port: u16,
    pub loopback_enabled: bool,
    pub candidates: Vec<InterfaceCandidate>,
    pub cursor: usize,
}

impl InterfaceSelectorState {
    pub fn new(
        username: String,
        listen_port: u16,
        base_port: u16,
        port_span: u16,
        loopback_enabled: bool,
        candidates: Vec<InterfaceCandidate>,
    ) -> Self {
        Self {
            username,
            listen_port,
            port_span,
            base_port,
            loopback_enabled,
            candidates,
            cursor: 0,
        }
    }

    pub fn move_up(&mut self) {
        if self.candidates.is_empty() {
            return;
        }
        if self.cursor == 0 {
            self.cursor = self.candidates.len() - 1;
        } else {
            self.cursor -= 1;
        }
    }

    pub fn move_down(&mut self) {
        if self.candidates.is_empty() {
            return;
        }
        self.cursor = (self.cursor + 1) % self.candidates.len();
    }

    pub fn toggle_current(&mut self) {
        if let Some(item) = self.candidates.get_mut(self.cursor) {
            item.selected = !item.selected;
        }
    }

    pub fn toggle_all(&mut self) {
        if self.candidates.is_empty() {
            return;
        }
        let all_selected = self.candidates.iter().all(|c| c.selected);
        let next_val = !all_selected;
        for c in &mut self.candidates {
            c.selected = next_val;
        }
    }

    /// 重新枚举本机网口并保留此前同名同 IP 条目的勾选状态
    pub fn refresh_from_os(&mut self) {
        let previous = std::mem::take(&mut self.candidates);
        let mut fresh = list_interface_candidates();
        for item in &mut fresh {
            if let Some(prev) = previous
                .iter()
                .find(|p| p.iface.name == item.iface.name && p.iface.ip == item.iface.ip)
            {
                item.selected = prev.selected;
            }
        }
        self.candidates = fresh;
        if self.cursor >= self.candidates.len() {
            self.cursor = self.candidates.len().saturating_sub(1);
        }
    }

    pub fn selected_interfaces(&self) -> Vec<LocalInterface> {
        self.candidates
            .iter()
            .filter(|c| c.selected)
            .map(|c| c.iface.clone())
            .collect()
    }

    pub fn selected_stats(&self) -> (usize, usize) {
        let mut count = 0usize;
        let mut hosts = 0usize;
        for c in &self.candidates {
            if c.selected {
                count += 1;
                hosts = hosts.saturating_add(c.host_count);
            }
        }
        (count, hosts)
    }
}

/// 处理启动网口选择器的按键事件（严格仅响应 `KeyEventKind::Press` 以兼容 Windows）
pub fn handle_selector_key(key: KeyEvent, state: &mut InterfaceSelectorState) -> SelectorAction {
    if key.kind != KeyEventKind::Press {
        return SelectorAction::Noop;
    }

    if key.modifiers.contains(KeyModifiers::CONTROL) {
        if let KeyCode::Char('c') | KeyCode::Char('d') = key.code {
            return SelectorAction::Cancel;
        }
    }

    match key.code {
        KeyCode::Up | KeyCode::Char('k') | KeyCode::Char('K') => {
            state.move_up();
            SelectorAction::Redraw
        }
        KeyCode::Down | KeyCode::Char('j') | KeyCode::Char('J') => {
            state.move_down();
            SelectorAction::Redraw
        }
        KeyCode::Char(' ') => {
            state.toggle_current();
            SelectorAction::Redraw
        }
        KeyCode::Char('a') | KeyCode::Char('A') => {
            state.toggle_all();
            SelectorAction::Redraw
        }
        KeyCode::Char('r') | KeyCode::Char('R') => {
            state.refresh_from_os();
            SelectorAction::Redraw
        }
        KeyCode::Enter => SelectorAction::Confirm(state.selected_interfaces()),
        KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('Q') => SelectorAction::Cancel,
        _ => SelectorAction::Noop,
    }
}

/// 绘制极简无边框网口多选与网段识别界面
pub fn draw_interface_selector(frame: &mut Frame, state: &InterfaceSelectorState) {
    let area = frame.area();
    if area.width == 0 || area.height == 0 {
        return;
    }

    if area.height < 5 {
        let text = format!(
            " 选择网口 ({} 已选) · Space 勾选 · Enter 进入 ",
            state.selected_stats().0
        );
        frame.render_widget(
            Paragraph::new(truncate_str(&text, area.width as usize)),
            area,
        );
        return;
    }

    let chunks = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(1),
        Constraint::Length(2),
    ])
    .split(area);

    render_selector_header(frame, chunks[0], state);
    render_selector_body(frame, chunks[1], state);
    render_selector_footer(frame, chunks[2]);
}

fn render_selector_header(frame: &mut Frame, area: Rect, state: &InterfaceSelectorState) {
    let width = area.width as usize;
    let left = " LCHT [加密]  启动网口选择 · 自动识别探测网段";
    let right = format!("@{} (监听端口 {}) ", state.username, state.listen_port);

    let left_w = UnicodeWidthStr::width(left);
    let right_w = UnicodeWidthStr::width(right.as_str());
    let bar_style = Style::default().bg(Color::DarkGray).fg(Color::White);

    let line = if left_w + right_w < width {
        let pad = " ".repeat(width - left_w - right_w);
        Line::from(vec![
            Span::styled(left, bar_style.add_modifier(Modifier::BOLD)),
            Span::styled(pad, bar_style),
            Span::styled(right, bar_style.fg(Color::Cyan)),
        ])
    } else {
        let t = truncate_str(left, width);
        let used = UnicodeWidthStr::width(t.as_str());
        Line::from(Span::styled(
            format!("{t}{}", " ".repeat(width.saturating_sub(used))),
            bar_style.add_modifier(Modifier::BOLD),
        ))
    };

    frame.render_widget(Paragraph::new(line), area);
}

fn render_selector_body(frame: &mut Frame, area: Rect, state: &InterfaceSelectorState) {
    let width = area.width as usize;
    let height = area.height as usize;
    if width == 0 || height == 0 {
        return;
    }

    let mut lines: Vec<Line<'static>> = Vec::new();
    lines.push(Line::raw(""));
    lines.push(Line::from(Span::styled(
        " 请勾选用于内网端口探测的网口（支持多选，物理网卡已默认勾选）：",
        Style::default().fg(Color::Gray),
    )));
    lines.push(Line::raw(""));

    let reserved_lines = 6usize;
    let max_list_rows = height.saturating_sub(reserved_lines).max(1);

    if state.candidates.is_empty() {
        lines.push(Line::from(Span::styled(
            "   (未检测到活动的外部局域网 IPv4 网口，按 R 重新检测，或直接按 Enter 仅使用回环模式进入)",
            Style::default().fg(Color::Yellow),
        )));
    } else {
        let total = state.candidates.len();
        let start = if total <= max_list_rows || state.cursor < max_list_rows / 2 {
            0
        } else {
            (state.cursor - max_list_rows / 2).min(total - max_list_rows)
        };
        let end = (start + max_list_rows).min(total);

        for (idx, item) in state.candidates[start..end].iter().enumerate() {
            let real_idx = start + idx;
            let is_focused = real_idx == state.cursor;

            let pointer = if is_focused { " ▸ " } else { "   " };
            let check = if item.selected { "[✓] " } else { "[ ] " };
            let local_ip_cidr = format!("{}/{}", item.iface.ip, item.iface.prefix_len);

            let mut tags = Vec::new();
            tags.push(format!("{} 主机", item.host_count));
            if item.clamped_from_large {
                tags.push(format!("由 /{} 裁剪", item.iface.prefix_len));
            }
            if item.is_virtual {
                tags.push("虚拟/隧道".to_string());
            }
            let meta_suffix = format!(" ({})", tags.join(" · "));

            let row_bg = if is_focused {
                Style::default().bg(Color::DarkGray)
            } else {
                Style::default()
            };
            let check_style = if item.selected {
                row_bg.fg(Color::LightGreen).add_modifier(Modifier::BOLD)
            } else {
                row_bg.fg(Color::DarkGray)
            };
            let name_style = if is_focused {
                row_bg.fg(Color::Cyan).add_modifier(Modifier::BOLD)
            } else if item.is_virtual {
                row_bg.fg(Color::DarkGray)
            } else {
                row_bg.fg(Color::White)
            };
            let cidr_style = if item.selected {
                row_bg.fg(Color::Yellow)
            } else {
                row_bg.fg(Color::DarkGray)
            };
            let dim_style = row_bg.fg(Color::Gray);

            let name_padded = pad_or_truncate(&item.iface.name, 14);
            let ip_padded = pad_or_truncate(&local_ip_cidr, 18);

            lines.push(Line::from(vec![
                Span::styled(pointer, name_style),
                Span::styled(check, check_style),
                Span::styled(name_padded, name_style),
                Span::styled(format!("  本机 {ip_padded}  -> 探测网段 "), dim_style),
                Span::styled(item.scan_cidr.clone(), cidr_style),
                Span::styled(meta_suffix, row_bg.fg(Color::DarkGray)),
            ]));
        }
    }

    lines.push(Line::raw(""));
    let (sel_count, sel_hosts) = state.selected_stats();
    let lo_desc = if state.loopback_enabled {
        let end_port = state
            .base_port
            .saturating_add(state.port_span.saturating_sub(1));
        format!("本机回环 127.0.0.1:{}..={end_port} 已启用", state.base_port)
    } else {
        "本机回环探测已禁用".to_string()
    };
    lines.push(Line::from(Span::styled(
        format!(" * 已选 {sel_count} 个外部网口（共 {sel_hosts} 个局域网目标 IP） · {lo_desc}"),
        Style::default().fg(Color::DarkGray),
    )));

    frame.render_widget(Paragraph::new(lines), area);
}

fn render_selector_footer(frame: &mut Frame, area: Rect) {
    let width = area.width as usize;
    let rows = Layout::vertical([Constraint::Length(1), Constraint::Length(1)]).split(area);
    let rule = Line::from(Span::styled(
        format!(" {}", "─".repeat(width.saturating_sub(1))),
        Style::default().fg(Color::DarkGray),
    ));
    let keys = Line::from(vec![
        Span::styled(" ↑/↓", Style::default().fg(Color::Cyan)),
        Span::styled(" 移动  ", Style::default().fg(Color::DarkGray)),
        Span::styled("Space", Style::default().fg(Color::Cyan)),
        Span::styled(" 勾选/取消  ", Style::default().fg(Color::DarkGray)),
        Span::styled("A", Style::default().fg(Color::Cyan)),
        Span::styled(" 全选  ", Style::default().fg(Color::DarkGray)),
        Span::styled("R", Style::default().fg(Color::Cyan)),
        Span::styled(" 刷新  ", Style::default().fg(Color::DarkGray)),
        Span::styled(
            "Enter",
            Style::default()
                .fg(Color::LightGreen)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(" 确认进入聊天  ", Style::default().fg(Color::DarkGray)),
        Span::styled("Esc/Q", Style::default().fg(Color::Yellow)),
        Span::styled(" 退出", Style::default().fg(Color::DarkGray)),
    ]);

    frame.render_widget(Paragraph::new(rule), rows[0]);
    frame.render_widget(Paragraph::new(keys), rows[1]);
}

fn pad_or_truncate(s: &str, target_cols: usize) -> String {
    let t = truncate_str(s, target_cols);
    let used = UnicodeWidthStr::width(t.as_str());
    format!("{t}{}", " ".repeat(target_cols.saturating_sub(used)))
}

fn truncate_str(s: &str, max_cols: usize) -> String {
    let mut out = String::new();
    let mut cols = 0usize;
    for ch in s.chars() {
        let w = char_display_width(ch);
        if cols + w > max_cols {
            break;
        }
        out.push(ch);
        cols += w;
    }
    out
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    fn sample_candidates() -> Vec<InterfaceCandidate> {
        vec![
            InterfaceCandidate::from_interface(LocalInterface {
                name: "wlan0".to_string(),
                ip: Ipv4Addr::new(192, 168, 1, 23),
                prefix_len: 24,
            }),
            InterfaceCandidate::from_interface(LocalInterface {
                name: "eth0".to_string(),
                ip: Ipv4Addr::new(10, 0, 8, 15),
                prefix_len: 16,
            }),
            InterfaceCandidate::from_interface(LocalInterface {
                name: "docker0".to_string(),
                ip: Ipv4Addr::new(172, 17, 0, 1),
                prefix_len: 16,
            }),
        ]
    }

    #[test]
    fn test_selector_default_and_multi_toggle() {
        let mut state = InterfaceSelectorState::new(
            "星河水豚".to_string(),
            17890,
            17890,
            5,
            true,
            sample_candidates(),
        );

        // 默认勾选 2 张物理网卡 (wlan0, eth0)，不勾选虚拟网卡 (docker0)
        assert_eq!(state.selected_interfaces().len(), 2);
        assert_eq!(state.candidates[0].scan_cidr, "192.168.1.0/24");
        assert_eq!(state.candidates[1].scan_cidr, "10.0.8.0/24");
        assert!(state.candidates[1].clamped_from_large);
        assert!(!state.candidates[2].selected);

        // 移动到底部勾选 docker0，实现三网口多选
        let down = KeyEvent::new(KeyCode::Down, KeyModifiers::NONE);
        let space = KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE);
        handle_selector_key(down, &mut state);
        handle_selector_key(down, &mut state);
        handle_selector_key(space, &mut state);
        assert_eq!(state.selected_interfaces().len(), 3);

        // 按 A 全部取消，再按 A 全选
        let key_a = KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE);
        handle_selector_key(key_a, &mut state);
        assert_eq!(state.selected_interfaces().len(), 0);
        handle_selector_key(key_a, &mut state);
        assert_eq!(state.selected_interfaces().len(), 3);

        // 按 Enter 确认输出已选网口列表
        let enter = KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE);
        match handle_selector_key(enter, &mut state) {
            SelectorAction::Confirm(list) => assert_eq!(list.len(), 3),
            other => panic!("expected Confirm, got {other:?}"),
        }
    }
}
