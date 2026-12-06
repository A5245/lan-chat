use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;
use unicode_width::UnicodeWidthStr;

use crate::ui::completion::{SlashCommandSpec, SlashHintView};
use crate::ui::state::{char_display_width, ChatEntry, ChatEntryKind, UiState};

const CONTINUATION_INDENT: &str = "        ";
const CONTINUATION_INDENT_COLS: usize = 8;

/// 全宽无边框极简界面绘制器（输入 `/` 时在输入栏上方无框内联展开命令候选列表）
pub fn draw_minimal_ui(frame: &mut Frame, state: &mut UiState) {
    let area = frame.area();
    if area.width == 0 || area.height == 0 {
        return;
    }

    // 极小窗口自适应降级：高度不足 5 行时折叠顶栏与候选框，仅保留消息区与输入行
    if area.height < 5 {
        if area.height == 1 {
            render_prompt_line(frame, area, state);
            return;
        }
        let chunks = Layout::vertical([Constraint::Min(1), Constraint::Length(1)]).split(area);
        render_messages(frame, chunks[0], state);
        render_prompt_line(frame, chunks[1], state);
        return;
    }

    let hint_view = state.slash_hint_view();
    let max_popup_rows = (area.height as usize).saturating_sub(5);
    let desired_hint_rows = match &hint_view {
        SlashHintView::None => 0,
        SlashHintView::ArgumentHint(_) => usize::from(max_popup_rows >= 1),
        SlashHintView::Candidates { items, .. } => {
            if max_popup_rows == 0 {
                0
            } else if items.is_empty() {
                1
            } else {
                items.len().min(max_popup_rows)
            }
        }
    };

    if desired_hint_rows == 0 {
        let chunks = Layout::vertical([
            Constraint::Length(1),
            Constraint::Min(1),
            Constraint::Length(2),
        ])
        .split(area);

        render_header(frame, chunks[0], state);
        render_messages(frame, chunks[1], state);
        render_bottom_bar(frame, chunks[2], state, false);
    } else {
        let chunks = Layout::vertical([
            Constraint::Length(1),
            Constraint::Min(1),
            Constraint::Length(desired_hint_rows as u16),
            Constraint::Length(2),
        ])
        .split(area);

        render_header(frame, chunks[0], state);
        render_messages(frame, chunks[1], state);
        render_slash_hint_panel(frame, chunks[2], &hint_view);
        let is_candidates =
            matches!(hint_view, SlashHintView::Candidates { ref items, .. } if !items.is_empty());
        render_bottom_bar(frame, chunks[3], state, is_candidates);
    }
}

fn render_header(frame: &mut Frame, area: Rect, state: &UiState) {
    let total_width = area.width as usize;
    let left = format!(
        " LCHT [加密]  @{} ({})",
        state.username, state.listen_endpoint
    );
    let right = if state.scanning {
        format!("◌ 探测中 · {} 在线 ", state.peer_count)
    } else if state.peer_count > 0 {
        format!("● {} 节点在线 ", state.peer_count)
    } else {
        "○ 等待节点接入 ".to_string()
    };

    let left_w = UnicodeWidthStr::width(left.as_str());
    let right_w = UnicodeWidthStr::width(right.as_str());

    let bar_style = Style::default().bg(Color::DarkGray).fg(Color::White);
    let right_color = if state.scanning {
        Color::Yellow
    } else if state.peer_count > 0 {
        Color::LightGreen
    } else {
        Color::Gray
    };

    let line = if left_w + right_w < total_width {
        let pad = " ".repeat(total_width - left_w - right_w);
        Line::from(vec![
            Span::styled(left, bar_style.add_modifier(Modifier::BOLD)),
            Span::styled(pad, bar_style),
            Span::styled(right, bar_style.fg(right_color)),
        ])
    } else {
        let truncated = truncate_to_width(&left, total_width);
        let used = UnicodeWidthStr::width(truncated.as_str());
        let pad = " ".repeat(total_width.saturating_sub(used));
        Line::from(vec![Span::styled(
            format!("{truncated}{pad}"),
            bar_style.add_modifier(Modifier::BOLD),
        )])
    };

    frame.render_widget(Paragraph::new(line), area);
}

fn render_messages(frame: &mut Frame, area: Rect, state: &mut UiState) {
    let width = area.width as usize;
    let height = area.height as usize;
    if width == 0 || height == 0 {
        return;
    }

    let mut all_lines: Vec<Line<'static>> = Vec::with_capacity(state.entries.len());
    for entry in &state.entries {
        wrap_entry_lines(entry, width, &mut all_lines);
    }

    let max_scroll = all_lines.len().saturating_sub(height);
    if state.scroll_from_bottom > max_scroll {
        state.scroll_from_bottom = max_scroll;
        if state.scroll_from_bottom == 0 {
            state.unread_while_scrolled = 0;
        }
    }

    let end = all_lines.len().saturating_sub(state.scroll_from_bottom);
    let start = end.saturating_sub(height);
    let visible: Vec<Line<'static>> = all_lines[start..end].to_vec();

    frame.render_widget(Paragraph::new(visible), area);
}

fn render_slash_hint_panel(frame: &mut Frame, area: Rect, hint_view: &SlashHintView) {
    let max_rows = area.height as usize;
    if max_rows == 0 || area.width == 0 {
        return;
    }

    match hint_view {
        SlashHintView::None => {}
        SlashHintView::ArgumentHint(spec) => {
            let arg = spec.arg_hint.unwrap_or("");
            let line = Line::from(vec![
                Span::styled("   参数提示: ", Style::default().fg(Color::DarkGray)),
                Span::styled(
                    format!("{} {arg}", spec.name),
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!("  — {}", spec.description),
                    Style::default().fg(Color::Gray),
                ),
            ]);
            frame.render_widget(Paragraph::new(line), area);
        }
        SlashHintView::Candidates { items, selected } => {
            if items.is_empty() {
                let line = Line::from(Span::styled(
                    "   无匹配斜杠命令（按 Esc 清空，或输入 /help 查看全部命令）",
                    Style::default().fg(Color::Yellow),
                ));
                frame.render_widget(Paragraph::new(line), area);
                return;
            }

            let total = items.len();
            let start = if total <= max_rows || *selected < max_rows / 2 {
                0
            } else {
                (*selected - max_rows / 2).min(total - max_rows)
            };
            let end = (start + max_rows).min(total);

            let lines: Vec<Line<'static>> = items[start..end]
                .iter()
                .enumerate()
                .map(|(offset, spec)| format_candidate_row(spec, start + offset == *selected))
                .collect();

            frame.render_widget(Paragraph::new(lines), area);
        }
    }
}

fn format_candidate_row(spec: &SlashCommandSpec, active: bool) -> Line<'static> {
    let base = if active {
        Style::default().bg(Color::DarkGray)
    } else {
        Style::default()
    };
    let indicator = if active { " ▸ " } else { "   " };
    let cmd_with_arg = match spec.arg_hint {
        Some(arg) => format!("{} {arg}", spec.name),
        None => spec.name.to_string(),
    };
    let cmd_padded = pad_to_cols(&cmd_with_arg, 16);
    let alias_padded = pad_to_cols(&spec.alias_display(), 12);

    let cmd_style = if active {
        base.fg(Color::Cyan).add_modifier(Modifier::BOLD)
    } else {
        base.fg(Color::White)
    };
    let alias_style = base.fg(Color::DarkGray);
    let desc_style = if active {
        base.fg(Color::White)
    } else {
        base.fg(Color::Gray)
    };

    Line::from(vec![
        Span::styled(indicator, cmd_style),
        Span::styled(cmd_padded, cmd_style),
        Span::styled(alias_padded, alias_style),
        Span::styled(spec.description, desc_style),
    ])
}

fn render_bottom_bar(frame: &mut Frame, area: Rect, state: &UiState, candidates_active: bool) {
    let rows = Layout::vertical([Constraint::Length(1), Constraint::Length(1)]).split(area);
    render_separator_line(frame, rows[0], state, candidates_active);
    render_prompt_line(frame, rows[1], state);
}

fn render_separator_line(frame: &mut Frame, area: Rect, state: &UiState, candidates_active: bool) {
    let width = area.width as usize;
    if width == 0 {
        return;
    }

    if state.scroll_from_bottom > 0 && !candidates_active {
        let badge = if state.unread_while_scrolled > 0 {
            format!(
                " ─── [历史浏览 · 按 End/Esc 回到底部 · {} 条新消息] ",
                state.unread_while_scrolled
            )
        } else {
            " ─── [历史浏览 · 按 End/Esc 回到底部] ".to_string()
        };
        let badge_t = truncate_to_width(&badge, width);
        let used = UnicodeWidthStr::width(badge_t.as_str());
        let tail = "─".repeat(width.saturating_sub(used));
        let line = Line::from(Span::styled(
            format!("{badge_t}{tail}"),
            Style::default().fg(Color::Yellow),
        ));
        frame.render_widget(Paragraph::new(line), area);
        return;
    }

    let (hint, hint_color) = if candidates_active {
        (
            " [↑/↓ 选择 · Tab 补全 · Enter 执行 · Esc 取消] ",
            Color::Cyan,
        )
    } else {
        (" [/ 命令补全 · PgUp 翻页] ", Color::DarkGray)
    };
    let hint_w = UnicodeWidthStr::width(hint);
    let rule_style = Style::default().fg(Color::DarkGray);

    let line = if width > hint_w + 2 {
        let rule_len = width - hint_w - 1;
        Line::from(vec![
            Span::styled(format!(" {}", "─".repeat(rule_len)), rule_style),
            Span::styled(hint, Style::default().fg(hint_color)),
        ])
    } else {
        Line::from(Span::styled("─".repeat(width), rule_style))
    };
    frame.render_widget(Paragraph::new(line), area);
}

fn render_prompt_line(frame: &mut Frame, area: Rect, state: &UiState) {
    let width = area.width as usize;
    let prompt = " > ";
    let prompt_cols = 3usize;

    if width <= prompt_cols {
        frame.set_cursor_position((area.x, area.y));
        return;
    }

    let avail = width - prompt_cols;
    let (visible_text, cursor_offset) = state.input.visible_window(avail);

    let line = Line::from(vec![
        Span::styled(
            prompt,
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(visible_text),
    ]);

    frame.render_widget(Paragraph::new(line), area);
    frame.set_cursor_position((area.x + prompt_cols as u16 + cursor_offset, area.y));
}

fn wrap_entry_lines(entry: &ChatEntry, max_width: usize, out: &mut Vec<Line<'static>>) {
    if max_width < 12 {
        return;
    }
    let time_prefix = format!(" {}  ", entry.time_str);
    let time_cols = UnicodeWidthStr::width(time_prefix.as_str());
    let dim_style = Style::default().fg(Color::DarkGray);

    match &entry.kind {
        ChatEntryKind::System(msg) => {
            let chunks = wrap_plain_text(
                msg,
                max_width.saturating_sub(time_cols),
                max_width.saturating_sub(CONTINUATION_INDENT_COLS),
            );
            for (idx, chunk) in chunks.into_iter().enumerate() {
                if idx == 0 {
                    out.push(Line::from(vec![
                        Span::styled(time_prefix.clone(), dim_style),
                        Span::styled(chunk, dim_style),
                    ]));
                } else {
                    out.push(Line::from(vec![
                        Span::raw(CONTINUATION_INDENT),
                        Span::styled(chunk, dim_style),
                    ]));
                }
            }
        }
        ChatEntryKind::Chat {
            username,
            text,
            is_self,
        } => {
            let name_label = if *is_self {
                format!("{username}(我): ")
            } else {
                format!("{username}: ")
            };
            let name_style = if *is_self {
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD)
            };

            let header_cols = time_cols + UnicodeWidthStr::width(name_label.as_str());
            let first_avail = max_width.saturating_sub(header_cols).max(4);
            let next_avail = max_width.saturating_sub(CONTINUATION_INDENT_COLS).max(4);
            let chunks = wrap_plain_text(text, first_avail, next_avail);

            for (idx, chunk) in chunks.into_iter().enumerate() {
                if idx == 0 {
                    out.push(Line::from(vec![
                        Span::styled(time_prefix.clone(), dim_style),
                        Span::styled(name_label.clone(), name_style),
                        Span::raw(chunk),
                    ]));
                } else {
                    out.push(Line::from(vec![
                        Span::raw(CONTINUATION_INDENT),
                        Span::raw(chunk),
                    ]));
                }
            }
        }
    }
}

/// 基于中英文真实显示列宽对长文本做软折行
fn wrap_plain_text(text: &str, first_line_cols: usize, next_line_cols: usize) -> Vec<String> {
    if text.is_empty() {
        return vec![String::new()];
    }

    let mut lines = Vec::new();
    let mut current = String::new();
    let mut current_w = 0usize;
    let mut limit = first_line_cols.max(1);

    for ch in text.chars() {
        let w = char_display_width(ch);
        if current_w + w > limit && !current.is_empty() {
            lines.push(std::mem::take(&mut current));
            current_w = 0;
            limit = next_line_cols.max(1);
        }
        current.push(ch);
        current_w += w;
    }

    if !current.is_empty() {
        lines.push(current);
    }

    lines
}

fn pad_to_cols(s: &str, target_cols: usize) -> String {
    let t = truncate_to_width(s, target_cols);
    let used = UnicodeWidthStr::width(t.as_str());
    format!("{t}{}", " ".repeat(target_cols.saturating_sub(used)))
}

fn truncate_to_width(s: &str, max_cols: usize) -> String {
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
