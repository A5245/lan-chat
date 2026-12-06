use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

use crate::hub::UiCommand;
use crate::ui::completion::{find_exact_command, SlashHintView};
use crate::ui::state::UiState;

const PAGE_SCROLL_LINES: usize = 10;

/// 键盘处理结果动作
#[derive(Debug)]
pub enum InputAction {
    /// 事件被忽略（如 Windows 按键抬起事件），无需重绘
    Noop,
    /// 仅更新了本地 UI 状态，触发一次按需重绘
    Redraw,
    /// 需要向 `ChatHub` 发送异步指令并重绘
    Command(UiCommand),
    /// 用户主动退出程序
    Quit,
}

/// 跨平台键盘事件处理（强制仅响应 `KeyEventKind::Press`，规避 Windows 控制台双倍输入）
pub fn handle_key_event(key: KeyEvent, state: &mut UiState) -> InputAction {
    if key.kind != KeyEventKind::Press {
        return InputAction::Noop;
    }

    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);

    if ctrl {
        match key.code {
            KeyCode::Char('c') | KeyCode::Char('d') => return InputAction::Quit,
            KeyCode::Char('u') => {
                state.input.kill_to_start();
                state.reset_completion_state();
                return InputAction::Redraw;
            }
            KeyCode::Char('w') => {
                state.input.delete_prev_word();
                state.reset_completion_state();
                return InputAction::Redraw;
            }
            KeyCode::Char('a') => {
                state.input.move_home();
                return InputAction::Redraw;
            }
            KeyCode::Char('e') => {
                state.input.move_end();
                return InputAction::Redraw;
            }
            KeyCode::Char('l') => {
                state.clear_history();
                return InputAction::Redraw;
            }
            _ => {}
        }
    }

    match key.code {
        KeyCode::Tab => handle_tab_completion(state, true),
        KeyCode::BackTab => handle_tab_completion(state, false),
        KeyCode::Up => {
            if let SlashHintView::Candidates { items, selected } = state.slash_hint_view() {
                if !items.is_empty() {
                    let prev = if selected == 0 {
                        items.len() - 1
                    } else {
                        selected - 1
                    };
                    state.candidate_index = prev;
                    if state.tab_cycle_prefix.is_some() {
                        state.input.set_text(&items[prev].completion_text());
                    }
                    return InputAction::Redraw;
                }
            }
            state.scroll_up(1);
            InputAction::Redraw
        }
        KeyCode::Down => {
            if let SlashHintView::Candidates { items, selected } = state.slash_hint_view() {
                if !items.is_empty() {
                    let next = (selected + 1) % items.len();
                    state.candidate_index = next;
                    if state.tab_cycle_prefix.is_some() {
                        state.input.set_text(&items[next].completion_text());
                    }
                    return InputAction::Redraw;
                }
            }
            state.scroll_down(1);
            InputAction::Redraw
        }
        KeyCode::Enter => handle_enter_key(state),
        KeyCode::Esc => {
            if !state.input.is_empty() {
                state.input.clear();
                state.reset_completion_state();
            } else {
                state.snap_to_bottom();
            }
            InputAction::Redraw
        }
        KeyCode::Backspace => {
            state.input.backspace();
            state.reset_completion_state();
            InputAction::Redraw
        }
        KeyCode::Delete => {
            state.input.delete();
            state.reset_completion_state();
            InputAction::Redraw
        }
        KeyCode::Left => {
            state.tab_cycle_prefix = None;
            state.input.move_left();
            InputAction::Redraw
        }
        KeyCode::Right => {
            state.tab_cycle_prefix = None;
            state.input.move_right();
            InputAction::Redraw
        }
        KeyCode::Home => {
            state.tab_cycle_prefix = None;
            state.input.move_home();
            InputAction::Redraw
        }
        KeyCode::End => {
            state.tab_cycle_prefix = None;
            if state.input.is_empty() && state.scroll_from_bottom > 0 {
                state.snap_to_bottom();
            } else {
                state.input.move_end();
            }
            InputAction::Redraw
        }
        KeyCode::PageUp => {
            state.scroll_up(PAGE_SCROLL_LINES);
            InputAction::Redraw
        }
        KeyCode::PageDown => {
            state.scroll_down(PAGE_SCROLL_LINES);
            InputAction::Redraw
        }
        KeyCode::Char(ch) => {
            state.input.insert_char(ch);
            state.reset_completion_state();
            InputAction::Redraw
        }
        _ => InputAction::Noop,
    }
}

fn handle_tab_completion(state: &mut UiState, forward: bool) -> InputAction {
    let SlashHintView::Candidates { items, selected } = state.slash_hint_view() else {
        return InputAction::Noop;
    };
    if items.is_empty() {
        return InputAction::Noop;
    }

    if state.tab_cycle_prefix.is_some() {
        let next = if forward {
            (selected + 1) % items.len()
        } else if selected == 0 {
            items.len() - 1
        } else {
            selected - 1
        };
        state.candidate_index = next;
        state.input.set_text(&items[next].completion_text());
        return InputAction::Redraw;
    }

    let current = state.input.as_string();
    let chosen = items[selected];
    if items.len() > 1 {
        state.tab_cycle_prefix = Some(current.trim().to_string());
    }
    state.input.set_text(&chosen.completion_text());
    InputAction::Redraw
}

fn handle_enter_key(state: &mut UiState) -> InputAction {
    let raw = state.input.as_string();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        state.input.clear();
        state.reset_completion_state();
        return InputAction::Redraw;
    }

    if !trimmed.starts_with('/') {
        let msg = state.input.take();
        state.reset_completion_state();
        state.snap_to_bottom();
        return InputAction::Command(UiCommand::SendChat(msg));
    }

    // 情况 1：已包含参数（如 `/nick 星河`），直接执行命令解析
    if trimmed.contains(char::is_whitespace) {
        let line = state.input.take();
        state.reset_completion_state();
        return parse_slash_command(line.trim(), state);
    }

    // 情况 2：处于 `Tab` 循环选择中，按 Enter 确认当前高亮项
    if state.tab_cycle_prefix.is_some() {
        if let SlashHintView::Candidates { items, selected } = state.slash_hint_view() {
            if let Some(chosen) = items.get(selected) {
                if chosen.arg_hint.is_some() {
                    state.input.set_text(&chosen.completion_text());
                    state.reset_completion_state();
                    return InputAction::Redraw;
                }
                let cmd_name = chosen.name;
                state.input.clear();
                state.reset_completion_state();
                return parse_slash_command(cmd_name, state);
            }
        }
    }

    // 情况 3：输入的是精确无参或带参命令词（如 `/peers`、`/ls`、`/nick`）
    if let Some(spec) = find_exact_command(trimmed) {
        if spec.arg_hint.is_some() {
            // 若刚刚仅输入 `/nick` 尚未加空格，自动补全 `/nick ` 等待输入参数；若已加过末尾空格再按回车则提示用法
            if !raw.ends_with(' ') {
                state.input.set_text(&spec.completion_text());
                state.reset_completion_state();
                return InputAction::Redraw;
            }
        }
        let line = state.input.take();
        state.reset_completion_state();
        return parse_slash_command(line.trim(), state);
    }

    // 情况 4：输入的是前缀（如 `/` 或 `/pe`），自动采纳当前候选高亮项执行或补全参数位
    if let SlashHintView::Candidates { items, selected } = state.slash_hint_view() {
        if let Some(chosen) = items.get(selected) {
            if chosen.arg_hint.is_some() {
                state.input.set_text(&chosen.completion_text());
                state.reset_completion_state();
                return InputAction::Redraw;
            }
            let cmd_name = chosen.name;
            state.input.clear();
            state.reset_completion_state();
            return parse_slash_command(cmd_name, state);
        }
    }

    let line = state.input.take();
    state.reset_completion_state();
    parse_slash_command(line.trim(), state)
}

pub fn parse_slash_command(cmd_line: &str, state: &mut UiState) -> InputAction {
    let (cmd, rest) = match cmd_line.split_once(char::is_whitespace) {
        Some((c, r)) => (c, r.trim()),
        None => (cmd_line, ""),
    };

    match cmd.to_lowercase().as_str() {
        "/peers" | "/ls" => {
            state.snap_to_bottom();
            InputAction::Command(UiCommand::RequestPeers)
        }
        "/scan" | "/s" => {
            state.snap_to_bottom();
            InputAction::Command(UiCommand::TriggerScan)
        }
        "/nick" | "/n" => {
            state.snap_to_bottom();
            if rest.is_empty() {
                state.push_system("* 用法: /nick <新昵称>");
                InputAction::Redraw
            } else {
                InputAction::Command(UiCommand::UpdateNick(rest.to_string()))
            }
        }
        "/net" | "/if" => {
            state.snap_to_bottom();
            InputAction::Command(UiCommand::RequestNetInfo)
        }
        "/clear" | "/c" => {
            state.clear_history();
            InputAction::Redraw
        }
        "/help" | "/?" | "/h" => {
            state.snap_to_bottom();
            state.push_system(
                "* 命令: /peers(/ls) 节点 | /scan(/s) 重扫 | /nick <名> 改名 | /net 网段 | /clear 清屏 | /quit(/q) 退出",
            );
            InputAction::Redraw
        }
        "/quit" | "/q" | "/exit" => InputAction::Quit,
        other => {
            state.snap_to_bottom();
            state.push_system(format!(
                "* 未知命令 `{other}`，输入 / 触发候选或 /help 查看说明"
            ));
            InputAction::Redraw
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_windows_key_release_ignored() {
        let mut state = UiState::new("测试".to_string(), "127.0.0.1:17890".to_string());
        let release_evt = KeyEvent::new_with_kind(
            KeyCode::Char('a'),
            KeyModifiers::NONE,
            KeyEventKind::Release,
        );
        assert!(matches!(
            handle_key_event(release_evt, &mut state),
            InputAction::Noop
        ));
        assert!(state.input.is_empty());
    }

    #[test]
    fn test_slash_commands_parsed() {
        let mut state = UiState::new("测试".to_string(), "127.0.0.1:17890".to_string());
        assert!(matches!(
            parse_slash_command("/peers", &mut state),
            InputAction::Command(UiCommand::RequestPeers)
        ));
        assert!(matches!(
            parse_slash_command("/net", &mut state),
            InputAction::Command(UiCommand::RequestNetInfo)
        ));
        assert!(matches!(
            parse_slash_command("/scan", &mut state),
            InputAction::Command(UiCommand::TriggerScan)
        ));
        assert!(matches!(
            parse_slash_command("/nick 新水豚", &mut state),
            InputAction::Command(UiCommand::UpdateNick(ref s)) if s == "新水豚"
        ));
        assert!(matches!(
            parse_slash_command("/quit", &mut state),
            InputAction::Quit
        ));
    }

    #[test]
    fn test_tab_completion_and_arrow_selection() {
        let mut state = UiState::new("测试".to_string(), "127.0.0.1:17890".to_string());

        // 输入 `/n` 匹配 `/nick` 与 `/net`
        handle_key_event(
            KeyEvent::new(KeyCode::Char('/'), KeyModifiers::NONE),
            &mut state,
        );
        handle_key_event(
            KeyEvent::new(KeyCode::Char('n'), KeyModifiers::NONE),
            &mut state,
        );

        // 按 Tab 补全首项 `/nick `（自动带空格）
        handle_key_event(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE), &mut state);
        assert_eq!(state.input.as_string(), "/nick ");

        // 继续按 Tab 循环切到第二项 `/net`
        handle_key_event(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE), &mut state);
        assert_eq!(state.input.as_string(), "/net");

        // 清空后测试前缀 `/pe` 直接回车执行 `/peers`
        handle_key_event(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE), &mut state);
        handle_key_event(
            KeyEvent::new(KeyCode::Char('/'), KeyModifiers::NONE),
            &mut state,
        );
        handle_key_event(
            KeyEvent::new(KeyCode::Char('p'), KeyModifiers::NONE),
            &mut state,
        );
        handle_key_event(
            KeyEvent::new(KeyCode::Char('e'), KeyModifiers::NONE),
            &mut state,
        );
        let action = handle_key_event(
            KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
            &mut state,
        );
        assert!(matches!(
            action,
            InputAction::Command(UiCommand::RequestPeers)
        ));
    }
}
