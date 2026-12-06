use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

use crate::hub::UiCommand;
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
                return InputAction::Redraw;
            }
            KeyCode::Char('w') => {
                state.input.delete_prev_word();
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
        KeyCode::Enter => {
            let raw = state.input.take();
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return InputAction::Redraw;
            }
            if trimmed.starts_with('/') {
                return parse_slash_command(trimmed, state);
            }
            state.snap_to_bottom();
            InputAction::Command(UiCommand::SendChat(raw))
        }
        KeyCode::Esc => {
            if !state.input.is_empty() {
                state.input.clear();
            } else {
                state.snap_to_bottom();
            }
            InputAction::Redraw
        }
        KeyCode::Backspace => {
            state.input.backspace();
            InputAction::Redraw
        }
        KeyCode::Delete => {
            state.input.delete();
            InputAction::Redraw
        }
        KeyCode::Left => {
            state.input.move_left();
            InputAction::Redraw
        }
        KeyCode::Right => {
            state.input.move_right();
            InputAction::Redraw
        }
        KeyCode::Home => {
            state.input.move_home();
            InputAction::Redraw
        }
        KeyCode::End => {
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
        KeyCode::Up => {
            state.scroll_up(1);
            InputAction::Redraw
        }
        KeyCode::Down => {
            state.scroll_down(1);
            InputAction::Redraw
        }
        KeyCode::Char(ch) => {
            state.input.insert_char(ch);
            InputAction::Redraw
        }
        _ => InputAction::Noop,
    }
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
                "* 命令: /peers(/ls) 在线节点 | /scan(/s) 重扫端口 | /nick <名称> 改名 | /clear 清屏 | /quit(/q) 退出",
            );
            InputAction::Redraw
        }
        "/quit" | "/q" | "/exit" => InputAction::Quit,
        other => {
            state.snap_to_bottom();
            state.push_system(format!("* 未知命令 `{other}`，输入 /help 查看可用命令"));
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
}
