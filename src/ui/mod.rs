pub mod completion;
pub mod input;
pub mod render;
pub mod selector;
pub mod state;

use std::io::{self, Stdout};

use crossterm::cursor::{Hide, Show};
use crossterm::event::{Event, EventStream};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use futures_util::StreamExt;
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use tokio::sync::{mpsc, watch};

use crate::discovery::LocalInterface;
use crate::hub::{HubEvent, UiCommand};
use crate::ui::input::{handle_key_event, InputAction};
use crate::ui::render::draw_minimal_ui;
use crate::ui::selector::{
    draw_interface_selector, handle_selector_key, InterfaceSelectorState, SelectorAction,
};
use crate::ui::state::UiState;

/// 安装全局 Panic 终端恢复钩子，防止任何未预期崩溃导致用户终端残留 Raw Mode 乱码
pub fn install_terminal_panic_hook() {
    let original_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic_info| {
        let _ = restore_terminal_state();
        original_hook(panic_info);
    }));
}

pub fn restore_terminal_state() -> io::Result<()> {
    let _ = disable_raw_mode();
    execute!(io::stdout(), LeaveAlternateScreen, Show)
}

/// RAII 终端会话（复用同一 Alternate Screen 无闪烁完成“启动网口多选 -> 极简群聊”切换，且不劫持原生鼠标复制）
pub struct TerminalSession {
    terminal: Terminal<CrosstermBackend<Stdout>>,
}

impl TerminalSession {
    pub fn enter() -> io::Result<Self> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        if let Err(err) = execute!(stdout, EnterAlternateScreen) {
            let _ = disable_raw_mode();
            return Err(err);
        }
        let backend = CrosstermBackend::new(stdout);
        match Terminal::new(backend) {
            Ok(terminal) => Ok(Self { terminal }),
            Err(err) => {
                let _ = restore_terminal_state();
                Err(err)
            }
        }
    }

    /// 运行启动时的交互式多选网口与网段识别界面；返回 `Ok(None)` 表示用户主动取消退出
    pub async fn select_interfaces(
        &mut self,
        selector: &mut InterfaceSelectorState,
        shutdown_rx: &mut watch::Receiver<bool>,
    ) -> anyhow::Result<Option<Vec<LocalInterface>>> {
        let _ = execute!(self.terminal.backend_mut(), Hide);
        self.terminal
            .draw(|f| draw_interface_selector(f, selector))?;

        let mut events = EventStream::new();
        let result = loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break Ok(None);
                    }
                }
                maybe_evt = events.next() => {
                    match maybe_evt {
                        Some(Ok(Event::Key(key))) => {
                            match handle_selector_key(key, selector) {
                                SelectorAction::Noop => {}
                                SelectorAction::Redraw => {
                                    self.terminal.draw(|f| draw_interface_selector(f, selector))?;
                                }
                                SelectorAction::Confirm(selected) => {
                                    break Ok(Some(selected));
                                }
                                SelectorAction::Cancel => {
                                    break Ok(None);
                                }
                            }
                        }
                        Some(Ok(Event::Resize(_, _))) => {
                            self.terminal.draw(|f| draw_interface_selector(f, selector))?;
                        }
                        Some(Ok(_)) => {}
                        Some(Err(_)) | None => {
                            break Ok(None);
                        }
                    }
                }
            }
        };

        let _ = execute!(self.terminal.backend_mut(), Show);
        result
    }

    /// 运行事件驱动按需重绘的极简聊天主循环（无固定轮询定时器，空闲 CPU 占用 0%）
    pub async fn run_chat_loop(
        &mut self,
        initial_username: String,
        listen_endpoint: String,
        startup_net_note: Option<String>,
        ui_cmd_tx: mpsc::Sender<UiCommand>,
        mut hub_evt_rx: mpsc::Receiver<HubEvent>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> anyhow::Result<()> {
        let _ = execute!(self.terminal.backend_mut(), Show);
        let mut state = UiState::new(initial_username, listen_endpoint);
        if let Some(note) = startup_net_note {
            state.push_system(format!("* {note}"));
        }

        let mut term_events = EventStream::new();

        self.terminal.draw(|f| draw_minimal_ui(f, &mut state))?;

        loop {
            let mut dirty = false;

            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                maybe_hub_evt = hub_evt_rx.recv() => {
                    let Some(first_evt) = maybe_hub_evt else {
                        break;
                    };
                    state.apply_hub_event(first_evt);
                    while let Ok(more_evt) = hub_evt_rx.try_recv() {
                        state.apply_hub_event(more_evt);
                    }
                    dirty = true;
                }
                maybe_term_evt = term_events.next() => {
                    match maybe_term_evt {
                        Some(Ok(Event::Key(key))) => {
                            match handle_key_event(key, &mut state) {
                                InputAction::Noop => {}
                                InputAction::Redraw => {
                                    dirty = true;
                                }
                                InputAction::Command(cmd) => {
                                    let _ = ui_cmd_tx.send(cmd).await;
                                    dirty = true;
                                }
                                InputAction::Quit => {
                                    let _ = ui_cmd_tx.send(UiCommand::Shutdown).await;
                                    break;
                                }
                            }
                        }
                        Some(Ok(Event::Resize(_, _))) => {
                            dirty = true;
                        }
                        Some(Ok(_)) => {}
                        Some(Err(_)) | None => {
                            let _ = ui_cmd_tx.send(UiCommand::Shutdown).await;
                            break;
                        }
                    }
                }
            }

            if dirty {
                self.terminal.draw(|f| draw_minimal_ui(f, &mut state))?;
            }
        }

        Ok(())
    }
}

impl Drop for TerminalSession {
    fn drop(&mut self) {
        let _ = restore_terminal_state();
    }
}
