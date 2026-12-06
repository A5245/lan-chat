pub mod input;
pub mod render;
pub mod state;

use std::io::{self, Stdout};

use crossterm::cursor::Show;
use crossterm::event::{Event, EventStream};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use futures_util::StreamExt;
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use tokio::sync::{mpsc, watch};

use crate::hub::{HubEvent, UiCommand};
use crate::ui::input::{handle_key_event, InputAction};
use crate::ui::render::draw_minimal_ui;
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

/// RAII 终端生命周期守护（特意不开启鼠标劫持 `EnableMouseCapture`，保留三端原生划选复制）
struct TerminalGuard {
    terminal: Terminal<CrosstermBackend<Stdout>>,
}

impl TerminalGuard {
    fn enter() -> io::Result<Self> {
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
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = restore_terminal_state();
    }
}

/// 运行事件驱动按需重绘的极简终端主循环（无固定轮询定时器，空闲 CPU 占用 0%）
pub async fn run_minimal_ui(
    initial_username: String,
    listen_endpoint: String,
    ui_cmd_tx: mpsc::Sender<UiCommand>,
    mut hub_evt_rx: mpsc::Receiver<HubEvent>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let mut guard = TerminalGuard::enter()?;
    let mut state = UiState::new(initial_username, listen_endpoint);
    let mut term_events = EventStream::new();

    // 首次绘制初始界面
    guard.terminal.draw(|f| draw_minimal_ui(f, &mut state))?;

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
                // 批量合并信道中已排队的连续事件，单次合并重绘防止消息洪峰刷屏闪烁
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
            guard.terminal.draw(|f| draw_minimal_ui(f, &mut state))?;
        }
    }

    Ok(())
}
