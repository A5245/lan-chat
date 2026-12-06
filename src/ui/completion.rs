/// 斜杠命令静态元数据定义（统一驱动命令补全、候选面板渲染与命令分发）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlashCommandSpec {
    pub name: &'static str,
    pub aliases: &'static [&'static str],
    pub arg_hint: Option<&'static str>,
    pub description: &'static str,
}

impl SlashCommandSpec {
    /// `Tab` 补全填充到输入框的目标文本（带参命令自动附带末尾空格）
    pub fn completion_text(&self) -> String {
        if self.arg_hint.is_some() {
            format!("{} ", self.name)
        } else {
            self.name.to_string()
        }
    }

    pub fn alias_display(&self) -> String {
        if self.aliases.is_empty() {
            String::new()
        } else {
            format!("({})", self.aliases.join(", "))
        }
    }

    pub fn matches_exact(&self, token_lower: &str) -> bool {
        self.name == token_lower || self.aliases.contains(&token_lower)
    }
}

pub const SLASH_COMMANDS: &[SlashCommandSpec] = &[
    SlashCommandSpec {
        name: "/peers",
        aliases: &["/ls"],
        arg_hint: None,
        description: "查看当前已加密直连的在线节点列表",
    },
    SlashCommandSpec {
        name: "/scan",
        aliases: &["/s"],
        arg_hint: None,
        description: "立即触发一轮后台内网端口探测",
    },
    SlashCommandSpec {
        name: "/nick",
        aliases: &["/n"],
        arg_hint: Some("<新昵称>"),
        description: "即时修改本地显示昵称（支持重名）",
    },
    SlashCommandSpec {
        name: "/net",
        aliases: &["/if"],
        arg_hint: None,
        description: "查看当前启用的探测网口与识别网段",
    },
    SlashCommandSpec {
        name: "/clear",
        aliases: &["/c"],
        arg_hint: None,
        description: "清空本地屏幕消息历史",
    },
    SlashCommandSpec {
        name: "/help",
        aliases: &["/?", "/h"],
        arg_hint: None,
        description: "显示可用斜杠命令说明",
    },
    SlashCommandSpec {
        name: "/quit",
        aliases: &["/q", "/exit"],
        arg_hint: None,
        description: "优雅断开所有加密会话并退出程序",
    },
];

/// 输入框处于 `/` 模式时的实时辅助视图模型
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlashHintView {
    /// 普通聊天输入（不以 `/` 开头），不展示候选栏
    None,
    /// 正在输入命令前缀，展示匹配的候选命令列表及当前高亮项
    Candidates {
        items: Vec<&'static SlashCommandSpec>,
        selected: usize,
    },
    /// 已输入带参命令及空格（如 `/nick `），展示单行参数用法提示
    ArgumentHint(&'static SlashCommandSpec),
}

/// 根据命令前缀筛选匹配项（主命令名前缀优先，别名匹配次之）
pub fn match_slash_candidates(prefix: &str) -> Vec<&'static SlashCommandSpec> {
    let lower = prefix.trim().to_lowercase();
    if !lower.starts_with('/') {
        return Vec::new();
    }

    let mut primary = Vec::new();
    let mut secondary = Vec::new();

    for spec in SLASH_COMMANDS {
        if spec.name.starts_with(&lower) {
            primary.push(spec);
        } else if spec.aliases.iter().any(|a| a.starts_with(&lower)) {
            secondary.push(spec);
        }
    }

    primary.extend(secondary);
    primary
}

/// 根据完整命令词精确查找规范定义
pub fn find_exact_command(token: &str) -> Option<&'static SlashCommandSpec> {
    let lower = token.trim().to_lowercase();
    SLASH_COMMANDS.iter().find(|s| s.matches_exact(&lower))
}

/// 计算当前输入缓冲对应的候选栏视图状态
pub fn compute_slash_hint(
    raw_input: &str,
    cycle_prefix: Option<&str>,
    selected_idx: usize,
) -> SlashHintView {
    if let Some(prefix) = cycle_prefix {
        let items = match_slash_candidates(prefix);
        let selected = if items.is_empty() {
            0
        } else {
            selected_idx % items.len()
        };
        return SlashHintView::Candidates { items, selected };
    }

    let trimmed_start = raw_input.trim_start();
    if !trimmed_start.starts_with('/') {
        return SlashHintView::None;
    }

    // 若已包含空白字符（如 `/nick 星河`），检查是否匹配带参命令以给出参数提示
    if let Some((cmd_part, _rest)) = trimmed_start.split_once(char::is_whitespace) {
        if let Some(spec) = find_exact_command(cmd_part) {
            if spec.arg_hint.is_some() {
                return SlashHintView::ArgumentHint(spec);
            }
        }
        return SlashHintView::None;
    }

    let items = match_slash_candidates(trimmed_start);
    let selected = if items.is_empty() {
        0
    } else {
        selected_idx % items.len()
    };
    SlashHintView::Candidates { items, selected }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_slash_candidate_filtering_and_alias() {
        let all = match_slash_candidates("/");
        assert_eq!(all.len(), SLASH_COMMANDS.len());

        let n_matches = match_slash_candidates("/n");
        assert_eq!(n_matches.len(), 2);
        assert_eq!(n_matches[0].name, "/nick");
        assert_eq!(n_matches[1].name, "/net");

        // 通过别名 `/ls` 也能匹配到 `/peers`
        let alias_matches = match_slash_candidates("/l");
        assert_eq!(alias_matches.len(), 1);
        assert_eq!(alias_matches[0].name, "/peers");
    }

    #[test]
    fn test_argument_hint_after_space() {
        let view = compute_slash_hint("/nick 新名字", None, 0);
        match view {
            SlashHintView::ArgumentHint(spec) => assert_eq!(spec.name, "/nick"),
            other => panic!("expected ArgumentHint, got {other:?}"),
        }
    }
}
