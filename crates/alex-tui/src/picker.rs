//! Interactive modal pickers for `/model` (3 canonical user tiers: `alex`, `alex-eco`, `alex-free`) and `/thinking`.

use alex_agentd::alex_llm::ThinkingLevel;

/// Static catalog entry for the `/model` switcher.
#[derive(Debug, Clone)]
pub struct ModelChoice {
    pub id: String,
    pub label: String,
    pub description: String,
    pub context_window: u32,
}

/// Canonical 3 user-facing Alex Cloud tiers (zero choice fatigue; use `--fast` / `/fast` for paid speed mode,
/// while disposable `task` subagents route internally to `alex-swarm` under `alex`).
pub fn canonical_alex_models() -> Vec<ModelChoice> {
    vec![
        ModelChoice {
            id: "alex".into(),
            label: "Alex".into(),
            description: "Default paid tier — auto-routes to the best expert while preserving KV cache (add /fast for speed)".into(),
            context_window: 131_072,
        },
        ModelChoice {
            id: "alex-eco".into(),
            label: "Alex Eco".into(),
            description: "Sustainable high-efficiency tier — reliable work at lowest energy & cost".into(),
            context_window: 131_072,
        },
        ModelChoice {
            id: "alex-free".into(),
            label: "Alex Free".into(),
            description: "Free community tier — accessible spare capacity for everyone".into(),
            context_window: 131_072,
        },
    ]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PickerKind {
    Model,
    Thinking,
}

#[derive(Debug, Clone)]
pub struct PickerItem {
    pub value: String,
    pub title: String,
    pub subtitle: String,
    pub active: bool,
}

#[derive(Debug, Clone)]
pub struct ModalPicker {
    pub kind: PickerKind,
    pub title: String,
    pub items: Vec<PickerItem>,
    pub selected: usize,
    pub filter: String,
}

impl ModalPicker {
    pub fn for_models(models: &[ModelChoice], current_model: &str) -> Self {
        let mut selected = 0usize;
        let items: Vec<PickerItem> = models
            .iter()
            .enumerate()
            .map(|(i, m)| {
                let active = m.id == current_model;
                if active {
                    selected = i;
                }
                PickerItem {
                    value: m.id.clone(),
                    title: format!("{}  ({}k)", m.id, m.context_window / 1024),
                    subtitle: m.description.clone(),
                    active,
                }
            })
            .collect();
        Self {
            kind: PickerKind::Model,
            title: "Select Alex Model  (↑/↓ move · Enter apply · Esc close · type to filter)".into(),
            items,
            selected,
            filter: String::new(),
        }
    }

    pub fn for_thinking(current: ThinkingLevel) -> Self {
        let levels = [
            (ThinkingLevel::Off, "off", "Non-thinking mode — lowest latency, no reasoning_content"),
            (ThinkingLevel::Low, "low", "Light reasoning — fast edits & simple questions"),
            (ThinkingLevel::High, "high", "Deep Qwen4 reasoning (default for coding & architecture)"),
            (ThinkingLevel::XHigh, "xhigh", "Maximum reasoning depth for hardest bugs & shaders"),
        ];
        let mut selected = 0usize;
        let items = levels
            .iter()
            .enumerate()
            .map(|(i, (lvl, id, desc))| {
                let active = *lvl == current || (current == ThinkingLevel::Medium && *lvl == ThinkingLevel::High);
                if active {
                    selected = i;
                }
                PickerItem {
                    value: (*id).to_string(),
                    title: (*id).to_string(),
                    subtitle: (*desc).to_string(),
                    active,
                }
            })
            .collect();
        Self {
            kind: PickerKind::Thinking,
            title: "Select Qwen4 Reasoning Effort  (↑/↓ move · Enter apply · Esc close)".into(),
            items,
            selected,
            filter: String::new(),
        }
    }

    pub fn filtered_items(&self) -> Vec<&PickerItem> {
        let q = self.filter.trim().to_ascii_lowercase();
        if q.is_empty() {
            return self.items.iter().collect();
        }
        self.items
            .iter()
            .filter(|it| {
                it.value.to_ascii_lowercase().contains(&q)
                    || it.title.to_ascii_lowercase().contains(&q)
                    || it.subtitle.to_ascii_lowercase().contains(&q)
            })
            .collect()
    }

    pub fn move_up(&mut self) {
        let len = self.filtered_items().len();
        if len == 0 {
            self.selected = 0;
        } else if self.selected == 0 {
            self.selected = len - 1;
        } else {
            self.selected -= 1;
        }
    }

    pub fn move_down(&mut self) {
        let len = self.filtered_items().len();
        if len == 0 {
            self.selected = 0;
        } else {
            self.selected = (self.selected + 1) % len;
        }
    }

    pub fn push_filter_char(&mut self, ch: char) {
        self.filter.push(ch);
        self.clamp_selected();
    }

    pub fn pop_filter_char(&mut self) {
        self.filter.pop();
        self.clamp_selected();
    }

    fn clamp_selected(&mut self) {
        let len = self.filtered_items().len();
        if len == 0 {
            self.selected = 0;
        } else if self.selected >= len {
            self.selected = len - 1;
        }
    }

    pub fn chosen_value(&self) -> Option<String> {
        self.filtered_items().get(self.selected).map(|it| it.value.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model_picker_contains_3_canonical_tiers_and_filters() {
        let models = canonical_alex_models();
        assert_eq!(models.len(), 3);
        let ids: Vec<&str> = models.iter().map(|m| m.id.as_str()).collect();
        assert_eq!(ids, vec!["alex", "alex-eco", "alex-free"]);

        let mut p = ModalPicker::for_models(&models, "alex");
        assert_eq!(p.chosen_value().as_deref(), Some("alex"));
        p.push_filter_char('e');
        p.push_filter_char('c');
        p.push_filter_char('o');
        assert_eq!(p.chosen_value().as_deref(), Some("alex-eco"));
    }
}
