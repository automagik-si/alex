//! Interactive modal pickers for `/model` (all 12 canonical Alex models) and `/thinking`.

use alex_agentd::alex_llm::ThinkingLevel;

/// Static catalog entry for the `/model` switcher.
#[derive(Debug, Clone)]
pub struct ModelChoice {
    pub id: String,
    pub label: String,
    pub description: String,
    pub context_window: u32,
}

/// Canonical 12 Alex Cloud models (matching `alex app-server` `/v1/models`).
pub fn canonical_alex_models() -> Vec<ModelChoice> {
    vec![
        ModelChoice { id: "alex-swarm".into(), label: "Alex Swarm".into(), description: "Flagship coding & multi-agent orchestrator (default)".into(), context_window: 131_072 },
        ModelChoice { id: "alex-fast".into(), label: "Alex Fast".into(), description: "Low-latency interactive coding & edits".into(), context_window: 131_072 },
        ModelChoice { id: "alex-eco".into(), label: "Alex Eco".into(), description: "High-efficiency bulk analysis & subagents".into(), context_window: 131_072 },
        ModelChoice { id: "alex-code".into(), label: "Alex Code".into(), description: "Deep code generation & refactoring".into(), context_window: 131_072 },
        ModelChoice { id: "alex-vision".into(), label: "Alex Vision".into(), description: "Native lossless PNG visual inspection & UI QC".into(), context_window: 131_072 },
        ModelChoice { id: "alex-voice".into(), label: "Alex Voice".into(), description: "Low-latency conversational & voice responses".into(), context_window: 65_536 },
        ModelChoice { id: "alex-cx".into(), label: "Alex CX".into(), description: "Customer experience & support workflows".into(), context_window: 131_072 },
        ModelChoice { id: "alex-translate".into(), label: "Alex Translate".into(), description: "Multilingual translation & localization".into(), context_window: 131_072 },
        ModelChoice { id: "alex-cyber-blue".into(), label: "Alex Cyber Blue".into(), description: "Defensive security review & hardening".into(), context_window: 131_072 },
        ModelChoice { id: "alex-cyber-red".into(), label: "Alex Cyber Red".into(), description: "Authorized offensive security & auditing".into(), context_window: 131_072 },
        ModelChoice { id: "alex-free".into(), label: "Alex Free".into(), description: "Free community tier".into(), context_window: 65_536 },
        ModelChoice { id: "alex".into(), label: "Alex Auto".into(), description: "Auto-routed Alex endpoint".into(), context_window: 131_072 },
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
    fn model_picker_contains_all_12_models_and_filters() {
        let models = canonical_alex_models();
        assert_eq!(models.len(), 12);
        let mut p = ModalPicker::for_models(&models, "alex-swarm");
        assert_eq!(p.chosen_value().as_deref(), Some("alex-swarm"));
        p.push_filter_char('c');
        p.push_filter_char('o');
        p.push_filter_char('d');
        p.push_filter_char('e');
        assert_eq!(p.chosen_value().as_deref(), Some("alex-code"));
    }
}
