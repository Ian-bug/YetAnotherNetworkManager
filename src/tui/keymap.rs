use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Quit,
    MoveUp,
    MoveDown,
    MoveTop,
    MoveBottom,
    NextTab,
    PrevTab,
    SelectTab(usize),
    Activate,
    Rescan,
    StartFilter,
    ShowQr,
    Undo,
    Redo,
    ApplyRuntime,
    ApplyPersistent,
    StartHotspot,
    StopHotspot,
    ToggleHotspotSecret,
    ConnectHidden,
    RunBufferbloat,
    EditOptimizer,
    AddOptimizerParam,
    DeleteOptimizerParam,
    SaveOptimizerProfile,
    CycleTheme,
    CycleLanguage,
    ToggleHelp,
    None,
}

/// Stateful dual-mode key mapper (handles multi-key Vim `gg` chord + arrow/function keys).
#[derive(Debug, Default)]
pub struct KeyMapper {
    pending_g: bool,
}

impl KeyMapper {
    pub fn map_normal(&mut self, key: KeyEvent) -> Action {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.pending_g = false;
            return Action::Quit;
        }

        if self.pending_g {
            self.pending_g = false;
            if key.code == KeyCode::Char('g') {
                return Action::MoveTop;
            }
        }

        match key.code {
            KeyCode::Char('g') => {
                self.pending_g = true;
                Action::None
            }
            KeyCode::Char('G') | KeyCode::End => Action::MoveBottom,
            KeyCode::Home => Action::MoveTop,
            KeyCode::Up | KeyCode::Char('k') => Action::MoveUp,
            KeyCode::Down | KeyCode::Char('j') => Action::MoveDown,
            KeyCode::Tab | KeyCode::Right | KeyCode::Char('l') => Action::NextTab,
            KeyCode::BackTab | KeyCode::Left | KeyCode::Char('h') => Action::PrevTab,
            KeyCode::Char('1') => Action::SelectTab(0),
            KeyCode::Char('2') => Action::SelectTab(1),
            KeyCode::Char('3') => Action::SelectTab(2),
            KeyCode::Char('4') => Action::SelectTab(3),
            KeyCode::Enter => Action::Activate,
            KeyCode::Char('s') | KeyCode::F(5) => Action::Rescan,
            KeyCode::Char('/') => Action::StartFilter,
            KeyCode::Char('q') => Action::ShowQr,
            KeyCode::Char('u') => Action::Undo,
            KeyCode::Char('r') => Action::Redo,
            KeyCode::Char('A') => Action::ApplyRuntime,
            KeyCode::Char('P') => Action::ApplyPersistent,
            KeyCode::Char('H') => Action::StartHotspot,
            KeyCode::Char('X') => Action::StopHotspot,
            KeyCode::Char('v') => Action::ToggleHotspotSecret,
            KeyCode::Char('c') => Action::ConnectHidden,
            KeyCode::Char('b') => Action::RunBufferbloat,
            KeyCode::Char('e') => Action::EditOptimizer,
            KeyCode::Char('a') => Action::AddOptimizerParam,
            KeyCode::Char('d') | KeyCode::Delete => Action::DeleteOptimizerParam,
            KeyCode::Char('S') => Action::SaveOptimizerProfile,
            KeyCode::Char('t') => Action::CycleTheme,
            KeyCode::Char('L') => Action::CycleLanguage,
            KeyCode::Char('?') | KeyCode::F(1) => Action::ToggleHelp,
            KeyCode::Char('Q') | KeyCode::Esc => Action::Quit,
            _ => Action::None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vim_gg_and_g_chords_work() {
        let mut km = KeyMapper::default();
        assert_eq!(
            km.map_normal(KeyEvent::new(KeyCode::Char('g'), KeyModifiers::NONE)),
            Action::None
        );
        assert_eq!(
            km.map_normal(KeyEvent::new(KeyCode::Char('g'), KeyModifiers::NONE)),
            Action::MoveTop
        );
        assert_eq!(
            km.map_normal(KeyEvent::new(KeyCode::Char('G'), KeyModifiers::SHIFT)),
            Action::MoveBottom
        );
        assert_eq!(
            km.map_normal(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE)),
            Action::MoveDown
        );
        assert_eq!(
            km.map_normal(KeyEvent::new(KeyCode::Char('/'), KeyModifiers::NONE)),
            Action::StartFilter
        );
    }
}
