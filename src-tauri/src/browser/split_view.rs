use serde::Serialize;

#[derive(Debug, Clone, Default, Serialize)]
pub struct SplitState {
    pub enabled: bool,
    pub primary_tab_id: Option<String>,
    pub secondary_tab_id: Option<String>,
    pub ratio: f64,
}

impl SplitState {
    pub fn activate(&mut self, primary: String, secondary: String) {
        self.enabled = true;
        self.primary_tab_id = Some(primary);
        self.secondary_tab_id = Some(secondary);
        if self.ratio <= 0.15 || self.ratio >= 0.85 {
            self.ratio = 0.5;
        }
    }

    pub fn set_ratio(&mut self, ratio: f64) {
        self.ratio = ratio.clamp(0.25, 0.75);
    }

    pub fn disable(&mut self) {
        self.enabled = false;
        self.primary_tab_id = None;
        self.secondary_tab_id = None;
    }

    pub fn handle_tab_closed(&mut self, tab_id: &str) {
        let affected = self.primary_tab_id.as_deref() == Some(tab_id)
            || self.secondary_tab_id.as_deref() == Some(tab_id);
        if affected {
            self.disable();
        }
    }
}
