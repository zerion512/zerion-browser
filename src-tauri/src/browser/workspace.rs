use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Workspace {
    pub id: String,
    pub name: String,
    pub tag: String,
    pub strict_ghost: bool,
}

impl Workspace {
    pub fn default_list() -> Vec<Self> {
        vec![
            Self {
                id: "ws-main".to_string(),
                name: "Main".to_string(),
                tag: "01".to_string(),
                strict_ghost: false,
            },
            Self {
                id: "ws-work".to_string(),
                name: "Work".to_string(),
                tag: "02".to_string(),
                strict_ghost: false,
            },
            Self {
                id: "ws-private".to_string(),
                name: "Private".to_string(),
                tag: "03".to_string(),
                strict_ghost: true,
            },
        ]
    }

    pub fn create(name: String, strict_ghost: bool, index: usize) -> Self {
        Self {
            id: format!("ws-{}", Uuid::new_v4().simple()),
            name,
            tag: format!("{:02}", index + 1),
            strict_ghost,
        }
    }
}
