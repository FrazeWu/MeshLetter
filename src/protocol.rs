use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const PROTOCOL: &str = "/p2pchat/direct/0.1.0";
pub const MAX_TEXT_BYTES: usize = 4096;

#[derive(Debug, Serialize, Deserialize)]
pub struct Message {
    pub id: Uuid,
    pub text: String,
}

impl Message {
    pub fn new(text: String) -> Self {
        Self {
            id: Uuid::new_v4(),
            text,
        }
    }
    pub fn valid(&self) -> bool {
        !self.text.is_empty() && self.text.len() <= MAX_TEXT_BYTES
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Ack {
    pub id: Uuid,
    pub accepted: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validates_length_in_bytes() {
        assert!(!Message::new(String::new()).valid());
        assert!(Message::new("a".repeat(MAX_TEXT_BYTES)).valid());
        assert!(!Message::new("a".repeat(MAX_TEXT_BYTES + 1)).valid());
    }
}
