use std::str::FromStr;

use crate::errors::OpenLvError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireFrame {
    pub prefix: WirePrefix,
    pub recipient: WireRecipient,
    pub payload: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WirePrefix {
    Handshake,
    Encrypted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireRecipient {
    Host,
    Client,
}

#[derive(Debug, thiserror::Error)]
pub enum WireFrameError {
    #[error("wire frame is too short")]
    TooShort,

    #[error("invalid wire frame prefix")]
    InvalidPrefix,

    #[error("invalid wire frame recipient")]
    InvalidRecipient,
}

impl WireFrame {
    pub fn new(prefix: WirePrefix, recipient: WireRecipient, payload: impl Into<String>) -> Self {
        Self {
            prefix,
            recipient,
            payload: payload.into(),
        }
    }

    pub fn to_string(&self) -> String {
        let mut s = String::with_capacity(2 + self.payload.len());
        s.push(self.prefix.as_char());
        s.push(self.recipient.as_char());
        s.push_str(&self.payload);
        s
    }
}

impl FromStr for WireFrame {
    type Err = WireFrameError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut chars = s.chars();

        let (Some(p), Some(r)) = (chars.next(), chars.next()) else {
            return Err(WireFrameError::TooShort);
        };

        let prefix = WirePrefix::from_char(p).ok_or(WireFrameError::InvalidPrefix)?;
        let recipient = WireRecipient::from_char(r).ok_or(WireFrameError::InvalidRecipient)?;

        Ok(Self {
            prefix,
            recipient,
            payload: chars.as_str().to_string(),
        })
    }
}

impl WirePrefix {
    pub fn from_char(c: char) -> Option<Self> {
        match c {
            'h' => Some(Self::Handshake),
            'x' => Some(Self::Encrypted),
            _ => None,
        }
    }

    pub fn as_char(self) -> char {
        match self {
            Self::Handshake => 'h',
            Self::Encrypted => 'x',
        }
    }
}

impl WireRecipient {
    pub fn from_char(c: char) -> Option<Self> {
        match c {
            'h' => Some(Self::Host),
            'c' => Some(Self::Client),
            _ => None,
        }
    }

    pub fn as_char(self) -> char {
        match self {
            Self::Host => 'h',
            Self::Client => 'c',
        }
    }

    pub fn other(&self) -> WireRecipient {
        match self {
            Self::Host => Self::Client,
            Self::Client => Self::Host,
        }
    }
}

impl From<WireFrameError> for OpenLvError {
    fn from(error: WireFrameError) -> Self {
        OpenLvError::WireFrame(error.to_string())
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn to_string_roundtrip() {
        let frame = WireFrame::new(WirePrefix::Handshake, WireRecipient::Client, "abc123");

        let s = frame.to_string();
        assert_eq!(s, "hcabc123");

        let parsed = WireFrame::from_str(&s).unwrap();
        assert_eq!(parsed.prefix, WirePrefix::Handshake);
        assert_eq!(parsed.recipient, WireRecipient::Client);
        assert_eq!(parsed.payload, "abc123");
    }

    #[test]
    fn from_str_too_short() {
        let result = WireFrame::from_str("h");
        assert!(matches!(result, Err(WireFrameError::TooShort)));
    }

    #[test]
    fn from_str_invalid_prefix() {
        let result = WireFrame::from_str("zcabc");
        assert!(matches!(result, Err(WireFrameError::InvalidPrefix)));
    }

    #[test]
    fn from_str_invalid_recipient() {
        let result = WireFrame::from_str("hzabc");
        assert!(matches!(result, Err(WireFrameError::InvalidRecipient)));
    }
}
