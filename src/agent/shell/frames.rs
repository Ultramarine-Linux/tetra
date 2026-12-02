use serde::{Deserialize, Serialize};

pub const MAX_DIMENSION: u16 = 1000;
pub const MAX_CONTROL_BYTES: usize = 1024;
pub const DEFAULT_SIZE: WindowSize = WindowSize { cols: 80, rows: 24 };

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowSize {
    pub cols: u16,
    pub rows: u16,
}

impl WindowSize {
    pub fn new(cols: u16, rows: u16) -> Result<Self, String> {
        for (name, value) in [("cols", cols), ("rows", rows)] {
            if !(1..=MAX_DIMENSION).contains(&value) {
                return Err(format!("{name} must be between 1 and {MAX_DIMENSION}"));
            }
        }
        Ok(Self { cols, rows })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenParams {
    pub ticket: String,
    #[serde(default = "default_cols")]
    pub cols: u16,
    #[serde(default = "default_rows")]
    pub rows: u16,
}

const fn default_cols() -> u16 {
    DEFAULT_SIZE.cols
}

const fn default_rows() -> u16 {
    DEFAULT_SIZE.rows
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientControl {
    Resize { cols: u16, rows: u16 },
}

impl ClientControl {
    // anything unknown or invalid gets ignored so newer dashboards can send
    // frames this build doesn't know
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        if text.len() > MAX_CONTROL_BYTES {
            return None;
        }
        match serde_json::from_str(text).ok()? {
            Self::Resize { cols, rows } => WindowSize::new(cols, rows)
                .ok()
                .map(|_| Self::Resize { cols, rows }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExitReason {
    Exited,
    SessionEnded,
    IdleTimeout,
    MaxLifetime,
    ClientClosed,
    ProtocolError,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerControl {
    Exit {
        status: Option<i32>,
        reason: ExitReason,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resize_frames_parse_and_are_checked() {
        assert_eq!(
            ClientControl::parse(r#"{"type":"resize","cols":120,"rows":40}"#),
            Some(ClientControl::Resize {
                cols: 120,
                rows: 40
            })
        );
        for invalid in [
            r#"{"type":"resize","cols":0,"rows":40}"#,
            r#"{"type":"resize","cols":120,"rows":1001}"#,
            r#"{"type":"resize","cols":-1,"rows":40}"#,
            r#"{"type":"resize","cols":70000,"rows":40}"#,
            r#"{"type":"resize","cols":120}"#,
            r#"{"type":"paste","data":"rm -rf /"}"#,
            r#"{"cols":120,"rows":40}"#,
            "resize 120 40",
            "",
        ] {
            assert_eq!(ClientControl::parse(invalid), None, "{invalid}");
        }
        let padded = format!(
            r#"{{"type":"resize","cols":120,"rows":40}}{}"#,
            " ".repeat(MAX_CONTROL_BYTES)
        );
        assert_eq!(ClientControl::parse(&padded), None);
    }

    #[test]
    fn open_params_default_to_80_by_24_and_refuse_unknown_fields() {
        let params: OpenParams = serde_json::from_str(r#"{"ticket":"t"}"#).unwrap();
        assert_eq!((params.cols, params.rows), (80, 24));
        serde_json::from_str::<OpenParams>(r#"{"ticket":"t","uid":0}"#).unwrap_err();
        serde_json::from_str::<OpenParams>(r#"{"cols":80}"#).unwrap_err();
        WindowSize::new(1, MAX_DIMENSION).unwrap();
        WindowSize::new(0, 1).unwrap_err();
    }

    #[test]
    fn exit_frames_serialize_with_a_type_tag() {
        let frame = ServerControl::Exit {
            status: Some(3),
            reason: ExitReason::Exited,
        };
        assert_eq!(
            serde_json::to_value(frame).unwrap(),
            serde_json::json!({"type": "exit", "status": 3, "reason": "exited"})
        );
        let frame = ServerControl::Exit {
            status: None,
            reason: ExitReason::SessionEnded,
        };
        assert_eq!(
            serde_json::to_string(&frame).unwrap(),
            r#"{"type":"exit","status":null,"reason":"session_ended"}"#
        );
    }
}
