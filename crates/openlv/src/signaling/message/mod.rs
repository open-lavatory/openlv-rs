use serde::{Deserialize, Serialize};
use serde_json::Value;

mod validation;

#[derive(Debug, Deserialize, Serialize, PartialEq, Clone)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum SignalingMessage {
    #[serde(rename = "flash")]
    Flash {
        #[serde(deserialize_with = "validation::object")]
        payload: Value,
        timestamp: u64,
    },
    #[serde(rename = "pubkey")]
    Pubkey {
        payload: PubkeyPayload,
        timestamp: u64,
    },
    #[serde(rename = "capabilities")]
    Capabilities {
        payload: PeerCapabilities,
        timestamp: u64,
    },
    #[serde(rename = "data")]
    Data {
        #[serde(deserialize_with = "validation::object")]
        payload: Value,
        timestamp: u64,
    },
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Clone)]
#[serde(rename_all = "camelCase")]
pub struct PubkeyPayload {
    #[serde(
        rename = "publicKey",
        deserialize_with = "validation::bounded::<256, _>"
    )]
    pub public_key: String,
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Clone)]
pub struct PeerCapabilities {
    #[serde(deserialize_with = "validation::bounded_list::<8, 32, _>")]
    pub transports: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub info: Option<PeerInfo>,
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Clone)]
#[serde(rename_all = "camelCase")]
pub struct PeerInfo {
    #[serde(deserialize_with = "validation::bounded::<128, _>")]
    pub identity: String,
    #[serde(deserialize_with = "validation::bounded::<128, _>")]
    pub name: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "validation::bounded_opt::<8192, _>"
    )]
    pub icon: Option<String>,
}

impl SignalingMessage {
    pub fn flash(timestamp: u64) -> SignalingMessage {
        SignalingMessage::Flash {
            payload: Value::Object(Default::default()),
            timestamp,
        }
    }

    pub fn pubkey(payload: PubkeyPayload, timestamp: u64) -> SignalingMessage {
        SignalingMessage::Pubkey { payload, timestamp }
    }

    pub fn capabilities(payload: PeerCapabilities, timestamp: u64) -> SignalingMessage {
        SignalingMessage::Capabilities { payload, timestamp }
    }

    pub fn data(payload: Value, timestamp: u64) -> SignalingMessage {
        SignalingMessage::Data { payload, timestamp }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deserializes_well_formatted() {
        let deserialized = [
            SignalingMessage::flash(1),
            SignalingMessage::pubkey(
                PubkeyPayload {
                    public_key: "pub_key".to_string(),
                },
                1,
            ),
            SignalingMessage::capabilities(
                PeerCapabilities {
                    transports: vec!["transport".into()],
                    info: None,
                },
                1,
            ),
            SignalingMessage::capabilities(
                PeerCapabilities {
                    transports: vec!["transport".into()],
                    info: Some(PeerInfo {
                        identity: "identity".into(),
                        name: "name".into(),
                        icon: Some("icon".into()),
                    }),
                },
                1,
            ),
            SignalingMessage::data(serde_json::json!({"key": "example"}), 1),
        ];

        let serialized = [
            serde_json::json!({"type": "flash", "timestamp": 1, "payload": {}}),
            serde_json::json!({"type": "pubkey", "payload": {"publicKey": "pub_key"}, "timestamp": 1 }),
            serde_json::json!({"type": "capabilities", "payload": {"transports": ["transport"]}, "timestamp": 1 }),
            serde_json::json!({"type": "capabilities", "payload": {"transports": ["transport"], "info": {"identity": "identity", "name": "name", "icon": "icon"}}, "timestamp": 1 }),
            serde_json::json!({"type": "data", "payload": {"key": "example"}, "timestamp": 1 }),
        ];

        for (raw, value) in deserialized.iter().zip(serialized.iter()) {
            let serialized_value = serde_json::to_value(raw).unwrap();
            assert_eq!(&serialized_value, value);

            let deserialized_value: SignalingMessage =
                serde_json::from_value(value.clone()).unwrap();
            assert_eq!(deserialized_value, *raw);
        }
    }

    #[test]
    fn rejects_malformed() {
        let long = "x".repeat(129);
        let transports: Vec<String> = (0..9).map(|i| i.to_string()).collect();

        let malformed = [
            serde_json::json!({"type": "blob", "payload": null, "timestamp": 1 }),
            serde_json::json!({"type": "flash", "payload": [], "timestamp": 1 }),
            serde_json::json!({"type": "data", "payload": "text", "timestamp": 1 }),
            serde_json::json!({"type": "pubkey", "payload": {"publicKey": ""}, "timestamp": 1 }),
            serde_json::json!({"type": "capabilities", "payload": {"transports": []}, "timestamp": 1 }),
            serde_json::json!({"type": "capabilities", "payload": {"transports": transports}, "timestamp": 1 }),
            serde_json::json!({"type": "capabilities", "payload": {"transports": [""]}, "timestamp": 1 }),
            serde_json::json!({"type": "capabilities", "payload": {"transports": ["t"], "info": {"identity": "", "name": "name"}}, "timestamp": 1 }),
            serde_json::json!({"type": "capabilities", "payload": {"transports": ["t"], "info": {"identity": "identity", "name": long}}, "timestamp": 1 }),
            serde_json::json!({"type": "capabilities", "payload": {"transports": ["t"], "info": {"identity": "identity", "name": "name", "icon": ""}}, "timestamp": 1 }),
        ];

        for value in malformed {
            let result = serde_json::from_value::<SignalingMessage>(value.clone());
            assert!(result.is_err(), "expected rejection: {value}");
        }
    }
}
