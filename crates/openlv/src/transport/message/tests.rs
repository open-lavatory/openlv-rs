use serde_json::json;

use super::*;

#[test]
fn failed_frame_carries_only_type_and_message_id() {
    let failed = SessionMessage::reply(
        "5b0e6f3c".into(),
        Err(OpenLvError::Other("secret key material".into())),
    );

    assert_eq!(
        serde_json::to_value(&failed).unwrap(),
        json!({"type": "failed", "messageId": "5b0e6f3c"})
    );
}

#[test]
fn close_frame_has_no_members_besides_type() {
    let frame = json!({"type": "close"});

    assert_eq!(serde_json::to_value(SessionMessage::Close).unwrap(), frame);
    assert_eq!(
        serde_json::from_value::<SessionMessage>(frame).unwrap(),
        SessionMessage::Close
    );
}

#[test]
fn negotiation_message_id_is_optional_for_older_peers() {
    let legacy = json!({"type": "offer", "payload": "sdp"});
    let decoded = serde_json::from_value::<TransportNegotiationMessage>(legacy).unwrap();
    assert_eq!(decoded.message_id, None);

    let correlated = TransportNegotiationMessage {
        message_type: "answer".into(),
        payload: "sdp".into(),
        message_id: Some("offer-1".into()),
    };
    assert_eq!(
        serde_json::to_value(correlated).unwrap(),
        json!({"type": "answer", "payload": "sdp", "messageId": "offer-1"})
    );
}
