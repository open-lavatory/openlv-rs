use std::{
    collections::VecDeque,
    str::FromStr,
    time::{Duration, Instant, SystemTime},
};

use serde_json::Value;

use crate::{
    OpenLvError, PeerCapabilities,
    encryption::{DecryptionKey, EncryptionKey, HandshakeKey, hash_public_key},
    signaling::{
        SignalingMessage,
        message::PubkeyPayload,
        wire::{WireFrame, WirePrefix, WireRecipient},
    },
};

const DEFAULT_DEADLINE_INTERVAL: Duration = Duration::from_secs(30);
const DEFAULT_RESEND_INTERVAL: Duration = Duration::from_secs(2);

/// Signaling layer for the OpenLV handshake protocol.
///
/// <https://openlv.sh/api/handshake#data>
pub struct SignalingLayer {
    phase: SignalingPhase,
    transmit: VecDeque<String>,
    events: VecDeque<SignalingEvent>,

    role: WireRecipient,

    handshake_key: HandshakeKey,
    local_key: DecryptionKey,
    capabilities: PeerCapabilities,

    anchor_instant: Instant,
    anchor_unix_ms: u64,

    deadline: Option<Instant>,
    next_resend: Option<(Instant, String)>,
    resend_interval: Duration,
}

/// Current phase of the signaling layer.
#[derive(Debug, Clone)]
pub enum SignalingPhase {
    // Host
    AwaitingFlash {
        deadline_interval: Duration,
    },
    AwaitingClientKey,
    AwaitingClientCaps {
        peer: EncryptionKey,
    },

    // Client
    AwaitingHostKey {
        /// Expected hash of the host's public key.
        peer_key_hash: String,
    },
    AwaitingHostCaps {
        peer: EncryptionKey,
    },

    // Shared
    Established {
        peer: EncryptionKey,
        peer_caps: PeerCapabilities,
    },
    Failed,
}

/// Events emitted by the signaling layer.
#[derive(Debug, Clone)]
pub enum SignalingEvent {
    /// Signaling layer has established a connection with the peer.
    Established {
        peer: EncryptionKey,
        peer_caps: PeerCapabilities,
    },
    /// Signaling layer has received data from the peer.
    Data(Value),
    /// Signaling layer has entered the Failed state.
    Failed(FailReason),
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum FailReason {
    Timeout,
    HostKeyMismatch,
}

impl SignalingLayer {
    /// Starts a new signaling layer in host mode.
    pub fn host(
        handshake_key: HandshakeKey,
        local_key: DecryptionKey,
        capabilities: PeerCapabilities,
        now: Instant,
        wall_now: SystemTime,
    ) -> SignalingLayer {
        SignalingLayer {
            phase: SignalingPhase::AwaitingFlash {
                deadline_interval: DEFAULT_DEADLINE_INTERVAL,
            },
            transmit: VecDeque::new(),
            events: VecDeque::new(),
            role: WireRecipient::Host,
            handshake_key,
            local_key,
            capabilities,
            anchor_instant: now,
            anchor_unix_ms: system_time_to_unix_millis(wall_now),
            deadline: None,
            next_resend: None,
            resend_interval: DEFAULT_RESEND_INTERVAL,
        }
    }

    /// Starts a new signaling layer in client mode.
    ///
    /// Automatically queues the handshake with the host.
    pub fn client(
        handshake_key: HandshakeKey,
        local_key: DecryptionKey,
        capabilities: PeerCapabilities,
        peer_key_hash: String,
        now: Instant,
        wall_now: SystemTime,
    ) -> Result<SignalingLayer, OpenLvError> {
        let mut s = SignalingLayer {
            phase: SignalingPhase::AwaitingHostKey { peer_key_hash },
            transmit: VecDeque::new(),
            events: VecDeque::new(),
            role: WireRecipient::Client,
            handshake_key,
            local_key,
            capabilities,
            anchor_instant: now,
            anchor_unix_ms: system_time_to_unix_millis(wall_now),
            deadline: Some(now + DEFAULT_DEADLINE_INTERVAL),
            next_resend: None,
            resend_interval: DEFAULT_RESEND_INTERVAL,
        };

        let frame = s.handshake_frame(s.flash_message(now))?;
        s.queue_repeating(now, frame);
        Ok(s)
    }

    /// Queues an application payload for the peer. Only valid once established.
    pub fn send(&mut self, data: Value, now: Instant) -> Result<(), OpenLvError> {
        let SignalingPhase::Established { peer, .. } = &self.phase else {
            return Err(OpenLvError::Signaling(
                "cannot send before signaling is established".into(),
            ));
        };

        let peer = peer.clone();
        let msg = SignalingMessage::Data {
            payload: data,
            timestamp: self.unix_millis(now),
        };
        let frame = self.encrypted_frame(&peer, msg)?;
        self.queue(frame);
        Ok(())
    }

    /// Handles a received message from the peer.
    ///
    /// Drops the message if junk or invalid. Fatal errors transition to the Failed state.
    pub fn handle(&mut self, payload: &str, now: Instant) {
        if self.failed() {
            return;
        }
        if let Err(e) = self.on_message(payload, now) {
            tracing::debug!("dropping signaling frame: {e}");
        }
    }

    /// Handles a timeout event.
    pub fn handle_timeout(&mut self, now: Instant) {
        if self.failed() {
            return;
        }

        if let Some(d) = self.deadline
            && now >= d
        {
            self.fail(FailReason::Timeout);
            return;
        }

        if let Some((r, msg)) = &mut self.next_resend
            && now >= *r
        {
            *r = now + self.resend_interval;
            self.transmit.push_back(msg.clone());
        }
    }

    /// Returns the next timeout, if any.
    pub fn poll_timeout(&self) -> Option<Instant> {
        if self.failed() {
            return None;
        }

        [self.deadline, self.next_resend.as_ref().map(|r| r.0)]
            .into_iter()
            .flatten()
            .min()
    }

    /// Returns the next message to transmit, if any.
    pub fn poll_transmit(&mut self) -> Option<String> {
        if self.failed() {
            return None;
        }

        self.transmit.pop_front()
    }

    /// Returns the next event, if any.
    pub fn poll_event(&mut self) -> Option<SignalingEvent> {
        self.events.pop_front()
    }

    /// Returns the current phase.
    pub fn phase(&self) -> &SignalingPhase {
        &self.phase
    }

    /// Returns whether the signaling layer has entered the Failed state.
    pub fn failed(&self) -> bool {
        matches!(self.phase, SignalingPhase::Failed)
    }

    fn on_message(&mut self, payload: &str, now: Instant) -> Result<(), OpenLvError> {
        let frame = WireFrame::from_str(payload)?;
        if frame.recipient != self.role {
            tracing::debug!("received message intended for other peer");
            return Ok(());
        }

        match &self.phase {
            // Host
            SignalingPhase::AwaitingFlash { deadline_interval } => {
                let deadline = now + *deadline_interval;

                let msg = self.decrypt_handshake_frame(frame)?;
                self.parse_flash_message(msg)?;

                let frame = self.handshake_frame(self.pubkey_message(now))?;
                self.queue_repeating(now, frame);

                self.deadline = Some(deadline);
                self.phase = SignalingPhase::AwaitingClientKey;
            }
            SignalingPhase::AwaitingClientKey => {
                let expected_key = EncryptionKey::from_ciphertext(&frame.payload)?;
                let msg = self.decrypt_encrypted_frame(frame, None)?;
                let peer_key = self.parse_pubkey_message(msg)?;

                // TODO: We probably don't need both of these and can
                // send less data over the wire.
                if peer_key != expected_key {
                    return Err(OpenLvError::ProtocolViolation(
                        "peer key does not match expected key".to_string(),
                    ));
                }

                let frame = self.encrypted_frame(&peer_key, self.caps_message(now))?;
                self.queue_repeating(now, frame);

                self.phase = SignalingPhase::AwaitingClientCaps { peer: peer_key };
            }
            SignalingPhase::AwaitingClientCaps { peer } => {
                let msg = self.decrypt_encrypted_frame(frame, Some(peer))?;
                let caps = self.parse_caps_message(msg)?;
                self.establish(peer.clone(), caps);
            }

            // Client
            SignalingPhase::AwaitingHostKey { peer_key_hash } => {
                let msg = self.decrypt_handshake_frame(frame)?;
                let peer_key = self.parse_pubkey_message(msg)?;

                if hash_public_key(&peer_key) != *peer_key_hash {
                    self.fail(FailReason::HostKeyMismatch);
                    return Ok(());
                }

                let frame = self.encrypted_frame(&peer_key, self.pubkey_message(now))?;
                self.queue_repeating(now, frame);

                self.phase = SignalingPhase::AwaitingHostCaps { peer: peer_key };
            }
            SignalingPhase::AwaitingHostCaps { peer } => {
                let peer = peer.clone();
                let msg = self.decrypt_encrypted_frame(frame, Some(&peer))?;
                let caps = self.parse_caps_message(msg)?;

                let frame = self.encrypted_frame(&peer, self.caps_message(now))?;
                self.queue(frame);

                self.establish(peer, caps);
            }

            // Shared
            SignalingPhase::Established { peer, .. } => {
                let peer = peer.clone();
                let msg = self.decrypt_encrypted_frame(frame, Some(&peer))?;

                match msg {
                    SignalingMessage::Data { payload, .. } => {
                        self.events.push_back(SignalingEvent::Data(payload));
                    }
                    //? The host repeats its capabilities until it receives ours, so a duplicate
                    //? means our reply was lost. Only the client answers, or the two would loop.
                    SignalingMessage::Capabilities { .. } if self.role == WireRecipient::Client => {
                        let frame = self.encrypted_frame(&peer, self.caps_message(now))?;
                        self.queue(frame);
                    }
                    other => tracing::debug!("ignoring message in established phase: {other:?}"),
                }
            }
            SignalingPhase::Failed => {
                //? Technically unreachable, included for completeness.
                return Err(OpenLvError::ProtocolViolation("failed".into()));
            }
        }

        Ok(())
    }

    fn establish(&mut self, peer: EncryptionKey, peer_caps: PeerCapabilities) {
        self.deadline = None;
        self.next_resend = None;
        self.events.push_back(SignalingEvent::Established {
            peer: peer.clone(),
            peer_caps: peer_caps.clone(),
        });
        self.phase = SignalingPhase::Established { peer, peer_caps };
    }

    fn fail(&mut self, reason: FailReason) {
        self.transmit.clear();
        self.events.push_back(SignalingEvent::Failed(reason));
        self.phase = SignalingPhase::Failed;
    }

    fn parse_flash_message(&self, msg: SignalingMessage) -> Result<(), OpenLvError> {
        let SignalingMessage::Flash { .. } = msg else {
            return Err(OpenLvError::ProtocolViolation(
                "expected Flash message".into(),
            ));
        };
        Ok(())
    }

    fn parse_pubkey_message(&self, msg: SignalingMessage) -> Result<EncryptionKey, OpenLvError> {
        let SignalingMessage::Pubkey { payload, .. } = msg else {
            return Err(OpenLvError::ProtocolViolation(
                "expected Pubkey message".into(),
            ));
        };
        let key = EncryptionKey::from_base64(&payload.public_key)?;
        Ok(key)
    }

    fn parse_caps_message(&self, msg: SignalingMessage) -> Result<PeerCapabilities, OpenLvError> {
        let SignalingMessage::Capabilities { payload, .. } = msg else {
            return Err(OpenLvError::ProtocolViolation(
                "expected Capabilities message".into(),
            ));
        };
        Ok(payload)
    }

    fn flash_message(&self, now: Instant) -> SignalingMessage {
        SignalingMessage::Flash {
            payload: Value::Object(Default::default()),
            timestamp: self.unix_millis(now),
        }
    }

    fn pubkey_message(&self, now: Instant) -> SignalingMessage {
        SignalingMessage::Pubkey {
            payload: PubkeyPayload {
                public_key: self.local_key.public_key().to_string().to_string(),
            },
            timestamp: self.unix_millis(now),
        }
    }

    fn caps_message(&self, now: Instant) -> SignalingMessage {
        SignalingMessage::Capabilities {
            payload: self.capabilities.clone(),
            timestamp: self.unix_millis(now),
        }
    }

    fn decrypt_handshake_frame(&self, frame: WireFrame) -> Result<SignalingMessage, OpenLvError> {
        if frame.prefix != WirePrefix::Handshake {
            return Err(OpenLvError::InvalidFramePrefix);
        }

        let plaintext = self.handshake_key.decrypt(&frame.payload)?;
        // TODO: Validate directly in deserialization
        let msg: SignalingMessage = serde_json::from_str(&plaintext)?;
        if !msg.validate().is_ok() {
            return Err(OpenLvError::ProtocolViolation(
                "invalid handshake message".into(),
            ));
        }

        Ok(msg)
    }

    fn decrypt_encrypted_frame(
        &self,
        frame: WireFrame,
        peer_key: Option<&EncryptionKey>,
    ) -> Result<SignalingMessage, OpenLvError> {
        if frame.prefix != WirePrefix::Encrypted {
            return Err(OpenLvError::InvalidFramePrefix);
        }

        let plaintext = self.local_key.decrypt(&frame.payload, peer_key)?;
        let msg: SignalingMessage = serde_json::from_str(&plaintext)?;
        if !msg.validate().is_ok() {
            return Err(OpenLvError::ProtocolViolation(
                "invalid encrypted message".into(),
            ));
        }

        Ok(msg)
    }

    fn handshake_frame(&self, msg: SignalingMessage) -> Result<WireFrame, OpenLvError> {
        let recipient = self.role.other();
        let plaintext = serde_json::to_string(&msg)?;
        let ciphertext = self.handshake_key.encrypt(&plaintext)?;

        Ok(WireFrame::new(WirePrefix::Handshake, recipient, ciphertext))
    }

    fn encrypted_frame(
        &self,
        peer_key: &EncryptionKey,
        msg: SignalingMessage,
    ) -> Result<WireFrame, OpenLvError> {
        let recipient = self.role.other();
        let plaintext = serde_json::to_string(&msg)?;
        let ciphertext = self.local_key.encrypt(&plaintext, peer_key)?;

        Ok(WireFrame::new(WirePrefix::Encrypted, recipient, ciphertext))
    }

    fn queue(&mut self, frame: WireFrame) {
        self.transmit.push_back(frame.to_string());
    }

    fn queue_repeating(&mut self, now: Instant, frame: WireFrame) {
        self.transmit.push_back(frame.to_string());
        self.next_resend = Some((now + self.resend_interval, frame.to_string()));
    }

    fn unix_millis(&self, now: Instant) -> u64 {
        let elapsed = now.saturating_duration_since(self.anchor_instant);
        self.anchor_unix_ms + elapsed.as_millis() as u64
    }
}

fn system_time_to_unix_millis(wall_now: SystemTime) -> u64 {
    wall_now
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_else(|_| Duration::from_millis(0))
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encryption::KeyPair;

    #[test]
    fn handshake_happy_path() {
        let now = Instant::now();
        let wall_now = SystemTime::now();
        let handshake_key = HandshakeKey::generate().unwrap();
        let host_keys = KeyPair::generate().unwrap();
        let client_keys = KeyPair::generate().unwrap();

        let mut host = SignalingLayer::host(
            handshake_key.clone(),
            host_keys.decryption_key,
            caps("host"),
            now,
            wall_now,
        );
        let mut client = SignalingLayer::client(
            handshake_key,
            client_keys.decryption_key,
            caps("client"),
            hash_public_key(&host_keys.encryption_key),
            now,
            wall_now,
        )
        .unwrap();

        for _ in 0..10 {
            if established(&host) && established(&client) {
                break;
            }
            deliver(&mut client, &mut host, now);
            deliver(&mut host, &mut client, now);
        }

        let Some(SignalingEvent::Established { peer, peer_caps }) = host.poll_event() else {
            panic!("host did not establish");
        };
        assert_eq!(peer, client_keys.encryption_key);
        assert_eq!(peer_caps, caps("client"));

        let Some(SignalingEvent::Established { peer, peer_caps }) = client.poll_event() else {
            panic!("client did not establish");
        };
        assert_eq!(peer, host_keys.encryption_key);
        assert_eq!(peer_caps, caps("host"));
    }

    fn established(s: &SignalingLayer) -> bool {
        matches!(s.phase, SignalingPhase::Established { .. })
    }

    fn deliver(from: &mut SignalingLayer, to: &mut SignalingLayer, now: Instant) {
        while let Some(frame) = from.poll_transmit() {
            to.handle(&frame, now);
        }
    }

    fn caps(transport: &str) -> PeerCapabilities {
        PeerCapabilities {
            transports: vec![transport.to_string()],
            info: None,
        }
    }
}
