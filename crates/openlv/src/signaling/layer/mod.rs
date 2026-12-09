//! Signaling state machine, mirroring `createSignalingLayer` in
//! `@openlv/signaling`. A thin [`SignalingLayer`] handle wraps an
//! `Arc<SignalingInner>` so the channel receive callback and public API share
//! the same state without duplicated plumbing.

use std::sync::{Arc, Mutex as StdMutex, RwLock};

use serde_json::Value;
use tokio::{
    sync::{Mutex, broadcast},
    task::JoinHandle,
};

use super::{
    channel::SignalingChannel,
    message::{PeerCapabilities, PubkeyPayload, SignalingMessage},
    wire::{WirePrefix, WireRecipient, compose_frame, is_recipient, parse_frame},
};
use crate::{
    encryption::{
        DecryptionKey, EncryptionKey, HandshakeKey, parse_encryption_key, validate_public_key_hash,
    },
    errors::OpenLvError,
};

pub mod signaling;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalState {
    Standby,
    Connecting,
    Ready,
    Handshake,
    HandshakePartial,
    Encrypted,
    Error,
}

#[derive(Clone)]
pub struct SignalingProperties {
    pub is_host: bool,
    pub h: String,
    pub handshake_key: Option<HandshakeKey>,
    pub encryption_key: EncryptionKey,
    pub decryption_key: DecryptionKey,
    pub capabilities: PeerCapabilities,
}

pub struct SignalingLayer {
    inner: Arc<SignalingInner>,
}

struct SignalingInner {
    channel_type: String,
    properties: SignalingProperties,
    state: RwLock<SignalState>,
    relying_key: Arc<RwLock<Option<EncryptionKey>>>,
    peer_capabilities: Arc<RwLock<Option<PeerCapabilities>>>,
    channel: Mutex<Box<dyn SignalingChannel>>,
    state_tx: broadcast::Sender<SignalState>,
    message_tx: broadcast::Sender<Value>,
    handshake_task: StdMutex<Option<JoinHandle<()>>>,
    deadline_task: StdMutex<Option<JoinHandle<()>>>,
}

impl SignalingLayer {
    pub fn new(channel: Box<dyn SignalingChannel>, properties: SignalingProperties) -> Self {
        let (state_tx, _) = broadcast::channel(32);
        let (message_tx, _) = broadcast::channel(32);

        Self {
            inner: Arc::new(SignalingInner {
                channel_type: channel.channel_type().to_string(),
                properties,
                state: RwLock::new(SignalState::Standby),
                relying_key: Arc::new(RwLock::new(None)),
                peer_capabilities: Arc::new(RwLock::new(None)),
                channel: Mutex::new(channel),
                state_tx,
                message_tx,
                handshake_task: StdMutex::new(None),
                deadline_task: StdMutex::new(None),
            }),
        }
    }

    pub fn channel_type(&self) -> &str {
        &self.inner.channel_type
    }

    pub fn state(&self) -> SignalState {
        self.inner.state()
    }

    pub fn subscribe_state(&self) -> broadcast::Receiver<SignalState> {
        self.inner.state_tx.subscribe()
    }

    pub fn subscribe_messages(&self) -> broadcast::Receiver<Value> {
        self.inner.message_tx.subscribe()
    }

    /// Shared handle to the peer's public key, populated during the handshake.
    pub fn relying_key_handle(&self) -> Arc<RwLock<Option<EncryptionKey>>> {
        Arc::clone(&self.inner.relying_key)
    }

    pub fn peer_capabilities(&self) -> Option<PeerCapabilities> {
        self.inner
            .peer_capabilities
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub async fn setup(&self) -> Result<(), OpenLvError> {
        let inner = &self.inner;
        inner.set_state(SignalState::Connecting);

        {
            let mut channel = inner.channel.lock().await;
            channel.setup().await?;

            let receiver = Arc::clone(inner);
            channel
                .subscribe(Box::new(move |payload| {
                    let receiver = Arc::clone(&receiver);
                    tokio::spawn(async move {
                        if let Err(error) = receiver.handle_receive(&payload).await {
                            tracing::warn!("signaling receive error: {error}");
                        }
                    });
                }))
                .await?;
        }

        if inner.can_encrypt() {
            inner.set_state(SignalState::Encrypted);
        } else if inner.properties.is_host {
            inner.set_state(SignalState::Ready);
        } else {
            inner.set_state(SignalState::Ready);
            inner.set_state(SignalState::Handshake);
            inner.start_handshake_deadline();
            inner
                .send_repeating(
                    WirePrefix::Handshake,
                    WireRecipient::Host,
                    SignalingMessage::Flash {
                        payload: Value::Object(Default::default()),
                        timestamp: current_timestamp(),
                    },
                )
                .await?;
        }

        Ok(())
    }

    pub async fn teardown(&self) -> Result<(), OpenLvError> {
        self.inner.stop_handshake_tasks();
        let mut channel = self.inner.channel.lock().await;
        channel.teardown().await
    }

    /// Send an application payload (`data` message) to the remote peer.
    pub async fn send(&self, message: Value) -> Result<(), OpenLvError> {
        let inner = &self.inner;

        if !inner.can_encrypt() {
            return Err(OpenLvError::Signaling(
                "cannot encrypt message before keys are exchanged".into(),
            ));
        }

        inner
            .send_message(
                WirePrefix::Encrypted,
                inner.remote_recipient(),
                SignalingMessage::Data {
                    payload: message,
                    timestamp: current_timestamp(),
                },
            )
            .await
    }
}

impl SignalingInner {
    fn state(&self) -> SignalState {
        *self
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn set_state(&self, new_state: SignalState) {
        *self
            .state
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = new_state;
        if matches!(new_state, SignalState::Encrypted | SignalState::Error) {
            self.stop_handshake_tasks();
        }
        let _ = self.state_tx.send(new_state);
    }

    fn can_encrypt(&self) -> bool {
        self.relying_key
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some()
    }

    fn remote_recipient(&self) -> WireRecipient {
        if self.properties.is_host {
            WireRecipient::Client
        } else {
            WireRecipient::Host
        }
    }

    fn pubkey_message(&self) -> SignalingMessage {
        SignalingMessage::Pubkey {
            payload: PubkeyPayload {
                public_key: self.properties.encryption_key.to_string().to_string(),
            },
            timestamp: current_timestamp(),
        }
    }

    fn capabilities_message(&self) -> SignalingMessage {
        SignalingMessage::Capabilities {
            payload: self.properties.capabilities.clone(),
            timestamp: current_timestamp(),
        }
    }

    fn start_handshake_deadline(self: &Arc<Self>) {
        if self
            .deadline_task
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some()
        {
            return;
        }

        let inner = Arc::clone(self);
        let task = tokio::spawn(async move {
            tokio::time::sleep(tokio::time::Duration::from_secs(30)).await;
            if inner.state() != SignalState::Encrypted {
                inner.set_state(SignalState::Error);
            }
        });
        *self
            .deadline_task
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(task);
    }

    async fn send_repeating(
        self: &Arc<Self>,
        prefix: WirePrefix,
        recipient: WireRecipient,
        message: SignalingMessage,
    ) -> Result<(), OpenLvError> {
        self.stop_repeating();
        self.send_message(prefix, recipient, message.clone())
            .await?;

        let inner = Arc::clone(self);
        let task = tokio::spawn(async move {
            let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(2));
            interval.tick().await;
            loop {
                interval.tick().await;
                if inner
                    .send_message(prefix, recipient, message.clone())
                    .await
                    .is_err()
                {
                    tracing::debug!("failed to resend signaling handshake message");
                }
            }
        });
        *self
            .handshake_task
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(task);
        Ok(())
    }

    fn stop_repeating(&self) {
        if let Some(task) = self
            .handshake_task
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            task.abort();
        }
    }

    fn stop_handshake_tasks(&self) {
        self.stop_repeating();
        if let Some(task) = self
            .deadline_task
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            task.abort();
        }
    }

    /// Encrypt a signaling message for the given wire prefix and publish it.
    async fn send_message(
        &self,
        prefix: WirePrefix,
        recipient: WireRecipient,
        message: SignalingMessage,
    ) -> Result<(), OpenLvError> {
        let plaintext = serde_json::to_string(&message)?;
        let ciphertext = match prefix {
            WirePrefix::Handshake => {
                let handshake_key =
                    self.properties.handshake_key.as_ref().ok_or_else(|| {
                        OpenLvError::Signaling("handshake key is required".into())
                    })?;
                handshake_key.encrypt(&plaintext)?
            }
            WirePrefix::Encrypted => {
                let relying_key = self
                    .relying_key
                    .read()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let relying_key = relying_key.as_ref().ok_or_else(|| {
                    OpenLvError::Signaling("relying party public key not found".into())
                })?;
                self.properties
                    .decryption_key
                    .encrypt(&plaintext, relying_key)?
            }
        };

        let frame = compose_frame(prefix, recipient, ciphertext);
        let channel = self.channel.lock().await;
        channel.publish(&frame).await
    }

    async fn handle_receive(self: &Arc<Self>, payload: &str) -> Result<(), OpenLvError> {
        let frame = parse_frame(payload)?;

        if !is_recipient(&frame, self.properties.is_host) {
            return Ok(());
        }

        let plaintext = match frame.prefix {
            WirePrefix::Handshake => {
                let handshake_key =
                    self.properties.handshake_key.as_ref().ok_or_else(|| {
                        OpenLvError::Signaling("handshake key is required".into())
                    })?;
                handshake_key.decrypt(&frame.ciphertext)?
            }
            WirePrefix::Encrypted => {
                let relying_key = self
                    .relying_key
                    .read()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                self.properties
                    .decryption_key
                    .decrypt(&frame.ciphertext, relying_key.as_ref())?
            }
        };

        let message: SignalingMessage = serde_json::from_str(&plaintext)?;
        if let Err(reason) = message.validate() {
            tracing::debug!("dropping invalid signaling message: {reason}");
            return Ok(());
        }
        let is_host = self.properties.is_host;

        match (frame.prefix, &message, self.state(), is_host) {
            // Host receives the client's flash and replies with its pubkey.
            (WirePrefix::Handshake, SignalingMessage::Flash { .. }, SignalState::Ready, true) => {
                self.set_state(SignalState::Handshake);
                self.start_handshake_deadline();
                self.send_repeating(
                    WirePrefix::Handshake,
                    WireRecipient::Client,
                    self.pubkey_message(),
                )
                .await?;
            }

            // Client validates the host pubkey against `h` and replies with
            // its own pubkey under peer encryption.
            (
                WirePrefix::Handshake,
                SignalingMessage::Pubkey { payload, .. },
                SignalState::Handshake,
                false,
            ) => {
                let received_key = parse_encryption_key(&payload.public_key)?;

                if !validate_public_key_hash(&received_key, &self.properties.h)? {
                    tracing::warn!("host public key does not match expected hash");
                    self.set_state(SignalState::Error);
                    return Ok(());
                }

                if !self.store_relying_key(received_key) {
                    return Ok(());
                }
                self.set_state(SignalState::HandshakePartial);
                self.send_repeating(
                    WirePrefix::Encrypted,
                    WireRecipient::Host,
                    self.pubkey_message(),
                )
                .await?;
            }

            // Host records the client pubkey, then advertises its capabilities.
            (
                WirePrefix::Encrypted,
                SignalingMessage::Pubkey { payload, .. },
                SignalState::Handshake,
                true,
            ) => {
                let received_key = parse_encryption_key(&payload.public_key)?;

                // No peer key is recorded yet, so only the announced key may sign this frame.
                if EncryptionKey::from_ciphertext(&frame.ciphertext)?.as_bytes()
                    != received_key.as_bytes()
                {
                    tracing::debug!(
                        "dropping client public key that differs from the frame sender"
                    );
                    return Ok(());
                }

                if !self.store_relying_key(received_key) {
                    return Ok(());
                }
                self.set_state(SignalState::HandshakePartial);
                self.send_repeating(
                    WirePrefix::Encrypted,
                    WireRecipient::Client,
                    self.capabilities_message(),
                )
                .await?;
            }

            // Both sides enter encrypted mode on capabilities; the client echoes
            // its own capabilities to complete the host's handshake.
            (
                WirePrefix::Encrypted,
                SignalingMessage::Capabilities { payload, .. },
                SignalState::HandshakePartial,
                _,
            ) => {
                self.store_peer_capabilities(payload.clone());
                self.set_state(SignalState::Encrypted);

                if !is_host {
                    self.send_message(
                        WirePrefix::Encrypted,
                        WireRecipient::Host,
                        self.capabilities_message(),
                    )
                    .await?;
                }
            }

            // If the host's capabilities are retried after the client entered
            // encrypted mode, the client's final packet was lost.
            (
                WirePrefix::Encrypted,
                SignalingMessage::Capabilities { .. },
                SignalState::Encrypted,
                false,
            ) => {
                self.send_message(
                    WirePrefix::Encrypted,
                    WireRecipient::Host,
                    self.capabilities_message(),
                )
                .await?;
            }

            (
                WirePrefix::Encrypted,
                SignalingMessage::Data { payload, .. },
                SignalState::Encrypted,
                _,
            ) => {
                let _ = self.message_tx.send(payload.clone());
            }

            (prefix, message, state, _) => {
                tracing::debug!(?prefix, ?state, "ignoring signaling message: {message:?}");
            }
        }

        Ok(())
    }

    fn store_relying_key(&self, key: EncryptionKey) -> bool {
        let mut relying_key = self
            .relying_key
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if relying_key.is_some() {
            return false;
        }
        *relying_key = Some(key);
        true
    }

    fn store_peer_capabilities(&self, capabilities: PeerCapabilities) {
        let mut peer_capabilities = self
            .peer_capabilities
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if peer_capabilities.is_none() {
            *peer_capabilities = Some(capabilities);
        }
    }
}

fn current_timestamp() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests;
