use std::{
    sync::{Arc, RwLock},
    time::Duration,
};

use tokio::sync::{Mutex, broadcast, mpsc, watch};
use webrtc::data_channel::{DataChannel, DataChannelEvent};
use webrtc::peer_connection::{
    MediaEngine, PeerConnection, PeerConnectionBuilder, PeerConnectionEventHandler,
    RTCConfigurationBuilder, RTCIceServer, RTCPeerConnectionIceEvent, RTCPeerConnectionState,
    RTCSessionDescription, Registry, register_default_interceptors,
};
use webrtc::runtime::{Runtime, default_runtime};

use super::{TransportState, message::TransportNegotiationMessage};
use crate::errors::OpenLvError;

pub const DATA_CHANNEL_LABEL: &str = "openlv-data";

const CLOSE_FLUSH_TIMEOUT: Duration = Duration::from_millis(500);

#[derive(Debug)]
pub enum TransportEvent {
    Negotiation(TransportNegotiationMessage),
    Message(String),
}

struct TransportHandler {
    event_tx: mpsc::Sender<TransportEvent>,
    data_channel: Arc<Mutex<Option<Arc<dyn DataChannel>>>>,
    state: Arc<RwLock<TransportState>>,
    state_tx: broadcast::Sender<TransportState>,
    runtime: Arc<dyn Runtime>,
    unflushed: Arc<watch::Sender<bool>>,
}

#[async_trait::async_trait]
impl PeerConnectionEventHandler for TransportHandler {
    async fn on_ice_candidate(&self, event: RTCPeerConnectionIceEvent) {
        let Ok(json) = event.candidate.to_json() else {
            return;
        };
        let Ok(payload) = serde_json::to_string(&json) else {
            return;
        };

        let _ = self
            .event_tx
            .send(TransportEvent::Negotiation(TransportNegotiationMessage {
                message_type: "candidate".into(),
                payload,
                message_id: None,
            }))
            .await;
    }

    async fn on_data_channel(&self, dc: Arc<dyn DataChannel>) {
        store_and_poll_dc(
            dc,
            Arc::clone(&self.data_channel),
            self.event_tx.clone(),
            Arc::clone(&self.state),
            self.state_tx.clone(),
            Arc::clone(&self.runtime),
            Arc::clone(&self.unflushed),
        )
        .await;
    }

    async fn on_connection_state_change(&self, state: RTCPeerConnectionState) {
        if matches!(
            state,
            RTCPeerConnectionState::Failed | RTCPeerConnectionState::Closed
        ) {
            set_state(&self.state, &self.state_tx, TransportState::Error);
        }
    }
}

pub struct TransportLayer {
    is_host: bool,
    state: Arc<RwLock<TransportState>>,
    state_tx: broadcast::Sender<TransportState>,
    event_tx: mpsc::Sender<TransportEvent>,
    peer_connection: Mutex<Option<Arc<dyn PeerConnection>>>,
    data_channel: Arc<Mutex<Option<Arc<dyn DataChannel>>>>,
    pending_candidates: Arc<Mutex<Vec<webrtc::peer_connection::RTCIceCandidateInit>>>,
    pending_offer: Mutex<Option<String>>,
    sent_answer: Mutex<Option<(String, TransportNegotiationMessage)>>,
    unflushed: Arc<watch::Sender<bool>>,
}

impl TransportLayer {
    pub fn new(is_host: bool) -> (Self, mpsc::Receiver<TransportEvent>) {
        let (state_tx, _) = broadcast::channel(32);
        let (event_tx, event_rx) = mpsc::channel(64);

        (
            Self {
                is_host,
                state: Arc::new(RwLock::new(TransportState::Standby)),
                state_tx,
                event_tx: event_tx.clone(),
                peer_connection: Mutex::new(None),
                data_channel: Arc::new(Mutex::new(None)),
                pending_candidates: Arc::new(Mutex::new(Vec::new())),
                pending_offer: Mutex::new(None),
                sent_answer: Mutex::new(None),
                unflushed: Arc::new(watch::channel(false).0),
            },
            event_rx,
        )
    }

    pub fn state(&self) -> TransportState {
        *self
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn subscribe_state(&self) -> broadcast::Receiver<TransportState> {
        self.state_tx.subscribe()
    }

    fn set_state(&self, new_state: TransportState) {
        set_state(&self.state, &self.state_tx, new_state);
    }

    pub async fn setup(&self) -> Result<(), OpenLvError> {
        self.set_state(TransportState::Connecting);

        let mut media_engine = MediaEngine::default();
        media_engine
            .register_default_codecs()
            .map_err(transport_error)?;

        let registry = Registry::new();
        let registry =
            register_default_interceptors(registry, &mut media_engine).map_err(transport_error)?;

        let runtime =
            default_runtime().ok_or_else(|| OpenLvError::Transport("no async runtime".into()))?;

        let handler = Arc::new(TransportHandler {
            event_tx: self.event_tx.clone(),
            data_channel: Arc::clone(&self.data_channel),
            state: Arc::clone(&self.state),
            state_tx: self.state_tx.clone(),
            runtime: Arc::clone(&runtime),
            unflushed: Arc::clone(&self.unflushed),
        });

        let config = RTCConfigurationBuilder::new()
            .with_ice_servers(default_ice_servers())
            .build();

        let pc = PeerConnectionBuilder::new()
            .with_configuration(config)
            .with_media_engine(media_engine)
            .with_interceptor_registry(registry)
            .with_handler(handler)
            .with_runtime(runtime.clone())
            .with_udp_addrs(vec!["0.0.0.0:0"])
            .build()
            .await
            .map_err(transport_error)?;

        if self.is_host {
            let dc = pc
                .create_data_channel(DATA_CHANNEL_LABEL, None)
                .await
                .map_err(transport_error)?;

            store_and_poll_dc(
                dc,
                Arc::clone(&self.data_channel),
                self.event_tx.clone(),
                Arc::clone(&self.state),
                self.state_tx.clone(),
                runtime,
                Arc::clone(&self.unflushed),
            )
            .await;

            let offer = pc.create_offer(None).await.map_err(transport_error)?;

            pc.set_local_description(offer.clone())
                .await
                .map_err(transport_error)?;

            let offer_id = uuid::Uuid::new_v4().to_string();
            *self.pending_offer.lock().await = Some(offer_id.clone());

            let _ = self
                .event_tx
                .send(TransportEvent::Negotiation(TransportNegotiationMessage {
                    message_type: "offer".into(),
                    payload: serde_json::to_string(&offer)?,
                    message_id: Some(offer_id),
                }))
                .await;
        }

        let pc: Arc<dyn PeerConnection> = Arc::new(pc);
        *self.peer_connection.lock().await = Some(pc);
        self.set_state(TransportState::Ready);
        Ok(())
    }

    pub async fn teardown(&self) -> Result<(), OpenLvError> {
        let mut flushed = self.unflushed.subscribe();
        let _ = tokio::time::timeout(
            CLOSE_FLUSH_TIMEOUT,
            flushed.wait_for(|unflushed| !*unflushed),
        )
        .await;

        if let Some(dc) = self.data_channel.lock().await.take() {
            let _ = dc.close().await;
        }

        if let Some(pc) = self.peer_connection.lock().await.take() {
            pc.close().await.map_err(transport_error)?;
        }

        self.pending_candidates.lock().await.clear();
        *self.pending_offer.lock().await = None;
        *self.sent_answer.lock().await = None;
        self.set_state(TransportState::Standby);
        Ok(())
    }

    pub async fn send(&self, payload: &str) -> Result<(), OpenLvError> {
        if self.state() != TransportState::Connected {
            return Err(OpenLvError::Transport("transport not connected".into()));
        }

        let channel = self.data_channel.lock().await;
        let dc = channel
            .as_ref()
            .ok_or_else(|| OpenLvError::Transport("data channel not found".into()))?;

        dc.send_text(payload).await.map_err(transport_error)?;
        self.unflushed.send_replace(true);

        Ok(())
    }

    pub async fn handle(
        &self,
        message: TransportNegotiationMessage,
        request_id: Option<String>,
    ) -> Result<(), OpenLvError> {
        let peer_connection = self.peer_connection.lock().await;
        let pc = peer_connection
            .as_ref()
            .ok_or_else(|| OpenLvError::Transport("peer connection not found".into()))?;

        match message {
            TransportNegotiationMessage {
                message_type,
                payload,
                message_id,
            } if message_type == "offer" => {
                let offer_id = request_id.or(message_id);
                if let Some(offer_id) = offer_id.as_ref()
                    && let Some((previous_offer_id, answer)) =
                        self.sent_answer.lock().await.as_ref()
                    && previous_offer_id == offer_id
                {
                    let _ = self
                        .event_tx
                        .send(TransportEvent::Negotiation(answer.clone()))
                        .await;
                    return Ok(());
                }
                let offer: RTCSessionDescription = serde_json::from_str(&payload)?;
                pc.set_remote_description(offer)
                    .await
                    .map_err(transport_error)?;
                self.flush_pending_candidates(pc).await?;

                let answer = pc.create_answer(None).await.map_err(transport_error)?;

                pc.set_local_description(answer.clone())
                    .await
                    .map_err(transport_error)?;

                let response = TransportNegotiationMessage {
                    message_type: "answer".into(),
                    payload: serde_json::to_string(&answer)?,
                    message_id: offer_id.clone(),
                };
                if let Some(offer_id) = offer_id {
                    *self.sent_answer.lock().await = Some((offer_id, response.clone()));
                }
                let _ = self
                    .event_tx
                    .send(TransportEvent::Negotiation(response.clone()))
                    .await;
            }
            TransportNegotiationMessage {
                message_type,
                payload,
                message_id,
            } if message_type == "answer" => {
                let offer_id = self.pending_offer.lock().await.clone();
                if let Some(offer_id) = offer_id.as_ref()
                    && message_id.as_ref().is_some_and(|id| id != offer_id)
                {
                    return Ok(());
                }
                if offer_id.is_none() && (message_id.is_some() || request_id.is_some()) {
                    return Ok(());
                }
                let answer: RTCSessionDescription = serde_json::from_str(&payload)?;
                pc.set_remote_description(answer)
                    .await
                    .map_err(transport_error)?;
                self.flush_pending_candidates(pc).await?;
                *self.pending_offer.lock().await = None;
            }
            TransportNegotiationMessage {
                message_type,
                payload,
                ..
            } if message_type == "candidate" => {
                if payload.is_empty() {
                    return Ok(());
                }

                let candidate: webrtc::peer_connection::RTCIceCandidateInit =
                    serde_json::from_str(&payload)?;
                if pc.remote_description().await.is_none() {
                    self.pending_candidates.lock().await.push(candidate);
                    return Ok(());
                }
                pc.add_ice_candidate(candidate)
                    .await
                    .map_err(transport_error)?;
            }
            _ => {}
        }

        Ok(())
    }

    async fn flush_pending_candidates(
        &self,
        peer_connection: &Arc<dyn PeerConnection>,
    ) -> Result<(), OpenLvError> {
        let candidates = std::mem::take(&mut *self.pending_candidates.lock().await);
        for candidate in candidates {
            peer_connection
                .add_ice_candidate(candidate)
                .await
                .map_err(transport_error)?;
        }
        Ok(())
    }

    pub async fn wait_for(&self, target: TransportState) -> Result<(), OpenLvError> {
        let mut receiver = self.subscribe_state();

        if self.state() == target {
            return Ok(());
        }

        loop {
            match receiver.recv().await {
                Ok(state) if state == target => return Ok(()),
                Ok(_) => {
                    if self.state() == target {
                        return Ok(());
                    }
                }
                Err(broadcast::error::RecvError::Closed) => {
                    if self.state() == target {
                        return Ok(());
                    }
                    return Err(OpenLvError::Transport(
                        "transport state channel closed".into(),
                    ));
                }
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    if self.state() == target {
                        return Ok(());
                    }
                }
            }
        }
    }
}

async fn store_and_poll_dc(
    channel: Arc<dyn DataChannel>,
    store: Arc<Mutex<Option<Arc<dyn DataChannel>>>>,
    event_tx: mpsc::Sender<TransportEvent>,
    state: Arc<RwLock<TransportState>>,
    state_tx: broadcast::Sender<TransportState>,
    runtime: Arc<dyn Runtime>,
    unflushed: Arc<watch::Sender<bool>>,
) {
    *store.lock().await = Some(Arc::clone(&channel));

    runtime.spawn(Box::pin(async move {
        while let Some(event) = channel.poll().await {
            match event {
                DataChannelEvent::OnOpen => {
                    set_state(&state, &state_tx, TransportState::Connected);
                }
                DataChannelEvent::OnMessage(msg) => {
                    if let Ok(text) = String::from_utf8(msg.data.to_vec()) {
                        let _ = event_tx.send(TransportEvent::Message(text)).await;
                    }
                }
                DataChannelEvent::OnBufferedAmountLow => {
                    unflushed.send_replace(false);
                }
                DataChannelEvent::OnClose => {
                    unflushed.send_replace(false);
                    set_state(&state, &state_tx, TransportState::Error);
                    break;
                }
                _ => {}
            }
        }
    }));
}

fn set_state(
    state: &RwLock<TransportState>,
    state_tx: &broadcast::Sender<TransportState>,
    new_state: TransportState,
) {
    *state
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = new_state;
    let _ = state_tx.send(new_state);
}

fn transport_error(error: impl std::fmt::Display) -> OpenLvError {
    OpenLvError::Transport(error.to_string())
}

fn default_ice_servers() -> Vec<RTCIceServer> {
    vec![
        RTCIceServer {
            urls: vec!["stun:stun.l.google.com:19302".to_string()],
            ..Default::default()
        },
        RTCIceServer {
            urls: vec!["stun:stun1.l.google.com:19302".to_string()],
            ..Default::default()
        },
    ]
}
