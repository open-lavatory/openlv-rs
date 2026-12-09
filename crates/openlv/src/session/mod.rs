mod control;
mod response;

use control::{HandlerPermit, SessionControl};

use std::{
    future::Future,
    pin::Pin,
    sync::{
        Arc, Mutex, OnceLock, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Instant, SystemTime},
};

use serde_json::Value;
use tokio::sync::{OnceCell, broadcast, mpsc};
use uuid::Uuid;

use crate::{
    encryption::{DecryptionKey, EncryptionKey, HandshakeKey, KeyPair, PublicKeyHash, init_hash},
    errors::OpenLvError,
    signaling::{
        PeerCapabilities, PeerInfo, SignalingLayer, SignalingProtocol, create_signaling_channel,
        layer::{SignalingEvent, driver},
    },
    transport::{
        SessionMessage, TransportEvent, TransportLayer, TransportNegotiationMessage, TransportState,
    },
    url::{SessionUri, generate_session_id},
};

/// Default timeouts matching the JS implementation (10s ack, 1h response).
pub const DEFAULT_ACK_TIMEOUT_MS: u64 = 10_000;
pub const DEFAULT_RESPONSE_TIMEOUT_MS: u64 = 3_600_000;

pub type RequestHandlerFuture = Pin<Box<dyn Future<Output = Result<Value, OpenLvError>> + Send>>;

/// Async handler invoked for every incoming request (parity with the JS
/// async `onMessage`).
pub type RequestHandler = Arc<dyn Fn(Value) -> RequestHandlerFuture + Send + Sync>;

/// Build a [`RequestHandler`] from an async closure.
pub fn request_handler<F, Fut>(handler: F) -> RequestHandler
where
    F: Fn(Value) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Value, OpenLvError>> + Send + 'static,
{
    Arc::new(move |message| Box::pin(handler(message)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    Created,
    Signaling,
    Ready,
    Linking,
    Connected,
    Disconnected,
}

#[derive(Debug, Clone)]
pub struct SessionStateObject {
    pub status: SessionState,
    pub peer_info: Option<PeerInfo>,
    pub error: Option<String>,
}

#[derive(Default)]
pub struct SessionInitParameters {
    pub session_id: Option<String>,
    pub k: Option<HandshakeKey>,
    pub p: Option<String>,
    pub s: Option<String>,
    pub info: Option<PeerInfo>,
}

/// Configuration builder for creating a session.
///
/// Use [`dapp()`] to start a host (dApp) session or [`wallet(url)`](wallet())
/// to connect as a client (wallet).
#[derive(Default)]
pub struct SessionConfig {
    connect_url: Option<String>,
    session_id: Option<String>,
    protocol: Option<SignalingProtocol>,
    server: Option<String>,
    handshake_key: Option<HandshakeKey>,
    info: Option<PeerInfo>,
}

impl SessionConfig {
    /// Set a fixed session ID (16 URL-safe chars). Auto-generated if omitted.
    pub fn session_id(mut self, id: impl Into<String>) -> Self {
        self.session_id = Some(id.into());
        self
    }

    /// Set the signaling protocol ("ntfy", "mqtt" or "nostr").
    pub fn protocol(mut self, p: impl Into<SignalingProtocol>) -> Self {
        self.protocol = Some(p.into());
        self
    }

    /// Set the signaling server URL.
    pub fn server(mut self, s: impl Into<String>) -> Self {
        self.server = Some(s.into());
        self
    }

    /// Set a pre-shared handshake key.
    pub fn handshake_key(mut self, k: HandshakeKey) -> Self {
        self.handshake_key = Some(k);
        self
    }

    /// Set the identity shared with the remote peer during the handshake.
    pub fn info(mut self, info: PeerInfo) -> Self {
        self.info = Some(info);
        self
    }

    fn connect_url(mut self, url: String) -> Self {
        self.connect_url = Some(url);
        self
    }

    /// Finalize the session with an automatic incoming-request handler.
    /// An `Err` is answered with `failed`.
    pub async fn on_request<F, Fut>(self, handler: F) -> Result<Session, OpenLvError>
    where
        F: Fn(Value) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Value, OpenLvError>> + Send + 'static,
    {
        let handler = request_handler(handler);
        if let Some(info) = &self.info {
            info.validate()
                .map_err(|reason| OpenLvError::Session(reason.into()))?;
        }
        match self.connect_url {
            Some(url) => connect_session_with_info(&url, handler, self.info).await,
            None => {
                create_session(
                    SessionInitParameters {
                        session_id: self.session_id,
                        p: self.protocol.map(|p| p.to_string()),
                        s: self.server,
                        k: self.handshake_key,
                        info: self.info,
                        ..Default::default()
                    },
                    handler,
                )
                .await
            }
        }
    }
}

/// Start building a host (dApp) session.
pub fn dapp() -> SessionConfig {
    SessionConfig::default()
}

/// Start building a client (wallet) session from an `openlv://` URL.
pub fn wallet(url: &str) -> SessionConfig {
    SessionConfig::default().connect_url(url.to_owned())
}

#[derive(Clone)]
pub struct Session {
    inner: Arc<SessionInner>,
    transport_events: Arc<Mutex<Option<mpsc::Receiver<TransportEvent>>>>,
}

struct SessionInner {
    uri: SessionUri,
    is_host: bool,
    status: RwLock<SessionState>,
    state_tx: broadcast::Sender<SessionStateObject>,
    request_tx: broadcast::Sender<Value>,
    response_tx: broadcast::Sender<SessionMessage>,
    capabilities: PeerCapabilities,
    peer: OnceLock<(EncryptionKey, PeerCapabilities)>,
    transport: TransportLayer,
    error: RwLock<Option<String>>,
    decryption_key: DecryptionKey,
    on_message: RequestHandler,
    control: Arc<SessionControl>,
    close_result: OnceCell<Result<(), OpenLvError>>,
    peer_closed: AtomicBool,
}

pub async fn create_session(
    init: SessionInitParameters,
    on_message: RequestHandler,
) -> Result<Session, OpenLvError> {
    let session_id = init.session_id.unwrap_or_else(generate_session_id);
    let key_pair = KeyPair::generate()?;
    let handshake_key = match init.k {
        Some(key) => key,
        None => HandshakeKey::generate()?,
    };

    let protocol = SignalingProtocol::from(
        init.p
            .ok_or_else(|| OpenLvError::Session("signaling protocol is required".into()))?,
    );
    let server = init
        .s
        .ok_or_else(|| OpenLvError::Session("signaling server is required".into()))?;

    let uri = SessionUri::new(
        &session_id,
        PublicKeyHash::from(&key_pair.encryption_key),
        handshake_key,
        protocol,
        server,
    );

    Ok(build_session(
        uri,
        true,
        key_pair.decryption_key,
        init.info,
        on_message,
    ))
}

pub async fn connect_session(
    connection_url: &str,
    on_message: RequestHandler,
) -> Result<Session, OpenLvError> {
    connect_session_with_info(connection_url, on_message, None).await
}

async fn connect_session_with_info(
    connection_url: &str,
    on_message: RequestHandler,
    info: Option<PeerInfo>,
) -> Result<Session, OpenLvError> {
    let uri = SessionUri::from_url(connection_url)?;
    let SessionUri::Version1(version1) = uri.clone();

    let key_pair = KeyPair::generate()?;
    let init_hash = init_hash(Some(&version1.key_hash.0), &key_pair.encryption_key)?;

    Ok(build_session(
        uri,
        init_hash.is_host,
        key_pair.decryption_key,
        info,
        on_message,
    ))
}

fn build_session(
    uri: SessionUri,
    is_host: bool,
    decryption_key: DecryptionKey,
    info: Option<PeerInfo>,
    on_message: RequestHandler,
) -> Session {
    let (state_tx, _) = broadcast::channel(32);
    let (request_tx, _) = broadcast::channel(32);
    let (response_tx, _) = broadcast::channel(64);
    let (transport, transport_events) = TransportLayer::new(is_host);

    Session {
        inner: Arc::new(SessionInner {
            uri,
            is_host,
            status: RwLock::new(SessionState::Created),
            state_tx,
            request_tx,
            response_tx,
            capabilities: PeerCapabilities {
                transports: vec!["wrtc".to_string()],
                info,
            },
            peer: OnceLock::new(),
            transport,
            error: RwLock::new(None),
            decryption_key,
            on_message,
            control: Arc::new(SessionControl::new()),
            close_result: OnceCell::new(),
            peer_closed: AtomicBool::new(false),
        }),
        transport_events: Arc::new(Mutex::new(Some(transport_events))),
    }
}

impl Session {
    /// Start signaling and the session's background event loops.
    pub async fn connect(&self) -> Result<(), OpenLvError> {
        let inner = Arc::clone(&self.inner);
        let transport_events = Arc::clone(&self.transport_events);
        self.inner
            .control
            .run_operation(async move {
                let transport_events = transport_events
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .take()
                    .ok_or_else(|| OpenLvError::Session("session already connected".into()))?;

                inner.set_status(SessionState::Signaling);
                let (events_tx, events_rx) = mpsc::unbounded_channel();
                let (outbound_tx, outbound_rx) = mpsc::unbounded_channel();
                inner.start_event_loops(transport_events, events_rx, outbound_tx)?;

                inner.start_signaling(events_tx, outbound_rx).await
            })
            .await
    }

    /// Permanently close the session, cancel its work, and release its transports.
    ///
    /// Concurrent and repeated calls share the same teardown result.
    pub async fn close(&self) -> Result<(), OpenLvError> {
        self.inner.control.close();
        self.inner
            .close_result
            .get_or_init(|| async {
                if let Err(error) = self
                    .inner
                    .send_session_message(&SessionMessage::Close)
                    .await
                {
                    tracing::debug!(error = %error, "close message not sent");
                }
                self.inner.control.wait_for_tasks().await;

                let transport_result = self.inner.transport.teardown().await;
                self.inner.set_status(SessionState::Disconnected);
                transport_result
            })
            .await
            .clone()
    }

    /// Wait for permanent closure, including when the session is already closed.
    pub async fn closed(&self) {
        self.inner.control.closed().await;
    }

    pub fn state(&self) -> SessionStateObject {
        SessionStateObject {
            status: self.inner.status(),
            peer_info: self.inner.peer_info(),
            error: self.inner.error(),
        }
    }

    pub fn subscribe_state(&self) -> broadcast::Receiver<SessionStateObject> {
        self.inner.state_tx.subscribe()
    }

    pub fn is_host(&self) -> bool {
        self.inner.is_host
    }

    pub fn uri(&self) -> &SessionUri {
        &self.inner.uri
    }

    /// Wait until the WebRTC transport reports connected.
    pub async fn wait_for_link(&self) -> Result<(), OpenLvError> {
        let inner = Arc::clone(&self.inner);
        self.inner
            .control
            .run_operation(async move { inner.wait_for_link().await })
            .await
    }

    /// Send a request with the JS-default timeouts (10s ack, 1h response).
    pub async fn send(&self, message: Value) -> Result<Value, OpenLvError> {
        self.send_with_timeouts(message, DEFAULT_ACK_TIMEOUT_MS, DEFAULT_RESPONSE_TIMEOUT_MS)
            .await
    }

    pub async fn send_with_timeouts(
        &self,
        message: Value,
        ack_timeout_ms: u64,
        response_timeout_ms: u64,
    ) -> Result<Value, OpenLvError> {
        let inner = Arc::clone(&self.inner);
        self.inner
            .control
            .run_operation(async move {
                if inner.peer.get().is_none() {
                    return Err(OpenLvError::Session("session not ready".into()));
                }

                let message_id = Uuid::new_v4().to_string();
                let session_message = SessionMessage::Request {
                    message_id: message_id.clone(),
                    payload: message,
                };

                // Subscribe before sending so a fast ack/response cannot be lost.
                let mut receiver = inner.response_tx.subscribe();
                inner.send_session_message(&session_message).await?;
                response::receive_response(
                    &mut receiver,
                    &message_id,
                    ack_timeout_ms,
                    response_timeout_ms,
                )
                .await
            })
            .await
    }

    /// Observe accepted request payloads without owning their responses.
    ///
    /// This broadcast stream may lag; the configured handler owns each response.
    pub fn subscribe_requests(&self) -> broadcast::Receiver<Value> {
        self.inner.request_tx.subscribe()
    }
}

impl Drop for SessionInner {
    fn drop(&mut self) {
        self.control.close();
    }
}

impl SessionInner {
    fn start_event_loops(
        self: &Arc<Self>,
        transport_events: mpsc::Receiver<TransportEvent>,
        signaling_events: mpsc::UnboundedReceiver<SignalingEvent>,
        signaling_tx: mpsc::UnboundedSender<Value>,
    ) -> Result<(), OpenLvError> {
        self.control
            .spawn(Arc::clone(self).run_signaling_loop(signaling_events))?;
        let state_rx = self.transport.subscribe_state();
        self.control.spawn(Arc::clone(self).run_transport_loop(
            transport_events,
            state_rx,
            signaling_tx,
        ))?;
        Ok(())
    }

    /// Sets up the signaling channel and spawns the driver as a session task,
    /// so close aborts it with the other loops.
    async fn start_signaling(
        &self,
        events: mpsc::UnboundedSender<SignalingEvent>,
        outbound: mpsc::UnboundedReceiver<Value>,
    ) -> Result<(), OpenLvError> {
        let SessionUri::Version1(uri) = &self.uri;
        let mut channel = create_signaling_channel(
            &uri.signaling_protocol,
            &uri.session_id,
            &uri.signaling_server,
        )?;

        let handshake_key = uri.shared_key.clone();
        let local_key = self.decryption_key.clone();
        let capabilities = self.capabilities.clone();
        let (now, wall_now) = (Instant::now(), SystemTime::now());
        let signaling = if self.is_host {
            SignalingLayer::host(handshake_key, local_key, capabilities, now, wall_now)
        } else {
            let peer_key_hash = uri.key_hash.0.clone();
            SignalingLayer::client(
                handshake_key,
                local_key,
                capabilities,
                peer_key_hash,
                now,
                wall_now,
            )?
        };

        channel.setup().await?;
        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
        channel
            .subscribe(Box::new(move |frame| {
                let _ = inbound_tx.send(frame);
            }))
            .await?;

        self.control
            .spawn(driver(signaling, channel, inbound_rx, outbound, events))?;

        self.set_status(SessionState::Ready);
        Ok(())
    }

    async fn wait_for_link(&self) -> Result<(), OpenLvError> {
        let mut transport_rx = self.transport.subscribe_state();

        match self.status() {
            SessionState::Connected => return Ok(()),
            SessionState::Disconnected => {
                return Err(OpenLvError::Session(
                    self.error()
                        .unwrap_or_else(|| "session failed to connect".into()),
                ));
            }
            _ => {}
        }

        if self.transport.state() == TransportState::Connected {
            self.set_status(SessionState::Connected);
            return Ok(());
        }

        loop {
            match transport_rx.recv().await {
                Ok(TransportState::Connected) => {
                    self.set_status(SessionState::Connected);
                    return Ok(());
                }
                Ok(TransportState::Error) => {
                    self.set_transport_error();
                    self.set_status(SessionState::Disconnected);
                    return Err(OpenLvError::Session(
                        self.error()
                            .unwrap_or_else(|| "session failed to connect".into()),
                    ));
                }
                Ok(_) => {
                    if self.transport.state() == TransportState::Connected {
                        self.set_status(SessionState::Connected);
                        return Ok(());
                    }
                }
                Err(broadcast::error::RecvError::Closed) => {
                    if self.transport.state() == TransportState::Connected {
                        self.set_status(SessionState::Connected);
                        return Ok(());
                    }
                    return Err(OpenLvError::Session(
                        "transport state channel closed".into(),
                    ));
                }
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    if self.transport.state() == TransportState::Connected {
                        self.set_status(SessionState::Connected);
                        return Ok(());
                    }
                }
            }
        }
    }

    fn status(&self) -> SessionState {
        *self
            .status
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn error(&self) -> Option<String> {
        self.error
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn set_error(&self, error: impl Into<String>) {
        *self
            .error
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(error.into());
    }

    fn clear_error(&self) {
        *self
            .error
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
    }

    fn set_transport_error(&self) {
        if !self.peer_closed.load(Ordering::SeqCst) {
            self.set_error("peer-to-peer transport failed");
        }
    }

    fn select_transport(&self) -> Option<String> {
        let (_, peer_caps) = self.peer.get()?;
        select_transport_id(
            self.is_host,
            &self.capabilities.transports,
            &peer_caps.transports,
        )
        .map(str::to_string)
    }

    fn peer_info(&self) -> Option<PeerInfo> {
        let (_, peer_caps) = self.peer.get()?;
        peer_caps.info.clone()
    }

    fn set_status(&self, new_status: SessionState) {
        *self
            .status
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = new_status;
        let _ = self.state_tx.send(SessionStateObject {
            status: new_status,
            peer_info: self.peer_info(),
            error: self.error(),
        });
    }

    async fn run_signaling_loop(
        self: Arc<Self>,
        mut events: mpsc::UnboundedReceiver<SignalingEvent>,
    ) {
        while let Some(event) = events.recv().await {
            match event {
                SignalingEvent::Established { peer, peer_caps } => {
                    self.handle_signaling_established(peer, peer_caps).await;
                }
                SignalingEvent::Data(payload) => self.handle_signaling_data(payload).await,
                SignalingEvent::Failed(reason) => {
                    tracing::warn!(?reason, "signaling failed");
                    self.set_error("signaling failed or timed out");
                    self.set_status(SessionState::Disconnected);
                }
            }
        }
    }

    async fn handle_signaling_established(&self, peer: EncryptionKey, peer_caps: PeerCapabilities) {
        let _ = self.peer.set((peer, peer_caps));

        if self.select_transport().is_none() {
            self.set_error("no common transport with peer");
            self.set_status(SessionState::Disconnected);
        } else if let Err(error) = self.transport.setup().await {
            tracing::error!("transport setup failed: {error}");
            self.set_error(error.to_string());
            self.set_status(SessionState::Disconnected);
        }
    }

    /// Routes transport negotiation messages arriving over signaling.
    /// Handles both standalone transport messages (JS-style) and
    /// SessionMessage::Request wrapping (Rust-style).
    async fn handle_signaling_data(&self, payload: Value) {
        let negotiation =
            match serde_json::from_value::<TransportNegotiationMessage>(payload.clone()) {
                Ok(nego) => Some(nego),
                Err(_) => serde_json::from_value::<SessionMessage>(payload)
                    .ok()
                    .and_then(|msg| match msg {
                        SessionMessage::Request { payload, .. } => {
                            serde_json::from_value::<TransportNegotiationMessage>(payload).ok()
                        }
                        other => {
                            let _ = self.response_tx.send(other);
                            None
                        }
                    }),
            };

        if let Some(negotiation) = negotiation
            && let Err(error) = self.transport.handle(negotiation).await
        {
            tracing::warn!("transport negotiation failed: {error}");
        }
    }

    async fn run_transport_loop(
        self: Arc<Self>,
        mut events: mpsc::Receiver<TransportEvent>,
        mut state_rx: broadcast::Receiver<TransportState>,
        signaling_tx: mpsc::UnboundedSender<Value>,
    ) {
        let mut watching_state = true;

        loop {
            tokio::select! {
                event = events.recv() => match event {
                    Some(event) => self.handle_transport_event(event, &signaling_tx).await,
                    None => return,
                },
                state = state_rx.recv(), if watching_state => match state {
                    Ok(TransportState::Connected) => self.set_status(SessionState::Connected),
                    Ok(TransportState::Error) => {
                        // The transport queues a frame before it reports `Error`, so a peer `Close` is already queued.
                        while let Ok(event) = events.try_recv() {
                            self.handle_transport_event(event, &signaling_tx).await;
                        }
                        self.set_transport_error();
                        self.set_status(SessionState::Disconnected);
                        watching_state = false;
                    }
                    Ok(_) => {}
                    Err(_) => watching_state = false,
                },
            }
        }
    }

    async fn handle_transport_event(
        self: &Arc<Self>,
        event: TransportEvent,
        signaling_tx: &mpsc::UnboundedSender<Value>,
    ) {
        match event {
            TransportEvent::Negotiation(negotiation) => {
                if let Err(error) = self.relay_negotiation(negotiation, signaling_tx).await {
                    tracing::warn!("failed to relay negotiation over signaling: {error}");
                }
            }
            TransportEvent::Message(raw) => {
                if let Err(error) = self.handle_transport_payload(raw).await {
                    tracing::warn!("failed to handle transport message: {error}");
                }
            }
        }
    }

    async fn relay_negotiation(
        &self,
        negotiation: TransportNegotiationMessage,
        signaling_tx: &mpsc::UnboundedSender<Value>,
    ) -> Result<(), OpenLvError> {
        let request = SessionMessage::Request {
            message_id: Uuid::new_v4().to_string(),
            payload: serde_json::to_value(negotiation)?,
        };
        signaling_tx
            .send(serde_json::to_value(request)?)
            .map_err(|_| OpenLvError::Signaling("signaling driver stopped".into()))
    }

    async fn handle_transport_payload(self: &Arc<Self>, raw: String) -> Result<(), OpenLvError> {
        let relying_key = self.peer.get().map(|(key, _)| key);
        let plaintext = self.decryption_key.decrypt(&raw, relying_key)?;
        self.handle_session_frame(&plaintext)
    }

    fn handle_session_frame(self: &Arc<Self>, plaintext: &str) -> Result<(), OpenLvError> {
        let message: SessionMessage = serde_json::from_str(plaintext)?;

        match message {
            SessionMessage::Request {
                message_id,
                payload,
            } => self.dispatch_request(message_id, payload)?,
            SessionMessage::Close => {
                self.peer_closed.store(true, Ordering::SeqCst);
                self.clear_error();
                let _ = self.response_tx.send(SessionMessage::Close);
                self.set_status(SessionState::Disconnected);
            }
            SessionMessage::Unknown => tracing::debug!("ignoring session message of unknown type"),
            other => {
                let _ = self.response_tx.send(other);
            }
        }

        Ok(())
    }

    fn dispatch_request(
        self: &Arc<Self>,
        message_id: String,
        payload: Value,
    ) -> Result<(), OpenLvError> {
        let permit = self.control.admit_handler()?;
        self.observe_request(&payload);
        let inner = Arc::clone(self);
        self.control.spawn(async move {
            inner
                .handle_remote_request(message_id, permit, payload)
                .await;
        })?;
        Ok(())
    }

    fn observe_request(&self, payload: &Value) {
        if self.request_tx.receiver_count() != 0 {
            let _ = self.request_tx.send(payload.clone());
        }
    }

    /// Keep admission through the ack, response production, and wire response.
    async fn handle_remote_request(
        &self,
        message_id: String,
        permit: HandlerPermit,
        payload: Value,
    ) {
        let result = async move {
            let _permit = permit;
            let ack = SessionMessage::Ack {
                message_id: message_id.clone(),
            };
            if let Err(error) = self.send_session_message(&ack).await {
                tracing::warn!("failed to ack request: {error}");
            }

            let outcome = (self.on_message)(payload).await;
            if let Err(error) = &outcome {
                tracing::warn!(error = %error, "request handler failed");
            }
            self.send_session_message(&SessionMessage::reply(message_id, outcome))
                .await
        }
        .await;
        if let Err(error) = result {
            tracing::warn!(error = %error, "request handling failed");
        }
    }

    async fn send_session_message(&self, message: &SessionMessage) -> Result<(), OpenLvError> {
        let plaintext = serde_json::to_string(message)?;
        let (relying_key, _) = self
            .peer
            .get()
            .ok_or_else(|| OpenLvError::Session("relying party public key not found".into()))?;
        let encrypted = self.decryption_key.encrypt(&plaintext, relying_key)?;

        self.transport.send(&encrypted).await
    }
}

fn select_transport_id<'a>(
    is_host: bool,
    own_transports: &'a [String],
    peer_transports: &'a [String],
) -> Option<&'a str> {
    let (host_preference, client_supported) = if is_host {
        (own_transports, peer_transports)
    } else {
        (peer_transports, own_transports)
    };
    host_preference
        .iter()
        .find(|transport| client_supported.contains(transport))
        .map(String::as_str)
}

#[cfg(test)]
mod tests;
