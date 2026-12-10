use std::time::Instant;

use serde_json::Value;
use tokio::sync::mpsc;

use crate::signaling::{
    SignalingChannel,
    layer::{SignalingEvent, SignalingLayer},
};

/// Drives the signaling layer until it fails or `outbound` closes.
///
/// - `inbound` carries raw frames from the channel.
/// - `outbound` carries application payloads for the peer.
/// - `events` reports what the layer emits.
pub async fn driver(
    mut core: SignalingLayer,
    mut channel: Box<dyn SignalingChannel>,
    mut inbound: mpsc::UnboundedReceiver<String>,
    mut outbound: mpsc::UnboundedReceiver<Value>,
    events: mpsc::UnboundedSender<SignalingEvent>,
) {
    loop {
        while let Some(frame) = core.poll_transmit() {
            if let Err(error) = channel.publish(&frame).await {
                tracing::warn!("failed to publish signaling frame: {error}");
            }
        }

        while let Some(event) = core.poll_event() {
            let _ = events.send(event);
        }

        if core.failed() {
            break;
        }

        let deadline = core.poll_timeout();
        let timer = async {
            match deadline {
                Some(deadline) => tokio::time::sleep_until(deadline.into()).await,
                None => std::future::pending().await,
            }
        };

        tokio::select! {
            Some(frame) = inbound.recv() => core.handle(&frame, Instant::now()),
            payload = outbound.recv() => {
                let Some(payload) = payload else {
                    break;
                };
                if let Err(error) = core.send(payload, Instant::now()) {
                    tracing::warn!("failed to queue signaling payload: {error}");
                }
            }
            _ = timer => core.handle_timeout(Instant::now()),
        }
    }

    if let Err(error) = channel.teardown().await {
        tracing::warn!("failed to tear down signaling channel: {error}");
    }
}
