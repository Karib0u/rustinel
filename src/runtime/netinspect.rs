//! Turns the streams or frames a sensor copied into handshake events.
//!
//! The worker has its own bounded queue, and leaves half of the shared sensor
//! channel to the other sensors. A burst of connections therefore sheds
//! handshakes, and never process and file events.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc::{Receiver, Sender};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

use crate::config::NetworkInspectionConfig;
use crate::netinspect::event::live_event;
use crate::netinspect::flow::{FlowTable, Limits};
use crate::runtime::sensors::{BoxFuture, LiveSensor};
use crate::sensor::stream::NetworkInput;
use crate::sensor::{Platform, RawEvent};
use crate::state::HostState;

/// How often idle connections are given up and health is published.
const TICK: Duration = Duration::from_secs(1);
/// How long to wait before looking at a busy sensor channel again.
const BUSY_WAIT: Duration = Duration::from_millis(2);

pub(super) struct NetworkInspection {
    host: Arc<HostState>,
    platform: Platform,
    provider: &'static str,
    limits: Limits,
    idle: Duration,
    /// Taken by the first start.
    inputs: Mutex<Option<Receiver<NetworkInput>>>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl NetworkInspection {
    pub fn new(
        config: &NetworkInspectionConfig,
        host: &Arc<HostState>,
        platform: Platform,
        provider: &'static str,
        inputs: Receiver<NetworkInput>,
    ) -> Self {
        Self {
            host: Arc::clone(host),
            platform,
            provider,
            limits: Limits {
                max_flows: config.max_flows,
                max_inspect_bytes: config.max_inspect_bytes as usize,
                ..Limits::default()
            },
            idle: Duration::from_secs(config.flow_idle_timeout_secs),
            inputs: Mutex::new(Some(inputs)),
            worker: Mutex::new(None),
        }
    }
}

impl LiveSensor for NetworkInspection {
    fn start(&self, tx: Sender<RawEvent>) -> BoxFuture<'_, anyhow::Result<()>> {
        Box::pin(async move {
            let inputs = self
                .inputs
                .lock()
                .await
                .take()
                .ok_or_else(|| anyhow::anyhow!("network inspection already started"))?;
            let host = Arc::clone(&self.host);
            let platform = self.platform;
            let provider = self.provider;
            let worker = tokio::spawn(run(
                inputs,
                tx,
                host,
                platform,
                provider,
                self.limits,
                self.idle,
            ));
            *self.worker.lock().await = Some(worker);
            Ok(())
        })
    }

    /// The worker ends when the sensor that feeds it does, so that what was
    /// already copied is still read.
    fn shutdown(&self) {}

    fn stopped(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            if let Some(worker) = self.worker.lock().await.take() {
                let _ = worker.await;
            }
        })
    }
}

async fn run(
    mut inputs: Receiver<NetworkInput>,
    tx: Sender<RawEvent>,
    host: Arc<HostState>,
    platform: Platform,
    provider: &'static str,
    limits: Limits,
    idle: Duration,
) {
    let health = &host.network_inspection;
    health.update(|_| {});
    let mut table = FlowTable::new(limits);
    let mut out = Vec::new();
    let mut offered = 0u64;
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        let open = tokio::select! {
            input = inputs.recv() => match input {
                Some(NetworkInput::Chunk(chunk)) => {
                    table.push_chunk(&chunk, &mut out);
                    true
                }
                Some(NetworkInput::Frame(frame)) => {
                    table.push_live_frame(&frame, &mut out);
                    true
                }
                None => {
                    table.finish(&mut out);
                    false
                }
            },
            _ = tick.tick() => {
                table.expire(now_ns(), idle, &mut out);
                publish(health, &table, offered);
                true
            }
        };
        for conversation in out.drain(..) {
            if let Some(event) = live_event(&conversation, platform, provider) {
                offered += 1;
                // While this waits, the worker's own queue fills and sheds.
                while tx.capacity() < tx.max_capacity() / 2 && !tx.is_closed() {
                    tokio::time::sleep(BUSY_WAIT).await;
                }
                // A full channel is counted by the telemetry module.
                let _ = crate::telemetry::try_send_sensor_event(&tx, event);
            }
        }
        if !open {
            publish(health, &table, offered);
            return;
        }
    }
}

fn publish(health: &crate::telemetry::NetworkInspectionHealth, table: &FlowTable, offered: u64) {
    let stats = table.stats();
    health.update(|snapshot| {
        snapshot.flows_active = table.active() as u64;
        snapshot.buffered_bytes = table.buffered() as u64;
        snapshot.tls_handshakes = stats.tls;
        snapshot.ssh_handshakes = stats.ssh;
        snapshot.incomplete = stats.incomplete;
        snapshot.evicted = stats.evicted;
        snapshot.events_offered = offered;
    });
}

fn now_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos() as u64)
}
