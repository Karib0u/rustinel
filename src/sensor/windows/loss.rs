//! Windows ETW kernel-buffer loss accounting.
//!
//! Queue telemetry starts at the provider callback, so it cannot see events
//! discarded by ETW before that callback runs. `EventsLost` is cumulative for
//! each trace session and is read both periodically and when the session is
//! stopped.

use std::mem::size_of;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use tracing::{debug, info, warn};
use windows::core::PCWSTR;
use windows::Win32::Foundation::ERROR_WMI_INSTANCE_NOT_FOUND;
use windows::Win32::System::Diagnostics::Etw::{
    ControlTraceW, CONTROLTRACE_HANDLE, EVENT_TRACE_CONTROL, EVENT_TRACE_CONTROL_QUERY,
    EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_PROPERTIES,
};

use crate::utils::LogRateLimiter;

const POLL_INTERVAL: Duration = Duration::from_secs(1);
const LOSS_LOG_WINDOW: Duration = Duration::from_secs(10);
const TRACE_NAME_BYTES: usize = 2 * 1024;

#[repr(C)]
struct PropertiesBuffer {
    properties: EVENT_TRACE_PROPERTIES,
    names: [u8; 2 * TRACE_NAME_BYTES],
}

impl PropertiesBuffer {
    fn new() -> Box<Self> {
        Box::new(Self {
            properties: EVENT_TRACE_PROPERTIES::default(),
            names: [0; 2 * TRACE_NAME_BYTES],
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) enum Session {
    Main,
    Process,
    Classic,
}

#[derive(Debug)]
pub(super) struct LossCounters {
    main: AtomicU64,
    main_buffers: AtomicU64,
    process: AtomicU64,
    process_buffers: AtomicU64,
    classic: AtomicU64,
    classic_buffers: AtomicU64,
    warnings: Mutex<LogRateLimiter>,
}

impl Default for LossCounters {
    fn default() -> Self {
        Self {
            main: AtomicU64::new(0),
            main_buffers: AtomicU64::new(0),
            process: AtomicU64::new(0),
            process_buffers: AtomicU64::new(0),
            classic: AtomicU64::new(0),
            classic_buffers: AtomicU64::new(0),
            warnings: Mutex::new(LogRateLimiter::new(LOSS_LOG_WINDOW)),
        }
    }
}

impl LossCounters {
    pub(super) fn process_total(&self) -> u64 {
        self.process
            .load(Ordering::Relaxed)
            .saturating_add(self.process_buffers.load(Ordering::Relaxed))
    }

    pub(super) fn total(&self) -> u64 {
        self.main
            .load(Ordering::Relaxed)
            .saturating_add(self.main_buffers.load(Ordering::Relaxed))
            .saturating_add(self.process_total())
            .saturating_add(self.classic.load(Ordering::Relaxed))
            .saturating_add(self.classic_buffers.load(Ordering::Relaxed))
    }

    pub(super) fn reset(&self) {
        self.main.store(0, Ordering::Relaxed);
        self.main_buffers.store(0, Ordering::Relaxed);
        self.process.store(0, Ordering::Relaxed);
        self.process_buffers.store(0, Ordering::Relaxed);
        self.classic.store(0, Ordering::Relaxed);
        self.classic_buffers.store(0, Ordering::Relaxed);
        match self.warnings.lock() {
            Ok(mut limiter) => *limiter = LogRateLimiter::new(LOSS_LOG_WINDOW),
            Err(poisoned) => {
                *poisoned.into_inner() = LogRateLimiter::new(LOSS_LOG_WINDOW);
            }
        }
    }

    fn record(&self, session: Session, session_name: &str, events_lost: u64, buffers_lost: u64) {
        let (event_counter, buffer_counter) = match session {
            Session::Main => (&self.main, &self.main_buffers),
            Session::Process => (&self.process, &self.process_buffers),
            Session::Classic => (&self.classic, &self.classic_buffers),
        };
        let previous_events = event_counter.fetch_max(events_lost, Ordering::Relaxed);
        let previous_buffers = buffer_counter.fetch_max(buffers_lost, Ordering::Relaxed);
        if events_lost <= previous_events && buffers_lost <= previous_buffers {
            return;
        }

        let decision = match self.warnings.lock() {
            Ok(mut limiter) => limiter.should_emit("etw_events_lost"),
            Err(poisoned) => poisoned.into_inner().should_emit("etw_events_lost"),
        };
        if decision.should_emit {
            warn!(
                session = session_name,
                session_lost = events_lost,
                session_buffers_lost = buffers_lost,
                lost_total = self.total(),
                suppressed_warnings = decision.suppressed_since_last_emit,
                "ETW discarded events because its kernel buffer pool was exhausted"
            );
        }
    }
}

pub(super) fn spawn<const N: usize>(
    sessions: [(&'static str, Session); N],
    shutdown: Arc<AtomicBool>,
    counters: Arc<LossCounters>,
) -> Result<JoinHandle<()>> {
    thread::Builder::new()
        .name("etw-loss".into())
        .spawn(move || {
            let mut query_warned = [false; N];
            while !shutdown.load(Ordering::Relaxed) {
                thread::sleep(POLL_INTERVAL);
                if shutdown.load(Ordering::Relaxed) {
                    break;
                }
                for (index, (name, session)) in sessions.iter().copied().enumerate() {
                    match query_with_buffer_loss(name, EVENT_TRACE_CONTROL_QUERY) {
                        Ok((events_lost, buffers_lost)) => {
                            counters.record(session, name, events_lost, buffers_lost)
                        }
                        Err(err) if !query_warned[index] => {
                            query_warned[index] = true;
                            warn!(
                                session = name,
                                "Could not query ETW kernel loss; retrying: {err:#}"
                            );
                        }
                        Err(_) => {}
                    }
                }
            }
            info!(lost_total = counters.total(), "ETW loss monitor stopped");
        })
        .context("failed to spawn ETW loss monitor")
}

/// Stop a session and retain the final `EventsLost` and buffer-loss values returned by ETW.
pub(super) fn stop_and_record(
    session_name: &str,
    session: Session,
    counters: &LossCounters,
) -> Result<()> {
    let (events_lost, buffers_lost) =
        query_with_buffer_loss(session_name, EVENT_TRACE_CONTROL_STOP)?;
    counters.record(session, session_name, events_lost, buffers_lost);
    Ok(())
}

fn session_already_stopped(
    status: windows::Win32::Foundation::WIN32_ERROR,
    control: EVENT_TRACE_CONTROL,
) -> bool {
    control == EVENT_TRACE_CONTROL_STOP && status == ERROR_WMI_INSTANCE_NOT_FOUND
}

/// Real-time buffer loss is separate from EventsLost and can occur at STOP.
pub(super) fn query_with_buffer_loss(
    session_name: &str,
    control: EVENT_TRACE_CONTROL,
) -> Result<(u64, u64)> {
    let name: Vec<u16> = session_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let total = size_of::<EVENT_TRACE_PROPERTIES>() + 2 * TRACE_NAME_BYTES;
    let mut buffer = PropertiesBuffer::new();
    let properties = &mut buffer.properties as *mut EVENT_TRACE_PROPERTIES;

    // SAFETY: `properties` points to the aligned header of an allocation large
    // enough for both name buffers, and the offsets point into that storage.
    let status = unsafe {
        (*properties).Wnode.BufferSize = total as u32;
        (*properties).LoggerNameOffset = size_of::<EVENT_TRACE_PROPERTIES>() as u32;
        (*properties).LogFileNameOffset =
            (size_of::<EVENT_TRACE_PROPERTIES>() + TRACE_NAME_BYTES) as u32;
        ControlTraceW(
            CONTROLTRACE_HANDLE::default(),
            PCWSTR(name.as_ptr()),
            properties,
            control,
        )
    };
    if session_already_stopped(status, control) {
        debug!(session = session_name, "ETW trace session already stopped");
        return Ok((0, 0));
    }
    if status.is_err() {
        bail!("ControlTraceW failed for session '{session_name}': {status:?}");
    }

    // ETW exposes a 32-bit per-session counter. Widen before combining the two
    // sessions so their cumulative total cannot overflow at the addition site.
    Ok((
        buffer.properties.EventsLost as u64,
        buffer.properties.RealTimeBuffersLost as u64 + buffer.properties.LogBuffersLost as u64,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totals_are_monotonic_and_sum_all_sessions_and_buffers() {
        let counters = LossCounters::default();
        counters.record(Session::Main, "main", 3, 1);
        counters.record(Session::Process, "process", 5, 2);
        counters.record(Session::Main, "main", 2, 0);

        assert_eq!(counters.process_total(), 7);
        assert_eq!(counters.total(), 11);
        counters.record(Session::Classic, "classic", 7, 3);
        assert_eq!(counters.total(), 21);
        counters.reset();
        assert_eq!(counters.total(), 0);
        assert_eq!(counters.process_total(), 0);
    }

    #[test]
    fn a_missing_session_is_benign_only_when_stopping() {
        assert!(session_already_stopped(
            ERROR_WMI_INSTANCE_NOT_FOUND,
            EVENT_TRACE_CONTROL_STOP
        ));
        assert!(!session_already_stopped(
            ERROR_WMI_INSTANCE_NOT_FOUND,
            EVENT_TRACE_CONTROL_QUERY
        ));
        assert!(!session_already_stopped(
            windows::Win32::Foundation::ERROR_ACCESS_DENIED,
            EVENT_TRACE_CONTROL_STOP
        ));
    }
}
