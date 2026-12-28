//! Forwards Rust `tracing` events to Python's `logging` module (ADR-014,
//! Python SDK Wrappers, acceptance criterion 9, in `.docs/adrs/phase-3.md`).
//!
//! The module's init installs [`ForwardingSubscriber`] as the process's global
//! `tracing` subscriber. An event the subscriber admits becomes one
//! [`ForwardedRecord`] on a bounded tokio queue, and the forwarder task logs
//! each record through `logging.getLogger("scp_sdk.<target>")`, where
//! `<target>` is the event's `tracing` target with `::` written as `.`. Every
//! forwarded logger is therefore a child of the `scp_sdk` logger, so
//! `logging.getLogger("scp_sdk").setLevel(...)` decides what Python emits.
//!
//! The subscriber reads the `scp_sdk` logger's effective level from a gate
//! the forwarder refreshes after every batch and at least once per
//! [`LEVEL_REFRESH`], so Rust formats no event below the level Python would
//! drop. A thread that emits an event never takes the GIL: it only tries to
//! queue the record, and a full queue drops the record and counts it, so a
//! Python thread that holds the GIL while it waits on the tokio runtime cannot
//! deadlock against a worker that logs. The forwarder logs the drop count as
//! one `WARNING` record with its next batch.
//!
//! Every value a record carries, the message included, has each control
//! character (CR, LF, ESC and the rest of Unicode `Cc`), each line or
//! paragraph separator (U+2028, U+2029) and each bidirectional control
//! written as `\u{..}`, so a peer-supplied string in a `tracing` field can
//! neither start a second log line, send a terminal escape sequence, nor
//! reorder how a viewer draws the line. A record longer than
//! [`MAX_RECORD_BYTES`] is cut at a character boundary and says how many
//! bytes it lost, so the bounded queue also bounds the memory it holds.
//!
//! When the host process installed a global `tracing` subscriber before this
//! module loaded, that subscriber keeps receiving every event and this module
//! forwards nothing, because `tracing` admits one global subscriber per
//! process.

use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::time::Duration;

use pyo3::prelude::*;
use tracing::field::{Field, Visit};
use tracing::subscriber::Interest;
use tracing::{Event, Level, Metadata, Subscriber, span};

/// The Python logger every forwarded logger descends from.
const SDK_LOGGER: &str = "scp_sdk";

/// Records the queue holds before an emitting thread drops one.
const QUEUE_CAPACITY: usize = 4096;

/// The longest message a record carries, in UTF-8 bytes, before the
/// truncation notice.
const MAX_RECORD_BYTES: usize = 8 * 1024;

/// Records the forwarder logs under one GIL acquisition.
const BATCH_LIMIT: usize = 256;

/// The longest time the gate goes without a re-read of the `scp_sdk`
/// logger's effective level, so a `setLevel` call takes effect within this
/// period even while no record arrives.
const LEVEL_REFRESH: Duration = Duration::from_secs(1);

/// One `tracing` event, ready for `logging.Logger.log`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ForwardedRecord {
    /// The Python logger name: `scp_sdk.` followed by the event's target.
    logger: String,
    /// The Python level number of the event's `tracing` level.
    level: u8,
    /// The event's `message` field, followed by ` name=value` for every other
    /// field in declaration order.
    message: String,
}

/// The Python `logging` level number for a `tracing` level.
///
/// Python defines no level below `DEBUG` (10), so `TRACE` maps to 5, which a
/// logger set to `DEBUG` drops and a logger set to `NOTSET` or 5 emits.
const fn python_level(level: Level) -> u8 {
    match level {
        Level::TRACE => 5,
        Level::DEBUG => 10,
        Level::INFO => 20,
        Level::WARN => 30,
        Level::ERROR => 40,
    }
}

/// The Python logger name for a `tracing` target.
fn logger_name(target: &str) -> String {
    format!("{SDK_LOGGER}.{}", target.replace("::", "."))
}

/// Whether `c` must not reach a log line raw: a Unicode `Cc` control, a line
/// or paragraph separator, which some viewers draw as a line break, or a
/// bidirectional control, which can reorder how a viewer draws the line.
const fn must_escape(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{2028}'
                | '\u{2029}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
}

/// Appends `text` to `out` with every character [`must_escape`] names
/// written as `\u{..}`.
fn push_escaped(out: &mut String, text: &str) {
    for c in text.chars() {
        if must_escape(c) {
            let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
        } else {
            out.push(c);
        }
    }
}

/// Cuts `message` to [`MAX_RECORD_BYTES`] at a character boundary and
/// appends how many bytes the cut removed.
fn truncate_record(message: &mut String) {
    if message.len() <= MAX_RECORD_BYTES {
        return;
    }
    let mut keep = MAX_RECORD_BYTES;
    while !message.is_char_boundary(keep) {
        keep -= 1;
    }
    let lost = message.len() - keep;
    message.truncate(keep);
    let _ = write!(message, "…(truncated {lost} bytes)");
}

/// Collects an event's fields into one message line, escaping each value
/// once.
#[derive(Default)]
struct MessageVisitor {
    message: String,
    fields: String,
}

impl MessageVisitor {
    fn push(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            push_escaped(&mut self.message, value);
        } else {
            let _ = write!(self.fields, " {}=", field.name());
            push_escaped(&mut self.fields, value);
        }
    }
}

impl Visit for MessageVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.push(field, value);
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        // A `%display` field and the message arrive here unescaped, as their
        // `Display` text, so the text is escaped like a `str` value.
        self.push(field, &format!("{value:?}"));
    }
}

/// Builds the record for one event.
fn record_of(event: &Event<'_>) -> ForwardedRecord {
    let metadata = event.metadata();
    let mut visitor = MessageVisitor::default();
    event.record(&mut visitor);
    visitor.message.push_str(&visitor.fields);
    truncate_record(&mut visitor.message);
    ForwardedRecord {
        logger: logger_name(metadata.target()),
        level: python_level(*metadata.level()),
        message: visitor.message,
    }
}

/// The `tracing` subscriber that queues every admitted event for Python.
///
/// It tracks no span: span ids are distinct and nothing reads them, because a
/// Python log record has no span.
struct ForwardingSubscriber {
    /// The `scp_sdk` logger's effective level, as the forwarder last read it.
    gate: Arc<AtomicU8>,
    /// The queue the forwarder drains.
    queue: tokio::sync::mpsc::Sender<ForwardedRecord>,
    /// Records dropped because the queue was full, since the forwarder last
    /// reported a count.
    dropped: Arc<AtomicU64>,
    /// The next span id; `tracing` forbids id 0.
    next_span: AtomicU64,
}

impl Subscriber for ForwardingSubscriber {
    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        // The gate moves whenever Python's level moves, so no callsite's
        // answer may be cached.
        Interest::sometimes()
    }

    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        python_level(*metadata.level()) >= self.gate.load(Ordering::Relaxed)
    }

    fn new_span(&self, _span: &span::Attributes<'_>) -> span::Id {
        span::Id::from_u64(self.next_span.fetch_add(1, Ordering::Relaxed))
    }

    fn record(&self, _span: &span::Id, _values: &span::Record<'_>) {}

    fn record_follows_from(&self, _span: &span::Id, _follows: &span::Id) {}

    fn event(&self, event: &Event<'_>) {
        if self.queue.try_send(record_of(event)).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn enter(&self, _span: &span::Id) {}

    fn exit(&self, _span: &span::Id) {}
}

/// The forwarder's half of an installed subscriber.
struct Forwarder {
    gate: Arc<AtomicU8>,
    queue: tokio::sync::mpsc::Receiver<ForwardedRecord>,
    dropped: Arc<AtomicU64>,
}

/// Builds a subscriber and the forwarder that drains it, with the gate set to
/// `initial_level`.
fn channel(initial_level: u8) -> (ForwardingSubscriber, Forwarder) {
    let gate = Arc::new(AtomicU8::new(initial_level));
    let dropped = Arc::new(AtomicU64::new(0));
    let (tx, rx) = tokio::sync::mpsc::channel(QUEUE_CAPACITY);
    (
        ForwardingSubscriber {
            gate: Arc::clone(&gate),
            queue: tx,
            dropped: Arc::clone(&dropped),
            next_span: AtomicU64::new(1),
        },
        Forwarder {
            gate,
            queue: rx,
            dropped,
        },
    )
}

/// Reads the `scp_sdk` logger's effective level.
fn effective_level(py: Python<'_>) -> PyResult<u8> {
    let level: u32 = py
        .import("logging")?
        .call_method1("getLogger", (SDK_LOGGER,))?
        .call_method0("getEffectiveLevel")?
        .extract()?;
    Ok(u8::try_from(level).unwrap_or(u8::MAX))
}

impl Forwarder {
    /// Takes every queued record, up to [`BATCH_LIMIT`].
    fn take_batch(&mut self, batch: &mut Vec<ForwardedRecord>) {
        while batch.len() < BATCH_LIMIT {
            match self.queue.try_recv() {
                Ok(record) => batch.push(record),
                Err(_) => break,
            }
        }
    }

    /// Logs `batch` and the drop count through Python's `logging`, then
    /// stores the `scp_sdk` logger's effective level in the gate.
    fn deliver(&self, py: Python<'_>, batch: &[ForwardedRecord]) -> PyResult<()> {
        let logging = py.import("logging")?;
        for record in batch {
            logging
                .call_method1("getLogger", (record.logger.as_str(),))?
                .call_method1("log", (record.level, "%s", record.message.as_str()))?;
        }
        let lost = self.dropped.swap(0, Ordering::Relaxed);
        if lost > 0 {
            logging
                .call_method1("getLogger", (SDK_LOGGER,))?
                .call_method1(
                    "warning",
                    (
                        "%d Rust log records were dropped because the forwarding queue was full",
                        lost,
                    ),
                )?;
        }
        self.gate.store(effective_level(py)?, Ordering::Relaxed);
        Ok(())
    }

    /// Drains the queue into Python until every subscriber handle is gone.
    async fn run(mut self) {
        let mut refresh = tokio::time::interval(LEVEL_REFRESH);
        loop {
            let mut batch = Vec::new();
            tokio::select! {
                record = self.queue.recv() => match record {
                    Some(record) => batch.push(record),
                    None => return,
                },
                _ = refresh.tick() => {}
            }
            self.take_batch(&mut batch);
            let delivered = tokio::task::spawn_blocking(move || {
                // A batch the logging module refuses is lost; the next batch
                // tries again.
                Python::with_gil(|py| self.deliver(py, &batch).unwrap_or_default());
                self
            })
            .await;
            match delivered {
                Ok(forwarder) => self = forwarder,
                // The interpreter is gone or the runtime is shutting down.
                Err(_) => return,
            }
        }
    }
}

/// Installs the forwarding subscriber as the process's global `tracing`
/// subscriber and starts its forwarder on the bridge runtime.
///
/// Installs nothing and returns `Ok` when the process already has a global
/// subscriber.
///
/// # Errors
///
/// Fails when the `logging` module cannot report the `scp_sdk` logger's
/// level, and when the bridge runtime is not initialized.
pub fn install(py: Python<'_>) -> PyResult<()> {
    let runtime = crate::runtime()?;
    let (subscriber, forwarder) = channel(effective_level(py)?);
    if tracing::subscriber::set_global_default(subscriber).is_ok() {
        runtime.spawn(forwarder.run());
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn a_tracing_level_maps_to_the_python_level_number() {
        assert_eq!(python_level(Level::TRACE), 5);
        assert_eq!(python_level(Level::DEBUG), 10);
        assert_eq!(python_level(Level::INFO), 20);
        assert_eq!(python_level(Level::WARN), 30);
        assert_eq!(python_level(Level::ERROR), 40);
    }

    #[test]
    fn a_target_becomes_a_child_of_the_sdk_logger() {
        assert_eq!(
            logger_name("scp_runtime_core::context::actor"),
            "scp_sdk.scp_runtime_core.context.actor"
        );
    }

    #[test]
    fn the_gate_admits_an_event_at_or_above_the_python_level_only() {
        let (subscriber, mut forwarder) = channel(20);
        tracing::subscriber::with_default(subscriber, || {
            tracing::debug!(target: "scp_test", "below the gate");
            tracing::info!(target: "scp_test", count = 3, "at the gate");
            tracing::error!(target: "scp_test::inner", "above the gate");
        });
        let mut batch = Vec::new();
        forwarder.take_batch(&mut batch);
        assert_eq!(
            batch,
            vec![
                ForwardedRecord {
                    logger: "scp_sdk.scp_test".to_owned(),
                    level: 20,
                    message: "at the gate count=3".to_owned(),
                },
                ForwardedRecord {
                    logger: "scp_sdk.scp_test.inner".to_owned(),
                    level: 40,
                    message: "above the gate".to_owned(),
                },
            ]
        );
    }

    /// A CR, LF or ESC in the message or in any field, `str`, `%display` or
    /// `?debug`, and a line or paragraph separator or bidirectional control
    /// anywhere, reaches the record as `\u{..}`, so the record is one line
    /// with no escape byte and no reordering.
    #[test]
    fn a_control_character_in_the_message_or_a_field_is_escaped() {
        let (subscriber, mut forwarder) = channel(0);
        let claimed = "did:x\n2026-12-27 WARNING scp_sdk forged\x1b[31m";
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(
                target: "scp_test",
                peer = "a\r\nb",
                claimed_did = %claimed,
                raw = ?"c\x1b[0m",
                "line\none\x1b[2J"
            );
        });
        let mut batch = Vec::new();
        forwarder.take_batch(&mut batch);
        let message = &batch[0].message;
        assert!(
            !message.chars().any(char::is_control),
            "a control character reached the record: {message:?}"
        );
        assert!(message.starts_with("line\\u{a}one\\u{1b}[2J"), "{message}");
        assert!(message.contains(" peer=a\\u{d}\\u{a}b"), "{message}");
        assert!(message.contains("forged\\u{1b}[31m"), "{message}");

        let specials: Vec<char> = ['\u{2028}', '\u{2029}', '\u{200E}', '\u{200F}']
            .into_iter()
            .chain('\u{202A}'..='\u{202E}')
            .chain('\u{2066}'..='\u{2069}')
            .collect();
        let text: String = specials.iter().flat_map(|c| ['x', *c]).collect();
        let (subscriber, mut forwarder) = channel(0);
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(target: "scp_test", peer = text.as_str(), "{text}");
        });
        let mut batch = Vec::new();
        forwarder.take_batch(&mut batch);
        let message = &batch[0].message;
        for c in &specials {
            assert!(
                !message.contains(*c),
                "{:x} reached the record raw",
                u32::from(*c)
            );
            let escaped = format!("\\u{{{:x}}}", u32::from(*c));
            assert_eq!(message.matches(&escaped).count(), 2, "{message}");
        }
    }

    /// A record past the byte cap is cut at a character boundary and states
    /// how many bytes it lost.
    #[test]
    fn a_long_record_is_truncated_at_a_character_boundary_with_the_count() {
        let (subscriber, mut forwarder) = channel(0);
        // Two-byte characters, so the cap falls inside one when it is odd.
        let long = "é".repeat(MAX_RECORD_BYTES);
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(target: "scp_test", "x{long}");
        });
        let mut batch = Vec::new();
        forwarder.take_batch(&mut batch);
        let message = &batch[0].message;
        let total = 1 + long.len();
        let kept = message.find('…').expect("a truncation notice");
        assert!(kept <= MAX_RECORD_BYTES, "kept {kept} bytes");
        assert_eq!(
            &message[kept..],
            format!("…(truncated {} bytes)", total - kept)
        );
    }

    #[test]
    fn a_moved_gate_changes_what_the_subscriber_admits_without_a_new_callsite() {
        let (subscriber, mut forwarder) = channel(30);
        let gate = Arc::clone(&forwarder.gate);
        tracing::subscriber::with_default(subscriber, || {
            for level in [30_u8, 10] {
                gate.store(level, Ordering::Relaxed);
                tracing::info!(target: "scp_test", "one callsite");
            }
        });
        let mut batch = Vec::new();
        forwarder.take_batch(&mut batch);
        assert_eq!(batch.len(), 1, "only the event under the DEBUG gate passes");
    }

    #[test]
    fn a_full_queue_drops_the_record_and_counts_it() {
        let (subscriber, forwarder) = channel(0);
        tracing::subscriber::with_default(subscriber, || {
            for _ in 0..=QUEUE_CAPACITY {
                tracing::warn!(target: "scp_test", "flood");
            }
        });
        assert_eq!(forwarder.dropped.load(Ordering::Relaxed), 1);
    }

    /// A delivered batch reaches a handler on the `scp_sdk` logger, the
    /// dropped count arrives as a warning, and the gate takes the logger's
    /// effective level.
    #[test]
    fn deliver_logs_through_python_logging_and_refreshes_the_gate() {
        Python::with_gil(|py| {
            let logging = py.import("logging").unwrap();
            let sdk = logging.call_method1("getLogger", (SDK_LOGGER,)).unwrap();
            sdk.call_method1("setLevel", (10,)).unwrap();
            let records = py
                .eval(c"[]", None, None)
                .unwrap()
                .downcast_into::<pyo3::types::PyList>()
                .unwrap();
            let handler_class = py
                .eval(
                    c"type('Capture', (__import__('logging').Handler,), {'emit': lambda self, r: self.sink.append((r.name, r.levelno, r.getMessage()))})",
                    None,
                    None,
                )
                .unwrap();
            let handler = handler_class.call0().unwrap();
            handler.setattr("sink", &records).unwrap();
            sdk.call_method1("addHandler", (&handler,)).unwrap();

            let (_subscriber, forwarder) = channel(40);
            forwarder.dropped.store(2, Ordering::Relaxed);
            let batch = vec![ForwardedRecord {
                logger: "scp_sdk.scp_test".to_owned(),
                level: 30,
                message: "forwarded 100%".to_owned(),
            }];
            forwarder.deliver(py, &batch).unwrap();
            sdk.call_method1("removeHandler", (&handler,)).unwrap();

            let seen: Vec<(String, u8, String)> = records.extract().unwrap();
            assert_eq!(
                seen,
                vec![
                    (
                        "scp_sdk.scp_test".to_owned(),
                        30,
                        "forwarded 100%".to_owned()
                    ),
                    (
                        "scp_sdk".to_owned(),
                        30,
                        "2 Rust log records were dropped because the forwarding queue was full"
                            .to_owned()
                    ),
                ]
            );
            assert_eq!(forwarder.gate.load(Ordering::Relaxed), 10);
        });
    }
}
