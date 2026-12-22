/************************************************************************************************
 * @file   capture.rs
 *
 * @brief  Recording thread behind the Start and Stop buttons
 *
 * @date   2026-12-22
 * @author Aryan Kashem
 ************************************************************************************************/

//! One background thread runs the shared [`Recorder`] and emits its state to the window.
//! Nothing is captured until the user presses Start.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::Duration;

use netscope_core::history::Network;
use netscope_core::{MockSource, PacketSource, Recorder, Step};
use serde::Serialize;
use tauri::{AppHandle, Emitter};

use crate::view::Snapshot;

/// Pause between mock packets in demo mode
const DEMO_DELAY: Duration = Duration::from_millis(400);

/// A source that can move to the recording thread
type Source = Box<dyn PacketSource + Send>;

/// Whether recording runs, sent with every change
#[derive(Clone, Serialize)]
pub struct Status {
    /// True while the thread records
    pub running: bool,
    /// Source of the current or last run
    pub source: Option<String>,
    /// True when the current or last run was the demo, history then reads the demo database
    pub demo: bool,
}

/// The thread of a running capture
struct Running {
    /// Set to end the run
    stop: Arc<AtomicBool>,
    /// Joined on stop, so the final save lands before we return
    thread: JoinHandle<()>,
}

/// Recording state shared by all commands
pub struct Capture {
    /// Real history, shared with the CLI
    db: PathBuf,
    /// Throwaway history for demo mode, wiped on each demo start
    demo_db: PathBuf,
    /// Current run, if any
    running: Mutex<Option<Running>>,
    /// Status of the current or last run
    status: Arc<Mutex<Status>>,
}

impl Capture {
    /// Record to `db`, demos go to a file beside it
    pub fn new(db: PathBuf) -> Self {
        Self {
            demo_db: db.with_file_name("demo.db"),
            db,
            running: Mutex::new(None),
            status: Arc::new(Mutex::new(Status {
                running: false,
                source: None,
                demo: false,
            })),
        }
    }

    /// Database the History view reads, the demo one after a demo run
    pub fn history_db(&self) -> &Path {
        if lock(&self.status).demo {
            &self.demo_db
        } else {
            &self.db
        }
    }

    /// Status of the current or last run
    pub fn status(&self) -> Status {
        lock(&self.status).clone()
    }

    /// Stop any run, then record `interface`, or the mock stream when `None`
    ///
    /// # Errors
    /// Fails if the source cannot open (no Npcap, no rights) or another net_scope records.
    pub fn start(&self, app: AppHandle, interface: Option<String>) -> Result<Status, String> {
        self.stop(&app);
        let demo = interface.is_none();
        let source = match interface {
            Some(name) => open_interface(&name)?,
            None => Box::new(MockSource::new(DEMO_DELAY)),
        };
        let recorder = if demo {
            // Remove the old demo file. A failure only means its old data stays visible
            let _ = std::fs::remove_file(&self.demo_db);
            Recorder::open(&self.demo_db)
        } else {
            Recorder::open(&self.db)
        }
        .map_err(|e| e.to_string())?;

        let status = Status {
            running: true,
            source: Some(source.name().to_string()),
            demo,
        };
        self.set_status(&app, status.clone());
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let (stop, shared) = (stop.clone(), self.status.clone());
            std::thread::spawn(move || record(app, recorder, source, &stop, shared, demo))
        };
        *lock(&self.running) = Some(Running { stop, thread });
        Ok(status)
    }

    /// Stop the run and wait for its final save
    pub fn stop(&self, app: &AppHandle) {
        let Some(run) = lock(&self.running).take() else {
            return;
        };
        run.stop.store(true, Ordering::Relaxed);
        // The thread reports its own errors, a panic there already printed
        let _ = run.thread.join();
        let status = Status {
            running: false,
            ..self.status()
        };
        self.set_status(app, status);
    }

    /// Store and broadcast a new status
    fn set_status(&self, app: &AppHandle, status: Status) {
        *lock(&self.status) = status.clone();
        let _ = app.emit("status", status);
    }
}

/// Thread body, records until stopped and emits snapshots, events and the outcome
fn record(
    app: AppHandle,
    mut recorder: Recorder,
    mut source: Source,
    stop: &AtomicBool,
    status: Arc<Mutex<Status>>,
    demo: bool,
) {
    let name = source.name().to_string();
    let mut network: Option<Network> = None;
    let outcome = recorder.run(source.as_mut(), stop, |step| match step {
        Step::Tick(state) => {
            let _ = app.emit(
                "snapshot",
                Snapshot::build(state, network.as_ref(), &name, demo),
            );
        }
        Step::Saved(report) => {
            network = Some(report.saved.network.clone());
            if !report.saved.events.is_empty() {
                let _ = app.emit("events", &report.saved.events);
            }
        }
        Step::Switched => network = None,
    });

    // A source that ends on its own (the demo) or fails stops here, not through stop()
    lock(&status).running = false;
    let _ = app.emit("status", lock(&status).clone());
    let _ = app.emit("stopped", outcome.err().map(|e| e.to_string()));
}

/// Open a live interface
#[cfg(feature = "pcap-backend")]
fn open_interface(name: &str) -> Result<Source, String> {
    netscope_core::PcapSource::open(name)
        .map(|s| Box::new(s) as Source)
        .map_err(|e| {
            format!("{e}. Is Npcap installed, and does it need the app run as administrator?")
        })
}

/// Placeholder when built without the capture backend
#[cfg(not(feature = "pcap-backend"))]
fn open_interface(_name: &str) -> Result<Source, String> {
    Err("this build has no capture backend, only the demo works".into())
}

/// Lock a mutex, a poisoned one still holds valid data here
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}
