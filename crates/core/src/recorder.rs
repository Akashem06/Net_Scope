/************************************************************************************************
 * @file   recorder.rs
 *
 * @brief  Record a packet source into the history database
 *
 * @date   2026-12-22
 * @author Aryan Kashem
 ************************************************************************************************/

//! The capture loop shared by `netscope watch` and the desktop app, so both save by the same
//! rules. A lock file next to the database lets only one of them record at a time.

use std::fs::{File, TryLockError};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use thiserror::Error;

use crate::history::{History, HistoryError, Saved};
use crate::source::{CaptureError, PacketSource};
use crate::state::NetState;

/// Time between saves
pub const SAVE_EVERY: Duration = Duration::from_secs(5);
/// Time between [`Step::Tick`] calls, also how often the stop flag is checked
pub const TICK: Duration = Duration::from_secs(1);

/// Errors while recording
#[derive(Debug, Error)]
pub enum RecordError {
    /// The database failed
    #[error(transparent)]
    History(#[from] HistoryError),
    /// The packet source failed
    #[error(transparent)]
    Capture(#[from] CaptureError),
    /// Another net_scope holds the lock
    #[error("{0} is already being recorded by another net_scope, stop it first")]
    Busy(PathBuf),
    /// The lock file could not be opened
    #[error("cannot lock the history database: {0}")]
    Lock(#[from] std::io::Error),
}

/// Result of a recorder operation
pub type Result<T> = std::result::Result<T, RecordError>;

/// What one save wrote, as told to the client
#[derive(Debug, Clone)]
pub struct Report {
    /// Network and events of the save
    pub saved: Saved,
    /// True on the first save to this network since recording started
    pub joined: bool,
}

/// Something the client may want to show
pub enum Step<'a> {
    /// About once a second, with the live state
    Tick(&'a NetState),
    /// A save wrote to the database
    Saved(&'a Report),
    /// This machine moved to another network, the state starts over
    Switched,
}

/// Network state on its way into the database
pub struct Recorder {
    /// Database written to
    history: History,
    /// State since joining the current network
    state: NetState,
    /// Network of the latest save
    network: Option<i64>,
    /// Held for the recorder's lifetime, the OS drops it if we crash
    _lock: Option<File>,
}

impl Recorder {
    /// Lock and open the database at `path`
    ///
    /// # Errors
    /// [`RecordError::Busy`] if another process records to it, or the database fails to open.
    pub fn open(path: &Path) -> Result<Self> {
        let lock = lock(path)?;
        Ok(Self::with(History::open(path)?, Some(lock)))
    }

    /// Record into a throwaway database in memory, for demos
    ///
    /// # Errors
    /// Fails if SQLite cannot set up the schema.
    pub fn in_memory() -> Result<Self> {
        Ok(Self::with(History::in_memory()?, None))
    }

    /// Start with an empty state
    fn with(history: History, lock: Option<File>) -> Self {
        Self {
            history,
            state: NetState::default(),
            network: None,
            _lock: lock,
        }
    }

    /// State since joining the current network
    pub fn state(&self) -> &NetState {
        &self.state
    }

    /// The database, for reading history while recording
    pub fn history(&mut self) -> &mut History {
        &mut self.history
    }

    /// Network of the latest save, `None` until internet traffic revealed it
    pub fn network(&self) -> Option<i64> {
        self.network
    }

    /// Record `source` until it ends or `stop` is set, saving every [`SAVE_EVERY`]
    ///
    /// # Errors
    /// Fails if the source or the database fails. What was gathered is saved first when the
    /// source is the one that failed.
    pub fn run(
        &mut self,
        source: &mut dyn PacketSource,
        stop: &AtomicBool,
        mut on: impl FnMut(Step<'_>),
    ) -> Result<()> {
        let live = source.is_live();
        let mut save_at = Instant::now() + SAVE_EVERY;
        let mut tick_at = Instant::now();
        let outcome = loop {
            if stop.load(Ordering::Relaxed) {
                break Ok(());
            }
            let now = Instant::now();
            if now >= tick_at {
                on(Step::Tick(&self.state));
                tick_at = now + TICK;
            }
            if now >= save_at {
                self.save(&mut on)?;
                save_at = now + SAVE_EVERY;
            }
            // A live source returns None at the deadline, so a silent network still ticks
            source.set_deadline(tick_at.min(save_at));
            match source.next_packet() {
                Some(Ok(pkt)) => {
                    self.state.ingest(&pkt);
                    if self.state.network_changed() {
                        self.switch_network(&mut on)?;
                    }
                }
                Some(Err(e)) => break Err(e.into()),
                None if live => {}
                None => break Ok(()),
            }
        };

        self.save(&mut on)?;
        on(Step::Tick(&self.state));
        outcome
    }

    /// Save what the state learned since the last save
    fn save(&mut self, on: &mut impl FnMut(Step<'_>)) -> Result<()> {
        let Some(saved) = self.history.save(&mut self.state)? else {
            return Ok(());
        };
        let joined = self.network.replace(saved.network.id) != Some(saved.network.id);
        on(Step::Saved(&Report { saved, joined }));
        Ok(())
    }

    /// Save under the old network, then start over for the new one
    fn switch_network(&mut self, on: &mut impl FnMut(Step<'_>)) -> Result<()> {
        self.save(on)?;
        self.state = NetState::default();
        on(Step::Switched);
        Ok(())
    }
}

/// Take the lock file beside `db`, held until the returned file is dropped
fn lock(db: &Path) -> Result<File> {
    if let Some(dir) = db.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut path = db.as_os_str().to_owned();
    path.push(".lock");
    let file = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(PathBuf::from(path))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(RecordError::Busy(db.to_path_buf())),
        Err(TryLockError::Error(e)) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::MockSource;

    /// Fresh database path under the temp folder
    fn temp_db(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("netscope-test-{}", std::process::id()));
        let path = dir.join(name);
        let _ = std::fs::remove_file(&path);
        path
    }

    #[test]
    fn mock_run_saves_and_ticks() {
        let mut recorder = Recorder::in_memory().unwrap();
        let mut source = MockSource::new(Duration::ZERO);
        let (mut ticks, mut joins) = (0, 0);
        recorder
            .run(&mut source, &AtomicBool::new(false), |step| match step {
                Step::Tick(_) => ticks += 1,
                Step::Saved(r) => joins += usize::from(r.joined),
                Step::Switched => panic!("mock stream stays on one network"),
            })
            .unwrap();

        assert!(ticks >= 2, "one tick at the start, one at the end");
        assert_eq!(joins, 1);
        let id = recorder
            .network()
            .expect("mock stream has internet traffic");
        assert!(recorder
            .history()
            .networks()
            .unwrap()
            .iter()
            .any(|n| n.id == id));
    }

    #[test]
    fn stop_flag_ends_the_run() {
        let mut recorder = Recorder::in_memory().unwrap();
        let mut source = MockSource::new(Duration::ZERO);
        recorder
            .run(&mut source, &AtomicBool::new(true), |_| {})
            .unwrap();
        assert!(recorder.state().devices().is_empty());
    }

    #[test]
    fn second_recorder_is_refused() {
        let path = temp_db("lock.db");
        let first = Recorder::open(&path).unwrap();
        assert!(matches!(Recorder::open(&path), Err(RecordError::Busy(_))));
        drop(first);
        Recorder::open(&path).expect("lock is released on drop");
    }
}
