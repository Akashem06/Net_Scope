/************************************************************************************************
 * @file   history.rs
 *
 * @brief  CLI commands that record and show history
 *
 * @date   2026-12-19
 * @author Aryan Kashem
 ************************************************************************************************/

//! `watch` records until stopped, the other commands read or manage what it stored

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Local, TimeDelta, Utc};
use clap::Args;
use netscope_core::history::{Network, KEEP_DAYS, LEARNING_HOURS};
use netscope_core::{History, NetState};

use crate::{clean, fit, human_bytes, SourceArgs};

/// Database used unless --db or NETSCOPE_DB says otherwise
const DEFAULT_DB: &str = "data/netscope.db";
/// Time between saves
const SAVE_EVERY: Duration = Duration::from_secs(5);
/// How long to wait for packets before checking for a save or Ctrl+C
const TICK: Duration = Duration::from_secs(1);
/// Max events shown by `history`
const EVENTS_SHOWN: usize = 20;

/// Set by Ctrl+C
static STOP: AtomicBool = AtomicBool::new(false);

/// Option choosing the history database
#[derive(Args)]
pub struct DbArgs {
    /// History database file [default: data/netscope.db]
    #[arg(long, env = "NETSCOPE_DB")]
    db: Option<PathBuf>,
}

impl DbArgs {
    /// Chosen path, or the default
    fn path(&self) -> &Path {
        self.db.as_deref().unwrap_or(Path::new(DEFAULT_DB))
    }

    /// Open a database that `watch` already created
    fn open_existing(&self) -> Result<History> {
        let path = self.path();
        if !path.exists() {
            bail!(
                "no history at {}, run `netscope watch` first",
                path.display()
            );
        }
        Ok(History::open(path)?)
    }
}

/// Record a source into the history database until it ends or Ctrl+C
pub fn watch(args: SourceArgs, db: DbArgs) -> Result<()> {
    let live = args.is_live();
    if !live && db.db.is_none() {
        bail!(
            "pass --db when recording from --mock or --file, to keep it out of your real history"
        );
    }
    let mut source = args.open()?;
    let mut recorder = Recorder::new(History::open(db.path())?);
    ctrlc::set_handler(|| STOP.store(true, Ordering::Relaxed)).context("cannot catch Ctrl+C")?;
    println!(
        "recording [{}] to {}, Ctrl+C to stop",
        source.name(),
        db.path().display()
    );

    let mut save_at = Instant::now() + SAVE_EVERY;
    let outcome = loop {
        if STOP.load(Ordering::Relaxed) {
            break Ok(());
        }
        if Instant::now() >= save_at {
            recorder.save()?;
            save_at = Instant::now() + SAVE_EVERY;
        }
        // A live source returns None each tick, so saves and Ctrl+C work on a silent network
        source.set_deadline(Instant::now() + TICK);
        match source.next_packet() {
            Some(Ok(pkt)) => {
                recorder.state.ingest(&pkt);
                if recorder.state.network_changed() {
                    recorder.switch_network()?;
                }
            }
            // Still save what we have below
            Some(Err(e)) => break Err(e),
            None if live => {}
            None => break Ok(()),
        }
    };

    recorder.save()?;
    if recorder.network.is_none() {
        println!("no internet traffic seen, so the network is unknown and nothing was saved");
    }
    outcome.context("capture stopped")
}

/// Network state on its way into the database
struct Recorder {
    /// Database written to
    history: History,
    /// State since joining the current network
    state: NetState,
    /// Id of the network already announced to the user
    network: Option<i64>,
}

impl Recorder {
    /// Start with an empty state
    fn new(history: History) -> Self {
        Self {
            history,
            state: NetState::default(),
            network: None,
        }
    }

    /// Save, then print the network if it is new to this run, and any events
    fn save(&mut self) -> Result<()> {
        let Some(saved) = self.history.save(&mut self.state)? else {
            return Ok(());
        };
        if self.network.replace(saved.network.id) != Some(saved.network.id) {
            println!("on network {}", describe_network(&saved.network));
            if saved.network.trusted_at.is_none() {
                println!(
                    "saving your traffic only. If this is your network, run \
                     `netscope trust {} --name Home` to save its devices too",
                    saved.network.id
                );
            }
        }
        for event in &saved.events {
            println!("{}  {}", local_time(event.ts), clean(&event.message));
        }
        Ok(())
    }

    /// Save under the old network, then start over for the new one
    fn switch_network(&mut self) -> Result<()> {
        self.save()?;
        self.state = NetState::default();
        println!("network changed");
        Ok(())
    }
}

/// Show devices, top hosts and events of one network, the latest unless `id` is given
pub fn show(db: DbArgs, id: Option<i64>, days: u16, top: usize) -> Result<()> {
    let history = db.open_existing()?;
    let networks = history.networks()?;
    let network = match id {
        Some(id) => networks.iter().find(|n| n.id == id),
        None => networks.first(),
    };
    let Some(network) = network else {
        bail!("no such network, see `netscope networks`");
    };
    println!("network {}", describe_network(network));

    println!("\nDEVICES");
    if network.trusted_at.is_none() {
        println!("not saved, network is not trusted");
    }
    for d in history.devices(network.id)? {
        println!(
            "{:<15}  {}  {:<12}  {:<24}  first {}  last {}  {}",
            d.ip.as_deref().unwrap_or("-"),
            d.mac,
            d.kind,
            fit(d.vendor.as_deref().unwrap_or("-"), 24),
            local_time(d.first_seen),
            local_time(d.last_seen),
            clean(d.hostname.as_deref().unwrap_or("-")),
        );
    }

    // Today counts as the first day
    let from = Local::now().date_naive() - TimeDelta::days(i64::from(days.max(1)) - 1);
    println!("\nTOP HOSTS since {from}");
    for h in history.top_hosts(network.id, from, top)? {
        println!(
            "{:>9} up  {:>9} down  {}",
            human_bytes(h.bytes_up),
            human_bytes(h.bytes_down),
            clean(&h.host)
        );
    }

    println!("\nEVENTS");
    let events = history.events(network.id, EVENTS_SHOWN)?;
    if events.is_empty() {
        println!("none");
    }
    for e in events {
        println!("{}  {}", local_time(e.ts), clean(&e.message));
    }
    Ok(())
}

/// List known networks
pub fn networks(db: DbArgs) -> Result<()> {
    for network in db.open_existing()?.networks()? {
        println!(
            "{}  last {}",
            describe_network(&network),
            local_time(network.last_seen)
        );
    }
    Ok(())
}

/// Start saving devices on a network
pub fn trust(db: DbArgs, id: i64, name: Option<String>) -> Result<()> {
    if !db.open_existing()?.trust(id, name.as_deref(), Utc::now())? {
        bail!("no network {id}, see `netscope networks`");
    }
    println!(
        "network {id} trusted. Devices are saved for {KEEP_DAYS} days after they were last seen, \
         new ones are reported once the first {LEARNING_HOURS}h have passed"
    );
    Ok(())
}

/// Delete a network and its history
pub fn forget(db: DbArgs, id: i64) -> Result<()> {
    if !db.open_existing()?.forget(id)? {
        bail!("no network {id}, see `netscope networks`");
    }
    println!("network {id} and its history deleted");
    Ok(())
}

/// Network as `1 Home [router aa:bb:..] trusted`
fn describe_network(n: &Network) -> String {
    let name = clean(n.name.as_deref().unwrap_or("(unnamed)"));
    let trust = if n.trusted_at.is_some() {
        "trusted"
    } else {
        "not trusted"
    };
    format!("{} {name} [router {}] {trust}", n.id, n.gateway_mac)
}

/// Time in the local zone, to the minute
fn local_time(ts: DateTime<Utc>) -> String {
    ts.with_timezone(&Local).format("%m-%d %H:%M").to_string()
}
