/************************************************************************************************
 * @file   mod.rs
 *
 * @brief  SQLite history of networks, devices, traffic and events
 *
 * @date   2026-12-19
 * @author Aryan Kashem
 ************************************************************************************************/

//! Persists [`NetState`] across runs. History is kept per network, identified by its router.
//!
//! The file logs which sites this machine visits, so it stays local and entries expire after
//! [`KEEP_DAYS`]. Other people's devices are stored only on networks the user has trusted.

use std::path::Path;

use chrono::{DateTime, Local, NaiveDate, TimeDelta, Utc};
use rusqlite::{params, Connection, OptionalExtension, Row, Transaction};
use serde::Serialize;
use thiserror::Error;

use crate::model::{Device, MacAddr};
use crate::state::NetState;

/// Days an entry is kept after it was last seen
pub const KEEP_DAYS: i64 = 30;
/// Hours after trusting a network during which unknown devices are expected, not reported
pub const LEARNING_HOURS: i64 = 24;
/// Max devices stored per network, a flood of fake MACs stops here
const MAX_DEVICES: i64 = 10_000;
/// Max events stored per network, oldest dropped first
const MAX_EVENTS: i64 = 10_000;
/// Seconds before an identical event is reported again
const EVENT_REPEAT_SECS: i64 = 3600;
/// Schema version stored in the database
const SCHEMA_VERSION: i64 = 1;

/// Tables of schema version 1, timestamps are unix seconds
const SCHEMA: &str = "
CREATE TABLE networks (
    id          INTEGER PRIMARY KEY,
    gateway_mac TEXT NOT NULL UNIQUE,
    name        TEXT,
    trusted_at  INTEGER,
    last_seen   INTEGER NOT NULL
);
CREATE TABLE devices (
    network_id  INTEGER NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
    mac         TEXT NOT NULL,
    hostname    TEXT,
    vendor      TEXT,
    kind        TEXT NOT NULL,
    first_seen  INTEGER NOT NULL,
    last_seen   INTEGER NOT NULL,
    PRIMARY KEY (network_id, mac)
);
CREATE TABLE addresses (
    network_id  INTEGER NOT NULL,
    ip          TEXT NOT NULL,
    mac         TEXT NOT NULL,
    last_seen   INTEGER NOT NULL,
    PRIMARY KEY (network_id, ip),
    FOREIGN KEY (network_id, mac) REFERENCES devices(network_id, mac) ON DELETE CASCADE
);
CREATE TABLE traffic (
    network_id  INTEGER NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
    day         TEXT NOT NULL,
    host        TEXT NOT NULL,
    bytes_up    INTEGER NOT NULL,
    bytes_down  INTEGER NOT NULL,
    PRIMARY KEY (network_id, day, host)
);
CREATE TABLE events (
    id          INTEGER PRIMARY KEY,
    network_id  INTEGER NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
    ts          INTEGER NOT NULL,
    message     TEXT NOT NULL
);
CREATE INDEX events_by_time ON events(network_id, ts);
";

/// Errors from the history database
#[derive(Debug, Error)]
pub enum HistoryError {
    /// SQLite failed
    #[error("history database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// The database folder could not be created
    #[error("cannot create history folder: {0}")]
    Folder(#[from] std::io::Error),
    /// The file was written by a newer net_scope
    #[error("history database has schema version {0}, this build only knows {SCHEMA_VERSION}")]
    TooNew(i64),
}

/// Result of a history operation
pub type Result<T> = std::result::Result<T, HistoryError>;

/// A network this machine has been on
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Network {
    /// Row id, used to refer to the network
    pub id: i64,
    /// Router hardware address
    pub gateway_mac: String,
    /// Name given by the user
    pub name: Option<String>,
    /// When the user trusted it, `None` if devices must not be stored
    pub trusted_at: Option<DateTime<Utc>>,
    /// Last time this machine was on it
    pub last_seen: DateTime<Utc>,
}

/// A stored device
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeviceRecord {
    /// Hardware address
    pub mac: String,
    /// Most recent IPv4 address
    pub ip: Option<String>,
    /// Announced name
    pub hostname: Option<String>,
    /// Vendor from the MAC prefix
    pub vendor: Option<String>,
    /// Guessed category
    pub kind: String,
    /// First time seen on this network
    pub first_seen: DateTime<Utc>,
    /// Last time seen on this network
    pub last_seen: DateTime<Utc>,
}

/// Traffic total for one host
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostTotal {
    /// Hostname, or the address when no name was seen
    pub host: String,
    /// Bytes sent by this machine
    pub bytes_up: u64,
    /// Bytes received by this machine
    pub bytes_down: u64,
}

/// Something worth telling the user about
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Event {
    /// When it happened
    pub ts: DateTime<Utc>,
    /// What happened
    pub message: String,
}

/// What one save wrote
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Saved {
    /// Network the data was filed under
    pub network: Network,
    /// Events raised by this save
    pub events: Vec<Event>,
}

/// The history database
pub struct History {
    /// Open SQLite connection
    conn: Connection,
    /// Day expired entries were last deleted
    purged_on: NaiveDate,
}

impl History {
    /// Open or create the database at `path`, and delete expired entries
    ///
    /// # Errors
    /// Fails if the file cannot be opened or was written by a newer version.
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        Self::from_connection(Connection::open(path)?)
    }

    /// Open a database that lives in memory and is gone once dropped, for demos
    ///
    /// # Errors
    /// Fails if SQLite cannot set up the schema.
    pub fn in_memory() -> Result<Self> {
        Self::from_connection(Connection::open_in_memory()?)
    }

    /// Prepare a fresh connection
    fn from_connection(mut conn: Connection) -> Result<Self> {
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        // secure_delete overwrites deleted rows, so expired history is really gone
        conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA secure_delete = ON;")?;

        let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        match version {
            0 => {
                let tx = conn.transaction()?;
                tx.execute_batch(SCHEMA)?;
                tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
                tx.commit()?;
            }
            SCHEMA_VERSION => {}
            newer => return Err(HistoryError::TooNew(newer)),
        }

        let mut history = Self {
            conn,
            purged_on: Local::now().date_naive(),
        };
        history.purge(Utc::now())?;
        Ok(history)
    }

    /// Save what `state` learned since the last save
    ///
    /// Returns `None` without saving until internet traffic has revealed which network this
    /// is. Nothing is lost, it is saved by a later call.
    ///
    /// # Errors
    /// Fails if the database cannot be written.
    pub fn save(&mut self, state: &mut NetState) -> Result<Option<Saved>> {
        let Some(gateway) = state.gateway() else {
            return Ok(None);
        };
        let today = Local::now().date_naive();
        if today != self.purged_on {
            self.purge(Utc::now())?;
            self.purged_on = today;
        }

        let seen = gateway.last_seen;
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO networks (gateway_mac, last_seen) VALUES (?1, ?2)
             ON CONFLICT (gateway_mac) DO UPDATE SET last_seen = max(last_seen, ?2)",
            params![gateway.mac.to_string(), seen.timestamp()],
        )?;
        let network = tx.query_row(
            &format!("{SELECT_NETWORK} WHERE gateway_mac = ?1"),
            [gateway.mac.to_string()],
            read_network,
        )?;

        for t in state.take_traffic() {
            let day = t.last_seen.with_timezone(&Local).date_naive();
            tx.execute(
                "INSERT INTO traffic VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT DO UPDATE SET
                    bytes_up = bytes_up + ?4, bytes_down = bytes_down + ?5",
                params![
                    network.id,
                    day.to_string(),
                    t.host,
                    t.bytes_up as i64,
                    t.bytes_down as i64
                ],
            )?;
        }

        let mut events = Vec::new();
        if let Some(trusted_at) = network.trusted_at {
            let learning = seen < trusted_at + TimeDelta::hours(LEARNING_HOURS);
            // A device heard after the last router packet may already belong to the next
            // network, so it waits until the router is heard again
            for device in state.devices().iter().filter(|d| d.last_seen <= seen) {
                save_device(&tx, network.id, device, learning, &mut events)?;
            }
            trim_events(&tx, network.id)?;
        }
        tx.commit()?;
        Ok(Some(Saved { network, events }))
    }

    /// All known networks, most recent first
    ///
    /// # Errors
    /// Fails if the database cannot be read.
    pub fn networks(&self) -> Result<Vec<Network>> {
        self.query(
            &format!("{SELECT_NETWORK} ORDER BY last_seen DESC, id DESC"),
            [],
            read_network,
        )
    }

    /// Allow storing devices on a network, optionally naming it. False if the id is unknown
    ///
    /// # Errors
    /// Fails if the database cannot be written.
    pub fn trust(&mut self, id: i64, name: Option<&str>, now: DateTime<Utc>) -> Result<bool> {
        let changed = self.conn.execute(
            "UPDATE networks SET trusted_at = coalesce(trusted_at, ?2), name = coalesce(?3, name)
             WHERE id = ?1",
            params![id, now.timestamp(), name],
        )?;
        Ok(changed > 0)
    }

    /// Delete a network and everything stored about it. False if the id is unknown
    ///
    /// # Errors
    /// Fails if the database cannot be written.
    pub fn forget(&mut self, id: i64) -> Result<bool> {
        let deleted = self
            .conn
            .execute("DELETE FROM networks WHERE id = ?1", [id])?;
        Ok(deleted > 0)
    }

    /// Devices stored for a network, most recently seen first
    ///
    /// # Errors
    /// Fails if the database cannot be read.
    pub fn devices(&self, network: i64) -> Result<Vec<DeviceRecord>> {
        self.query(
            "SELECT d.mac, d.hostname, d.vendor, d.kind, d.first_seen, d.last_seen,
                    (SELECT ip FROM addresses a WHERE a.network_id = d.network_id
                     AND a.mac = d.mac ORDER BY a.last_seen DESC, a.rowid DESC LIMIT 1)
             FROM devices d WHERE d.network_id = ?1 ORDER BY d.last_seen DESC, d.mac",
            [network],
            |r| {
                Ok(DeviceRecord {
                    mac: r.get(0)?,
                    hostname: r.get(1)?,
                    vendor: r.get(2)?,
                    kind: r.get(3)?,
                    first_seen: from_unix(r.get(4)?),
                    last_seen: from_unix(r.get(5)?),
                    ip: r.get(6)?,
                })
            },
        )
    }

    /// Hosts with the most traffic on a network since `from`, biggest first
    ///
    /// # Errors
    /// Fails if the database cannot be read.
    pub fn top_hosts(&self, network: i64, from: NaiveDate, limit: usize) -> Result<Vec<HostTotal>> {
        self.query(
            "SELECT host, sum(bytes_up), sum(bytes_down) FROM traffic
             WHERE network_id = ?1 AND day >= ?2
             GROUP BY host ORDER BY sum(bytes_up + bytes_down) DESC, host LIMIT ?3",
            params![network, from.to_string(), limit as i64],
            |r| {
                Ok(HostTotal {
                    host: r.get(0)?,
                    bytes_up: r.get::<_, i64>(1)? as u64,
                    bytes_down: r.get::<_, i64>(2)? as u64,
                })
            },
        )
    }

    /// Events on a network, newest first
    ///
    /// # Errors
    /// Fails if the database cannot be read.
    pub fn events(&self, network: i64, limit: usize) -> Result<Vec<Event>> {
        self.query(
            "SELECT ts, message FROM events WHERE network_id = ?1
             ORDER BY ts DESC, id DESC LIMIT ?2",
            params![network, limit as i64],
            |r| {
                Ok(Event {
                    ts: from_unix(r.get(0)?),
                    message: r.get(1)?,
                })
            },
        )
    }

    /// Delete everything older than the retention limit
    ///
    /// Trusted networks stay listed, so the user does not have to trust them again.
    fn purge(&mut self, now: DateTime<Utc>) -> Result<()> {
        let cutoff = now - TimeDelta::days(KEEP_DAYS);
        let cutoff_day = cutoff.with_timezone(&Local).date_naive().to_string();
        let cutoff = cutoff.timestamp();
        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM traffic WHERE day < ?1", [cutoff_day])?;
        tx.execute("DELETE FROM events WHERE ts < ?1", [cutoff])?;
        tx.execute("DELETE FROM addresses WHERE last_seen < ?1", [cutoff])?;
        tx.execute("DELETE FROM devices WHERE last_seen < ?1", [cutoff])?;
        tx.execute(
            "DELETE FROM networks WHERE trusted_at IS NULL AND last_seen < ?1",
            [cutoff],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Run a query and collect its rows
    fn query<T>(
        &self,
        sql: &str,
        params: impl rusqlite::Params,
        read: impl FnMut(&Row) -> rusqlite::Result<T>,
    ) -> Result<Vec<T>> {
        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt.query_map(params, read)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}

/// Columns read by [`read_network`]
const SELECT_NETWORK: &str = "SELECT id, gateway_mac, name, trusted_at, last_seen FROM networks";

/// Decode a row of [`SELECT_NETWORK`]
fn read_network(r: &Row) -> rusqlite::Result<Network> {
    Ok(Network {
        id: r.get(0)?,
        gateway_mac: r.get(1)?,
        name: r.get(2)?,
        trusted_at: r.get::<_, Option<i64>>(3)?.map(from_unix),
        last_seen: from_unix(r.get(4)?),
    })
}

/// Insert or update one device and its addresses
fn save_device(
    tx: &Transaction,
    network: i64,
    device: &Device,
    learning: bool,
    events: &mut Vec<Event>,
) -> Result<()> {
    let mac = device.mac.to_string();
    let known: bool = tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM devices WHERE network_id = ?1 AND mac = ?2)",
        params![network, mac],
        |r| r.get(0),
    )?;
    if !known {
        let count: i64 = tx.query_row(
            "SELECT count(*) FROM devices WHERE network_id = ?1",
            [network],
            |r| r.get(0),
        )?;
        if count >= MAX_DEVICES {
            return Ok(());
        }
    }

    tx.execute(
        "INSERT INTO devices VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT DO UPDATE SET
            hostname = coalesce(excluded.hostname, hostname),
            vendor = coalesce(excluded.vendor, vendor),
            kind = iif(excluded.kind = 'Unknown', kind, excluded.kind),
            last_seen = max(last_seen, excluded.last_seen)",
        params![
            network,
            mac,
            device.hostname,
            device.vendor,
            format!("{:?}", device.kind),
            device.first_seen.timestamp(),
            device.last_seen.timestamp()
        ],
    )?;
    if !known && !learning {
        let message = format!("new device {}", describe(device));
        add_event(tx, network, device.first_seen, message, events)?;
    }

    for ip in device.ips.iter().filter(|ip| ip.is_ipv4()) {
        save_address(tx, network, device, &ip.to_string(), events)?;
    }
    Ok(())
}

/// Record which device holds an address, reporting a change of holder
///
/// Usually the router just reassigned it. It is also what ARP spoofing looks like, where an
/// attacker claims someone else's address to receive their traffic.
fn save_address(
    tx: &Transaction,
    network: i64,
    device: &Device,
    ip: &str,
    events: &mut Vec<Event>,
) -> Result<()> {
    let mac = device.mac.to_string();
    let holder: Option<String> = tx
        .query_row(
            "SELECT mac FROM addresses WHERE network_id = ?1 AND ip = ?2",
            params![network, ip],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(old) = holder.filter(|old| *old != mac) {
        let message = format!("{ip} moved from {old} to {}", describe(device));
        add_event(tx, network, device.last_seen, message, events)?;
    }
    tx.execute(
        "INSERT INTO addresses VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT DO UPDATE SET mac = excluded.mac, last_seen = excluded.last_seen",
        params![network, ip, mac, device.last_seen.timestamp()],
    )?;
    Ok(())
}

/// Store an event unless the same one was stored recently
fn add_event(
    tx: &Transaction,
    network: i64,
    ts: DateTime<Utc>,
    message: String,
    events: &mut Vec<Event>,
) -> Result<()> {
    let inserted = tx.execute(
        "INSERT INTO events (network_id, ts, message) SELECT ?1, ?2, ?3
         WHERE NOT EXISTS (SELECT 1 FROM events
            WHERE network_id = ?1 AND message = ?3 AND ts > ?2 - ?4)",
        params![network, ts.timestamp(), message, EVENT_REPEAT_SECS],
    )?;
    if inserted > 0 {
        events.push(Event { ts, message });
    }
    Ok(())
}

/// Keep only the newest events of a network
fn trim_events(tx: &Transaction, network: i64) -> Result<()> {
    tx.execute(
        "DELETE FROM events WHERE network_id = ?1 AND id <=
            (SELECT id FROM events WHERE network_id = ?1 ORDER BY id DESC LIMIT 1 OFFSET ?2)",
        params![network, MAX_EVENTS],
    )?;
    Ok(())
}

/// Device as shown in an event, MAC plus its name or vendor
fn describe(device: &Device) -> String {
    let label = match (&device.hostname, &device.vendor) {
        (Some(name), _) => name,
        (None, Some(vendor)) => vendor,
        (None, None) => return describe_mac(device.mac),
    };
    format!("{} ({label})", device.mac)
}

/// MAC, marked when it is a random one
fn describe_mac(mac: MacAddr) -> String {
    if mac.is_locally_administered() {
        format!("{mac} (private MAC)")
    } else {
        mac.to_string()
    }
}

/// Time from unix seconds, the epoch if out of range
fn from_unix(secs: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(secs, 0).unwrap_or_default()
}

#[cfg(test)]
mod tests;
