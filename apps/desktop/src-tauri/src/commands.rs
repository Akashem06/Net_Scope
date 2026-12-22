/************************************************************************************************
 * @file   commands.rs
 *
 * @brief  Tauri commands called by the frontend
 *
 * @date   2026-12-22
 * @author Aryan Kashem
 ************************************************************************************************/

//! Thin wrappers over [`Capture`] and [`History`]. Errors go to the page as plain strings.

use chrono::{Local, TimeDelta, Utc};
use netscope_core::history::Network;
use netscope_core::History;
use serde::Serialize;
use tauri::{AppHandle, State};

use crate::capture::{Capture, Status};
use crate::view::{clean_network, HistoryView};

/// Most hosts in the History view
const TOP_HOSTS: usize = 25;
/// Most events in the History view
const EVENTS: usize = 50;
/// Longest a network name may be
const MAX_NAME: usize = 40;

/// Result sent to the page
type Reply<T> = Result<T, String>;

/// A capture interface
#[derive(Serialize)]
pub struct Interface {
    /// Backend name, passed back to `start`
    pub name: String,
    /// Adapter description
    pub description: Option<String>,
    /// Bound addresses
    pub addresses: Vec<String>,
}

/// Capture interfaces with at least one address
#[tauri::command]
pub fn interfaces() -> Reply<Vec<Interface>> {
    list_interfaces()
}

/// Start recording an interface, or the demo stream when `interface` is null
#[tauri::command]
pub async fn start(
    app: AppHandle,
    capture: State<'_, Capture>,
    interface: Option<String>,
) -> Reply<Status> {
    capture.start(app, interface)
}

/// Stop recording, returns once the last save is written
#[tauri::command]
pub async fn stop(app: AppHandle, capture: State<'_, Capture>) -> Reply<Status> {
    capture.stop(&app);
    Ok(capture.status())
}

/// Whether recording runs
#[tauri::command]
pub fn status(capture: State<'_, Capture>) -> Status {
    capture.status()
}

/// Known networks, most recent first
#[tauri::command]
pub fn networks(capture: State<'_, Capture>) -> Reply<Vec<Network>> {
    let Some(history) = open(&capture)? else {
        return Ok(Vec::new());
    };
    let networks = history.networks().map_err(text)?;
    Ok(networks.iter().map(clean_network).collect())
}

/// Stored devices, top hosts over `days` and events of one network
#[tauri::command]
pub fn history(capture: State<'_, Capture>, network: i64, days: u16) -> Reply<HistoryView> {
    let history = open(&capture)?.ok_or("no history yet")?;
    let found = history.networks().map_err(text)?;
    let net = found
        .into_iter()
        .find(|n| n.id == network)
        .ok_or("no such network")?;
    // Today counts as the first day
    let from = Local::now().date_naive() - TimeDelta::days(i64::from(days.max(1)) - 1);
    Ok(HistoryView::new(
        net,
        history.devices(network).map_err(text)?,
        history.top_hosts(network, from, TOP_HOSTS).map_err(text)?,
        history.events(network, EVENTS).map_err(text)?,
    ))
}

/// Trust a network so its devices are saved, and name it
#[tauri::command]
pub fn trust(capture: State<'_, Capture>, network: i64, name: Option<String>) -> Reply<()> {
    let name = name
        .map(|n| n.trim().chars().take(MAX_NAME).collect::<String>())
        .filter(|n| !n.is_empty());
    let mut history = open(&capture)?.ok_or("no history yet")?;
    match history.trust(network, name.as_deref(), Utc::now()) {
        Ok(true) => Ok(()),
        Ok(false) => Err("no such network".into()),
        Err(e) => Err(e.to_string()),
    }
}

/// Delete a network and its history
#[tauri::command]
pub fn forget(capture: State<'_, Capture>, network: i64) -> Reply<()> {
    let mut history = open(&capture)?.ok_or("no history yet")?;
    match history.forget(network) {
        Ok(true) => Ok(()),
        Ok(false) => Err("no such network".into()),
        Err(e) => Err(e.to_string()),
    }
}

/// Open the database the History view reads, `None` if nothing was recorded yet
fn open(capture: &Capture) -> Reply<Option<History>> {
    let path = capture.history_db();
    if !path.exists() {
        return Ok(None);
    }
    History::open(path).map(Some).map_err(text)
}

/// Error as text for the page
fn text(e: impl ToString) -> String {
    e.to_string()
}

/// List interfaces from Npcap
#[cfg(feature = "pcap-backend")]
fn list_interfaces() -> Reply<Vec<Interface>> {
    let found = netscope_core::list_interfaces()
        .map_err(|e| format!("{e}. Live capture needs Npcap, the demo works without it"))?;
    Ok(found
        .into_iter()
        .filter(|i| !i.addresses.is_empty())
        .map(|i| Interface {
            name: i.name,
            description: i.description,
            addresses: i.addresses.iter().map(ToString::to_string).collect(),
        })
        .collect())
}

/// Placeholder when built without the capture backend
#[cfg(not(feature = "pcap-backend"))]
fn list_interfaces() -> Reply<Vec<Interface>> {
    Ok(Vec::new())
}
