/************************************************************************************************
 * @file   main.rs
 *
 * @brief  net_scope desktop app entry point
 *
 * @date   2026-12-22
 * @author Aryan Kashem
 ************************************************************************************************/

//! Tauri shell around the capture engine. The capture logic stays in Rust, the page only draws.

// No console window behind the app in release builds
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod capture;
mod commands;
mod view;

use std::path::{Path, PathBuf};

use tauri::{Manager, RunEvent};

use capture::Capture;

fn main() {
    let app = tauri::Builder::default()
        .manage(Capture::new(history_db()))
        .invoke_handler(tauri::generate_handler![
            commands::interfaces,
            commands::start,
            commands::stop,
            commands::status,
            commands::networks,
            commands::history,
            commands::trust,
            commands::forget,
        ])
        .build(tauri::generate_context!())
        .expect("cannot start the net_scope window");

    app.run(|handle, event| {
        // Write the last few seconds before the process goes
        if let RunEvent::Exit = event {
            handle.state::<Capture>().stop(handle);
        }
    });
}

/// NETSCOPE_DB, else the CLI's default `data/netscope.db` at the repo root
fn history_db() -> PathBuf {
    if let Some(path) = std::env::var_os("NETSCOPE_DB") {
        return PathBuf::from(path);
    }
    // apps/desktop/src-tauri, three levels below the repo root
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .unwrap_or(Path::new("."));
    root.join("data").join("netscope.db")
}
