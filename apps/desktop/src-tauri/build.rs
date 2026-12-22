/************************************************************************************************
 * @file   build.rs
 *
 * @brief  Tauri build script
 *
 * @date   2026-12-22
 * @author Aryan Kashem
 ************************************************************************************************/

//! Generates the Tauri context and the Windows resource file

fn main() {
    tauri_build::build()
}
