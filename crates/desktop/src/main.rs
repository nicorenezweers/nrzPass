//! nrzPass fuer macOS (Desktop-Einstieg; iOS startet ueber `run` als mobile_entry_point).
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    nrzpass_desktop_lib::run()
}
