//! nrzPass Bar: Menueleisten-App fuer macOS (Tresor, Touch ID) und Native-Messaging-Host
//! fuer die Browser-Erweiterung (`--native-host`, siehe docs/native-protocol.md).

mod account;
mod core;
mod host;
mod manifest;
mod proto;
mod socket;
mod store;
#[cfg(target_os = "macos")]
mod touchid;
#[cfg(target_os = "macos")]
mod ui;

#[cfg(test)]
mod tests;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    // Chromium startet den Host ohne `--native-host`, nur mit der Erweiterungs-Adresse als erstem Argument
    if host::is_host_mode(&args) {
        std::process::exit(host::run(&args));
    }
    #[cfg(target_os = "macos")]
    ui::run();
    #[cfg(not(target_os = "macos"))]
    eprintln!("nrzPass Bar läuft nur auf macOS");
}
