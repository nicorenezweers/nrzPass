//! Menueleiste (NSStatusItem), Dialoge und Systemereignisse. AppKit nur auf dem Hauptthread;
//! alles Langsame (Netzwerk, Touch ID) laeuft in eigenen Threads und meldet sich per `notify`.

use crate::account::Login;
use crate::core::Core;
use crate::store::{parse_extension_ids, socket_path, support_dir, Keychain};
use crate::{manifest, socket, touchid::TouchId};
use block2::RcBlock;
use dispatch2::DispatchQueue;
use objc2::rc::Retained;
use objc2::runtime::{AnyObject, ProtocolObject};
use objc2::{define_class, msg_send, sel, DefinedClass, MainThreadMarker, MainThreadOnly};
use objc2_app_kit::{
    NSAlert, NSApplication, NSApplicationActivationPolicy, NSApplicationDelegate, NSMenu, NSMenuDelegate, NSMenuItem, NSSecureTextField,
    NSStatusBar, NSTextField, NSVariableStatusItemLength, NSView, NSWorkspace, NSWorkspaceScreensDidSleepNotification,
    NSWorkspaceWillSleepNotification,
};
use objc2_foundation::{NSNotification, NSNotificationName, NSObject, NSObjectProtocol, NSPoint, NSRect, NSSize, NSString};
use std::ptr::NonNull;
use std::sync::{mpsc, Arc};
use std::time::Duration;

/// Fuehrt `f` auf dem Hauptthread aus und wartet auf das Ergebnis.
fn on_main<T: Send + 'static>(f: impl FnOnce(MainThreadMarker) -> T + Send + 'static) -> T {
    if let Some(mtm) = MainThreadMarker::new() {
        return f(mtm);
    }
    let (tx, rx) = mpsc::channel();
    DispatchQueue::main().exec_async(move || {
        if let Some(mtm) = MainThreadMarker::new() {
            let _ = tx.send(f(mtm));
        }
    });
    rx.recv().expect("Hauptthread antwortet nicht")
}

fn ns(s: &str) -> Retained<NSString> {
    NSString::from_str(s)
}

#[allow(deprecated)]
fn show(mtm: MainThreadMarker, alert: &NSAlert) -> bool {
    NSApplication::sharedApplication(mtm).activateIgnoringOtherApps(true);
    alert.runModal() == 1000
}

/// Hinweisfenster (auch aus Threads).
fn notify(title: &str, text: &str) {
    let (title, text) = (title.to_string(), text.to_string());
    on_main(move |mtm| {
        let a = NSAlert::new(mtm);
        a.setMessageText(&ns(&title));
        a.setInformativeText(&ns(&text));
        a.addButtonWithTitle(&ns("OK"));
        show(mtm, &a);
    });
}

fn ask(title: &str, text: &str, ok: &str) -> bool {
    let (title, text, ok) = (title.to_string(), text.to_string(), ok.to_string());
    on_main(move |mtm| {
        let a = NSAlert::new(mtm);
        a.setMessageText(&ns(&title));
        a.setInformativeText(&ns(&text));
        a.addButtonWithTitle(&ns(&ok));
        a.addButtonWithTitle(&ns("Abbrechen"));
        show(mtm, &a)
    })
}

/// Eingabedialog: (Beschriftung, geheim, Vorgabe) je Feld; `None` bei Abbruch.
fn form(title: &str, text: &str, ok: &str, fields: &[(&str, bool, String)]) -> Option<Vec<String>> {
    let (title, text, ok) = (title.to_string(), text.to_string(), ok.to_string());
    let fields: Vec<(String, bool, String)> = fields.iter().map(|(l, s, v)| (l.to_string(), *s, v.clone())).collect();
    on_main(move |mtm| {
        const ROW: f64 = 48.0;
        const W: f64 = 320.0;
        let h = ROW * fields.len() as f64;
        let container = NSView::initWithFrame(mtm.alloc(), NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(W, h)));
        let mut inputs: Vec<Retained<NSTextField>> = Vec::new();
        for (i, (label, secret, value)) in fields.iter().enumerate() {
            let top = h - ROW * i as f64;
            let l = NSTextField::labelWithString(&ns(label), mtm);
            l.setFrame(NSRect::new(NSPoint::new(0.0, top - 20.0), NSSize::new(W, 17.0)));
            let frame = NSRect::new(NSPoint::new(0.0, top - 46.0), NSSize::new(W, 24.0));
            let input: Retained<NSTextField> = if *secret {
                let f = NSSecureTextField::initWithFrame(mtm.alloc(), frame);
                Retained::into_super(f)
            } else {
                NSTextField::initWithFrame(mtm.alloc(), frame)
            };
            input.setStringValue(&ns(value));
            container.addSubview(&l);
            container.addSubview(&input);
            inputs.push(input);
        }
        let a = NSAlert::new(mtm);
        a.setMessageText(&ns(&title));
        a.setInformativeText(&ns(&text));
        a.addButtonWithTitle(&ns(&ok));
        a.addButtonWithTitle(&ns("Abbrechen"));
        a.setAccessoryView(Some(&container));
        if let Some(first) = inputs.iter().find(|i| i.stringValue().length() == 0).or(inputs.first()) {
            a.window().setInitialFirstResponder(Some(first));
        }
        show(mtm, &a).then(|| inputs.iter().map(|i| i.stringValue().to_string()).collect())
    })
}

// ---------------------------------------------------------------------------------------------
// Aktionen (jeweils im eigenen Thread, damit das Menue weiterlaeuft)
// ---------------------------------------------------------------------------------------------

fn spawn(f: impl FnOnce() + Send + 'static) {
    std::thread::spawn(f);
}

fn do_unlock(core: Arc<Core>) {
    spawn(move || {
        if let Err(e) = core.unlock("nrzPass entsperren") {
            if e.kind != "denied" {
                notify("Entsperren nicht möglich", &e.message);
            }
        }
    });
}

fn do_login(core: Arc<Core>) {
    let last = core.config.lock().map(|c| c.last_server.clone()).unwrap_or_default();
    let email = core.account().map(|a| a.email).unwrap_or_default();
    let Some(v) = form("Bei nrzPass anmelden", "Server, E-Mail und Master-Passwort (Vaultwarden/Bitwarden-kompatibel).", "Anmelden",
        &[("Server-URL", false, last), ("E-Mail", false, email), ("Master-Passwort", true, String::new())]) else { return };
    let (server, email, password) = (v[0].clone(), v[1].clone(), v[2].clone());
    if server.trim().is_empty() || email.trim().is_empty() || password.is_empty() {
        return notify("Anmelden", "Bitte alle Felder ausfüllen.");
    }
    spawn(move || {
        let mut code: Option<String> = None;
        loop {
            match core.login(&server, &email, &password, code.as_deref()) {
                Ok(Login::Done) => {
                    core.sync_in_background();
                    return notify("nrzPass", &format!("Angemeldet als {}.", email.trim()));
                }
                Ok(Login::TwoFactor) if code.is_none() => {
                    match form("Zwei-Faktor-Code", "Code der Authenticator-App eingeben.", "Weiter", &[("Code", false, String::new())]) {
                        Some(c) if !c[0].trim().is_empty() => code = Some(c[0].trim().to_string()),
                        _ => return,
                    }
                }
                Ok(Login::TwoFactor) => return notify("Anmelden fehlgeschlagen", "Zwei-Faktor-Code abgelehnt."),
                Err(e) => return notify("Anmelden fehlgeschlagen", &e),
            }
        }
    });
}

fn do_logout(core: Arc<Core>) {
    if ask("Abmelden?", "Der lokale Tresor-Zwischenspeicher und der Schlüssel im Schlüsselbund werden gelöscht.", "Abmelden") {
        core.logout();
    }
}

fn do_sync(core: Arc<Core>) {
    spawn(move || match core.sync() {
        Ok(n) => notify("nrzPass", &format!("Abgeglichen: {n} Einträge.")),
        Err(e) => notify("Abgleich fehlgeschlagen", &e),
    });
}

fn app_support() -> std::path::PathBuf {
    std::path::PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join("Library/Application Support")
}

fn do_ext_id(core: Arc<Core>) {
    let current = core.config.lock().map(|c| c.extension_ids.join(", ")).unwrap_or_default();
    let Some(v) = form("Erweiterungs-ID", "ID der nrzPass-Erweiterung (chrome://extensions, 32 Buchstaben). Mehrere mit Komma trennen.", "Speichern", &[("Erweiterungs-ID", false, current)]) else { return };
    match parse_extension_ids(&v[0]) {
        Ok(ids) => {
            {
                let mut c = core.config.lock().unwrap_or_else(|e| e.into_inner());
                c.extension_ids = ids.clone();
                if let Err(e) = c.save(&core.dir) {
                    return notify("Speichern fehlgeschlagen", &e);
                }
            }
            // Vorhandene Manifeste mit den neuen IDs auffrischen
            if let Ok(exe) = std::env::current_exe() {
                let _ = manifest::install(&app_support(), &exe, &ids, true);
            }
        }
        Err(e) => notify("Erweiterungs-ID", &e),
    }
}

fn do_connect(core: Arc<Core>) {
    let ids = core.config.lock().map(|c| c.extension_ids.clone()).unwrap_or_default();
    if ids.is_empty() {
        notify("Mit Browser verbinden", "Bitte zuerst „Erweiterungs-ID eintragen…“ wählen.");
        return;
    }
    let res = std::env::current_exe().map_err(|e| e.to_string()).and_then(|exe| manifest::install(&app_support(), &exe, &ids, false));
    match res {
        Ok(files) => {
            let list: Vec<String> = files.iter().map(|f| f.display().to_string()).collect();
            notify("Mit Browser verbunden", &format!("Manifest geschrieben:\n{}\n\nBrowser neu starten, damit die Erweiterung nrzPass Bar findet.", list.join("\n")));
        }
        Err(e) => notify("Mit Browser verbinden", &e),
    }
}

// ---------------------------------------------------------------------------------------------
// Delegate und Menue
// ---------------------------------------------------------------------------------------------

struct Ivars {
    core: Arc<Core>,
}

define_class!(
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "NrzPassBarDelegate"]
    #[ivars = Ivars]
    struct Delegate;

    unsafe impl NSObjectProtocol for Delegate {}
    unsafe impl NSApplicationDelegate for Delegate {}

    unsafe impl NSMenuDelegate for Delegate {
        #[unsafe(method(menuNeedsUpdate:))]
        fn menu_needs_update(&self, menu: &NSMenu) {
            self.rebuild(menu);
        }
    }

    impl Delegate {
        #[unsafe(method(doUnlock:))]
        fn unlock(&self, _s: Option<&AnyObject>) { do_unlock(self.ivars().core.clone()); }
        #[unsafe(method(doLock:))]
        fn lock(&self, _s: Option<&AnyObject>) { self.ivars().core.lock(); }
        #[unsafe(method(doLogin:))]
        fn login(&self, _s: Option<&AnyObject>) { do_login(self.ivars().core.clone()); }
        #[unsafe(method(doLogout:))]
        fn logout(&self, _s: Option<&AnyObject>) { do_logout(self.ivars().core.clone()); }
        #[unsafe(method(doSync:))]
        fn sync(&self, _s: Option<&AnyObject>) { do_sync(self.ivars().core.clone()); }
        #[unsafe(method(doConnect:))]
        fn connect(&self, _s: Option<&AnyObject>) { do_connect(self.ivars().core.clone()); }
        #[unsafe(method(doExtId:))]
        fn ext_id(&self, _s: Option<&AnyObject>) { do_ext_id(self.ivars().core.clone()); }
    }
);

impl Delegate {
    fn new(mtm: MainThreadMarker, core: Arc<Core>) -> Retained<Self> {
        let this = mtm.alloc::<Delegate>().set_ivars(Ivars { core });
        unsafe { msg_send![super(this), init] }
    }

    fn item(&self, menu: &NSMenu, title: &str, action: Option<objc2::runtime::Sel>, key: &str) {
        let it = unsafe { NSMenuItem::initWithTitle_action_keyEquivalent(self.mtm().alloc(), &ns(title), action, &ns(key)) };
        if action.is_some_and(|a| a != sel!(terminate:)) {
            unsafe { it.setTarget(Some(self)) };
        }
        menu.addItem(&it);
    }

    fn rebuild(&self, menu: &NSMenu) {
        let core = &self.ivars().core;
        menu.removeAllItems();
        let st = core.status();
        let (logged_in, locked) = (st["loggedIn"] == true, st["locked"] == true);
        let status = if !logged_in {
            "nrzPass: nicht angemeldet".to_string()
        } else {
            format!("nrzPass: {} ({})", st["email"].as_str().unwrap_or(""), if locked { "gesperrt" } else { "entsperrt" })
        };
        self.item(menu, &status, None, "");
        menu.addItem(&NSMenuItem::separatorItem(self.mtm()));
        if logged_in {
            if locked {
                self.item(menu, "Entsperren (Touch ID)", Some(sel!(doUnlock:)), "");
            } else {
                self.item(menu, "Sperren", Some(sel!(doLock:)), "");
            }
            self.item(menu, "Jetzt synchronisieren", Some(sel!(doSync:)), "");
            self.item(menu, "Abmelden", Some(sel!(doLogout:)), "");
        } else {
            self.item(menu, "Anmelden…", Some(sel!(doLogin:)), "");
        }
        menu.addItem(&NSMenuItem::separatorItem(self.mtm()));
        self.item(menu, "Mit Browser verbinden…", Some(sel!(doConnect:)), "");
        self.item(menu, "Erweiterungs-ID eintragen…", Some(sel!(doExtId:)), "");
        menu.addItem(&NSMenuItem::separatorItem(self.mtm()));
        self.item(menu, "Beenden", Some(sel!(terminate:)), "q");
    }
}

/// Bei Bildschirmsperre und Ruhezustand sperren.
fn observe_lock_events(core: &Arc<Core>) {
    let make = |core: Arc<Core>| RcBlock::new(move |_n: NonNull<NSNotification>| core.lock());
    let workspace = NSWorkspace::sharedWorkspace().notificationCenter();
    let names: [&NSNotificationName; 2] = unsafe { [NSWorkspaceWillSleepNotification, NSWorkspaceScreensDidSleepNotification] };
    for name in names {
        let token = unsafe { workspace.addObserverForName_object_queue_usingBlock(Some(name), None, None, &make(core.clone())) };
        std::mem::forget(token);
    }
    let distributed = objc2_foundation::NSDistributedNotificationCenter::defaultCenter();
    for name in ["com.apple.screenIsLocked", "com.apple.screensaver.didstart"] {
        let token = unsafe { distributed.addObserverForName_object_queue_usingBlock(Some(&ns(name)), None, None, &make(core.clone())) };
        std::mem::forget(token);
    }
}

pub fn run() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = support_dir();
    let listener = match socket::bind(&socket_path(&dir)) {
        Ok(l) => l,
        Err(e) => return eprintln!("nrzPass Bar: {e}"),
    };
    let core = Core::new(dir, Box::new(TouchId), Box::new(Keychain));
    socket::spawn_server(core.clone(), listener);
    // Manifeste zeigen auf diese Binaerdatei: nach Verschieben der App auffrischen
    let ids = core.config.lock().map(|c| c.extension_ids.clone()).unwrap_or_default();
    if let (Ok(exe), false) = (std::env::current_exe(), ids.is_empty()) {
        let _ = manifest::install(&app_support(), &exe, &ids, true);
    }
    // Auto-Sperre und regelmaessiger Abgleich
    let bg = core.clone();
    spawn(move || {
        let mut ticks = 0u32;
        loop {
            std::thread::sleep(Duration::from_secs(5));
            bg.tick();
            ticks += 1;
            if ticks % 60 == 0 && bg.account().is_some() {
                let _ = bg.sync();
            }
        }
    });

    let Some(mtm) = MainThreadMarker::new() else { return };
    let app = NSApplication::sharedApplication(mtm);
    app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);
    let delegate = Delegate::new(mtm, core.clone());
    app.setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
    observe_lock_events(&core);

    let item = NSStatusBar::systemStatusBar().statusItemWithLength(NSVariableStatusItemLength);
    if let Some(button) = item.button(mtm) {
        button.setTitle(&ns("nrzPass"));
    }
    let menu = NSMenu::new(mtm);
    menu.setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
    delegate.rebuild(&menu);
    item.setMenu(Some(&menu));
    app.run();
    drop(item);
}
