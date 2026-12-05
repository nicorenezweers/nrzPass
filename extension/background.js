// nrzPass – Hintergrund-Dienst. Nur ein Lader: die Logik steckt in Rust (bg/nrzpass_bg_bg.wasm).
// Die Listener muessen synchron registriert werden, damit ein geweckter Service Worker keine
// Nachricht verpasst; sie warten auf das WASM und geben dann an Rust weiter.
import init, * as nrz from './bg/nrzpass_bg.js';
import { initNative } from './native.js';

const api = globalThis.browser ?? globalThis.chrome;
const ready = init({ module_or_path: api.runtime.getURL('bg/nrzpass_bg_bg.wasm') }).then(() => nrz.bg_init());
let native = { handle: (_m, _s, wasm) => wasm(_m) };
try { native = initNative(api); } catch (_) { /* ohne native Anbindung weiter */ }

api.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  // Mit nrzPass Bar (nativ, Touch ID) wenn erreichbar und angemeldet, sonst unveraendert der WASM-Pfad
  const wasm = (m) => ready.then(() => nrz.bg_message(m, sender));
  native.handle(msg, sender, wasm).then(sendResponse, (e) => sendResponse({ error: String(e) }));
  return true;
});
api.alarms.onAlarm.addListener((alarm) => { ready.then(() => nrz.bg_alarm(alarm.name)); });
api.tabs.onActivated.addListener((info) => { ready.then(() => nrz.bg_tab(info.tabId)); });
api.tabs.onUpdated.addListener((id, info) => { if (info.status === 'complete') ready.then(() => nrz.bg_tab(id)); });
