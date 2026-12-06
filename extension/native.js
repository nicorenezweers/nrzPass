// nrzPass – optionale Anbindung an die native Menüleisten-App "nrzPass Bar" (macOS, Touch ID).
// Protokoll: docs/native-protocol.md. Dünne Schicht vor dem WASM-Hintergrund: ist die App erreichbar
// und angemeldet, gehen get_logins/get_fill/get_totps/get_totp, Passkeys und das Speichern neuer
// Logins an die App; sonst (oder bei Fehlern der Verbindung) läuft alles unverändert über WASM.
//
// Aufbau:
//  * reine Funktionen (Übersetzung, Base64, Client-Data, COSE) – ohne chrome.*, per Node testbar,
//  * createClient: Anfrage/Antwort-Korrelation per id, Timeout, Wiederverbindung (Port injiziert),
//  * createRouter: Weiterleitung und Übersetzung in die Antwortformen von content.js/pk.rs,
//  * initNative: bindet chrome.runtime.connectNative und chrome.storage an.
//
// Sicherheit: Die Adresse kommt immer aus sender.url / sender.tab (vom Browser gesetzt), nie aus
// der Nachricht. Geheimnisse gibt die App erst nach Touch ID pro Vorgang heraus.

export const HOST = 'ch.zweers.nrzpass';
/** Touch-ID-Anfragen dürfen lange dauern. */
export const TIMEOUT_MS = 60_000;
/** Leichte Anfragen ohne Nutzerinteraktion (hello/status). */
export const QUICK_MS = 4_000;
/** Nach einem Verbindungsfehler so lange nicht erneut starten (der Host wäre sonst bei jeder Anfrage neu gestartet). */
export const RETRY_MS = 5_000;
/** So lange wird die App nach abgebrochener Entsperrung nicht erneut gefragt (WASM-Pfad statt Touch-ID-Dauerfeuer). */
export const COOLDOWN_MS = 30_000;
const STATUS_TTL_MS = 3_000;
const PENDING_TTL_MS = 10 * 60_000;
const PASSKEY_TTL_MS = 5 * 60_000;
/** Schlüssel der Einträge aus der App (die des WASM-Tresors heißen "nrz:<id>" o. ä.). */
export const KEY_PREFIX = 'bar:';
const NEVER_KEY = 'nrzpass.never';
const PLAN_KEY = (tab) => `nrzpass.native.passkey.${tab}`;

// ---------------------------------------------------------------------------------------------
// Reine Hilfsfunktionen
// ---------------------------------------------------------------------------------------------

/** Base64 oder Base64url (mit/ohne Padding) -> Uint8Array; null bei ungültiger Eingabe. */
export function b64ToBytes(s) {
  if (typeof s !== 'string') return null;
  try {
    let t = s.replace(/-/g, '+').replace(/_/g, '/');
    while (t.length % 4) t += '=';
    const bin = atob(t);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch (_) {
    return null;
  }
}

export function bytesToB64u(bytes) {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** Beliebiges Base64 -> Base64url ohne Padding (leer bei ungültiger Eingabe). */
export function toB64u(s) {
  const b = b64ToBytes(s);
  return b ? bytesToB64u(b) : '';
}

export async function sha256(bytes) {
  return new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', bytes));
}

const enc = new TextEncoder();

export function originOf(url) {
  try {
    const o = new URL(url).origin;
    return o === 'null' ? '' : o;
  } catch (_) {
    return '';
  }
}

export function hostOf(url) {
  try {
    return new URL(url).hostname.toLowerCase().replace(/\.$/, '');
  } catch (_) {
    return '';
  }
}

/** Gleiche Seite? (www./Unterdomänen gelten als gleich; die Registrierbare-Domain-Prüfung der Seite macht die App.) */
export function sameSite(a, b) {
  const x = hostOf(a).replace(/^www\./, '');
  const y = hostOf(b).replace(/^www\./, '');
  return !!x && !!y && (x === y || x.endsWith(`.${y}`) || y.endsWith(`.${x}`));
}

/** Anzeigename eines Eintrags für eine Seite (Host ohne www.). */
export function entryName(url) {
  return hostOf(url).replace(/^www\./, '');
}

/** Steht die Seite auf der „Nie speichern“-Liste (Einträge wie base_domain bzw. host:port)? */
export function isNever(list, url) {
  let u;
  try {
    u = new URL(url);
  } catch (_) {
    return false;
  }
  const h = u.hostname.toLowerCase();
  const port = u.port || (u.protocol === 'http:' ? '80' : '443');
  return (Array.isArray(list) ? list : []).some((e) => typeof e === 'string' && (e === h || h.endsWith(`.${e}`) || e === `${h}:${port}`));
}

export function clientDataJson(kind, challenge, origin, crossOrigin, topOrigin) {
  // Reihenfolge wie in WebAuthn §5.8.1.1 (wie crates/core/src/passkey.rs)
  let s = `{"type":${JSON.stringify(kind)},"challenge":${JSON.stringify(challenge)},"origin":${JSON.stringify(origin)},"crossOrigin":${crossOrigin ? 'true' : 'false'}`;
  if (crossOrigin && topOrigin) s += `,"topOrigin":${JSON.stringify(topOrigin)}`;
  return `${s}}`;
}

function idList(list) {
  if (!Array.isArray(list)) return [];
  return list
    .filter((d) => d && (d.type === undefined || d.type === 'public-key'))
    .map((d) => toB64u(d.id))
    .filter(Boolean);
}

function challengeOf(options) {
  const c = b64ToBytes(options && options.challenge);
  return c && c.length >= 16 ? bytesToB64u(c) : null;
}

/** Plan für navigator.credentials.get; rpId hat der WASM-Pfad bereits geprüft. */
export function buildGetPlan(options, rpId, frameUrl, topUrl, mediation) {
  const challenge = challengeOf(options);
  if (!challenge) return null;
  const origin = originOf(frameUrl);
  const top = originOf(topUrl) || origin;
  return {
    rpId,
    clientDataJSON: clientDataJson('webauthn.get', challenge, origin, origin !== top, top),
    allow: idList(options.allowCredentials),
    mediation: mediation || 'optional',
  };
}

/** Plan für navigator.credentials.create (Felder wie CreatePlan in crates/core/src/passkey.rs). */
export function buildCreatePlan(options, rpId, frameUrl, topUrl) {
  const challenge = challengeOf(options);
  const handle = toB64u(options && options.user && options.user.id);
  if (!challenge || !handle) return null;
  const origin = originOf(frameUrl);
  const top = originOf(topUrl) || origin;
  const user = options.user;
  const rp = options.rp || {};
  return {
    rpId,
    rpName: typeof rp.name === 'string' ? rp.name : rpId,
    userName: typeof user.name === 'string' ? user.name : '',
    userDisplayName: typeof user.displayName === 'string' ? user.displayName : '',
    userHandle: handle,
    clientDataJSON: clientDataJson('webauthn.create', challenge, origin, origin !== top, top),
    algorithms: (Array.isArray(options.pubKeyCredParams) ? options.pubKeyCredParams : [])
      .filter((p) => p && (p.type === undefined || p.type === 'public-key') && Number.isInteger(p.alg))
      .map((p) => p.alg),
    exclude: idList(options.excludeCredentials),
    credProps: !!(options.extensions && options.extensions.credProps === true),
  };
}

/** Fehlertext für den Nutzer. */
export function errorText(kind, error) {
  const own = typeof error === 'string' && error ? error : '';
  switch (kind) {
    case 'locked': return 'nrzPass Bar ist gesperrt';
    case 'denied': return 'Touch ID wurde abgebrochen oder abgelehnt';
    case 'timeout': return 'nrzPass Bar hat nicht rechtzeitig geantwortet';
    case 'unavailable': return 'nrzPass Bar ist nicht erreichbar';
    case 'notFound': return own || 'Eintrag nicht gefunden';
    default: return own || 'Fehler in nrzPass Bar';
  }
}

/** Name der DOMException zu einer Fehlerart der App (wie PasskeyError::dom_name). */
export function domName(kind) {
  switch (kind) {
    case 'security': return 'SecurityError';
    case 'notSupported': return 'NotSupportedError';
    case 'exists': return 'InvalidStateError';
    case 'invalid': return 'TypeError';
    default: return 'NotAllowedError';
  }
}

const withKey = (record) => KEY_PREFIX + record;
const isBarKey = (k) => typeof k === 'string' && k.startsWith(KEY_PREFIX);
const recordOf = (k) => k.slice(KEY_PREFIX.length);

/** list -> get_logins */
export function translateLogins(list) {
  const items = (Array.isArray(list) ? list : [])
    .filter((i) => i && i.matches === true && i.hasPassword)
    .map((i) => ({ key: withKey(i.record), name: i.name || '', username: i.username || '' }));
  return { locked: false, items };
}

/** list -> get_totps; der zuletzt ausgefüllte Eintrag kommt zuerst. */
export function translateTotps(list, last) {
  const items = (Array.isArray(list) ? list : [])
    .filter((i) => i && i.matches === true && i.hasTotp)
    .map((i) => ({ key: withKey(i.record), name: i.name || '', username: i.username || '', reprompt: false }));
  items.sort((a, b) => (b.key === last) - (a.key === last));
  return { locked: false, items, last: items.some((i) => i.key === last) ? last : null };
}

/** credential -> get_fill (2FA-Code gibt es separat über get_totps/get_totp, sonst bräuchte es eine zweite Touch-ID-Abfrage). */
export function translateFill(cred) {
  return { username: cred.user || '', password: cred.password || '', totp: null };
}

/** totp -> get_totp */
export function translateTotp(t) {
  return { totp: t.code, remaining: t.remaining };
}

/** passkeys -> Auswahlzeilen für pk.rs */
export function translateCandidates(cands) {
  return (Array.isArray(cands) ? cands : []).map((c) => ({
    key: withKey(c.cipherId),
    index: c.index,
    name: c.cipherName || '',
    userName: c.userName || c.userDisplayName || '',
    reprompt: false,
  }));
}

/** Ziele (bestehende Logins der Seite) für einen neuen Passkey; vorgeschlagen wird ein Login mit gleichem Benutzernamen ohne Passkey. */
export function translateTargets(list, userName) {
  const user = (userName || '').toLowerCase();
  const same = (i) => (i.username || '').toLowerCase() === user;
  const rows = (Array.isArray(list) ? list : []).filter((i) => i && i.matches === true);
  rows.sort((a, b) => (!same(a)) - (!same(b)));
  const targets = rows.slice(0, 5).map((i) => ({ key: withKey(i.record), name: i.name || '', username: i.username || '' }));
  const first = rows[0];
  const suggested = first && user && same(first) && !first.passkeys ? withKey(first.record) : null;
  return { targets, suggested };
}

function derLen(n) {
  return n < 128 ? [n] : [0x81, n];
}

/** Öffentlichen ES256-Schlüssel (SPKI-DER) aus authenticatorData lesen; null, wenn nicht lesbar. */
export function publicKeyFromAuthData(ad) {
  try {
    // rpIdHash(32) flags(1) counter(4) aaguid(16) credIdLen(2) credId ... COSE-Key
    let p = 55 + ((ad[53] << 8) | ad[54]);
    const head = ad[p++];
    if (head >> 5 !== 5) return null;
    const n = head & 0x1f;
    const readInt = () => {
      const h = ad[p++];
      const major = h >> 5;
      let v = h & 0x1f;
      if (v === 24) v = ad[p++];
      else if (v > 24) throw new Error('cbor');
      if (major === 0) return v;
      if (major === 1) return -1 - v;
      throw new Error('cbor');
    };
    const map = new Map();
    for (let i = 0; i < n; i++) {
      const k = readInt();
      const h = ad[p];
      if (h >> 5 === 2) {
        p++;
        let len = h & 0x1f;
        if (len === 24) len = ad[p++];
        map.set(k, ad.slice(p, p + len));
        p += len;
      } else {
        map.set(k, readInt());
      }
    }
    const x = map.get(-2);
    const y = map.get(-3);
    if (map.get(3) !== -7 || !(x && y) || x.length !== 32 || y.length !== 32) return null;
    // SEQUENCE { SEQUENCE { id-ecPublicKey, prime256v1 }, BIT STRING { 04 x y } }
    const algo = [0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    const bits = [0x03, 0x42, 0x00, 0x04, ...x, ...y];
    const body = [...algo, ...bits];
    return Uint8Array.from([0x30, ...derLen(body.length), ...body]);
  } catch (_) {
    return null;
  }
}

/** passkeyAssert-Antwort -> PublicKeyCredential.toJSON() (wie browser_get in core). */
export function translateAssert(plan, r) {
  const id = toB64u(r.credentialId);
  const handle = toB64u(r.userHandle);
  return {
    id,
    rawId: id,
    type: 'public-key',
    authenticatorAttachment: 'platform',
    response: {
      clientDataJSON: bytesToB64u(enc.encode(plan.clientDataJSON)),
      authenticatorData: toB64u(r.authenticatorData),
      signature: toB64u(r.signature),
      userHandle: handle || null,
    },
    clientExtensionResults: {},
  };
}

/** passkeyRegister-Antwort -> PublicKeyCredential.toJSON() (wie browser_create in core). */
export function translateRegister(plan, r) {
  const id = toB64u(r.credentialId);
  const authData = b64ToBytes(r.authenticatorData);
  const pub = authData && publicKeyFromAuthData(authData);
  const response = {
    clientDataJSON: bytesToB64u(enc.encode(plan.clientDataJSON)),
    attestationObject: toB64u(r.attestationObject),
    authenticatorData: toB64u(r.authenticatorData),
    publicKeyAlgorithm: -7,
    transports: ['hybrid', 'internal'],
  };
  if (pub) response.publicKey = bytesToB64u(pub);
  return {
    id,
    rawId: id,
    type: 'public-key',
    authenticatorAttachment: 'platform',
    response,
    clientExtensionResults: plan.credProps ? { credProps: { rk: true } } : {},
  };
}

// ---------------------------------------------------------------------------------------------
// Verbindung zur App
// ---------------------------------------------------------------------------------------------

/**
 * Anfrage/Antwort über einen Native-Messaging-Port.
 * `connect()` liefert einen Port (onMessage/onDisconnect/postMessage) oder wirft.
 * request() lehnt nie ab: `{ok:true,data}` oder `{ok:false,kind,error}`;
 * eigene Arten: `unavailable` (keine Verbindung) und `timeout`.
 */
export function createClient({ connect, now = Date.now, setTimer = setTimeout, clearTimer = clearTimeout, onState = () => {} }) {
  let port = null;
  let nextId = 1;
  let lastFailure = -Infinity;
  const pending = new Map();
  const unavailable = () => ({ ok: false, kind: 'unavailable', error: errorText('unavailable') });

  function failAll() {
    for (const p of pending.values()) {
      clearTimer(p.timer);
      p.resolve(unavailable());
    }
    pending.clear();
  }

  function drop(p) {
    if (port !== p) return;
    port = null;
    lastFailure = now();
    failAll();
    onState(false);
  }

  function ensure() {
    if (port) return port;
    if (now() - lastFailure < RETRY_MS) return null;
    let p;
    try {
      p = connect();
    } catch (_) {
      lastFailure = now();
      return null;
    }
    port = p;
    p.onMessage.addListener((m) => {
      const e = m && pending.get(m.id);
      if (!e) return;
      pending.delete(m.id);
      clearTimer(e.timer);
      e.resolve(m.ok === true ? { ok: true, data: m.data } : { ok: false, kind: m.kind || 'internal', error: m.error || '' });
    });
    p.onDisconnect.addListener(() => drop(p));
    onState(true);
    return p;
  }

  return {
    request(method, params = {}, timeoutMs = TIMEOUT_MS) {
      const p = ensure();
      if (!p) return Promise.resolve(unavailable());
      const id = nextId++;
      return new Promise((resolve) => {
        const timer = setTimer(() => {
          if (pending.delete(id)) resolve({ ok: false, kind: 'timeout', error: errorText('timeout') });
        }, timeoutMs);
        pending.set(id, { resolve, timer });
        try {
          p.postMessage({ id, method, params });
        } catch (_) {
          pending.delete(id);
          clearTimer(timer);
          drop(p);
          resolve(unavailable());
        }
      });
    },
    get connected() {
      return port !== null;
    },
  };
}

// ---------------------------------------------------------------------------------------------
// Weiterleitung
// ---------------------------------------------------------------------------------------------

const memoryStorage = () => {
  const m = new Map();
  return { get: async (k) => m.get(k), set: async (k, v) => void m.set(k, v), remove: async (k) => void m.delete(k) };
};

/**
 * `client`: createClient(...); `storage`: {get,set,remove} für Passkey-Pläne (JSON-Strings);
 * `readNever`: liefert die "Nie speichern"-Liste; `onStatus(status|null)`: für Titel/Anzeige.
 */
export function createRouter({ client, storage = memoryStorage(), readNever = async () => [], onStatus = () => {}, now = Date.now, hash = sha256 }) {
  let cooldownUntil = 0;
  let statusCache = null;
  let statusProbe = null;
  const lastFill = new Map(); // tab -> {key, ts}
  const pendingSave = new Map(); // tab -> {action, url, username, password, ts}
  const hints = new Map(); // tab -> {username, url, ts}

  const call = (method, params, timeoutMs) => client.request(method, params, timeoutMs);

  async function probe() {
    const r = await call('status', {}, QUICK_MS);
    const d = r.ok && r.data && typeof r.data === 'object' ? r.data : null;
    statusCache = { ts: now(), data: d, active: !!(d && d.loggedIn) };
    onStatus(d ? { connected: true, ...d } : null);
    return statusCache;
  }

  /** Ist die App erreichbar und angemeldet (und nicht gerade per Abbruch ausgeklammert)? */
  async function appActive() {
    if (now() < cooldownUntil) return false;
    if (statusCache && now() - statusCache.ts < STATUS_TTL_MS) return statusCache.active;
    statusProbe ??= probe().finally(() => { statusProbe = null; });
    return (await statusProbe).active;
  }

  function failed(r) {
    if (r.kind === 'unavailable' || r.kind === 'timeout') statusCache = null;
    if (r.kind === 'locked' || r.kind === 'denied') cooldownUntil = now() + COOLDOWN_MS;
  }

  const secretError = (r) => {
    failed(r);
    return { error: errorText(r.kind, r.error) };
  };
  const pkError = (r) => {
    failed(r);
    return { error: errorText(r.kind, r.error), name: domName(r.kind) };
  };

  // --- Passkey-Pläne (Sitzungsspeicher, an Tab und Frame-Adresse gebunden) ---

  async function putPlan(tab, frame, kind, plan) {
    await storage.set(PLAN_KEY(tab), JSON.stringify({ kind, frame, plan, ts: now() }));
  }
  async function peekPlan(tab) {
    if (tab == null) return null;
    try {
      const raw = await storage.get(PLAN_KEY(tab));
      return raw ? JSON.parse(raw) : null;
    } catch (_) {
      return null;
    }
  }
  async function dropPlan(tab) {
    if (tab != null) await storage.remove(PLAN_KEY(tab));
  }
  async function takePlan(tab, frame, kind) {
    const v = await peekPlan(tab);
    await dropPlan(tab);
    if (!v) throw new Error('Anfrage abgelaufen');
    if (v.kind !== kind || v.frame !== frame) throw new Error('Anfrage gehört nicht zu dieser Seite');
    if (now() - v.ts > PASSKEY_TTL_MS) throw new Error('Anfrage abgelaufen');
    return v.plan;
  }

  /**
   * Optionen prüft der WASM-Pfad (RP-ID gegen Herkunft, öffentliche Endungen, Algorithmus ...),
   * damit es eine einzige Quelle für diese Regeln gibt. Sein eigener Plan wird gleich wieder verworfen.
   * -> {rpId} | {reply} (Fehler der Seite) | null (WASM-Pfad zuständig)
   */
  async function validate(msg, wasm) {
    let r;
    try {
      r = await wasm(msg);
      await wasm({ type: 'passkey_cancel' });
    } catch (_) {
      return null;
    }
    if (!r || r.fallback === true) return null;
    if (typeof r.error === 'string') return { reply: r };
    return typeof r.rpId === 'string' && r.rpId ? { rpId: r.rpId } : null;
  }

  async function passkeyGet(msg, ctx, wasm) {
    await dropPlan(ctx.tab);
    if (ctx.tab == null || !(await appActive())) return wasm(msg);
    const v = await validate(msg, wasm);
    if (!v) return wasm(msg);
    if (v.reply) return v.reply;
    const plan = buildGetPlan(msg.options, v.rpId, ctx.url, ctx.topUrl, msg.mediation);
    if (!plan) return { error: 'challenge fehlt', name: 'TypeError' };
    const r = await call('passkeys', { rpId: plan.rpId, allow: plan.allow });
    if (!r.ok) {
      failed(r);
      return wasm(msg);
    }
    const items = translateCandidates(r.data);
    // Nichts in der App: alter Weg (Tresor der Erweiterung bzw. Browser)
    if (!items.length) return wasm(msg);
    await putPlan(ctx.tab, ctx.url, 'get', { ...plan, candidates: r.data });
    return { rpId: plan.rpId, items };
  }

  async function passkeyGetConfirm(msg, ctx) {
    let plan;
    try {
      plan = await takePlan(ctx.tab, ctx.url, 'get');
    } catch (e) {
      return { error: e.message };
    }
    const index = Number.isInteger(msg.index) ? msg.index : 0;
    const record = isBarKey(msg.key) ? recordOf(msg.key) : '';
    const cand = plan.candidates.find((c) => c.cipherId === record && c.index === index);
    if (!cand) return { error: 'Passkey nicht gefunden' };
    const hashB64 = bytesToB64u(await hash(enc.encode(plan.clientDataJSON)));
    const r = await call('passkeyAssert', { credentialId: cand.credentialId, rpId: plan.rpId, clientDataHash: hashB64, userVerified: true, url: ctx.url });
    if (!r.ok) return pkError(r);
    return { credential: translateAssert(plan, r.data) };
  }

  async function passkeyCreate(msg, ctx, wasm) {
    await dropPlan(ctx.tab);
    if (ctx.tab == null || !(await appActive())) return wasm(msg);
    const v = await validate(msg, wasm);
    if (!v) return wasm(msg);
    if (v.reply) return v.reply;
    const plan = buildCreatePlan(msg.options, v.rpId, ctx.url, ctx.topUrl);
    if (!plan) return { error: 'user.id oder challenge fehlt', name: 'TypeError' };
    if (plan.exclude.length) {
      const ex = await call('passkeys', { rpId: plan.rpId, allow: plan.exclude });
      if (ex.ok && Array.isArray(ex.data) && ex.data.length) return { excluded: true, rpId: plan.rpId };
      if (!ex.ok) {
        failed(ex);
        return wasm(msg);
      }
    }
    const l = await call('list', { url: `https://${plan.rpId}` });
    if (!l.ok) {
      failed(l);
      return wasm(msg);
    }
    const { targets, suggested } = translateTargets(l.data, plan.userName);
    await putPlan(ctx.tab, ctx.url, 'create', plan);
    return { rpId: plan.rpId, rpName: plan.rpName, userName: plan.userName, userDisplayName: plan.userDisplayName, targets, suggested };
  }

  async function passkeyCreateConfirm(msg, ctx) {
    let plan;
    try {
      plan = await takePlan(ctx.tab, ctx.url, 'create');
    } catch (e) {
      return { error: e.message };
    }
    const hashB64 = bytesToB64u(await hash(enc.encode(plan.clientDataJSON)));
    const params = {
      rpId: plan.rpId,
      rpName: plan.rpName,
      userHandle: plan.userHandle,
      userName: plan.userName,
      userDisplayName: plan.userDisplayName,
      clientDataHash: hashB64,
      algorithms: plan.algorithms,
      exclude: plan.exclude,
      userVerified: true,
      url: ctx.url,
    };
    if (isBarKey(msg.target)) params.record = recordOf(msg.target);
    const r = await call('passkeyRegister', params);
    if (!r.ok) return { error: errorText(r.kind, r.error) };
    return { credential: translateRegister(plan, r.data) };
  }

  // --- neue Logins speichern ---

  function prune(tab) {
    const p = pendingSave.get(tab);
    if (p && now() - p.ts > PENDING_TTL_MS) pendingSave.delete(tab);
  }

  async function rememberLogin(msg, ctx, wasm) {
    if (ctx.tab == null || !(await appActive())) return wasm(msg);
    let username = String(msg.username || '').trim();
    const password = String(msg.password || '');
    // Mehrstufige Anmeldung: erst nur der Benutzername
    if (!password) {
      if (username) hints.set(ctx.tab, { username, url: ctx.url, ts: now() });
      return { action: 'none' };
    }
    if (!username) {
      const h = hints.get(ctx.tab);
      if (h && sameSite(h.url, ctx.url) && now() - h.ts < PENDING_TTL_MS) username = h.username;
    }
    if (isNever(await readNever(), ctx.url)) return { action: 'none' };
    const l = await call('list', { url: ctx.url });
    if (!l.ok) {
      failed(l);
      return wasm(msg);
    }
    // Ein Passwort-Vergleich bräuchte Touch ID bei jeder Eingabe: vorhandene Logins lässt dieser Weg unverändert
    const known = (Array.isArray(l.data) ? l.data : []).some((i) => i.matches === true && (i.username || '').toLowerCase() === username.toLowerCase());
    if (known) return { action: 'none' };
    pendingSave.set(ctx.tab, { action: 'new', url: ctx.url, username, password, ts: now() });
    return { action: 'new', host: entryName(ctx.url), username };
  }

  async function savePending(msg, ctx, wasm) {
    prune(ctx.tab);
    const p = pendingSave.get(ctx.tab);
    if (!p) return wasm(msg);
    if (!sameSite(p.url, ctx.url)) return { error: 'Gehört nicht zu dieser Seite' };
    const r = await call('saveLogin', { url: p.url, username: p.username, password: p.password, name: entryName(p.url) });
    if (!r.ok) return secretError(r);
    pendingSave.delete(ctx.tab);
    hints.delete(ctx.tab);
    return { ok: true };
  }

  // --- Einstieg ---

  /** Antwort auf `msg` von `sender`; `wasm(msg)` ist der bisherige Pfad (nrz.bg_message). */
  async function handle(msg, sender, wasm) {
    const type = msg && msg.type;
    const url = sender && typeof sender.url === 'string' ? sender.url : '';
    const web = /^https?:\/\//i.test(url);
    const tab = sender && sender.tab && Number.isInteger(sender.tab.id) ? sender.tab.id : null;
    const topUrl = (sender && sender.tab && sender.tab.url) || url;
    const ctx = { url, topUrl, tab };

    if (type === 'native_status' && !web) {
      const s = await probe();
      return { connected: client.connected, active: s.active, ...(s.data || {}) };
    }
    // Nur Inhaltsskripte auf Webseiten (Popup und andere Erweiterungsseiten bleiben beim WASM-Pfad)
    if (!web) return wasm(msg);

    switch (type) {
      case 'get_logins': {
        if (!(await appActive())) break;
        const r = await call('list', { url });
        if (!r.ok) {
          failed(r);
          break;
        }
        return translateLogins(r.data);
      }
      case 'get_totps': {
        if (!(await appActive())) break;
        const r = await call('list', { url });
        if (!r.ok) {
          failed(r);
          break;
        }
        const last = lastFill.get(tab);
        return translateTotps(r.data, last && now() - last.ts < PENDING_TTL_MS ? last.key : null);
      }
      case 'get_fill': {
        if (!isBarKey(msg.key)) break;
        const r = await call('credential', { record: recordOf(msg.key), url });
        if (!r.ok) return secretError(r);
        if (tab != null) lastFill.set(tab, { key: msg.key, ts: now() });
        return translateFill(r.data);
      }
      case 'get_totp': {
        if (!isBarKey(msg.key)) break;
        const r = await call('totp', { record: recordOf(msg.key), url });
        return r.ok ? translateTotp(r.data) : secretError(r);
      }
      case 'filled':
        if (isBarKey(msg.key) && tab != null) lastFill.set(tab, { key: msg.key, ts: now() });
        break;
      case 'remember_login':
        return rememberLogin(msg, ctx, wasm);
      case 'get_pending': {
        prune(tab);
        const p = pendingSave.get(tab);
        if (!p) break;
        if (!sameSite(p.url, url)) return { pending: null };
        return { pending: { action: p.action, host: entryName(p.url), username: p.username } };
      }
      case 'save_pending':
        return savePending(msg, ctx, wasm);
      case 'dismiss_pending':
      case 'never_pending':
        pendingSave.delete(tab);
        hints.delete(tab);
        break;
      case 'passkey_get':
        return passkeyGet(msg, ctx, wasm);
      case 'passkey_create':
        return passkeyCreate(msg, ctx, wasm);
      case 'passkey_get_confirm':
      case 'passkey_create_confirm': {
        const plan = await peekPlan(tab);
        const kind = type === 'passkey_get_confirm' ? 'get' : 'create';
        if (!plan || plan.kind !== kind) break;
        return kind === 'get' ? passkeyGetConfirm(msg, ctx) : passkeyCreateConfirm(msg, ctx);
      }
      case 'passkey_cancel':
        await dropPlan(tab);
        break;
      default:
        break;
    }
    return wasm(msg);
  }

  function forgetTab(tab) {
    lastFill.delete(tab);
    pendingSave.delete(tab);
    hints.delete(tab);
    return dropPlan(tab);
  }

  return { handle, appActive, forgetTab };
}

// ---------------------------------------------------------------------------------------------
// Anbindung an chrome.*
// ---------------------------------------------------------------------------------------------

/** `api` = chrome bzw. browser. Gibt `{handle(msg, sender, wasm)}` zurück; `handle` fällt bei jedem Fehler auf `wasm` zurück. */
export function initNative(api) {
  const session = api.storage && api.storage.session;
  const storage = session
    ? {
        get: async (k) => (await session.get(k))[k],
        set: (k, v) => session.set({ [k]: v }),
        remove: (k) => session.remove(k),
      }
    : undefined;

  const action = api.action || api.browserAction;
  let title = null;
  const setTitle = (t) => {
    if (!action || !action.setTitle || t === title) return;
    title = t;
    try {
      action.setTitle({ title: t });
    } catch (_) {}
  };

  const client = createClient({
    connect: () => {
      const port = api.runtime.connectNative(HOST);
      // lastError lesen, sonst meldet Chrome „Unchecked runtime.lastError“
      port.onDisconnect.addListener(() => void api.runtime.lastError);
      return port;
    },
    onState: (up) => {
      if (!up) setTitle('nrzPass');
    },
  });
  const router = createRouter({
    client,
    storage,
    readNever: async () => {
      try {
        const v = (await api.storage.local.get(NEVER_KEY))[NEVER_KEY];
        return typeof v === 'string' ? JSON.parse(v) : [];
      } catch (_) {
        return [];
      }
    },
    // Kleiner Hinweis ohne Eingriff ins Popup: Symbol-Tooltip
    onStatus: (s) => setTitle(s && s.loggedIn ? 'nrzPass – Verbunden mit nrzPass Bar' : 'nrzPass'),
  });

  if (api.tabs && api.tabs.onRemoved) api.tabs.onRemoved.addListener((id) => { router.forgetTab(id); });
  // Einmal beim Start prüfen (nur für den Tooltip); ohne App/Host passiert nichts
  router.appActive().catch(() => {});

  return {
    async handle(msg, sender, wasm) {
      try {
        return await router.handle(msg, sender, wasm);
      } catch (_) {
        return wasm(msg);
      }
    },
  };
}
