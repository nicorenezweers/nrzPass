// Tests für native.js (ohne Browser): node --test extension/native.test.js
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import * as N from './native.js';

const hash = async (bytes) => new Uint8Array(createHash('sha256').update(bytes).digest());
const b64 = (bytes) => Buffer.from(bytes).toString('base64');
const b64u = (bytes) => Buffer.from(bytes).toString('base64url');

// --- Fake-Native-Port ------------------------------------------------------------------------

/** Port, der Anfragen an `handler(method, params, msg)` übergibt (Antwort: Objekt ohne id, undefined = keine Antwort). */
function fakePort(handler) {
  const msgL = [];
  const discL = [];
  const port = {
    sent: [],
    onMessage: { addListener: (f) => msgL.push(f) },
    onDisconnect: { addListener: (f) => discL.push(f) },
    postMessage(m) {
      port.sent.push(m);
      Promise.resolve().then(() => {
        const r = handler(m.method, m.params, m);
        if (r !== undefined) msgL.forEach((f) => f({ id: m.id, ...r }));
      });
    },
    disconnect() {
      discL.forEach((f) => f());
    },
  };
  return port;
}

const ok = (data) => ({ ok: true, data });
const err = (kind, error = '') => ({ ok: false, kind, error });

function setup(handler, { wasm, never = [] } = {}) {
  const port = fakePort(handler);
  const calls = [];
  const client = N.createClient({ connect: () => port });
  const status = [];
  const router = N.createRouter({ client, hash, readNever: async () => never, onStatus: (s) => status.push(s) });
  const wasmCalls = [];
  const w = async (m) => {
    wasmCalls.push(m);
    return wasm ? wasm(m) : { fromWasm: m.type };
  };
  const sender = (url = 'https://www.example.com/login', tab = 7, topUrl = url) => ({ url, tab: { id: tab, url: topUrl } });
  return { port, client, router, calls, wasmCalls, w, sender, status };
}

const loggedIn = { loggedIn: true, locked: false, email: 'a@b.c', server: 'https://x' };

// --- Reine Funktionen ------------------------------------------------------------------------

test('Base64-Helfer', () => {
  assert.deepEqual([...N.b64ToBytes('AQID')], [1, 2, 3]);
  assert.deepEqual([...N.b64ToBytes('-_8')], [251, 255]);
  assert.equal(N.b64ToBytes(5), null);
  assert.equal(N.toB64u('+/8='), '-_8');
  assert.equal(N.bytesToB64u(new Uint8Array([251, 255])), '-_8');
});

test('Client-Data wie im Rust-Kern', () => {
  assert.equal(
    N.clientDataJson('webauthn.get', 'abc', 'https://a.example', false, 'https://a.example'),
    '{"type":"webauthn.get","challenge":"abc","origin":"https://a.example","crossOrigin":false}',
  );
  assert.equal(
    N.clientDataJson('webauthn.create', 'abc', 'https://a.example', true, 'https://top.example'),
    '{"type":"webauthn.create","challenge":"abc","origin":"https://a.example","crossOrigin":true,"topOrigin":"https://top.example"}',
  );
});

test('Ursprung, Host, gleiche Seite, Nie-Liste', () => {
  assert.equal(N.originOf('https://www.example.com:443/x?y'), 'https://www.example.com');
  assert.equal(N.originOf('http://localhost:3000/x'), 'http://localhost:3000');
  assert.equal(N.originOf('kaputt'), '');
  assert.ok(N.sameSite('https://www.example.com/a', 'https://login.example.com/'));
  assert.ok(!N.sameSite('https://example.com', 'https://evil.com'));
  assert.ok(!N.sameSite('https://notexample.com', 'https://example.com'));
  assert.equal(N.entryName('https://www.example.com/x'), 'example.com');
  assert.ok(N.isNever(['example.com'], 'https://login.example.com/'));
  assert.ok(N.isNever(['192.168.0.2:8080'], 'http://192.168.0.2:8080/'));
  assert.ok(!N.isNever(['example.com'], 'https://notexample.com/'));
});

const list = [
  { record: 'r1', name: 'Example', username: 'nico', uri: 'https://example.com', hasPassword: true, hasTotp: true, passkeys: 0, matches: true },
  { record: 'r2', name: 'Zweit', username: 'zed', uri: 'https://example.com', hasPassword: true, hasTotp: false, passkeys: 0, matches: true },
  { record: 'r3', name: 'Fremd', username: 'x', uri: 'https://other.com', hasPassword: true, hasTotp: true, passkeys: 0, matches: false },
  { record: 'r4', name: 'NurPasskey', username: 'p', uri: 'https://example.com', hasPassword: false, hasTotp: false, passkeys: 1, matches: true },
];

test('list -> get_logins / get_totps', () => {
  assert.deepEqual(N.translateLogins(list), {
    locked: false,
    items: [
      { key: 'bar:r1', name: 'Example', username: 'nico' },
      { key: 'bar:r2', name: 'Zweit', username: 'zed' },
    ],
  });
  const two = [list[0], { ...list[0], record: 'r9', name: 'B' }];
  const t = N.translateTotps(two, 'bar:r9');
  assert.deepEqual(t.items.map((i) => i.key), ['bar:r9', 'bar:r1']);
  assert.equal(t.last, 'bar:r9');
  assert.equal(t.items[0].reprompt, false);
  assert.equal(N.translateTotps(list, null).last, null);
});

test('credential/totp -> get_fill/get_totp', () => {
  assert.deepEqual(N.translateFill({ record: 'r1', user: 'nico', password: 'pw' }), { username: 'nico', password: 'pw', totp: null });
  assert.deepEqual(N.translateTotp({ code: '123456', remaining: 17 }), { totp: '123456', remaining: 17 });
});

test('Ziele und Vorschlag für neue Passkeys', () => {
  const t = N.translateTargets(list, 'ZED');
  assert.equal(t.suggested, 'bar:r2');
  assert.equal(t.targets[0].key, 'bar:r2');
  assert.equal(N.translateTargets(list, 'niemand').suggested, null);
  // Login mit Passkey wird nicht vorgeschlagen
  assert.equal(N.translateTargets(list, 'p').suggested, null);
});

test('Fehlertexte und DOM-Namen', () => {
  assert.match(N.errorText('denied'), /Touch ID/);
  assert.equal(N.errorText('notFound', 'weg'), 'weg');
  assert.equal(N.domName('exists'), 'InvalidStateError');
  assert.equal(N.domName('denied'), 'NotAllowedError');
  assert.equal(N.domName('security'), 'SecurityError');
});

function cosePublic(x, y) {
  return Buffer.concat([
    Buffer.from([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]),
    x,
    Buffer.from([0x22, 0x58, 0x20]),
    y,
  ]);
}

function authDataWith(x, y, credId = Buffer.alloc(16, 9)) {
  return Buffer.concat([Buffer.alloc(32), Buffer.from([0x45]), Buffer.alloc(4), Buffer.alloc(16), Buffer.from([0, credId.length]), credId, cosePublic(x, y)]);
}

test('Öffentlicher Schlüssel aus authenticatorData (SPKI)', () => {
  const x = Buffer.alloc(32, 1);
  const y = Buffer.alloc(32, 2);
  const der = N.publicKeyFromAuthData(authDataWith(x, y));
  assert.equal(der.length, 91);
  assert.deepEqual([...der.slice(0, 3)], [0x30, 0x59, 0x30]);
  assert.deepEqual([...der.slice(26, 27)], [4]);
  assert.deepEqual([...der.slice(27, 59)], [...x]);
  assert.deepEqual([...der.slice(59)], [...y]);
  // Schlüssel muss ein gültiger SPKI sein, wenn der Punkt gültig ist
  assert.equal(N.publicKeyFromAuthData(Buffer.alloc(10)), null);
});

test('Pläne: Challenge-Prüfung und Felder', () => {
  const opts = {
    rp: { id: 'example.com', name: 'Example' },
    user: { id: b64u('user-1'), name: 'nico', displayName: 'Nico' },
    challenge: b64u(Buffer.alloc(32, 7)),
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
    excludeCredentials: [{ type: 'public-key', id: b64u('abc') }],
    extensions: { credProps: true },
  };
  const p = N.buildCreatePlan(opts, 'example.com', 'https://www.example.com/s', 'https://www.example.com/');
  assert.equal(p.userHandle, b64u('user-1'));
  assert.deepEqual(p.exclude, [b64u('abc')]);
  assert.deepEqual(p.algorithms, [-7]);
  assert.equal(p.credProps, true);
  assert.equal(JSON.parse(p.clientDataJSON).type, 'webauthn.create');
  assert.equal(N.buildCreatePlan({ ...opts, challenge: b64u('kurz') }, 'example.com', 'https://a.b', 'https://a.b'), null);
  const g = N.buildGetPlan({ challenge: opts.challenge, allowCredentials: [{ type: 'public-key', id: b64u('abc') }] }, 'example.com', 'https://a.example.com/', 'https://top.org/', 'optional');
  assert.deepEqual(JSON.parse(g.clientDataJSON), {
    type: 'webauthn.get',
    challenge: opts.challenge,
    origin: 'https://a.example.com',
    crossOrigin: true,
    topOrigin: 'https://top.org',
  });
  assert.deepEqual(g.allow, [b64u('abc')]);
});

// --- Client ----------------------------------------------------------------------------------

test('Client: Korrelation per id (auch außer der Reihe)', async () => {
  const replies = [];
  const port = fakePort((m, p, msg) => {
    replies.push(msg.id);
    return replies.length === 1 ? undefined : ok({ n: p.n });
  });
  const timers = [];
  const client = N.createClient({ connect: () => port, setTimer: (f, ms) => (timers.push([f, ms]), timers.length), clearTimer: () => {} });
  const a = client.request('x', { n: 1 });
  const b = client.request('x', { n: 2 });
  assert.deepEqual(await b, ok({ n: 2 }));
  assert.equal(timers[0][1], 60000);
  // Antwort auf a nachliefern
  timers[0][0](); // Timeout von a
  assert.equal((await a).kind, 'timeout');
});

test('Client: Fehlerantwort, Trennung, Wiederverbindung nach Wartezeit', async () => {
  let t = 1000;
  let n = 0;
  const ports = [];
  const client = N.createClient({
    now: () => t,
    connect: () => {
      n++;
      const p = fakePort((m) => (m === 'bad' ? err('denied', 'nein') : m === 'hang' ? undefined : ok(n)));
      ports.push(p);
      return p;
    },
  });
  assert.deepEqual(await client.request('bad'), err('denied', 'nein'));
  assert.equal(client.connected, true);
  const hang = client.request('hang');
  await Promise.resolve();
  ports[0].disconnect();
  assert.equal((await hang).kind, 'unavailable');
  assert.equal(client.connected, false);
  // direkt danach: keine neue Verbindung (Wartezeit)
  assert.equal((await client.request('ok')).kind, 'unavailable');
  assert.equal(n, 1);
  t += N.RETRY_MS + 1;
  assert.deepEqual(await client.request('ok'), ok(2));
  assert.equal(n, 2);
});

test('Client: connect wirft -> unavailable', async () => {
  const client = N.createClient({ connect: () => { throw new Error('kein Host'); } });
  assert.equal((await client.request('status')).kind, 'unavailable');
});

// --- Router ----------------------------------------------------------------------------------

test('get_logins/get_fill/get_totps/get_totp über die App, URL vom Browser', async () => {
  const seen = [];
  const s = setup((method, params) => {
    seen.push([method, params]);
    switch (method) {
      case 'status': return ok(loggedIn);
      case 'list': return ok(list);
      case 'credential': return ok({ record: params.record, user: 'nico', password: 'geheim' });
      case 'totp': return ok({ code: '654321', remaining: 9 });
    }
  });
  const sender = s.sender();
  const l = await s.router.handle({ type: 'get_logins', url: 'https://evil.com' }, sender, s.w);
  assert.equal(l.items.length, 2);
  assert.deepEqual(seen.find(([m]) => m === 'list')[1], { url: 'https://www.example.com/login' });
  assert.deepEqual(await s.router.handle({ type: 'get_fill', key: 'bar:r1' }, sender, s.w), { username: 'nico', password: 'geheim', totp: null });
  assert.deepEqual(seen.find(([m]) => m === 'credential')[1], { record: 'r1', url: 'https://www.example.com/login' });
  // zuletzt ausgefüllt -> 2FA-Vorschlag zuerst
  const t = await s.router.handle({ type: 'get_totps' }, sender, s.w);
  assert.equal(t.last, 'bar:r1');
  assert.deepEqual(await s.router.handle({ type: 'get_totp', key: 'bar:r1' }, sender, s.w), { totp: '654321', remaining: 9 });
  assert.equal(s.wasmCalls.length, 0);
});

test('App-Fehler bei get_fill werden zu {error}, ohne WASM', async () => {
  const s = setup((method) => (method === 'status' ? ok(loggedIn) : err('denied', 'x')));
  const r = await s.router.handle({ type: 'get_fill', key: 'bar:r1' }, s.sender(), s.w);
  assert.match(r.error, /Touch ID/);
  assert.equal(s.wasmCalls.length, 0);
});

test('Fallback auf WASM: App nicht erreichbar, nicht angemeldet, gesperrt, fremde Schlüssel', async () => {
  // nicht erreichbar
  let s = setup(() => undefined);
  s.client.request = async () => ({ ok: false, kind: 'unavailable', error: '' });
  assert.deepEqual(await s.router.handle({ type: 'get_logins' }, s.sender(), s.w), { fromWasm: 'get_logins' });
  // nicht angemeldet
  s = setup((m) => (m === 'status' ? ok({ loggedIn: false, locked: true }) : ok([])));
  assert.deepEqual(await s.router.handle({ type: 'get_totps' }, s.sender(), s.w), { fromWasm: 'get_totps' });
  assert.ok(!s.port.sent.some((m) => m.method === 'list'));
  // gesperrt und Touch ID abgebrochen -> WASM, danach Wartezeit ohne weitere Anfrage
  let now = 5000;
  const port = fakePort((m) => (m === 'status' ? ok(loggedIn) : err('locked')));
  const router = N.createRouter({ client: N.createClient({ connect: () => port }), now: () => now, hash });
  const wasmCalls = [];
  const w = async (m) => (wasmCalls.push(m.type), { fromWasm: true });
  const snd = s.sender();
  assert.deepEqual(await router.handle({ type: 'get_logins' }, snd, w), { fromWasm: true });
  const before = port.sent.length;
  await router.handle({ type: 'get_logins' }, snd, w);
  assert.equal(port.sent.length, before);
  now += N.COOLDOWN_MS + 1;
  await router.handle({ type: 'get_logins' }, snd, w);
  assert.ok(port.sent.length > before);
  // Schlüssel des WASM-Tresors gehen nie an die App
  s = setup(() => ok(loggedIn));
  assert.deepEqual(await s.router.handle({ type: 'get_fill', key: 'nrz:abc' }, s.sender(), s.w), { fromWasm: 'get_fill' });
  assert.equal(s.port.sent.length, 0);
});

test('Nachrichten ohne Web-URL (Popup) und unbekannte Typen bleiben beim WASM-Pfad', async () => {
  const s = setup(() => ok(loggedIn));
  assert.deepEqual(await s.router.handle({ type: 'get_logins' }, { url: 'chrome-extension://abc/popup.html' }, s.w), { fromWasm: 'get_logins' });
  assert.deepEqual(await s.router.handle({ type: 'status' }, s.sender(), s.w), { fromWasm: 'status' });
  assert.deepEqual(await s.router.handle({ type: 'generate' }, s.sender(), s.w), { fromWasm: 'generate' });
  assert.equal(s.port.sent.length, 0);
});

test('native_status für Erweiterungsseiten', async () => {
  const s = setup((m) => (m === 'status' ? ok(loggedIn) : undefined));
  const r = await s.router.handle({ type: 'native_status' }, { url: 'chrome-extension://abc/popup.html' }, s.w);
  assert.equal(r.connected, true);
  assert.equal(r.active, true);
  assert.equal(r.email, 'a@b.c');
  assert.equal(s.status.at(-1).loggedIn, true);
});

// --- Passkeys --------------------------------------------------------------------------------

const rpOptions = {
  rpId: 'example.com',
  challenge: b64u(Buffer.alloc(32, 3)),
  allowCredentials: [],
};
const candidate = {
  cipherId: 'c1', index: 0, cipherName: 'Example', rpId: 'example.com', userName: 'nico', userDisplayName: 'Nico',
  credentialId: b64u('credid-1234567890'), userHandle: b64u('uh'), creationDate: '',
};

/** WASM-Attrappe: validiert nur (Antwort wie bei gesperrtem Tresor). */
const wasmValidate = (m) => (m.type === 'passkey_cancel' ? { ok: true } : m.type === 'passkey_get' ? { locked: true, rpId: 'example.com' } : { locked: true, rpId: 'example.com', userName: 'nico' });

test('passkey_get: Auswahl aus der App, Bestätigung signiert über die App', async () => {
  const seen = [];
  const s = setup(
    (method, params) => {
      seen.push([method, params]);
      if (method === 'status') return ok(loggedIn);
      if (method === 'passkeys') return ok([candidate]);
      if (method === 'passkeyAssert') {
        return ok({
          record: 'c1', rpId: 'example.com', userHandle: b64(Buffer.from('uh')), credentialId: b64(Buffer.from('credid-1234567890')),
          authenticatorData: b64(Buffer.from('AD')), signature: b64(Buffer.from('SIG')),
        });
      }
    },
    { wasm: wasmValidate },
  );
  const sender = s.sender();
  const r = await s.router.handle({ type: 'passkey_get', options: rpOptions, mediation: 'optional' }, sender, s.w);
  assert.deepEqual(r, { rpId: 'example.com', items: [{ key: 'bar:c1', index: 0, name: 'Example', userName: 'nico', reprompt: false }] });
  // WASM hat nur validiert; sein Plan wurde gleich wieder verworfen
  assert.deepEqual(s.wasmCalls.map((m) => m.type), ['passkey_get', 'passkey_cancel']);
  const c = await s.router.handle({ type: 'passkey_get_confirm', key: 'bar:c1', index: 0 }, sender, s.w);
  const asserted = seen.find(([m]) => m === 'passkeyAssert')[1];
  assert.equal(asserted.credentialId, candidate.credentialId);
  assert.equal(asserted.url, 'https://www.example.com/login');
  assert.equal(asserted.userVerified, true);
  // Hash über genau die Client-Data, die an die Seite zurückgehen
  const cdj = Buffer.from(c.credential.response.clientDataJSON, 'base64url');
  assert.equal(asserted.clientDataHash, createHash('sha256').update(cdj).digest('base64url'));
  assert.equal(JSON.parse(cdj).origin, 'https://www.example.com');
  assert.equal(JSON.parse(cdj).type, 'webauthn.get');
  assert.equal(c.credential.id, b64u('credid-1234567890'));
  assert.equal(c.credential.type, 'public-key');
  assert.equal(c.credential.response.signature, b64u('SIG'));
  assert.equal(c.credential.response.userHandle, b64u('uh'));
  assert.deepEqual(c.credential.clientExtensionResults, {});
  // Plan ist verbraucht
  const again = await s.router.handle({ type: 'passkey_get_confirm', key: 'bar:c1', index: 0 }, sender, s.w);
  assert.deepEqual(again, { fromWasm: 'passkey_get_confirm' });
});

test('passkey_get: Prüfungsfehler des WASM-Pfads werden durchgereicht, leere App -> WASM', async () => {
  let s = setup((m) => (m === 'status' ? ok(loggedIn) : ok([])), { wasm: (m) => (m.type === 'passkey_cancel' ? {} : { error: 'RP-ID passt nicht zur Seite', name: 'SecurityError' }) });
  assert.deepEqual(await s.router.handle({ type: 'passkey_get', options: rpOptions }, s.sender(), s.w), { error: 'RP-ID passt nicht zur Seite', name: 'SecurityError' });
  assert.ok(!s.port.sent.some((m) => m.method === 'passkeys'));
  s = setup((m) => (m === 'status' ? ok(loggedIn) : ok([])), { wasm: wasmValidate });
  const r = await s.router.handle({ type: 'passkey_get', options: rpOptions }, s.sender(), s.w);
  assert.deepEqual(r, { locked: true, rpId: 'example.com' });
});

test('passkey_get_confirm: Fehler der App bekommen DOM-Namen', async () => {
  const s = setup((m) => (m === 'status' ? ok(loggedIn) : m === 'passkeys' ? ok([candidate]) : err('denied', 'abgebrochen')), { wasm: wasmValidate });
  const sender = s.sender();
  await s.router.handle({ type: 'passkey_get', options: rpOptions }, sender, s.w);
  const r = await s.router.handle({ type: 'passkey_get_confirm', key: 'bar:c1', index: 0 }, sender, s.w);
  assert.equal(r.name, 'NotAllowedError');
  assert.match(r.error, /Touch ID/);
});

test('passkey_get_confirm: Plan gilt nur für dieselbe Frame-Adresse', async () => {
  const s = setup((m) => (m === 'status' ? ok(loggedIn) : ok([candidate])), { wasm: wasmValidate });
  await s.router.handle({ type: 'passkey_get', options: rpOptions }, s.sender('https://www.example.com/a'), s.w);
  const r = await s.router.handle({ type: 'passkey_get_confirm', key: 'bar:c1', index: 0 }, s.sender('https://evil.example.com/'), s.w);
  assert.match(r.error, /nicht zu dieser Seite/);
  assert.ok(!s.port.sent.some((m) => m.method === 'passkeyAssert'));
});

test('passkey_cancel verwirft den Plan und geht auch an WASM', async () => {
  const s = setup((m) => (m === 'status' ? ok(loggedIn) : ok([candidate])), { wasm: wasmValidate });
  const sender = s.sender();
  await s.router.handle({ type: 'passkey_get', options: rpOptions }, sender, s.w);
  assert.deepEqual(await s.router.handle({ type: 'passkey_cancel' }, sender, s.w), { ok: true });
  assert.equal(s.wasmCalls.at(-1).type, 'passkey_cancel');
  assert.deepEqual(await s.router.handle({ type: 'passkey_get_confirm', key: 'bar:c1', index: 0 }, sender, s.w), { fromWasm: 'passkey_get_confirm' });
});

const createOptions = {
  rp: { id: 'example.com', name: 'Example' },
  user: { id: b64u('user-1'), name: 'nico', displayName: 'Nico' },
  challenge: b64u(Buffer.alloc(32, 7)),
  pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
  extensions: { credProps: true },
};

test('passkey_create: Ziele, Bestätigung mit Zielwahl, publicKey wird ergänzt', async () => {
  const seen = [];
  const x = Buffer.alloc(32, 5);
  const y = Buffer.alloc(32, 6);
  const authData = authDataWith(x, y);
  const s = setup(
    (method, params) => {
      seen.push([method, params]);
      if (method === 'status') return ok(loggedIn);
      if (method === 'list') return ok(list);
      if (method === 'passkeyRegister') {
        return ok({
          record: 'r1', rpId: 'example.com', credentialId: b64(Buffer.alloc(16, 9)), attestationObject: b64(Buffer.from('ATT')),
          authenticatorData: b64(authData), identity: {},
        });
      }
    },
    { wasm: wasmValidate },
  );
  const sender = s.sender();
  const r = await s.router.handle({ type: 'passkey_create', options: createOptions }, sender, s.w);
  assert.equal(r.rpId, 'example.com');
  assert.equal(r.rpName, 'Example');
  assert.equal(r.userName, 'nico');
  assert.equal(r.suggested, 'bar:r1');
  assert.equal(r.targets[0].key, 'bar:r1');
  assert.deepEqual(seen.find(([m]) => m === 'list')[1], { url: 'https://example.com' });
  const c = await s.router.handle({ type: 'passkey_create_confirm', target: 'bar:r1' }, sender, s.w);
  const p = seen.find(([m]) => m === 'passkeyRegister')[1];
  assert.equal(p.record, 'r1');
  assert.equal(p.userHandle, b64u('user-1'));
  assert.equal(p.userName, 'nico');
  assert.equal(p.url, 'https://www.example.com/login');
  assert.deepEqual(p.algorithms, [-7]);
  const cdj = Buffer.from(c.credential.response.clientDataJSON, 'base64url');
  assert.equal(p.clientDataHash, createHash('sha256').update(cdj).digest('base64url'));
  assert.equal(JSON.parse(cdj).type, 'webauthn.create');
  assert.equal(c.credential.id, b64u(Buffer.alloc(16, 9)));
  assert.equal(c.credential.response.attestationObject, b64u('ATT'));
  assert.deepEqual(c.credential.clientExtensionResults, { credProps: { rk: true } });
  assert.equal(c.credential.response.publicKeyAlgorithm, -7);
  assert.equal(Buffer.from(c.credential.response.publicKey, 'base64url').length, 91);
});

test('passkey_create: neuer Login ohne Ziel, vorhandener Passkey (excludeCredentials) und App-Fehler', async () => {
  const seen = [];
  const s = setup(
    (method, params) => {
      seen.push([method, params]);
      if (method === 'status') return ok(loggedIn);
      if (method === 'list') return ok([]);
      if (method === 'passkeys') return ok(params.allow.length ? [candidate] : []);
      if (method === 'passkeyRegister') return err('exists', 'schon da');
    },
    { wasm: wasmValidate },
  );
  const sender = s.sender();
  const r = await s.router.handle({ type: 'passkey_create', options: createOptions }, sender, s.w);
  assert.deepEqual(r.targets, []);
  assert.equal(r.suggested, null);
  const c = await s.router.handle({ type: 'passkey_create_confirm', target: null }, sender, s.w);
  assert.ok(!('record' in seen.find(([m]) => m === 'passkeyRegister')[1]));
  assert.equal(c.error, 'schon da');
  // excludeCredentials trifft einen vorhandenen Passkey
  const ex = await s.router.handle({ type: 'passkey_create', options: { ...createOptions, excludeCredentials: [{ type: 'public-key', id: candidate.credentialId }] } }, sender, s.w);
  assert.deepEqual(ex, { excluded: true, rpId: 'example.com' });
});

// --- Speichern -------------------------------------------------------------------------------

test('remember_login -> save_pending speichert über saveLogin', async () => {
  const seen = [];
  const s = setup((method, params) => {
    seen.push([method, params]);
    if (method === 'status') return ok(loggedIn);
    if (method === 'list') return ok(list);
    if (method === 'saveLogin') return ok({ id: 'neu' });
  });
  const sender = s.sender('https://www.example.com/login');
  const r = await s.router.handle({ type: 'remember_login', username: 'neuer', password: 'pw1' }, sender, s.w);
  assert.deepEqual(r, { action: 'new', host: 'example.com', username: 'neuer' });
  assert.deepEqual(await s.router.handle({ type: 'get_pending' }, sender, s.w), { pending: { action: 'new', host: 'example.com', username: 'neuer' } });
  assert.deepEqual(await s.router.handle({ type: 'get_pending' }, s.sender('https://evil.com/'), s.w), { pending: null });
  assert.deepEqual(await s.router.handle({ type: 'save_pending' }, sender, s.w), { ok: true });
  assert.deepEqual(seen.find(([m]) => m === 'saveLogin')[1], { url: 'https://www.example.com/login', username: 'neuer', password: 'pw1', name: 'example.com' });
  // danach nichts mehr offen -> WASM-Pfad antwortet
  assert.deepEqual(await s.router.handle({ type: 'get_pending' }, sender, s.w), { fromWasm: 'get_pending' });
});

test('remember_login: bekannter Benutzer, Nie-Liste, mehrstufige Anmeldung, Passwort leer', async () => {
  const s = setup((method) => (method === 'status' ? ok(loggedIn) : ok(list)), { never: ['never.org'] });
  const sender = s.sender();
  assert.deepEqual(await s.router.handle({ type: 'remember_login', username: 'NICO', password: 'x' }, sender, s.w), { action: 'none' });
  assert.deepEqual(await s.router.handle({ type: 'remember_login', username: 'q', password: 'x' }, s.sender('https://www.never.org/'), s.w), { action: 'none' });
  // Schritt 1: nur Benutzername, Schritt 2: nur Passwort
  assert.deepEqual(await s.router.handle({ type: 'remember_login', username: 'neu', password: '' }, sender, s.w), { action: 'none' });
  const r = await s.router.handle({ type: 'remember_login', username: '', password: 'pw' }, sender, s.w);
  assert.equal(r.action, 'new');
  assert.equal(r.username, 'neu');
});

test('save_pending: Fehler der App bleibt als {error}, dismiss löscht', async () => {
  const s = setup((method) => (method === 'status' ? ok(loggedIn) : method === 'list' ? ok([]) : err('denied')));
  const sender = s.sender();
  await s.router.handle({ type: 'remember_login', username: 'u', password: 'p' }, sender, s.w);
  const r = await s.router.handle({ type: 'save_pending' }, sender, s.w);
  assert.match(r.error, /Touch ID/);
  assert.equal((await s.router.handle({ type: 'get_pending' }, sender, s.w)).pending.username, 'u');
  assert.deepEqual(await s.router.handle({ type: 'dismiss_pending' }, sender, s.w), { fromWasm: 'dismiss_pending' });
  assert.deepEqual(await s.router.handle({ type: 'get_pending' }, sender, s.w), { fromWasm: 'get_pending' });
});
