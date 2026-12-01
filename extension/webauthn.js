// nrzPass: Passkeys (WebAuthn) in der Seite. Laeuft in der Welt der Seite ("world": "MAIN"),
// fängt navigator.credentials.create/get ab und reicht die Optionen an das Inhaltsskript weiter.
// Krypto, Herkunftspruefung und Speichern passieren in der Erweiterung (Rust/WASM); die Seite
// erhaelt nur die fertige, signierte Antwort. Ohne nrzPass (gesperrt, abgelehnt, kein Passkey)
// geht die Anfrage an den Browser weiter.
(() => {
  const c = globalThis.navigator && navigator.credentials;
  if (!c || !globalThis.PublicKeyCredential || c.__nrzpass) return;
  const origCreate = c.create.bind(c);
  const origGet = c.get.bind(c);
  const nonce = Math.random().toString(36).slice(2) + Date.now().toString(36);
  let seq = 0;

  const b64u = (buf) => {
    const b = buf instanceof ArrayBuffer ? new Uint8Array(buf) : new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
    let s = '';
    for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  };
  const unb64u = (s) => {
    const p = s.replace(/-/g, '+').replace(/_/g, '/');
    const bin = atob(p + '==='.slice((p.length + 3) % 4));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out.buffer;
  };
  const isBuf = (v) => v instanceof ArrayBuffer || ArrayBuffer.isView(v);
  // Optionen -> JSON (Binaerfelder base64url)
  const toJSON = (v) => {
    if (isBuf(v)) return b64u(v);
    if (Array.isArray(v)) return v.map(toJSON);
    if (v && typeof v === 'object') {
      const o = {};
      for (const k in v) if (k !== 'signal') o[k] = toJSON(v[k]);
      return o;
    }
    return v;
  };

  const target = () => (window.location.origin === 'null' ? '*' : window.location.origin);
  // Offene Anfragen; das Inhaltsskript startet evtl. erst nach der Seite und meldet sich dann mit
  // "pk-ready" – unbestaetigte Anfragen werden dann erneut geschickt.
  const open = new Map();
  window.addEventListener('message', (e) => {
    if (e.source !== window || !e.data) return;
    const d = e.data;
    if (d.nrzpass === 'pk-ready') {
      for (const [, r] of open) if (!r.acked) window.postMessage(r.msg, target());
    } else if (d.nrzpass === 'pk-ack' && open.has(d.id)) {
      open.get(d.id).acked = true;
    } else if (d.nrzpass === 'pk-res' && open.has(d.id)) {
      const r = open.get(d.id);
      r.done();
      r.resolve(d);
    }
  });

  const ask = (kind, options, mediation, signal) =>
    new Promise((resolve, reject) => {
      const id = nonce + ':' + ++seq;
      const abortErr = () => (signal && signal.reason) || new DOMException('Abgebrochen', 'AbortError');
      if (signal && signal.aborted) return reject(abortErr());
      const r = { msg: { nrzpass: 'pk-req', id, kind, options, mediation }, acked: false, resolve };
      // Ohne Antwort des Inhaltsskripts (nicht geladen) uebernimmt der Browser
      const timer = setTimeout(() => {
        if (!r.acked) {
          r.done();
          resolve({ fallback: true });
        }
      }, 6000);
      const onAbort = () => {
        r.done();
        window.postMessage({ nrzpass: 'pk-cancel', id }, target());
        reject(abortErr());
      };
      r.done = () => {
        clearTimeout(timer);
        open.delete(id);
        if (signal) signal.removeEventListener('abort', onAbort);
      };
      if (signal) signal.addEventListener('abort', onAbort);
      open.set(id, r);
      window.postMessage(r.msg, target());
    });

  // Antwort (PublicKeyCredential.toJSON-Format) -> Objekt, das sich wie PublicKeyCredential verhaelt
  const build = (j) => {
    const r = j.response;
    let response;
    if (r.attestationObject) {
      response = Object.create(globalThis.AuthenticatorAttestationResponse ? AuthenticatorAttestationResponse.prototype : Object.prototype);
      const authData = unb64u(r.authenticatorData);
      const pub = r.publicKey ? unb64u(r.publicKey) : null;
      Object.defineProperties(response, {
        clientDataJSON: { value: unb64u(r.clientDataJSON) },
        attestationObject: { value: unb64u(r.attestationObject) },
        getAuthenticatorData: { value: () => authData.slice(0) },
        getPublicKey: { value: () => (pub ? pub.slice(0) : null) },
        getPublicKeyAlgorithm: { value: () => r.publicKeyAlgorithm },
        getTransports: { value: () => (r.transports || []).slice() },
      });
    } else {
      response = Object.create(globalThis.AuthenticatorAssertionResponse ? AuthenticatorAssertionResponse.prototype : Object.prototype);
      Object.defineProperties(response, {
        clientDataJSON: { value: unb64u(r.clientDataJSON) },
        authenticatorData: { value: unb64u(r.authenticatorData) },
        signature: { value: unb64u(r.signature) },
        userHandle: { value: r.userHandle ? unb64u(r.userHandle) : null },
      });
    }
    const cred = Object.create(PublicKeyCredential.prototype);
    Object.defineProperties(cred, {
      id: { value: j.id },
      rawId: { value: unb64u(j.rawId) },
      type: { value: 'public-key' },
      authenticatorAttachment: { value: j.authenticatorAttachment || 'platform' },
      response: { value: response },
      getClientExtensionResults: { value: () => JSON.parse(JSON.stringify(j.clientExtensionResults || {})) },
      toJSON: { value: () => JSON.parse(JSON.stringify(j)) },
    });
    return cred;
  };

  const fail = (res) => {
    let name = res.name || 'NotAllowedError';
    let msg = String(res.error || 'Abgebrochen').replace(/^\w+Error: /, '');
    if (name === 'TypeError') return new TypeError(msg);
    return new DOMException(msg, name);
  };

  const handle = async (kind, opts, orig) => {
    const pk = opts && opts.publicKey;
    if (!pk) return orig(opts);
    const res = await ask(kind, toJSON(pk), opts.mediation || 'optional', opts.signal);
    if (res.credential) return build(res.credential);
    if (res.fallback) return orig(opts);
    throw fail(res);
  };

  const create = function (opts) {
    return handle('create', opts, origCreate);
  };
  const get = function (opts) {
    return handle('get', opts, origGet);
  };
  // Als native Funktionen tarnen, damit Seiten-Pruefungen (toString) nicht stolpern
  const native = (f, name) => {
    Object.defineProperty(f, 'name', { value: name });
    Object.defineProperty(f, 'toString', { value: () => `function ${name}() { [native code] }` });
    return f;
  };
  try {
    Object.defineProperty(c, 'create', { value: native(create, 'create'), configurable: true, writable: true });
    Object.defineProperty(c, 'get', { value: native(get, 'get'), configurable: true, writable: true });
    Object.defineProperty(c, '__nrzpass', { value: true });
  } catch (_) {
    return;
  }
  // nrzPass ist immer ein Plattform-Authenticator mit Nutzerpruefung (Entsperren)
  const P = PublicKeyCredential;
  try {
    P.isUserVerifyingPlatformAuthenticatorAvailable = native(() => Promise.resolve(true), 'isUserVerifyingPlatformAuthenticatorAvailable');
    if (P.isConditionalMediationAvailable)
      P.isConditionalMediationAvailable = native(() => Promise.resolve(true), 'isConditionalMediationAvailable');
    if (P.getClientCapabilities) {
      const orig = P.getClientCapabilities.bind(P);
      P.getClientCapabilities = native(
        () => orig().then((caps) => ({ ...caps, conditionalGet: true, conditionalCreate: false, passkeyPlatformAuthenticator: true, userVerifyingPlatformAuthenticator: true })),
        'getClientCapabilities',
      );
    }
  } catch (_) {}
})();
