//! Eintraege (Ciphers) und Ordner. Der Server speichert nur, was der Client verschluesselt schickt –
//! jetzt in der KDBX-Datei des Benutzers statt in einer SQL-Datenbank.

use crate::account::bump_revision;
use crate::auth::Auth;
use crate::error::{ApiError, ApiResult};
use crate::identity::is_enc;
use crate::util::{iso, new_id, now_ms, parse_iso_ms, valid_id};
use crate::vaultfile::{CipherRow, FolderRow, VaultData};
use crate::St;
use axum::extract::{Path, State};
use axum::Json;
use nrzpass_core::api::{self, ImportRequest};
use serde_json::{json, Map, Value};

/// Gespeicherten Eintrag in das Bitwarden-Format `cipherDetails` umwandeln.
pub fn cipher_json(r: &CipherRow) -> Value {
    let mut m: Map<String, Value> = serde_json::from_str(&r.data).unwrap_or_default();
    m.insert("id".into(), json!(r.id));
    m.insert("folderId".into(), json!(r.folder_id));
    m.insert("type".into(), json!(r.ctype));
    m.insert("favorite".into(), json!(r.favorite != 0));
    m.insert("creationDate".into(), json!(iso(r.created_ms)));
    m.insert("revisionDate".into(), json!(iso(r.revision_ms)));
    m.insert("deletedDate".into(), json!(r.deleted_ms.map(iso)));
    m.insert("organizationId".into(), Value::Null);
    m.insert("organizationUseTotp".into(), json!(false));
    m.insert("edit".into(), json!(true));
    m.insert("viewPassword".into(), json!(true));
    m.insert("collectionIds".into(), json!([]));
    m.insert("attachments".into(), Value::Null);
    m.insert("object".into(), json!("cipherDetails"));
    for k in [
        "card", "identity", "login", "secureNote", "sshKey", "fields", "passwordHistory", "notes", "key",
        "permissions", "encryptedFor", "archivedDate", "data", "bankAccount", "driversLicense", "passport",
        "attachments2",
    ] {
        m.entry(k).or_insert(Value::Null);
    }
    m.entry("reprompt").or_insert(json!(0));
    Value::Object(m)
}

pub fn folder_json(r: &FolderRow) -> Value {
    json!({"id": r.id, "name": r.name, "revisionDate": iso(r.revision_ms), "object": "folder"})
}

/// Prueft, ob ein Feld (falls gesetzt) ein gueltiger EncString ist.
fn check_enc(v: Option<&Value>, what: &str) -> ApiResult<()> {
    match v {
        None | Some(Value::Null) => Ok(()),
        Some(Value::String(s)) if s.is_empty() || is_enc(s) => Ok(()),
        _ => Err(ApiError::bad(&format!("Feld \"{what}\" ist nicht verschluesselt."))),
    }
}

fn check_obj_fields(o: Option<&Value>, prefix: &str) -> ApiResult<()> {
    if let Some(Value::Object(m)) = o {
        for (k, v) in m {
            if v.is_string() {
                check_enc(Some(v), &format!("{prefix}.{k}"))?;
            }
        }
    }
    Ok(())
}

/// Validierter Eintrag: Typ, Ordner, Favorit und die verschluesselten Daten als JSON.
struct CipherIn {
    ctype: i64,
    folder_id: Option<String>,
    favorite: bool,
    data: String,
    last_known: Option<i64>,
}

fn parse_cipher(body: Value) -> ApiResult<CipherIn> {
    let v = api::normalize_keys(body);
    let Value::Object(mut m) = v else { return Err(ApiError::bad("Eintrag muss ein Objekt sein.")) };
    if m.get("organizationId").is_some_and(|o| !o.is_null()) {
        return Err(ApiError::bad("Organisationen werden von nrzPass nicht unterstuetzt."));
    }
    let ctype = m.get("type").and_then(Value::as_i64).ok_or_else(|| ApiError::bad("Typ fehlt."))?;
    if !(1..=5).contains(&ctype) {
        return Err(ApiError::bad("Unbekannter Eintragstyp."));
    }
    match m.get("name") {
        Some(Value::String(s)) if is_enc(s) => {}
        _ => return Err(ApiError::bad("Name fehlt oder ist nicht verschluesselt.")),
    }
    check_enc(m.get("notes"), "notes")?;
    check_enc(m.get("key"), "key")?;
    if let Some(Value::Object(l)) = m.get("login") {
        for k in ["username", "password", "totp"] {
            check_enc(l.get(k), &format!("login.{k}"))?;
        }
        if let Some(Value::Array(uris)) = l.get("uris") {
            for u in uris {
                check_enc(u.get("uri"), "login.uris.uri")?;
            }
        }
        // Passkeys: alles ausser creationDate muss verschluesselt sein (Zero-Knowledge)
        if let Some(Value::Array(creds)) = l.get("fido2Credentials") {
            for c in creds {
                let Value::Object(c) = c else { return Err(ApiError::bad("login.fido2Credentials ungueltig.")) };
                for (k, v) in c {
                    if k != "creationDate" {
                        check_enc(Some(v), &format!("login.fido2Credentials.{k}"))?;
                    }
                }
            }
        }
    }
    check_obj_fields(m.get("card"), "card")?;
    check_obj_fields(m.get("identity"), "identity")?;
    if let Some(Value::Array(fields)) = m.get("fields") {
        for f in fields {
            check_enc(f.get("name"), "fields.name")?;
            check_enc(f.get("value"), "fields.value")?;
        }
    }
    if let Some(Value::Array(hist)) = m.get("passwordHistory") {
        for h in hist {
            check_enc(h.get("password"), "passwordHistory.password")?;
        }
    }
    let folder_id = m.get("folderId").and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string);
    let favorite = m.get("favorite").and_then(Value::as_bool).unwrap_or(false);
    let last_known = m.get("lastKnownRevisionDate").and_then(Value::as_str).and_then(parse_iso_ms);
    // Server-Felder nicht mitspeichern
    for k in [
        "id", "type", "folderId", "favorite", "organizationId", "lastKnownRevisionDate", "revisionDate", "creationDate",
        "deletedDate", "edit", "viewPassword", "object", "collectionIds", "attachments", "organizationUseTotp", "permissions",
        "attachments2",
    ] {
        m.remove(k);
    }
    let data = serde_json::to_string(&Value::Object(m)).map_err(ApiError::internal)?;
    Ok(CipherIn { ctype, folder_id, favorite, data, last_known })
}

fn check_folder(v: &VaultData, folder: &Option<String>) -> ApiResult<()> {
    if let Some(f) = folder {
        if !valid_id(f) || !v.folders.iter().any(|x| x.id == *f) {
            return Err(ApiError::bad("Ordner nicht gefunden."));
        }
    }
    Ok(())
}

fn find_cipher<'a>(v: &'a VaultData, id: &str) -> ApiResult<&'a CipherRow> {
    if !valid_id(id) {
        return Err(ApiError::not_found());
    }
    v.ciphers.iter().find(|c| c.id == id).ok_or_else(ApiError::not_found)
}

fn find_cipher_mut<'a>(v: &'a mut VaultData, id: &str) -> ApiResult<&'a mut CipherRow> {
    if !valid_id(id) {
        return Err(ApiError::not_found());
    }
    v.ciphers.iter_mut().find(|c| c.id == id).ok_or_else(ApiError::not_found)
}

fn row_from(ci: &CipherIn, id: String, now: i64) -> CipherRow {
    CipherRow {
        id,
        folder_id: ci.folder_id.clone(),
        ctype: ci.ctype,
        favorite: ci.favorite as i64,
        data: ci.data.clone(),
        created_ms: now,
        revision_ms: now,
        deleted_ms: None,
    }
}

pub async fn create(State(st): State<St>, a: Auth, Json(body): Json<Value>) -> ApiResult<Json<Value>> {
    let ci = parse_cipher(body)?;
    let _gate = st.store.vault_gate().await;
    let mut u = st.store.get(&a.user_id).await.ok_or_else(ApiError::unauthorized)?;
    let (key, mut v) = st.open_vault(&u).await?;
    check_folder(&v, &ci.folder_id)?;
    let id = new_id();
    let now = now_ms();
    let row = row_from(&ci, id.clone(), now);
    let out = cipher_json(&row);
    v.ciphers.push(row);
    st.write_vault(&u, &key, &v).await?;
    bump_revision(&mut u);
    st.store.put(&u).await.map_err(ApiError::internal)?;
    Ok(Json(out))
}

pub async fn create_with_collections(st: State<St>, a: Auth, Json(body): Json<Value>) -> ApiResult<Json<Value>> {
    let body = api::normalize_keys(body);
    let cipher = body.get("cipher").cloned().ok_or_else(|| ApiError::bad("cipher fehlt."))?;
    create(st, a, Json(cipher)).await
}

pub async fn get_one(State(st): State<St>, a: Auth, Path(id): Path<String>) -> ApiResult<Json<Value>> {
    let _gate = st.store.vault_gate().await;
    let u = st.store.get(&a.user_id).await.ok_or_else(ApiError::unauthorized)?;
    let (_key, v) = st.open_vault(&u).await?;
    Ok(Json(cipher_json(find_cipher(&v, &id)?)))
}

pub async fn update(State(st): State<St>, a: Auth, Path(id): Path<String>, Json(body): Json<Value>) -> ApiResult<Json<Value>> {
    let ci = parse_cipher(body)?;
    let _gate = st.store.vault_gate().await;
    let mut u = st.store.get(&a.user_id).await.ok_or_else(ApiError::unauthorized)?;
    let (key, mut v) = st.open_vault(&u).await?;
    let old = find_cipher(&v, &id)?;
    // Konflikt: Eintrag wurde inzwischen auf einem anderen Geraet geaendert (1 s Toleranz)
    if let Some(known) = ci.last_known {
        if old.revision_ms - known > 1000 {
            return Err(ApiError::bad(
                "Der Eintrag wurde inzwischen auf einem anderen Geraet geaendert. Bitte synchronisieren und erneut bearbeiten.",
            ));
        }
    }
    check_folder(&v, &ci.folder_id)?;
    let now = now_ms();
    let row = {
        let c = find_cipher_mut(&mut v, &id)?;
        c.folder_id = ci.folder_id;
        c.ctype = ci.ctype;
        c.favorite = ci.favorite as i64;
        c.data = ci.data;
        c.revision_ms = now;
        c.clone()
    };
    st.write_vault(&u, &key, &v).await?;
    bump_revision(&mut u);
    st.store.put(&u).await.map_err(ApiError::internal)?;
    Ok(Json(cipher_json(&row)))
}

pub async fn soft_delete(State(st): State<St>, a: Auth, Path(id): Path<String>) -> ApiResult<Json<Value>> {
    let _gate = st.store.vault_gate().await;
    let mut u = st.store.get(&a.user_id).await.ok_or_else(ApiError::unauthorized)?;
    let (key, mut v) = st.open_vault(&u).await?;
    let now = now_ms();
    {
        let c = find_cipher_mut(&mut v, &id)?;
        c.deleted_ms = Some(now);
        c.revision_ms = now;
    }
    st.write_vault(&u, &key, &v).await?;
    bump_revision(&mut u);
    st.store.put(&u).await.map_err(ApiError::internal)?;
    Ok(Json(json!({})))
}

pub async fn restore(State(st): State<St>, a: Auth, Path(id): Path<String>) -> ApiResult<Json<Value>> {
    let _gate = st.store.vault_gate().await;
    let mut u = st.store.get(&a.user_id).await.ok_or_else(ApiError::unauthorized)?;
    let (key, mut v) = st.open_vault(&u).await?;
    let now = now_ms();
    let row = {
        let c = find_cipher_mut(&mut v, &id)?;
        c.deleted_ms = None;
        c.revision_ms = now;
        c.clone()
    };
    st.write_vault(&u, &key, &v).await?;
    bump_revision(&mut u);
    st.store.put(&u).await.map_err(ApiError::internal)?;
    Ok(Json(cipher_json(&row)))
}

pub async fn hard_delete(State(st): State<St>, a: Auth, Path(id): Path<String>) -> ApiResult<Json<Value>> {
    let _gate = st.store.vault_gate().await;
    let mut u = st.store.get(&a.user_id).await.ok_or_else(ApiError::unauthorized)?;
    let (key, mut v) = st.open_vault(&u).await?;
    find_cipher(&v, &id)?;
    v.ciphers.retain(|c| c.id != id);
    st.write_vault(&u, &key, &v).await?;
    bump_revision(&mut u);
    st.store.put(&u).await.map_err(ApiError::internal)?;
    Ok(Json(json!({})))
}

pub async fn import(State(st): State<St>, a: Auth, Json(body): Json<Value>) -> ApiResult<Json<Value>> {
    let body = api::normalize_keys(body);
    let ciphers: Vec<Value> = body.get("ciphers").and_then(Value::as_array).cloned().unwrap_or_default();
    let folders: Vec<Value> = body.get("folders").and_then(Value::as_array).cloned().unwrap_or_default();
    let rel: ImportRequest = api::from_value_lenient(json!({
        "ciphers": [],
        "folders": [],
        "folderRelationships": body.get("folderRelationships").cloned().unwrap_or(json!([]))
    }))
    .map_err(|e| ApiError::bad(&format!("Ungueltige Ordnerzuordnung: {e}")))?;
    if ciphers.len() > 20_000 || folders.len() > 2_000 {
        return Err(ApiError::bad("Zu viele Eintraege fuer einen Import."));
    }
    let mut folder_names = Vec::with_capacity(folders.len());
    for f in &folders {
        match f.get("name").and_then(Value::as_str) {
            Some(n) if is_enc(n) => folder_names.push(n.to_string()),
            _ => return Err(ApiError::bad("Ordnername ist nicht verschluesselt.")),
        }
    }
    let mut parsed = Vec::with_capacity(ciphers.len());
    for c in ciphers {
        let mut ci = parse_cipher(c)?;
        ci.folder_id = None;
        parsed.push(ci);
    }
    let _gate = st.store.vault_gate().await;
    let mut u = st.store.get(&a.user_id).await.ok_or_else(ApiError::unauthorized)?;
    let (key, mut v) = st.open_vault(&u).await?;
    let now = now_ms();
    let mut folder_ids = Vec::with_capacity(folder_names.len());
    for n in &folder_names {
        let id = new_id();
        v.folders.push(FolderRow { id: id.clone(), name: n.clone(), revision_ms: now });
        folder_ids.push(id);
    }
    for kv in &rel.folder_relationships {
        if let (Some(ci), Some(fid)) = (parsed.get_mut(kv.key), folder_ids.get(kv.value)) {
            ci.folder_id = Some(fid.clone());
        }
    }
    for ci in &parsed {
        let id = new_id();
        v.ciphers.push(row_from(ci, id, now));
    }
    st.write_vault(&u, &key, &v).await?;
    bump_revision(&mut u);
    st.store.put(&u).await.map_err(ApiError::internal)?;
    Ok(Json(json!({})))
}

// ---------------------------------------------------------------------------------------------
// Ordner
// ---------------------------------------------------------------------------------------------

fn folder_name(body: Value) -> ApiResult<String> {
    let v = api::normalize_keys(body);
    match v.get("name").and_then(Value::as_str) {
        Some(n) if is_enc(n) => Ok(n.to_string()),
        _ => Err(ApiError::bad("Ordnername fehlt oder ist nicht verschluesselt.")),
    }
}

pub async fn list_folders(State(st): State<St>, a: Auth) -> ApiResult<Json<Value>> {
    let _gate = st.store.vault_gate().await;
    let u = st.store.get(&a.user_id).await.ok_or_else(ApiError::unauthorized)?;
    let (_key, v) = st.open_vault(&u).await?;
    let data: Vec<Value> = v.folders.iter().map(folder_json).collect();
    Ok(Json(json!({"data": data, "continuationToken": null, "object": "list"})))
}

pub async fn create_folder(State(st): State<St>, a: Auth, Json(body): Json<Value>) -> ApiResult<Json<Value>> {
    let name = folder_name(body)?;
    let _gate = st.store.vault_gate().await;
    let mut u = st.store.get(&a.user_id).await.ok_or_else(ApiError::unauthorized)?;
    let (key, mut v) = st.open_vault(&u).await?;
    let id = new_id();
    let now = now_ms();
    let row = FolderRow { id: id.clone(), name: name.clone(), revision_ms: now };
    let out = folder_json(&row);
    v.folders.push(row);
    st.write_vault(&u, &key, &v).await?;
    bump_revision(&mut u);
    st.store.put(&u).await.map_err(ApiError::internal)?;
    Ok(Json(out))
}

pub async fn update_folder(State(st): State<St>, a: Auth, Path(id): Path<String>, Json(body): Json<Value>) -> ApiResult<Json<Value>> {
    let name = folder_name(body)?;
    let _gate = st.store.vault_gate().await;
    let mut u = st.store.get(&a.user_id).await.ok_or_else(ApiError::unauthorized)?;
    let (key, mut v) = st.open_vault(&u).await?;
    let now = now_ms();
    let row = v.folders.iter_mut().find(|f| f.id == id).ok_or_else(ApiError::not_found)?;
    row.name = name.clone();
    row.revision_ms = now;
    let out = folder_json(row);
    st.write_vault(&u, &key, &v).await?;
    bump_revision(&mut u);
    st.store.put(&u).await.map_err(ApiError::internal)?;
    Ok(Json(out))
}

pub async fn delete_folder(State(st): State<St>, a: Auth, Path(id): Path<String>) -> ApiResult<Json<Value>> {
    let _gate = st.store.vault_gate().await;
    let mut u = st.store.get(&a.user_id).await.ok_or_else(ApiError::unauthorized)?;
    let (key, mut v) = st.open_vault(&u).await?;
    let pos = v.folders.iter().position(|f| f.id == id).ok_or_else(ApiError::not_found)?;
    v.folders.remove(pos);
    let now = now_ms();
    for c in &mut v.ciphers {
        if c.folder_id.as_deref() == Some(id.as_str()) {
            c.folder_id = None;
            c.revision_ms = now;
        }
    }
    st.write_vault(&u, &key, &v).await?;
    bump_revision(&mut u);
    st.store.put(&u).await.map_err(ApiError::internal)?;
    Ok(Json(json!({})))
}

/// `GET /api/ciphers`: alle Eintraege (die Apps nutzen sonst `/api/sync`).
pub async fn list(State(st): State<St>, a: Auth) -> ApiResult<Json<Value>> {
    let _gate = st.store.vault_gate().await;
    let u = st.store.get(&a.user_id).await.ok_or_else(ApiError::unauthorized)?;
    let (_key, v) = st.open_vault(&u).await?;
    let data: Vec<Value> = v.ciphers.iter().map(cipher_json).collect();
    Ok(Json(json!({"data": data, "continuationToken": null, "object": "list"})))
}

/// `PUT /api/ciphers/{id}/partial`: nur Ordner und Favorit aendern (Stern bzw. Verschieben in
/// der Bitwarden-App), ohne die verschluesselten Daten neu zu senden.
pub async fn partial(State(st): State<St>, a: Auth, Path(id): Path<String>, Json(body): Json<Value>) -> ApiResult<Json<Value>> {
    let body = api::normalize_keys(body);
    let folder_id = body.get("folderId").and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string);
    let favorite = body.get("favorite").and_then(Value::as_bool);
    let _gate = st.store.vault_gate().await;
    let mut u = st.store.get(&a.user_id).await.ok_or_else(ApiError::unauthorized)?;
    let (key, mut v) = st.open_vault(&u).await?;
    check_folder(&v, &folder_id)?;
    let now = now_ms();
    let row = {
        let c = find_cipher_mut(&mut v, &id)?;
        c.folder_id = folder_id;
        if let Some(f) = favorite {
            c.favorite = f as i64;
        }
        c.revision_ms = now;
        c.clone()
    };
    st.write_vault(&u, &key, &v).await?;
    bump_revision(&mut u);
    st.store.put(&u).await.map_err(ApiError::internal)?;
    Ok(Json(cipher_json(&row)))
}
