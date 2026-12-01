/*
 * nrzPass fuer Apple-Plattformen – C-Schnittstelle zu crates/apple-ffi (libnrzpass_apple_ffi.a).
 *
 * Jede Funktion nimmt JSON (UTF-8, nullterminiert, NULL = {}) und gibt JSON zurueck:
 *   {"ok":true,"data":...}  oder  {"ok":false,"kind":"locked|notFound|invalid|exists|notSupported|security|io|internal","error":"..."}
 * Rueckgabewerte immer mit nrz_free freigeben (wird dabei ueberschrieben).
 * Binaerfelder in Antworten: base64 (Standard). Eingaben: base64 oder base64url.
 * Von Hand gepflegt – bei Aenderungen an crates/apple-ffi/src/lib.rs mitziehen.
 */
#ifndef NRZPASS_APPLE_H
#define NRZPASS_APPLE_H

#ifdef __cplusplus
extern "C" {
#endif

/* Allgemein: method = "version", "open", "close", "status", "identities", "list", "credential",
 * "totp", "passkeys", "passkeyAssert", "passkeyRegister", "encryptCipher", "decryptCipher",
 * "storeCipher", "tokensRotated". */
char *nrz_call(const char *method, const char *input);
void nrz_free(char *s);

/* {"vaultPath":"<App Group>/nrzPass/vault.json","wrapKey":"<base64 aus dem Schluesselbund>"} */
char *nrz_open(const char *input);
char *nrz_close(const char *input);
/* -> {"passwords":[{service,user,record}],"oneTimeCodes":[...],"passkeys":[{rpId,userName,credentialId,userHandle,record}]} */
char *nrz_identities(const char *input);
/* {"services":["https://...","example.com"]} -> [{record,name,username,uri,hasPassword,hasTotp,passkeys,matches}] */
char *nrz_list(const char *input);
/* {"record"} -> {record,user,password} */
char *nrz_credential(const char *input);
/* {"record"} -> {code,remaining} */
char *nrz_totp(const char *input);
/* {"rpId","allow":[...]} -> [{cipherId,rpId,userName,credentialId(base64url),...}] */
char *nrz_passkeys(const char *input);
/* {"credentialId","clientDataHash","rpId"?,"userVerified"?} -> {record,rpId,userHandle,credentialId,authenticatorData,signature} */
char *nrz_passkey_assert(const char *input);
/* {"rpId","rpName"?,"userHandle","userName","userDisplayName"?,"clientDataHash","algorithms"?,"exclude"?,"record"?}
 * -> {record,rpId,credentialId,attestationObject,authenticatorData,upload:{id,method,path,body,created},identity:{...}} */
char *nrz_passkey_register(const char *input);
/* {"cipher":{Klartext}} -> CipherRequest (verschluesselt) */
char *nrz_encrypt_cipher(const char *input);
/* {"cipher":<Antwort von POST/PUT /api/ciphers>,"replaces":"pending-..."?} -> "<id>" */
char *nrz_store_cipher(const char *input);
/* {"tokens":{server,access,refresh,expiresAt,supersedes},"accessToken","refreshToken"?,"expiresIn"} -> tokens */
char *nrz_tokens_rotated(const char *input);

#ifdef __cplusplus
}
#endif

#endif /* NRZPASS_APPLE_H */
