# Changelog

## 0.1.0 (unreleased)

- `RanteAppTokenVerifier`: checks Rante app access tokens as described in docs/tokens.md of rante-apps-sdk
  (signature from Rante Login's JWKS with key rotation and a refetch cooldown, `aud`, per-tenant `iss`,
  `exp` / `nbf` / `iat` with clock skew, `oid`, `idtyp`), with optional tenant and scope requirements and an optional
  PSR-16 key cache.
- `RanteAppPrincipal`, `RanteAppsException` (with `status()` and `wwwAuthenticate()`), `BearerToken`,
  `RanteApps::FRAME_ANCESTORS`, a cURL HTTP client.
- `RanteEventVerifier`: checks the lifecycle events Rante sends to an app, as described in docs/events.md of
  rante-apps-sdk (Security Event Tokens signed with ES256, keys from Rante's event JWKS kept 10 minutes with a 30 second
  refetch limit for an unknown `kid`, `typ`, `iss`, `aud`, `iat` age, the event claims), with an optional PSR-16 key
  cache. `RanteAppEvent`, `RanteEventException` (with the RFC 8935 `err`, `status()` and `body()`) and
  `RanteEventVerifier::challengeResponse()` for the `app.events.verify` challenge.
- `RanteAppTokenVerifier` refuses a token with `typ` `secevent+jwt` (a lifecycle event) as `invalid_token`.
- Passes the shared conformance cases (conformance/tokens.json and conformance/events.json). PHP 8.2+, on
  firebase/php-jwt 7.
- Example external app on PHP's built-in server, with a `/rante/events` endpoint.
