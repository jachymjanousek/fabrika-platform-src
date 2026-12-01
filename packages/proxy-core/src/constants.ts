/**
 * The wire names the proxy and its Caddy config agree on. Both sides are generated from this file
 * (`caddy.ts` reads the same constants the service does), so a rename cannot desynchronise them.
 */

export { CLIENT_ADDRESS_HEADER, DELEGATION_HEADER, ENDPOINT_HEADER, PROXY_TOKEN_HEADER, UNTRUSTED_FORWARD_HEADERS } from '@fabrika/auth-core'

// ── What Caddy's `forward_auth` sends us ───────────────────────────────────────
//
// `forward_auth` rewrites the subrequest to `GET <uri>`, so the ORIGINAL method and URI arrive only
// in these headers. `reverse_proxy` adds the other three X-Forwarded-* itself. Everything the
// decision depends on comes from here — never from the `/verify` request's own method/path.

export const FORWARDED_METHOD_HEADER = 'X-Forwarded-Method'
export const FORWARDED_URI_HEADER = 'X-Forwarded-Uri'
export const FORWARDED_HOST_HEADER = 'X-Forwarded-Host'
export const FORWARDED_PROTO_HEADER = 'X-Forwarded-Proto'

/** Correlation id, when the edge supplies one; otherwise the proxy generates a UUIDv7. */
export const REQUEST_ID_HEADER = 'X-Request-Id'

/** The auth service's decision endpoint (Caddy's `uri` subdirective). */
export const DEFAULT_VERIFY_PATH = '/verify'
/**
 * Set on the auth service's 2xx to a preflight it admitted (ADR-0022 "Cross-origin endpoints"). The answer is the
 * preflight's whole answer: the composition returns it to the browser, without the marker, and never dials the app.
 */
export const PREFLIGHT_HEADER = 'X-Fabrika-Preflight'

/**
 * Set on the auth service's 2xx when the request's own `Authorization` goes on to the application: an anonymous webhook
 * row that forwards it. Every composition deletes `Authorization` from an anonymous request without it, and passes the
 * marker on to no one.
 */
export const FORWARD_AUTHORIZATION_HEADER = 'X-Fabrika-Forward-Authorization'

/** Liveness endpoint on the auth service itself — never routed publicly. */
export const DEFAULT_HEALTH_PATH = '/healthz'
/**
 * Query parameter the generated Caddy route pins the app id with. Explicit beats host-sniffing: the
 * route already knows which app it fronts, so the auth service never has to infer it.
 */
export const APP_QUERY_PARAM = 'app'

/**
 * Query parameter IAM's `/auth/login` takes the return URL in (ADR-0022). The proxy writes it on the
 * login bounce and redacts it out of the access log, where it would re-emit — percent-encoded — a
 * credential that was just stripped from the logged URI.
 */
export const LOGIN_REDIRECT_PARAM = 'redirect'

/**
 * Reserved on every app host beside the handoff callback, and answered before endpoint selection: it clears the app
 * session and sends the browser to IAM's release (ADR-0067 §5). It takes the return path in `LOGIN_REDIRECT_PARAM`.
 */
export const AUTH_SIGNOUT_PATH = '/__fabrika/auth/signout'

/** IAM's path that revokes the browser's terminal sessions and returns it to the application (ADR-0067 §5). */
export const SIGNOUT_RELEASE_PATH = '/auth/terminals/release'

/**
 * `?everywhere=1` on the sign-out ends the IAM login too, at IAM's sign-out, which returns to the application (joat fork,
 * `docs/specs/joat-sign-out-to-app.md`). Without it the sign-out ends this application's session only.
 */
export const SIGNOUT_EVERYWHERE_PARAM = 'everywhere'
/** IAM's sign-out: a confirmation `GET`, a same-origin `POST` that ends the login. */
export const IAM_LOGOUT_PATH = '/auth/logout'

/** The JWKS cache TTL and the unknown-`kid` refetch cooldown, owned by the verifier both planes share. */
export { JWKS_REFETCH_COOLDOWN_SECONDS, JWKS_TTL_SECONDS } from '@fabrika/jwks'

/** Default IAM request timeout. A hung IAM must deny, not hang every request behind it. */
export const DEFAULT_IAM_TIMEOUT_MS = 5_000
