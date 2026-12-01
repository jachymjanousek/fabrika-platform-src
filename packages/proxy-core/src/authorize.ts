/**
 * The proxy authorization core ([ADR-0022](../../../docs/decisions/0022-the-proxy-is-the-only-enforcement-point.md)).
 *
 * Every entry — a contract application or an installation service — is protected by its endpoint table, in one pass
 * over ONE selected endpoint. A contract application's preflight is decided first, from the endpoint the requested
 * method selects, and never reaches a credential. Then: `planEndpoint` → a `px_` key whose caller kind the endpoint admits, or else the session
 * when `human` may call → the requirement (`satisfies`) → admission → the delegation grant. There is no fall-through
 * to another endpoint. On an installation row that admits `oauth`, a bearer that is not a `px_` key is an OAuth
 * resource token, verified locally. On an application row that lists `agent`, it is an agent's resource token of the
 * environment, verified locally and then exchanged for the person's token (ADR-0090). A key, a session or an agent's
 * grant is exchanged with IAM once, cached, and thereafter verified LOCALLY against the JWKS.
 *
 * A human miss becomes a bounce to IAM's `/auth/login`, in whichever shape the caller can act on: a
 * 302 for a document navigation, a 401 carrying the same URL in a JSON body for everything else (see
 * `isDocumentNavigation`). Caddy returns a non-2xx auth response — status, headers and body — to the
 * client verbatim, so both reach the caller and neither reaches the app. A request with no session
 * cookie needs no IAM call.
 *
 * NOTHING here returns an allow on an unexpected condition. Every `catch` maps to a deny.
 */

import {
	type AccessTokenClaims,
	AGENT_CALLER,
	AGENT_CLIENT_ID,
	AGENT_SCOPE_MODES,
	agentScopeAdmits,
	agentScopeToken,
	API_KEY_PREFIX,
	AUTH_CODE_PARAM,
	AUTH_HANDOFF_STATE_PARAM,
	callerAdmittedAt,
	callerOf,
	type CompiledEndpointTable,
	FORM_MULTIPART_TYPE,
	FORM_URLENCODED_TYPE,
	formatEndpointHeader,
	type IamGrantRpc,
	type IamRevocationRpc,
	isLocale,
	type Locale,
	LOCALE_COOKIE,
	LOCALE_PARAM,
	planEndpoint,
	sameOriginTarget,
	satisfies,
	type Scope,
	SESSION_COOKIE,
	TOKEN_REFRESH_SKEW_SECONDS,
	type TokenCaller,
} from '@fabrika/auth-core'
import { cacheKey, grantCacheCredential, type TokenCache } from './cache'
import { IAM_LOGOUT_PATH, LOGIN_REDIRECT_PARAM, SIGNOUT_EVERYWHERE_PARAM, SIGNOUT_RELEASE_PATH } from './constants'
import { carriesPlatformKey, readBearer, readCookie } from './credentials'
import { createHandoffAttempt, type HandoffAttempt, handoffCookieName, setHandoffParams, unmatchedVerifier } from './handoff'
import { type DelegationIssuer, type IamGateway, IamUnavailableError } from './iam'
import type { ProxyLogger } from './log'
import {
	audienceOf,
	isApplicationEntry,
	type ManifestEndpointRow,
	type OAuthBearerChallenge,
	type OAuthProtectedResource,
	oauthResourceOfRow,
	type ProxyApp,
} from './manifest'
import { agentResourceOf } from './oauth'
import { FETCH_MODE_HEADER } from './pages'
import { RevocationFeed } from './revocations'
import { TokenVerifier } from './verifier'

/** Every way a request can be refused. Coarse on purpose — these are logged, not returned to clients. */
export type DenyReason =
	/** The endpoint admits no person, and no credential was presented. */
	| 'no_credential'
	/** A bearer was presented and is not a valid `px_` key. */
	| 'invalid_key'
	/** IAM refused to exchange an agent's resource token: the grant is revoked or expired, or its login ended (ADR-0090). */
	| 'invalid_grant'
	/** IAM refused a `write` grant the environment does not let an agent use (ADR-0090). */
	| 'write_refused'
	/** An agent's token reached an endpoint kind its grant's scope does not admit (ADR-0090). */
	| 'scope'
	/** An `oauth` row's bearer is malformed, unverifiable, or minted for another resource or app. */
	| 'invalid_token'
	/** An `oauth` row's bearer verified but lacks a required scope. */
	| 'insufficient_scope'
	| 'no_session'
	| 'invalid_session'
	| 'unknown_principal'
	| 'disabled'
	/** IAM refused to sign a token above its size bound: the principal holds more than fits in a header. */
	| 'token_too_large'
	/** The entry's table has no endpoint for the method and path. The fail-closed default; no fall-through. */
	| 'no_endpoint'
	/**
	 * The credential's caller kind is not one of the endpoint's callers, is no caller kind at all (a job or a webhook
	 * key), or is a connector caller off an export path.
	 */
	| 'caller_kind'
	/** The token does not satisfy the endpoint's requirement. */
	| 'insufficient_permission'
	/** A session request that is not a `GET`, or a sign-out, did not come from the app's own origin. */
	| 'cross_site'
	/** A sign-out's return is absent or not a path on the app's own origin. */
	| 'bad_redirect'
	/** The request's `Content-Type` is not one the endpoint admits. */
	| 'content_type'
	/**
	 * A preflight for an endpoint the contract does not open to another origin, or from an origin it does not admit; or a
	 * multipart form's request from such an origin, which a browser sends without a preflight.
	 */
	| 'cross_origin'
	/** IAM refused the delegation grant a membership or scope-creating endpoint needs. */
	| 'delegation_refused'
	/** The `Host` maps to no app in the manifest. */
	| 'no_app'
	/** The entry is suspended (`ContractProxyApp.suspended`): its environment is offline, whatever the request. */
	| 'suspended'
	/** The forwarded-request headers are missing or malformed — we cannot know what was asked for. */
	| 'bad_forward'
	/** The forwarded path is not canonical (`isCanonicalPath`); refused before any endpoint is planned. */
	| 'non_canonical_path'
	/** IAM could not be consulted, or its keys could not be fetched. We do not know; we refuse. */
	| 'iam_unavailable'
	/** Anything that escaped. Always a deny. */
	| 'internal_error'

export type Decision =
	| {
		outcome: 'allow'
		/** The verified token to inject upstream. `null` on an anonymous endpoint — no credential, no token. */
		token: string | null
		/** Principal id (or credential id) for the log line. Never a secret. */
		subject: string | null
		/** `<id>@<digest>` of the selected endpoint, for `X-Fabrika-Endpoint`. */
		endpoint: string
		/** The single-use delegation grant for `X-Fabrika-Delegation`, when the endpoint spends one. */
		delegation: string | null
		/** The `Access-Control-Allow-Origin` the answer carries: the request's admitted origin, `*`, or none. */
		crossOrigin: string | null
		/**
		 * Whether the request's own `Authorization` reaches the application: on the ops row, and on a webhook row that
		 * forwards it unless it carries a platform key. Every other anonymous request loses it (ADR-0022 rule 3).
		 */
		forwardsAuthorization: boolean
	}
	| {
		outcome: 'deny'
		status: 400 | 401 | 403 | 503
		reason: DenyReason
		clearHandoffState?: string
		/** Set on an `oauth` row's 401/403: rendered as the RFC 6750 `WWW-Authenticate` challenge. */
		challenge?: OAuthBearerChallenge
		/** Set when the request's origin is admitted, so the page can read why it was refused. */
		crossOrigin?: string
		/** A session caller lacked the permission: its page offers to sign in with another account (joat fork). */
		signedIn?: true
	}
	/**
	 * A contract application's preflight that the selected endpoint admits (ADR-0022 "Cross-origin endpoints"). The
	 * proxy answers it itself; it never reaches the application. `method` is the endpoint's.
	 */
	| { outcome: 'preflight'; allowOrigin: string; method: string }
	/**
	 * A human reached an endpoint `human` may call without a usable session. `location` is where they must go to sign
	 * in; `status` is only how they are TOLD — 302 for a document navigation, 401 for anything else,
	 * whose body carries the same URL. See `isDocumentNavigation` for why the two differ.
	 */
	| { outcome: 'login'; status: 302 | 401; location: string; reason: DenyReason; handoff: HandoffAttempt }
	/**
	 * A handoff code was redeemed (ADR-0022). The only outcome that writes the long-lived app
	 * session: `session` is host-only on this app's host, and `location` is where IAM said the browser
	 * was going — read from the code server-side, never from the request.
	 */
	| { outcome: 'handoff'; status: 302; location: string; session: string; expiresAt: number; handoffState: string }
	/**
	 * A same-origin sign-out (ADR-0067 §5): the app session cookie is cleared and the browser goes to IAM's release,
	 * which returns it to `location`'s own redirect on this app's origin.
	 */
	| { outcome: 'signout'; status: 302; location: string }

/** The original request, reconstructed from what `forward_auth` forwarded. */
export interface ForwardedRequest {
	/** Original method; the endpoint table selects by it. */
	method: string
	/** Original absolute URL; the whole URL is the login return. */
	url: URL
	/** The forwarded path exactly as the upstream receives it, already checked by `isCanonicalPath`. */
	rawPath: string
	/** The original request's headers, forwarded verbatim by Caddy. */
	headers: Headers
	requestId: string
}

/** An entry plus its precompiled endpoint table, built once at startup. */
export interface ResolvedApp {
	readonly app: ProxyApp
	readonly table: CompiledEndpointTable<ManifestEndpointRow>
}

export interface AuthorizerOptions {
	iam: IamGateway
	/** IAM's origin — verifies the token `iss` and is the base for the `/auth/login` bounce. */
	issuer: string
	/**
	 * `null` disables caching entirely. A cached token is served only while `revocations` reads fresh, so without a feed
	 * the cache is never read either. Decisions are identical either way; only the IAM call count changes.
	 */
	cache?: TokenCache | null
	/**
	 * IAM's revocation feed (ADR-0022, "Revocation reaches a cached token"). Unset, or a read that fails, and the proxy
	 * serves no cached token: every request is minted at IAM.
	 */
	revocations?: IamRevocationRpc | null
	/** Where the revocation feed reports a change between serving and withholding cached tokens; silent when unset. */
	logger?: ProxyLogger
	/** Unix seconds. Injectable for tests. */
	now?: () => number
	/**
	 * Issues the single-use grant a membership or scope-creating endpoint spends at IAM. Unset, such a request is
	 * forwarded without one and IAM refuses the membership operation unless the framework obtained a grant itself.
	 */
	delegations?: DelegationIssuer | null
	/**
	 * Exchanges an agent's resource token for the person's application token (ADR-0090). Unset, such an exchange is
	 * refused as IAM being unavailable.
	 */
	grants?: IamGrantRpc | null
}

/** Fetch metadata the browser writes and page script cannot: `same-origin` only for a request from this origin. */
const FETCH_SITE_HEADER = 'Sec-Fetch-Site'

/** The origin a browser names on every CORS request; page script cannot set it. */
const ORIGIN_HEADER = 'Origin'

/** What makes an `OPTIONS` request a preflight: the method the page wants to send. */
const PREFLIGHT_METHOD_HEADER = 'Access-Control-Request-Method'

/** Why a session attempt failed — mirrors `mintToken`'s reasons. */
type SessionFailureReason = 'no_session' | 'invalid_session' | 'unknown_principal' | 'disabled'

type Denial = Extract<Decision, { outcome: 'deny' }>

/** A `px_` key exchanged and verified, or the denial that ends the request. */
type KeyAttempt = { ok: true; token: string; claims: AccessTokenClaims } | { ok: false; denial: Denial }

/** An OAuth resource token verified for a resource and its scopes, or the challenge that ends the request. */
type OAuthAttempt = { ok: true; token: string; claims: AccessTokenClaims } | { ok: false; denial: Denial }

/**
 * The resource a row's non-`px_` bearer is bound to: an installation row that admits `oauth`, with the scopes it requires,
 * or an application row that lists `agent`, whose resource is the environment's origin (ADR-0090).
 */
type BearerBinding =
	| { readonly kind: 'oauth'; readonly resource: OAuthProtectedResource; readonly scopes: readonly string[] }
	| { readonly kind: 'agent'; readonly resource: OAuthProtectedResource }

type OAuthBinding = Extract<BearerBinding, { kind: 'oauth' }>
type AgentBinding = Extract<BearerBinding, { kind: 'agent' }>

/** Who is behind a request to a credentialed endpoint, or the decision that ends it (a denial or the login bounce). */
type EndpointCaller =
	| { ok: true; token: string; claims: AccessTokenClaims; session: boolean }
	| { ok: false; decision: Extract<Decision, { outcome: 'deny' | 'login' }> }

/**
 * The outcome of resolving the human behind a request. Three arms, not two: "there is no usable
 * session" bounces the browser to login, but "we could not check" must NOT — an unreachable IAM would
 * otherwise look like an expired session and put the user in a login loop instead of showing an
 * incident.
 */
type SessionAttempt =
	| { ok: true; token: string; claims: AccessTokenClaims }
	| { ok: false; status: 'miss'; reason: SessionFailureReason }
	| { ok: false; status: 'refused'; reason: 'token_too_large' }
	| { ok: false; status: 'unavailable' }

export class Authorizer {
	private readonly verifier: TokenVerifier
	private readonly cache: TokenCache | null
	private readonly revocations: RevocationFeed
	private readonly now: () => number

	constructor(private readonly options: AuthorizerOptions) {
		this.now = options.now ?? (() => Math.floor(Date.now() / 1000))
		this.cache = options.cache ?? null
		this.revocations = new RevocationFeed(options.revocations ?? null, this.now, options.logger)
		this.verifier = new TokenVerifier(() => options.iam.getJwks(), options.issuer, this.now)
	}

	/**
	 * Decide one request. NEVER throws and NEVER returns an allow it did not derive from a verified
	 * token — the outer `catch` is the last line of the fail-closed guarantee.
	 */
	async authorize(resolved: ResolvedApp, request: ForwardedRequest): Promise<Decision> {
		try {
			return await this.decideEndpoint(resolved.app, resolved.table, request)
		} catch (err) {
			if (err instanceof IamUnavailableError) {
				return { outcome: 'deny', status: 503, reason: 'iam_unavailable' }
			}
			return { outcome: 'deny', status: 403, reason: 'internal_error' }
		}
	}

	/**
	 * One pass over the endpoint `planEndpoint` selects (ADR-0022 rule 3). An anonymous kind reads no credential and
	 * mints no token. A credentialed one takes a `px_` key when one is presented — terminal, whatever its verdict —
	 * an OAuth resource token on a row that admits `oauth`, and the session only when `human` may call; then the
	 * requirement, then admission.
	 */
	private async decideEndpoint(
		app: ProxyApp,
		table: CompiledEndpointTable<ManifestEndpointRow>,
		request: ForwardedRequest,
	): Promise<Decision> {
		const preflight = this.decidePreflight(table, app, request)
		if (preflight !== null) {
			return preflight
		}
		const plan = planEndpoint(table, request.method, request.rawPath)
		if (plan.outcome === 'non-canonical') {
			return { outcome: 'deny', status: 400, reason: 'non_canonical_path' }
		}
		if (plan.outcome === 'no-endpoint') {
			return { outcome: 'deny', status: 403, reason: 'no_endpoint' }
		}
		const row = plan.endpoint
		const origin = request.headers.get(ORIGIN_HEADER)
		const crossOrigin = origin === null ? null : admittedOrigin(app, row, origin)
		const decision = await this.decideRow(app, row, request, crossOrigin)
		return crossOrigin === null || decision.outcome !== 'deny' ? decision : { ...decision, crossOrigin }
	}

	/**
	 * A preflight is decided from the endpoint the REQUESTED method selects, before any credential: it carries none
	 * (ADR-0022 "Cross-origin endpoints"). Only a contract application's: an installation row of method `*` serves
	 * `OPTIONS` itself.
	 */
	private decidePreflight(table: CompiledEndpointTable<ManifestEndpointRow>, app: ProxyApp, request: ForwardedRequest): Decision | null {
		const origin = request.headers.get(ORIGIN_HEADER)
		const method = request.headers.get(PREFLIGHT_METHOD_HEADER)
		if (!isApplicationEntry(app) || request.method !== 'OPTIONS' || origin === null || method === null) {
			return null
		}
		const plan = planEndpoint(table, method, request.rawPath)
		if (plan.outcome === 'non-canonical') {
			return { outcome: 'deny', status: 400, reason: 'non_canonical_path' }
		}
		if (plan.outcome === 'no-endpoint') {
			return { outcome: 'deny', status: 403, reason: 'no_endpoint' }
		}
		const allowOrigin = admittedOrigin(app, plan.endpoint, origin)
		return allowOrigin === null
			? { outcome: 'deny', status: 403, reason: 'cross_origin' }
			: { outcome: 'preflight', allowOrigin, method: plan.endpoint.method }
	}

	/** The selected row's checks. `crossOrigin` is the admitted origin of a cross-origin request, `*` or none. */
	private async decideRow(app: ProxyApp, row: ManifestEndpointRow, request: ForwardedRequest, crossOrigin: string | null): Promise<Decision> {
		const endpoint = formatEndpointHeader(row.id, row.digest)
		if (row.requirement === null) {
			return admitBody(row, request.headers) ?? admitFormOrigin(app, row, request, crossOrigin)
				?? {
					outcome: 'allow',
					token: null,
					subject: null,
					endpoint,
					delegation: null,
					crossOrigin,
					forwardsAuthorization: forwardsAuthorization(row, request),
				}
		}
		const callers: readonly TokenCaller[] = row.callers
		const binding = bearerBindingOf(app, row, callers, request.url, this.options.issuer)
		if (binding === 'unregistered') {
			// The manifest parser refuses an `oauth` row without its resource, and the host is the entry's; reaching this
			// is a composition bug.
			return { outcome: 'deny', status: 403, reason: 'internal_error' }
		}
		// A listed origin's request is never session-authenticated: a session does not cross origins.
		const caller = await this.endpointCaller(app, binding, callers, request, crossOrigin !== null)
		if (!caller.ok) {
			return caller.decision
		}
		const kind = callerOf(caller.claims)
		if (kind === null || !callers.includes(kind) || !callerAdmittedAt(kind, row.path)) {
			return withBearerChallenge({ outcome: 'deny', status: 403, reason: 'caller_kind' }, binding)
		}
		if (kind === AGENT_CALLER && (caller.claims.act === undefined || !agentScopeAdmits(caller.claims.act.scope.mode, row.kind))) {
			return scopeDenial(row.kind, binding, caller.claims.act?.scope.within ?? null)
		}
		if (!satisfies(row.requirement, caller.claims.perms)) {
			// A signed-in person whose account has no access: the page offers another account (joat fork).
			return { outcome: 'deny', status: 403, reason: 'insufficient_permission', ...(caller.session ? { signedIn: true } : {}) }
		}
		if (caller.session && request.method !== 'GET' && request.headers.get(FETCH_SITE_HEADER) !== 'same-origin') {
			return { outcome: 'deny', status: 403, reason: 'cross_site' }
		}
		const refused = admitBody(row, request.headers)
		if (refused !== null) {
			return refused
		}
		const delegation = row.delegation === null ? null : await this.obtainDelegation(app, row.id, caller.token, request.requestId)
		if (delegation !== null && !delegation.ok) {
			return delegation.denial
		}
		return {
			outcome: 'allow',
			token: caller.token,
			subject: caller.claims.sub,
			endpoint,
			delegation: delegation?.grant ?? null,
			crossOrigin,
			forwardsAuthorization: false,
		}
	}

	/**
	 * A `px_` key wherever the request carries an `Authorization` header; on a row that admits `oauth` any other
	 * credential there as an OAuth resource token, and on a row that lists `agent` as an agent's resource token to
	 * exchange. Otherwise the session, if `human` may call. None of them falls back to another.
	 */
	private async endpointCaller(
		app: ProxyApp,
		binding: BearerBinding | null,
		callers: readonly TokenCaller[],
		request: ForwardedRequest,
		crossOrigin: boolean,
	): Promise<EndpointCaller> {
		const authorization = request.headers.get('Authorization')
		if (authorization !== null && authorization.trim() !== '') {
			const bearer = readBearer(authorization)
			if (binding !== null && (bearer === null || !bearer.startsWith(API_KEY_PREFIX))) {
				const verified = binding.kind === 'oauth'
					? await this.verifyOAuthBearer(app, binding, bearer)
					: await this.exchangeGrant(app, binding, bearer, request.requestId)
				return verified.ok ? { ok: true, token: verified.token, claims: verified.claims, session: false } : { ok: false, decision: verified.denial }
			}
			const key = bearer === null ? { ok: false, denial: invalidKey() } satisfies KeyAttempt : await this.exchangeKey(app, bearer, request.requestId)
			return key.ok
				? { ok: true, token: key.token, claims: key.claims, session: false }
				: { ok: false, decision: withBearerChallenge(key.denial, binding) }
		}
		if (!callers.includes('human') || crossOrigin) {
			// No session reaches an endpoint a person may not call, nor one called from another origin, so there is
			// nothing to sign in to.
			const denial: Denial = { outcome: 'deny', status: 401, reason: 'no_credential' }
			return { ok: false, decision: binding === null ? denial : { ...denial, challenge: { resource_metadata: binding.resource.resourceMetadata } } }
		}
		const session = await this.authorizeSession(app, request)
		if (session.ok) {
			return { ok: true, token: session.token, claims: session.claims, session: true }
		}
		if (session.status === 'unavailable') {
			return { ok: false, decision: { outcome: 'deny', status: 503, reason: 'iam_unavailable' } }
		}
		if (session.status === 'refused') {
			return { ok: false, decision: { outcome: 'deny', status: 403, reason: session.reason } }
		}
		return { ok: false, decision: await this.loginDecision(app, request, session.reason) }
	}

	/** A fresh grant for every request, never cached: IAM spends it once, for this request id. */
	private async obtainDelegation(
		app: ProxyApp,
		endpoint: string,
		token: string,
		requestId: string,
	): Promise<{ ok: true; grant: string | null } | { ok: false; denial: Denial }> {
		const issuer = this.options.delegations
		if (issuer === undefined || issuer === null) {
			return { ok: true, grant: null }
		}
		const result = await this.callIam(
			'requestDelegation',
			() => issuer.requestDelegation({ app: audienceOf(app), credential: token, requestId, endpoint }),
		)
		return result.ok && result.grant !== ''
			? { ok: true, grant: result.grant }
			: { ok: false, denial: { outcome: 'deny', status: 403, reason: 'delegation_refused' } }
	}

	/**
	 * An OAuth resource token for one registered resource of this app, carrying every scope required. Verified
	 * locally — no IAM call, no cache. RFC 6750 §3.1: a request without a bearer (none, or another scheme) gets a
	 * challenge with no error code.
	 */
	private async verifyOAuthBearer(app: ProxyApp, binding: OAuthBinding, bearer: string | null): Promise<OAuthAttempt> {
		const challenge: OAuthBearerChallenge = { resource_metadata: binding.resource.resourceMetadata }
		if (bearer === null) {
			return { ok: false, denial: { outcome: 'deny', status: 401, reason: 'no_credential', challenge } }
		}
		const verified = await this.verifier.verify(bearer, { kind: 'resource', app: audienceOf(app), resource: binding.resource.resource })
		if (!verified.ok) {
			return verified.reason === 'unavailable'
				? { ok: false, denial: { outcome: 'deny', status: 503, reason: 'iam_unavailable' } }
				: { ok: false, denial: { outcome: 'deny', status: 401, reason: 'invalid_token', challenge: { ...challenge, error: 'invalid_token' } } }
		}
		if (verified.claims.oauth?.clientId === AGENT_CLIENT_ID) {
			// The agent's client is served application environments only (ADR-0090 §1), whatever IAM minted.
			return { ok: false, denial: { outcome: 'deny', status: 401, reason: 'invalid_token', challenge: { ...challenge, error: 'invalid_token' } } }
		}
		const granted = verified.claims.oauth?.scopes ?? []
		if (!binding.scopes.every((scope) => granted.includes(scope))) {
			const scope = binding.scopes.join(' ')
			return {
				ok: false,
				denial: { outcome: 'deny', status: 403, reason: 'insufficient_scope', challenge: { ...challenge, error: 'insufficient_scope', scope } },
			}
		}
		return { ok: true, token: bearer, claims: verified.claims }
	}

	/**
	 * An agent's resource token for this environment (ADR-0090), verified locally as `verifyOAuthBearer` verifies one —
	 * `typ` `at+jwt`, `aud` the environment's origin, `oauth.app` the entry's audience — and minted by `agent-cli`; only
	 * then exchanged at IAM for the person's application token, through the cache under the token's digest. A refusal is
	 * a 401 with the challenge (`token_too_large` a 403, IAM unreachable a 503), never a session.
	 */
	private async exchangeGrant(app: ProxyApp, binding: AgentBinding, bearer: string | null, requestId: string): Promise<OAuthAttempt> {
		const challenge: OAuthBearerChallenge = { resource_metadata: binding.resource.resourceMetadata }
		if (bearer === null) {
			return { ok: false, denial: { outcome: 'deny', status: 401, reason: 'no_credential', challenge } }
		}
		const refused = (reason: 'invalid_token' | 'invalid_grant' | 'write_refused'): OAuthAttempt => ({
			ok: false,
			denial: { outcome: 'deny', status: 401, reason, challenge: { ...challenge, error: 'invalid_token' } },
		})
		const unavailable: OAuthAttempt = { ok: false, denial: { outcome: 'deny', status: 503, reason: 'iam_unavailable' } }
		const audience = audienceOf(app)
		const presented = await this.verifier.verify(bearer, { kind: 'resource', app: audience, resource: binding.resource.resource })
		if (!presented.ok) {
			return presented.reason === 'unavailable' ? unavailable : refused('invalid_token')
		}
		if (presented.claims.oauth?.clientId !== AGENT_CLIENT_ID) {
			return refused('invalid_token')
		}

		const key = cacheKey(app.id, 'grant', await grantCacheCredential(bearer))
		const cached = this.cache?.get(key)
		if (cached !== undefined && cached.expiresAt - this.now() > TOKEN_REFRESH_SKEW_SECONDS) {
			const verified = await this.verifier.verify(cached.token, audience)
			if (verified.ok && verified.claims.act !== undefined && await this.revocations.admits(verified.claims.sub, verified.claims.iat)) {
				return { ok: true, token: cached.token, claims: verified.claims }
			}
			if (!verified.ok && verified.reason === 'unavailable') {
				return unavailable
			}
			this.cache?.delete(key)
		}

		const grants = this.options.grants ?? null
		const minted = await this.callIam('mintFromGrant', () => {
			if (grants === null) throw new IamUnavailableError('mintFromGrant')
			return grants.mintFromGrant({ app: audience, resource: binding.resource.resource, token: bearer, requestId })
		})
		if (!minted.ok) {
			return minted.reason === 'token_too_large'
				? { ok: false, denial: { outcome: 'deny', status: 403, reason: minted.reason, challenge } }
				: refused(minted.reason)
		}
		const verified = await this.verifier.verify(minted.token, audience)
		if (!verified.ok) {
			return verified.reason === 'unavailable' ? unavailable : refused('invalid_grant')
		}
		if (
			verified.claims.act === undefined || verified.claims.sub !== presented.claims.sub
			|| verified.claims.act.grant !== presented.claims.oauth?.grantId
		) {
			// IAM answered with a token that presents no agent, or another person or grant: never inject or cache it.
			return refused('invalid_grant')
		}
		this.cache?.set(key, { token: minted.token, expiresAt: Math.min(minted.expiresAt, presented.claims.exp) })
		return { ok: true, token: minted.token, claims: verified.claims }
	}

	/** Exchange a `px_` key for a verified token, through the cache. A non-`px_` bearer is refused with no IAM call. */
	private async exchangeKey(app: ProxyApp, bearer: string, requestId: string): Promise<KeyAttempt> {
		if (!bearer.startsWith(API_KEY_PREFIX)) {
			return { ok: false, denial: invalidKey() }
		}

		const key = cacheKey(app.id, 'key', bearer)
		const cached = this.cache?.get(key)
		if (cached !== undefined && cached.expiresAt - this.now() > TOKEN_REFRESH_SKEW_SECONDS) {
			const verified = await this.verifier.verify(cached.token, audienceOf(app))
			if (verified.ok && await this.revocations.admits(verified.claims.sub, verified.claims.iat)) {
				return { ok: true, token: cached.token, claims: verified.claims }
			}
			if (!verified.ok && verified.reason === 'unavailable') {
				// Nothing is wrong with the entry — we simply cannot check it. Keep it; a re-mint could
				// not be verified either, so it would only add an IAM call to the same 503.
				return { ok: false, denial: { outcome: 'deny', status: 503, reason: 'iam_unavailable' } }
			}
			// A cached entry that PROVED bad (rotated key, revoked issuer), or one the revocation feed cannot vouch for, is
			// dropped, and we fall through to a fresh mint rather than trusting it.
			this.cache?.delete(key)
		}

		const minted = await this.callIam('mintFromKey', () => this.options.iam.mintFromKey({ app: audienceOf(app), key: bearer, requestId }))
		if (!minted.ok) {
			return { ok: false, denial: { outcome: 'deny', status: minted.reason === 'invalid_key' ? 401 : 403, reason: minted.reason } }
		}
		const verified = await this.verifier.verify(minted.token, audienceOf(app))
		if (!verified.ok) {
			// We just minted it, so a verification miss is a config/clock/key problem — not a client
			// error. Either way: deny.
			return { ok: false, denial: verified.reason === 'unavailable' ? { outcome: 'deny', status: 503, reason: 'iam_unavailable' } : invalidKey() }
		}
		this.cache?.set(key, { token: minted.token, expiresAt: minted.expiresAt })
		return { ok: true, token: minted.token, claims: verified.claims }
	}

	/**
	 * Resolve a human. Two tiers, cheapest first:
	 *   1. a cached token minted earlier from the SAME session — no IAM call;
	 *   2. exchange the `px_session` SSO cookie via `mintToken`.
	 *
	 * Every tier additionally requires `ptype: 'user'`: a session asserts that a resolved USER principal
	 * exists. Without the check a broken IAM could turn a service token into a human allow.
	 */
	private async authorizeSession(app: ProxyApp, request: ForwardedRequest): Promise<SessionAttempt> {
		const cookieHeader = request.headers.get('Cookie')
		const now = this.now()

		const session = readCookie(cookieHeader, SESSION_COOKIE)
		if (session === null) {
			// DIVERGENCE from the SDK, which calls `mintToken({ session: null })` and lets IAM answer
			// `no_session`. The proxy sits in front of EVERY request to every app, so an anonymous
			// flood would otherwise become an IAM flood. The answer is knowable locally; take it.
			return { ok: false, status: 'miss', reason: 'no_session' }
		}

		const key = cacheKey(app.id, 'session', session)
		const cached = this.cache?.get(key)
		if (cached !== undefined && cached.expiresAt - now > TOKEN_REFRESH_SKEW_SECONDS) {
			const verified = await this.verifier.verify(cached.token, audienceOf(app))
			if (verified.ok && verified.claims.ptype === 'user' && await this.revocations.admits(verified.claims.sub, verified.claims.iat)) {
				return { ok: true, token: cached.token, claims: verified.claims }
			}
			if (!verified.ok && verified.reason === 'unavailable') {
				// Nothing is wrong with the entry — we simply cannot check it. Keep it and say so.
				return { ok: false, status: 'unavailable' }
			}
			// Only a token that PROVED bad is dropped (rotated key, revoked issuer, wrong principal), or one the revocation
			// feed cannot vouch for (revoked since its mint, or the feed is stale).
			this.cache?.delete(key)
		}

		const minted = await this.callIam('mintToken', () => this.options.iam.mintToken({ app: audienceOf(app), session, requestId: request.requestId }))
		if (!minted.ok) {
			return minted.reason === 'token_too_large'
				? { ok: false, status: 'refused', reason: minted.reason }
				: { ok: false, status: 'miss', reason: minted.reason }
		}
		const verified = await this.verifier.verify(minted.token, audienceOf(app))
		if (!verified.ok) {
			// We just minted it, so this is a config/clock/key problem, not a bad session — and if the
			// key set is unreachable it is an incident, not a reason to bounce the browser to login.
			return verified.reason === 'unavailable' ? { ok: false, status: 'unavailable' } : { ok: false, status: 'miss', reason: 'invalid_session' }
		}
		if (verified.claims.ptype !== 'user') {
			// `mintToken` always signs `type: 'user'`; anything else means IAM is not what we think.
			return { ok: false, status: 'miss', reason: 'invalid_session' }
		}
		this.cache?.set(key, { token: minted.token, expiresAt: minted.expiresAt })
		return { ok: true, token: minted.token, claims: verified.claims }
	}

	/**
	 * Every IAM call goes through here, so ANY failure — a rejected fetch, a Workers RPC error, a
	 * gateway that does not honour the `IamUnavailableError` contract — becomes the same deny. The
	 * gateway is an injected interface; the fail-closed guarantee must not depend on its manners.
	 */
	private async callIam<T>(operation: string, call: () => Promise<T>): Promise<T> {
		try {
			return await call()
		} catch (err) {
			// Never inspect or re-wrap the cause: it can stringify a request URL or a body.
			throw err instanceof IamUnavailableError ? err : new IamUnavailableError(operation)
		}
	}

	/**
	 * Redeem a handoff code (ADR-0022). Called for the reserved callback path only, BEFORE the endpoint
	 * is planned — the callback is how a browser obtains a session, so it cannot be behind an endpoint.
	 *
	 * A failed redemption is an ordinary deny with no cookie. It is deliberately not a fresh bounce to
	 * IAM: a code that will not redeem twice would turn a retry into a loop.
	 */
	async authorizeCallback(resolved: ResolvedApp, request: ForwardedRequest): Promise<Decision> {
		const state = request.url.searchParams.get(AUTH_HANDOFF_STATE_PARAM)
		if (handoffCookieName(state) === null || state === null) {
			return { outcome: 'deny', status: 403, reason: 'no_credential' }
		}
		try {
			return await this.redeem(resolved, request, state)
		} catch (err) {
			if (err instanceof IamUnavailableError) {
				return { outcome: 'deny', status: 503, reason: 'iam_unavailable', clearHandoffState: state }
			}
			return { outcome: 'deny', status: 403, reason: 'internal_error', clearHandoffState: state }
		}
	}

	private async redeem(resolved: ResolvedApp, request: ForwardedRequest, state: string): Promise<Decision> {
		const code = request.url.searchParams.get(AUTH_CODE_PARAM)
		if (code === null || code === '') {
			return { outcome: 'deny', status: 403, reason: 'no_credential', clearHandoffState: state }
		}
		const cookieName = handoffCookieName(state)
		const verifier = cookieName === null ? null : readCookie(request.headers.get('Cookie'), cookieName)
		// Through `callIam` like every other IAM call, so an unreachable service is a 503 whatever kind
		// of error the injected gateway happened to throw. `authorize`'s outer catch maps the rest.
		const redeem = (presented: string) =>
			this.callIam(
				'exchangeAuthCode',
				() => this.options.iam.exchangeAuthCode({ app: audienceOf(resolved.app), code, verifier: presented, requestId: request.requestId }),
			)
		if (verifier === null) {
			// This browser did not start the sign-in the code belongs to. The code is spent, so whoever started it cannot
			// redeem it from the address this browser shows (ADR-0067 §3).
			await redeem(unmatchedVerifier())
			return { outcome: 'deny', status: 403, reason: 'invalid_session', clearHandoffState: state }
		}
		const result = await redeem(verifier)
		// IAM binds a code to its audience only, which several dev sandbox entries share: the return must be this host.
		if (!result.ok || !returnsToHost(resolved.app, request.url, result.returnUrl)) {
			return { outcome: 'deny', status: 403, reason: 'invalid_session', clearHandoffState: state }
		}
		return { outcome: 'handoff', status: 302, location: result.returnUrl, session: result.session, expiresAt: result.expiresAt, handoffState: state }
	}

	/**
	 * Sign the browser out of this host (ADR-0067 §5). Called for the reserved sign-out path only, BEFORE the endpoint
	 * is planned, for any entry and any session. It drops this session's cached token, so the next request re-mints
	 * from IAM, which has revoked the session by then or still holds it; the cookie itself is cleared by the response.
	 *
	 * Admission is `Sec-Fetch-Site: same-origin`, absent included: the request changes state, and another page must not
	 * sign a person out, as for a session request that is not a `GET` (ADR-0022 rule 3, step 6).
	 */
	signOut(resolved: ResolvedApp, request: ForwardedRequest): Decision {
		if (request.method !== 'GET') {
			return { outcome: 'deny', status: 403, reason: 'no_endpoint' }
		}
		if (request.headers.get(FETCH_SITE_HEADER) !== 'same-origin') {
			return { outcome: 'deny', status: 403, reason: 'cross_site' }
		}
		const app = resolved.app
		const returnTo = request.url.searchParams.get(LOGIN_REDIRECT_PARAM)
		const target = returnTo === null ? null : sameOriginTarget(new URL(`${app.scheme}://${request.url.host}`).origin, returnTo)
		if (target === null) {
			return { outcome: 'deny', status: 400, reason: 'bad_redirect' }
		}
		const session = readCookie(request.headers.get('Cookie'), SESSION_COOKIE)
		if (session !== null) {
			this.cache?.delete(cacheKey(app.id, 'session', session))
		}
		const everywhere = request.url.searchParams.get(SIGNOUT_EVERYWHERE_PARAM) === '1'
		// Ending the IAM login goes through its confirmation form: a GET here must not end it (logout CSRF).
		const release = new URL(everywhere ? IAM_LOGOUT_PATH : SIGNOUT_RELEASE_PATH, this.options.issuer.replace(/\/+$/, ''))
		release.searchParams.set('app', audienceOf(app))
		release.searchParams.set(LOGIN_REDIRECT_PARAM, target)
		return { outcome: 'signout', status: 302, location: release.toString() }
	}

	private async loginDecision(
		app: ProxyApp,
		request: ForwardedRequest,
		reason: SessionFailureReason,
	): Promise<Extract<Decision, { outcome: 'login' }>> {
		const handoff = await createHandoffAttempt()
		return {
			outcome: 'login',
			status: isDocumentNavigation(request.headers) ? 302 : 401,
			location: this.loginUrl(app, request.url, signInLocale(request.headers), handoff),
			reason,
			handoff,
		}
	}

	/**
	 * Where to send the browser to log in, returning to the originally requested URL afterwards.
	 *
	 * The scheme comes from the MANIFEST, not from the forwarded request: behind a TLS-terminating
	 * balancer the proxy is reached over plain HTTP and `X-Forwarded-Proto` says so, which would send
	 * the browser back to an `http://` URL for an origin only served over `https://`.
	 *
	 * `locale` is the language the application left for this browser on its host (`signInLocale`), passed on as IAM's
	 * `?locale=` so the first sign-in page speaks it. It picks IAM's words only: the decision, the return URL and the
	 * handoff are the same without it.
	 */
	private loginUrl(app: ProxyApp, url: URL, locale: Locale | null, handoff: HandoffAttempt): string {
		const target = new URL(url)
		target.protocol = `${app.scheme}:`
		// `readProxyEnv` already reduces the issuer to an origin; this covers a composition root that
		// does not go through it (the Cloudflare Worker reads its env directly).
		const issuer = this.options.issuer.replace(/\/+$/, '')
		const login = new URL('/auth/login', issuer)
		login.searchParams.set('app', audienceOf(app))
		login.searchParams.set(LOGIN_REDIRECT_PARAM, target.toString())
		if (locale !== null) {
			login.searchParams.set(LOCALE_PARAM, locale)
		}
		setHandoffParams(login, handoff)
		return login.toString()
	}
}

/**
 * The `Access-Control-Allow-Origin` a request from `origin` gets on `row`: `*` on a row open to any origin, the origin
 * itself when the row takes the environment's list and the entry lists it, and `null` otherwise. An installation row
 * has no cross-origin form.
 */
function admittedOrigin(app: ProxyApp, row: ManifestEndpointRow, origin: string): string | null {
	const form = 'crossOrigin' in row ? row.crossOrigin : undefined
	if (form === 'any') {
		return '*'
	}
	return form === 'environment' && isApplicationEntry(app) && (app.crossOrigins ?? []).includes(origin) ? origin : null
}

/**
 * The language an application left for this browser in `LOCALE_COOKIE` on its own host, or null for none or for a
 * value IAM does not speak. A client can set it, which is why it only ever picks words on IAM's sign-in page.
 */
function signInLocale(headers: Headers): Locale | null {
	const value = readCookie(headers.get('Cookie'), LOCALE_COOKIE)
	return isLocale(value) ? value : null
}

/** Whether a redeemed code's return URL is on the host the callback arrived at, and that host is one of the entry's. */
function returnsToHost(app: ProxyApp, callback: URL, returnUrl: string): boolean {
	const target = URL.canParse(returnUrl) ? new URL(returnUrl) : null
	return target !== null && target.hostname === callback.hostname && app.hosts.includes(target.hostname)
}

function invalidKey(): Denial {
	return { outcome: 'deny', status: 401, reason: 'invalid_key' }
}

/**
 * The resource of a row's non-`px_` bearer: an installation row that admits `oauth`, with its scopes, or an application
 * row that lists `agent`, at the request's host. `null` for any other row, and `unregistered` when the entry has no
 * resource there.
 */
function bearerBindingOf(
	app: ProxyApp,
	row: ManifestEndpointRow,
	callers: readonly TokenCaller[],
	url: URL,
	issuer: string,
): BearerBinding | null | 'unregistered' {
	if (isApplicationEntry(app)) {
		if (!callers.includes(AGENT_CALLER)) {
			return null
		}
		// An origin that forms no resource (an `http` scheme off loopback) serves no agent; a person's session still works.
		const resource = agentResourceOf(app, url, issuer)
		return resource === null ? null : { kind: 'agent', resource }
	}
	const required = 'oauth' in row ? row.oauth : null
	if (required === null) {
		return null
	}
	const resource = oauthResourceOfRow(app, row)
	return resource === null ? 'unregistered' : { kind: 'oauth', resource, scopes: required.scopes }
}

/**
 * A refused `px_` key on a row that admits `oauth` or lists `agent` still tells an OAuth client where the resource's
 * metadata is (RFC 6750 §3): a 401 as `invalid_token`, a 403 with no error code. Status and reason stay those of the key.
 */
function withBearerChallenge(denial: Denial, binding: BearerBinding | null): Denial {
	if (binding === null || (denial.status !== 401 && denial.status !== 403)) {
		return denial
	}
	const challenge: OAuthBearerChallenge = { resource_metadata: binding.resource.resourceMetadata }
	return { ...denial, challenge: denial.status === 401 ? { ...challenge, error: 'invalid_token' } : challenge }
}

/**
 * An agent's token on a kind its scope does not admit: 403 `scope`, with the scope that would admit it as an
 * `insufficient_scope` challenge (RFC 6750 §3.1) that keeps the grant's narrowing, or a plain challenge for a kind no scope admits (an SPA).
 */
function scopeDenial(kind: string, binding: BearerBinding | null, within: Scope | null): Denial {
	const denial: Denial = { outcome: 'deny', status: 403, reason: 'scope' }
	const needed = AGENT_SCOPE_MODES.find((mode) => agentScopeAdmits(mode, kind))
	if (binding === null || needed === undefined) {
		return withBearerChallenge(denial, binding)
	}
	return {
		...denial,
		challenge: { resource_metadata: binding.resource.resourceMetadata, error: 'insufficient_scope', scope: agentScopeToken({ mode: needed, within }) },
	}
}

/** The media types a browser sends from any page without a CORS preflight, which therefore carry no origin check of their own. */
const PREFLIGHTLESS_TYPES: readonly string[] = [FORM_MULTIPART_TYPE, FORM_URLENCODED_TYPE]

/**
 * An anonymous body a browser sends without a preflight is admitted only from the application's own origin or one the
 * row admits (ADR-0022 "Cross-origin endpoints", the browser admission matrix): a multipart form, and a public
 * procedure's multipart or urlencoded body. The proxy refuses at the request what it refuses at the preflight of a JSON
 * body. A request without `Origin` is no browser's cross-origin request; `Origin: null` names no origin and is refused.
 */
function admitFormOrigin(app: ProxyApp, row: ManifestEndpointRow, request: ForwardedRequest, crossOrigin: string | null): Denial | null {
	const origin = request.headers.get(ORIGIN_HEADER)
	if (origin === null || crossOrigin !== null || !preflightless(row, request.headers)) {
		return null
	}
	return origin === `${app.scheme}://${request.url.host}` ? null : { outcome: 'deny', status: 403, reason: 'cross_origin' }
}

/** A form that takes files (whatever this request sends), or a public procedure's request of a preflightless type. */
function preflightless(row: ManifestEndpointRow, headers: Headers): boolean {
	if (row.kind === 'form') {
		return row.admission?.contentTypes.includes(FORM_MULTIPART_TYPE) ?? false
	}
	return row.kind === 'public' && PREFLIGHTLESS_TYPES.includes(mediaTypeOf(headers))
}

function mediaTypeOf(headers: Headers): string {
	return headers.get('Content-Type')?.split(';')[0]?.trim().toLowerCase() ?? ''
}

/** An endpoint that admits a body admits only its declared media types (ADR-0022 rule 3, admission). */
function admitBody(row: ManifestEndpointRow, headers: Headers): Denial | null {
	if (row.admission === null) {
		return null
	}
	return row.admission.contentTypes.includes(mediaTypeOf(headers)) ? null : { outcome: 'deny', status: 400, reason: 'content_type' }
}

/**
 * Is this a top-level document navigation — the one caller a 302 actually helps?
 *
 * A redirect is not a neutral way to say "sign in". A cross-origin bounce to IAM is something a
 * page's `fetch` cannot follow, so the console sees an opaque network failure instead of a sign-in;
 * and a 302 destroys the request it answers, turning an in-flight POST into a bodyless GET — the same
 * argument ADR-0022 makes for handing over a session rather than a bare token.
 *
 * **`Sec-Fetch-Mode` is the signal, not `Accept`.** It is written by the browser and not by the page:
 * `Sec-` is a forbidden header PREFIX, so `fetch`/XHR cannot set it, and only a document or frame
 * navigation carries `navigate` — `fetch()` and XHR emit `cors` / `same-origin` / `no-cors`. `Accept:
 * text/html` (what the deleted SDK's `wantsHtml` used) is an ordinary header: any XHR may send it and
 * a navigation may omit it, so it would let the CALLER pick the answer shape instead of describing
 * what the caller is.
 *
 * **Absent → 302**, the answer this proxy has always given. A client old enough to omit the header is
 * overwhelmingly a browser navigating, and a JSON body is unusable to one; a non-browser client that
 * sends no `Sec-Fetch-Mode` is no worse off than before this distinction existed.
 */
function isDocumentNavigation(headers: Headers): boolean {
	const mode = headers.get(FETCH_MODE_HEADER)
	return mode === null || mode === '' || mode === 'navigate'
}

/**
 * The `Authorization` of an anonymous request goes on only on a `protocol` row, whose receiver authenticates the caller
 * itself (ADR-0069: the ops key reaches framework code only), and on a webhook row that forwards it, never with a
 * platform key. The proxy reads no credential from it either way: no key lookup, no session.
 */
function forwardsAuthorization(row: ManifestEndpointRow, request: ForwardedRequest): boolean {
	const authorization = request.headers.get('Authorization')
	if (authorization === null) return false
	if (row.kind === 'protocol') return true
	return 'authorization' in row && row.authorization === 'forward' && !carriesPlatformKey(authorization, API_KEY_PREFIX)
}
