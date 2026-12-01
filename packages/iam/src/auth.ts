import {
	type AccessTokenClaims,
	type AgentActClaims,
	API_KEY_PREFIX,
	isWorkloadKind,
	type PermissionEntry,
	type PrincipalType,
	type TokenPrincipalType,
} from '@fabrika/auth-core'
import type { SignedInSessionRow } from './db'
import type { Env } from './env'
import { hashToken, timingSafeEqualHex } from './secret'
import type { Config, Services } from './services'
import { getSigner, verifyAccessToken, verifyResourceAccessToken } from './signing'
import { resolveCredential } from './tokens'

/** Fixed identity of the local-dev login (`LOCAL_DEV_LOGIN`, `auth/login.ts`). */
export const LOCAL_DEV_ADMIN_ID = 'local-dev-admin'
export const LOCAL_DEV_ADMIN_EMAIL = 'admin@local.test'

/**
 * May this session still be used at `now` (unix seconds), given what the installation enables NOW?
 *
 * **Checked at USE, not at creation, and that is the point.** Turning a method off changes what the
 * next login may do and nothing about what was already issued. Sessions live 30 days, so an
 * installation that moved to password-only kept honouring every OIDC login for a month — and, for the
 * bypass, every one of those is a global admin.
 *
 * An OIDC login is usable for `sessionCapSeconds` after it signed in; then the provider is asked again, so a person
 * blocked there loses access within the cap. Measured here, from the login's sign-in, so it also ends logins issued
 * before the cap was lowered, and the app sessions derived from them.
 *
 * The bypass carries `local_dev` as its own method rather than an exemption
 * here, so this stays a total function over the enum: a method added later has to answer the question.
 */
export function sessionUsable(
	session: Pick<SignedInSessionRow, 'authentication_method' | 'expires_at' | 'signed_in_at'>,
	config: Pick<Config, 'authentication' | 'localDevLogin'>,
	now: number,
): boolean {
	switch (session.authentication_method) {
		case 'oidc':
			return config.authentication.oidc.enabled && now < sessionEndsAt(session, config)
		case 'password':
			return config.authentication.password.enabled
		case 'email_code':
			return config.authentication.emailCode.enabled
		case 'local_dev':
			return config.localDevLogin
		// No person can enable this method for themselves; the session lookup already refuses a revoked terminal.
		case 'terminal_assertion':
			return true
	}
}

/** When a session ends by its own clock: its expiry, or earlier for an OIDC login, its sign-in plus the installation's cap. */
export function sessionEndsAt(
	session: Pick<SignedInSessionRow, 'authentication_method' | 'expires_at' | 'signed_in_at'>,
	config: Pick<Config, 'authentication'>,
): number {
	return session.authentication_method === 'oidc'
		? Math.min(session.expires_at, session.signed_in_at + config.authentication.oidc.sessionCapSeconds)
		: session.expires_at
}

/**
 * Fixed identity for the SEEDED PROVISIONING KEY below. A stable `service` principal with this id is
 * seeded into `principals` (migration `0001_init.sql`) so the audit the provisioning
 * key drives (e.g. `iam.app.schema.reconcile`) resolves its `principal_id` FK — the prod-applied analog
 * of the dev admin's `seed.dev.sql` row.
 */
export const PROVISIONING_ADMIN_ID = 'provisioning-admin'

// ── Native caller resolution (IAM-native credentials, no Cloudflare Access) ──────────────
//
// Resolve the CALLER for the management RPCs (`issueKey`/`revokeKey`/`listPrincipals`)
// and the admin gate from an IAM-native credential the SDK forwards — a `px_token` access JWT
// (verified against our OWN signing keys) or an opaque `px_` key (resolved via the same
// `resolveCredential` core as `mintFromKey`). There is no Cloudflare Access JWT anymore.

/** The resolved caller. `type` is absent for an ANONYMOUS credential (a share link). */
export interface ResolvedCaller<T extends TokenPrincipalType = PrincipalType> {
	id: string
	type?: T
	label: string | null
	permissions: PermissionEntry[]
	/** The terminal of a person's session token asserted on one (ADR-0067): its `terminal` claim's principal id. */
	terminal?: string
	/**
	 * A person's own session token at a console audience, as the admin path counts one (ADR-0083 §6): a user signed in,
	 * through no OAuth client, no link and no terminal. Never a key.
	 */
	person?: true
	/** The agent a person's token acts for (ADR-0090): its `act` claim, so an operation can hold the agent to its scope. */
	act?: AgentActClaims
}

type CallerRefusal = { ok: false; reason: 'missing_token' | 'invalid_token' | 'unknown_principal' | 'disabled' }

export type CallerResolution<T extends TokenPrincipalType = PrincipalType> =
	| { ok: true; caller: ResolvedCaller<T>; verifiedApp: string }
	| CallerRefusal

type CallerEnv = Pick<Env, 'FABRIKA_IAM_SIGNING_KEYS' | 'FABRIKA_IAM_PROVISIONING_KEY' | 'ENVIRONMENT'>
type CallerInput = { app: string; credential: string | null; requestId: string }

const INVALID_TOKEN: CallerRefusal = { ok: false, reason: 'invalid_token' }

/**
 * The caller of a management or membership operation. A workload key or token calls none: it only mints for its own
 * application (a job's link operations resolve through `resolveLinkCaller`).
 */
export async function resolveCaller(services: Services, env: CallerEnv, input: CallerInput): Promise<CallerResolution> {
	const resolution = await resolveAnyCaller(services, env, input)
	if (!resolution.ok) {
		return resolution
	}
	const { type, ...caller } = resolution.caller
	if (isWorkloadKind(type)) {
		return INVALID_TOKEN
	}
	return { ok: true, caller: { ...caller, ...(type === undefined ? {} : { type }) }, verifiedApp: resolution.verifiedApp }
}

/**
 * The caller of `issueLink` or `revokeLink`: a member caller, or a job (`type: 'job'`), which IAM then holds to the link
 * mount its current declaration names. A webhook, a public procedure or a connector key calls neither.
 */
export async function resolveLinkCaller(services: Services, env: CallerEnv, input: CallerInput): Promise<CallerResolution<PrincipalType | 'job'>> {
	const resolution = await resolveAnyCaller(services, env, input)
	if (!resolution.ok) {
		return resolution
	}
	const { type, ...caller } = resolution.caller
	if (type === 'webhook' || type === 'public' || type === 'app') {
		return INVALID_TOKEN
	}
	return { ok: true, caller: { ...caller, ...(type === undefined ? {} : { type }) }, verifiedApp: resolution.verifiedApp }
}

async function resolveAnyCaller(services: Services, env: CallerEnv, input: CallerInput): Promise<CallerResolution<TokenPrincipalType>> {
	if (input.credential === null) {
		return { ok: false, reason: 'missing_token' }
	}

	// An opaque `px_` key → resolve its effective permissions (the same 2×2 as mintFromKey).
	if (input.credential.startsWith(API_KEY_PREFIX)) {
		const presentedHash = await hashToken(input.credential)

		// SEEDED PROVISIONING KEY. A single operator-generated `px_` held ONLY in env (never in the DB) —
		// the machine analog of the `IAM_BOOTSTRAP_ADMINS` email bootstrap. Checked BEFORE the DB lookup so
		// a fresh control plane can reconcile/issue before any DB-backed admin credential exists. Empty env
		// (the default) disables it. Compared by hash in constant time; resolves the seeded `provisioning-admin`
		// principal (`0001_init.sql`) so its audit FK holds.
		const provisioningKey = (env.FABRIKA_IAM_PROVISIONING_KEY ?? '').trim()
		if (provisioningKey !== '' && timingSafeEqualHex(presentedHash, await hashToken(provisioningKey))) {
			return {
				ok: true,
				caller: { id: PROVISIONING_ADMIN_ID, type: 'service', label: 'provisioning', permissions: [{ action: '*', scope: null, source: 'bootstrap' }] },
				verifiedApp: input.app,
			}
		}

		const cred = await services.repositories.credentials.getActiveCredentialByHash(presentedHash)
		if (!cred) {
			return INVALID_TOKEN
		}
		const eff = await resolveCredential(services, cred, input.app)
		if (!eff.ok) {
			// A credential presented to the wrong app is indistinguishable from one that does not exist.
			return { ok: false, reason: eff.reason === 'wrong_app' || eff.reason === 'issuer_unauthorized' ? 'invalid_token' : eff.reason }
		}
		return {
			ok: true,
			caller: { id: eff.subject, ...(eff.type === undefined ? {} : { type: eff.type }), label: eff.label, permissions: eff.permissions },
			// The credential's OWN app when it names one — `input.app` is caller-asserted, and after
			// SEC-2 there is a verified value to prefer. A cross-app credential has nothing to assert
			// with, so the caller's claim stands; `resolveCredential` has already bounded what that buys.
			verifiedApp: cred.app ?? input.app,
		}
	}

	// A `px_token` access JWT → verify against OUR OWN signing keys; `aud` IS the app id and `perms`
	// ARE the caller's resolved permissions for that app (the same snapshot the SDK's `can()` trusts).
	const signer = await getSigner(env)
	const claims = await verifyAccessToken(signer, input.credential, { issuer: services.config.issuer, audience: input.app })
	if (!claims) {
		return INVALID_TOKEN
	}
	return {
		ok: true,
		caller: {
			id: claims.sub,
			...(claims.ptype === undefined ? {} : { type: claims.ptype }),
			label: claims.label,
			permissions: claims.perms,
			...(claims.terminal === undefined ? {} : { terminal: claims.terminal.id }),
			...(isConsolePerson(services, claims) ? { person: true } : {}),
			...(claims.act === undefined ? {} : { act: claims.act }),
		},
		verifiedApp: claims.aud,
	}
}

/**
 * Whether a verified token is a person acting in the console: the admin path's rule (`resolveAdmin`), a session token at
 * a registered admin audience with no terminal, plus no OAuth or link claims.
 */
function isConsolePerson(services: Services, claims: AccessTokenClaims): boolean {
	return claims.session === true && claims.ptype === 'user' && claims.oauth === undefined && claims.link === undefined
		&& claims.terminal === undefined && services.config.adminAudiences.has(claims.aud)
}

/** A request authenticated before its token expired may finish, and audit, after it; one hour covers that. */
export const AUDIT_TOKEN_EXPIRY_GRACE_SECONDS = 60 * 60

/**
 * The app an `audit` event belongs to, read from the caller's own token rather than from the event: a
 * native access token's `aud`, or an OAuth resource token's signed `app`, and the agent a person's native token acts
 * for (`act`, ADR-0090). Null when neither verifies.
 * Signature, issuer and token kind are checked as strictly as anywhere; only `exp` gets
 * `AUDIT_TOKEN_EXPIRY_GRACE_SECONDS`, because this decides where an event is filed, never what is allowed.
 */
export async function verifiedTokenAuthor(
	services: Services,
	env: Pick<Env, 'FABRIKA_IAM_SIGNING_KEYS' | 'ENVIRONMENT'>,
	credential: string,
): Promise<{ app: string; act?: AgentActClaims } | null> {
	const signer = await getSigner(env)
	const opts = { issuer: services.config.issuer, expiryGraceSeconds: AUDIT_TOKEN_EXPIRY_GRACE_SECONDS }
	const native = await verifyAccessToken(signer, credential, opts)
	if (native !== null) {
		return native.act === undefined ? { app: native.aud } : { app: native.aud, act: native.act }
	}
	const resource = await verifyResourceAccessToken(signer, credential, opts)
	return resource?.oauth === undefined ? null : { app: resource.oauth.app }
}
