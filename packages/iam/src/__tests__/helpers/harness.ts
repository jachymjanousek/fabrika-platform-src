import { accessTokenPayload, buildAccessClaims, isWorkloadKind, TOKEN_ALG } from '@fabrika/auth-core'
import type { EmailSender } from '@fabrika/email'
import { PASSWORD_MIN_LENGTH_FLOOR } from '@fabrika/iam-contract'
import type { SqlDatabase, SqlQueryResult, SqlRunResult, SqlStatement } from '@fabrika/platform'
import { Database, type SQLQueryBindings } from 'bun:sqlite'
import { exportJWK, generateKeyPair } from 'jose'
import { type AuthenticationMethod, createIamRepositories, type IamRepositories, type RequestClient } from '../../db'
import { normalizeEmailIdentity } from '../../email-identity'
import type { OAuthConfig } from '../../oauth-config'
import { OidcClient, type OidcMetadata } from '../../oidc'
import { DEFAULT_OIDC_SESSION_HOURS } from '../../oidc-session'
import { type PasswordHasher, WebCryptoPasswordHasher } from '../../password-crypto'
import { DEFAULT_AUTH_LOG_RETENTION_DAYS, type Retention } from '../../retention'
import { hashToken } from '../../secret'
import { type Config, DEFAULT_ADMIN_AUDIENCES, platformAudiencesFor, type Services } from '../../services'
import { getSigner } from '../../signing'
import { allMigrations } from './migrations'

/**
 * Shared test harness for the worker's auth/admin flows. Stands up:
 *   - a real in-memory `bun:sqlite` DB with the production migration applied,
 *     wrapped in a small `SqlDatabase` adapter so the repository capabilities run
 *     through the same port they use for D1 (mirrors the schema.test.ts pattern);
 *   - `signSession`, minting a real `px_session` SSO session for a seeded principal;
 *   - `adminToken`, signing the proxy token Control's console gateway forwards to `/admin/*`;
 *   - `makeServices({ environment, human, bootstrapAdmins, oidc })` assembling a
 *     plain native `Services`.
 *
 * Nothing here mocks the modules under test — the SQL runs against the real schema.
 */

/** Offline OIDC discovery metadata for the harness default client (no network in tests). */
export const HARNESS_OIDC_METADATA: OidcMetadata = {
	issuer: 'https://idp.test',
	authorizationEndpoint: 'https://idp.test/authorize',
	tokenEndpoint: 'https://idp.test/token',
	jwksUri: 'https://idp.test/jwks',
}

// ── `SqlDatabase` adapter over bun:sqlite ─────────────────────────────────────
// Repositories use the async SQL port (`prepare().bind().first()/.all()/.run()` and `batch()`) — the
// same surface a real `D1Database` satisfies structurally. bun:sqlite is synchronous, so we wrap
// it. Implementing the PORT (not D1) is deliberate: the tests then exercise exactly what a future
// Postgres driver has to provide, and nothing more. Typed end-to-end (the bun `Statement<ReturnType>`
// generic carries the row type through), so no casts.

class TestSqlStatement implements SqlStatement {
	private params: SQLQueryBindings[] = []

	constructor(private readonly db: Database, private readonly sql: string) {}

	bind(...values: unknown[]): SqlStatement {
		const next = new TestSqlStatement(this.db, this.sql)
		next.params = values.map((v) => toBinding(v))
		return next
	}

	first<T = Record<string, unknown>>(): Promise<T | null> {
		const row = this.db.query<T, SQLQueryBindings[]>(this.sql).get(...this.params)
		return Promise.resolve(row)
	}

	all<T = Record<string, unknown>>(): Promise<SqlQueryResult<T>> {
		return Promise.resolve(this.allSync<T>())
	}

	allSync<T>(): SqlQueryResult<T> {
		const results = this.db.query<T, SQLQueryBindings[]>(this.sql).all(...this.params)
		return { results }
	}

	run(): Promise<SqlRunResult> {
		const changes = this.db.query<Record<string, unknown>, SQLQueryBindings[]>(this.sql).run(...this.params)
		return Promise.resolve({ meta: { changes: changes.changes } })
	}
}

export class TestSqlDatabase implements SqlDatabase {
	constructor(private readonly db: Database) {}

	prepare(query: string): SqlStatement {
		return new TestSqlStatement(this.db, query)
	}

	async batch<T = Record<string, unknown>>(statements: SqlStatement[]): Promise<SqlQueryResult<T>[]> {
		const out: SqlQueryResult<T>[] = []
		this.db.run('BEGIN')
		try {
			for (const stmt of statements) {
				if (!(stmt instanceof TestSqlStatement)) throw new Error('Expected a statement from this SQLite adapter')
				out.push(stmt.allSync<T>())
			}
			this.db.run('COMMIT')
		} catch (err) {
			this.db.run('ROLLBACK')
			throw err
		}
		return out
	}
}

/** Coerce a bound value into a bun:sqlite-acceptable binding (no `as`). */
function toBinding(value: unknown): SQLQueryBindings {
	if (
		value === null
		|| typeof value === 'string'
		|| typeof value === 'number'
		|| typeof value === 'bigint'
		|| typeof value === 'boolean'
	) {
		return value
	}
	if (value === undefined) {
		return null
	}
	throw new Error(`unsupported bind value of type ${typeof value}`)
}

// ── DB + services assembly ────────────────────────────────────────────────────

const { privateKey: testSigningKey } = await generateKeyPair(TOKEN_ALG, { extractable: true })

/** A per-run durable signing key set, so a `stage` env can verify the bearer `adminToken` signs. */
export const TEST_SIGNING_KEYS = JSON.stringify([await exportJWK(testSigningKey)])

/** The signer half of a `stage` env that verifies `adminToken`. */
export const TEST_SIGNING_ENV = { FABRIKA_IAM_SIGNING_KEYS: TEST_SIGNING_KEYS, ENVIRONMENT: 'stage' }

/** The console gateway's app id — the default admin audience (`DEFAULT_ADMIN_AUDIENCES`). */
/** A request whose origin the ingress did not see: what a test that is not about the client records. */
export const NO_CLIENT: RequestClient = { ip: null, userAgent: null }

export const CONSOLE_APP = 'vozka'

const migration = allMigrations()

export interface Harness {
	/** Raw sqlite connection — seed rows directly with `.run(...)`. */
	sqlite: Database
	/** Production persistence capabilities over the in-memory sqlite. */
	repositories: IamRepositories
	/**
	 * Create an active SSO session for a principal and return the plaintext `px_session` cookie value
	 * (the native admin/auth credential). Mirrors what `/auth/callback` does after a successful login.
	 */
	signSession(principalId: string, options?: SignSessionOptions): Promise<string>
	/**
	 * Sign the proxy token Control's console gateway forwards to `/admin/*` as a bearer, for a seeded
	 * principal. It carries no `perms`: IAM resolves the admin's permissions live.
	 */
	adminToken(principalId: string, options?: AdminTokenOptions): Promise<string>
	/** Build a native `Services` for the given environment + config. */
	makeServices(options?: MakeServicesOptions): Services
}

export interface SignSessionOptions {
	/** IdP `sub` recorded on the session row. Explicit `null` for a password session, which has none. */
	idpSub?: string | null
	/** Verified email recorded on the session row. */
	email?: string
	/** Absolute expiry (unix seconds); defaults to 1h out. */
	expiresAt?: number
	authenticationMethod?: AuthenticationMethod
}

export interface AdminTokenOptions {
	/** The `iss` the verifying IAM expects. Defaults to `makeServices`' default issuer. */
	issuer?: string
	/** The token's audience. Defaults to the console gateway. */
	app?: string
	/** Minted from a signed-in session, as the console's token is. Defaults to true; false is a key's token. */
	session?: boolean
}

export interface MakeServicesOptions {
	/** ENVIRONMENT value (e.g. 'local', 'stage'). Defaults to 'local'. */
	environment?: string
	/** Enable the explicit local-only human login bypass. */
	localDevLogin?: boolean
	/** IAM_BOOTSTRAP_ADMINS emails. Defaults to empty. */
	bootstrapAdmins?: ReadonlySet<string>
	/** App ids whose proxy token may administer (`ADMIN_AUDIENCES`). Defaults to the console gateway. */
	adminAudiences?: ReadonlySet<string>
	/** App ids whose tokens carry cross-app grants and the bootstrap admin. Defaults to the production registry. */
	platformAudiences?: ReadonlySet<string>
	/** Central human-admission allowlist. Defaults to `{ emailDomains: ['contember.com'], emails: [] }`. */
	human?: { emailDomains?: readonly string[]; emails?: readonly string[] }
	/** OIDC client. Defaults to one with injected (offline) discovery metadata; tests override for the callback flow. */
	oidc?: OidcClient
	/** Independent auth method switches. Defaults to the legacy OIDC-only mode. */
	authentication?: { oidc: boolean; password: boolean; emailCode?: boolean }
	/** How long an OIDC login is usable after its sign-in, in seconds. Defaults to IAM's 12 hours. */
	oidcSessionCapSeconds?: number
	passwordHasher?: PasswordHasher
	/** The lowest minimum password length an administrator may set. Defaults to the Bun runtime's. */
	passwordMinLengthFloor?: number
	email?: EmailSender | null
	/** IAM's own origin (token `iss` + OIDC redirect base). */
	issuer?: string
	/** The OAuth authorization server config (`OAUTH_CONFIG`). Defaults to off. */
	oauth?: OAuthConfig | null
	/** `auth_log` and `audit_events` retention. Defaults to IAM's: 30 days, audit kept. */
	retention?: Retention
	/** `FABRIKA_IAM_DATA_KEY`, parsed. Defaults to none, which leaves TOTP enrolment unavailable. */
	dataKey?: Uint8Array<ArrayBuffer> | null
}

/**
 * Assemble a native `Services` over ANY repository set — the same body `createHarness` uses, exposed
 * so a Postgres-backed suite can drive the same code paths against a real database.
 */
const DEFAULT_ISSUER = 'http://localhost:18191'

export function makeServicesFor(repositories: IamRepositories, options: MakeServicesOptions = {}): Services {
	const issuer = options.issuer ?? DEFAULT_ISSUER
	const environment = options.environment ?? 'local'
	const config: Config = {
		human: {
			emailDomains: options.human?.emailDomains ?? ['contember.com'],
			emails: options.human?.emails ?? [],
		},
		bootstrapAdmins: new Set([...(options.bootstrapAdmins ?? [])].map(normalizeEmailIdentity)),
		adminAudiences: options.adminAudiences ?? DEFAULT_ADMIN_AUDIENCES,
		platformAudiences: options.platformAudiences ?? platformAudiencesFor(options.adminAudiences ?? DEFAULT_ADMIN_AUDIENCES),
		environment,
		localDevLogin: environment === 'local' && options.localDevLogin === true,
		authentication: {
			oidc: {
				enabled: options.authentication?.oidc ?? true,
				sessionCapSeconds: options.oidcSessionCapSeconds ?? DEFAULT_OIDC_SESSION_HOURS * 3600,
			},
			password: { enabled: options.authentication?.password ?? false, minLengthFloor: options.passwordMinLengthFloor ?? PASSWORD_MIN_LENGTH_FLOOR },
			emailCode: { enabled: options.authentication?.emailCode ?? false },
		},
		oauth: options.oauth ?? null,
		retention: options.retention ?? { authLogDays: DEFAULT_AUTH_LOG_RETENTION_DAYS, auditDays: null },
		issuer,
	}
	return {
		repositories,
		oidc: options.authentication?.oidc === false ? null : options.oidc ?? new OidcClient(
			{
				issuer: 'https://idp.test',
				clientId: 'dummy',
				clientSecret: 'dummy',
				redirectUri: `${issuer}/auth/callback`,
				scopes: '',
				requireVerifiedEmail: true,
			},
			{ metadata: HARNESS_OIDC_METADATA },
		),
		passwordHasher: options.passwordHasher ?? new WebCryptoPasswordHasher(),
		email: options.email ?? null,
		dataKey: options.dataKey ?? null,
		config,
	}
}

/** Stand up a fresh in-memory DB + helpers. Call once per test for isolation. */
/** `Harness.adminToken` over any repositories — so a test can drive the admin surface on Postgres too. */
export async function adminTokenFor(repositories: IamRepositories, principalId: string, options: AdminTokenOptions = {}): Promise<string> {
	const principal = await repositories.principals.getPrincipalById(principalId)
	if (principal === null) {
		throw new Error(`adminToken: no principal ${principalId}`)
	}
	const issuedAt = Math.floor(Date.now() / 1000)
	const signer = await getSigner(TEST_SIGNING_ENV)
	return signer.sign(accessTokenPayload(
		buildAccessClaims({
			iss: options.issuer ?? DEFAULT_ISSUER,
			app: options.app ?? CONSOLE_APP,
			subject: principal.id,
			type: principal.type,
			label: principal.label,
			...(options.session === false || isWorkloadKind(principal.type) ? {} : { session: true }),
			permissions: [],
			issuedAt,
			expiresAt: issuedAt + 300,
		}),
		'entries',
	))
}

/** A harness over a fresh in-memory database with `schema` applied: every shipped migration by default. */
export function createHarness(schema = migration): Harness {
	const sqlite = new Database(':memory:')
	sqlite.exec('PRAGMA foreign_keys = ON')
	sqlite.exec(schema)
	const repositories = createIamRepositories(new TestSqlDatabase(sqlite))

	function makeServices(options: MakeServicesOptions = {}): Services {
		return makeServicesFor(repositories, options)
	}

	async function signSession(principalId: string, options: SignSessionOptions = {}): Promise<string> {
		const token = nextId('sess')
		await repositories.sessions.createSession({
			tokenHash: await hashToken(token),
			principalId,
			idpSub: options.idpSub === undefined ? `idp-${principalId}` : options.idpSub,
			email: options.email ?? 'admin@example.com',
			authenticationMethod: options.authenticationMethod,
			expiresAt: options.expiresAt ?? Math.floor(Date.now() / 1000) + 3600,
		})
		return token
	}

	function adminToken(principalId: string, options: AdminTokenOptions = {}): Promise<string> {
		return adminTokenFor(repositories, principalId, options)
	}

	return { sqlite, repositories, signSession, adminToken, makeServices }
}

// ── Seeding helpers (direct INSERTs against the real schema) ──────────────────

let seq = 0
function nextId(prefix: string): string {
	seq += 1
	return `${prefix}-${seq}`
}

/**
 * `created_at` has no DDL default any more (`unixepoch()` is SQLite-only — see the header of
 * `migrations/0001_init.sql`), so every INSERT must bind it, these seeds included. Tests that
 * care about a specific creation time pass `createdAt`; the rest get "now".
 */
function nowSeconds(): number {
	return Math.floor(Date.now() / 1000)
}

export interface SeedUserOptions {
	/** Access `sub`. Null → an unclaimed invite. */
	sub?: string | null
	email: string
	label?: string
	disabled?: boolean
	/** `created_at` in unix seconds; defaults to now. */
	createdAt?: number
}

/** Insert a user principal; returns its id. */
export function seedUser(sqlite: Database, options: SeedUserOptions): string {
	const id = nextId('user')
	const createdAt = options.createdAt ?? nowSeconds()
	const externalId = options.sub ?? null
	sqlite.run(
		'INSERT INTO principals (id, type, external_id, email, label, disabled_at, activated_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
		[
			id,
			'user',
			externalId,
			options.email,
			options.label ?? options.email,
			options.disabled ? 1 : null,
			externalId === null ? null : createdAt,
			createdAt,
		],
	)
	return id
}

export interface SeedServiceOptions {
	/** Access `common_name` (the service token Client ID). */
	commonName: string
	label?: string
	disabled?: boolean
	/** `created_at` in unix seconds; defaults to now. */
	createdAt?: number
}

/** Insert a service principal; returns its id. */
export function seedService(sqlite: Database, options: SeedServiceOptions): string {
	const id = nextId('svc')
	const createdAt = options.createdAt ?? nowSeconds()
	sqlite.run(
		'INSERT INTO principals (id, type, external_id, email, label, disabled_at, activated_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
		[
			id,
			'service',
			options.commonName,
			null,
			options.label ?? options.commonName,
			options.disabled ? 1 : null,
			createdAt,
			createdAt,
		],
	)
	return id
}

/** A flat scope coordinate for seeding ({ type, value }); null = global. */
export interface SeedScope {
	type: string
	value: string
}

/**
 * Insert a ROLE-BASED grant for a principal; returns its id. `scope` null → global,
 * `app` null → all apps (cross-app). The grant carries a named `roleKey` (the common
 * case in these tests); use `seedInlineGrant` for an inline action-pattern set.
 */
export function seedGrant(
	sqlite: Database,
	principalId: string,
	roleKey: string,
	scope: SeedScope | null = null,
	app: string | null = null,
): string {
	const id = nextId('grant')
	sqlite.run(
		'INSERT INTO grants (id, principal_id, role_key, scope_type, scope_value, app, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
		[id, principalId, roleKey, scope?.type ?? null, scope?.value ?? null, app, nowSeconds()],
	)
	return id
}

/** Insert an INLINE grant (an action-pattern set, no role) for a principal; returns its id. */
export function seedInlineGrant(
	sqlite: Database,
	principalId: string,
	permissions: string[],
	scope: SeedScope | null = null,
	app: string | null = null,
): string {
	const id = nextId('grant')
	sqlite.run(
		'INSERT INTO grants (id, principal_id, permissions, scope_type, scope_value, app, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
		[id, principalId, JSON.stringify(permissions), scope?.type ?? null, scope?.value ?? null, app, nowSeconds()],
	)
	return id
}

/** Insert a role row for an app (origin 'app' by default); returns its (app, role_key). */
export function seedRole(
	sqlite: Database,
	app: string,
	roleKey: string,
	permissions: string[],
	options: { name?: string; description?: string | null; origin?: 'app' | 'custom' } = {},
): void {
	sqlite.run(
		'INSERT INTO roles (app, role_key, name, description, permissions, origin, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
		[app, roleKey, options.name ?? roleKey, options.description ?? null, JSON.stringify(permissions), options.origin ?? 'app', nowSeconds()],
	)
}

/** Insert an action-catalog row for an app. */
export function seedAppAction(sqlite: Database, app: string, action: string, description: string | null = null): void {
	sqlite.run('INSERT INTO app_actions (app, action, description) VALUES (?, ?, ?)', [app, action, description])
}

/** Insert a scope-dimension row for an app. */
export function seedAppScope(sqlite: Database, app: string, scopeType: string, label: string | null = null): void {
	sqlite.run('INSERT INTO app_scopes (app, scope_type, label) VALUES (?, ?, ?)', [app, scopeType, label])
}
