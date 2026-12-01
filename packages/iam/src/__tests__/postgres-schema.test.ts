// The Postgres port, proved end to end against a REAL Postgres.
//
// This is the acceptance test for `migrations-postgres/`: it applies the shipped files with the
// shipped runner and then drives the SAME `src/db.ts` the Worker uses — every method, unmodified —
// against the result. If the two migration sets ever diverge in a way that matters, a call in here
// fails; a schema that merely LOOKS equivalent is not what is being asserted.
//
// It also pins the three things that behave differently from D1 and cannot be discovered any other
// way: `auth_log.id` comes back as a STRING, the partial unique indexes still infer for `ON
// CONFLICT`, and the seconds-valued timestamp columns still come back as `number`.
//
// Skips cleanly (with a reason) when FABRIKA_TEST_POSTGRES_URL is unset — see helpers/postgres.ts.

import { accessTokenPayload, buildAccessClaims, REVOCATION_FEED_WINDOW_SECONDS } from '@fabrika/auth-core'
import { createBackgroundTasks, type PostgresDatabase } from '@fabrika/platform-node'
import { afterAll, beforeAll, describe, expect, test } from 'bun:test'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { createPostgresIamRepositories, type IamRepositories } from '../db'
import type { Env } from '../env'
import { prop } from '../json'
import { applyMigrations } from '../node/migrate'
import type { Runtime } from '../node/runtime'
import { createFetchHandler } from '../node/server'
import { pkceChallenge, randomToken } from '../oidc'
import { MINT_EXCHANGE_PATH, MINT_KEY_PATH, MINT_SESSION_PATH } from '../rpc-http'
import { hashToken } from '../secret'
import { getSigner } from '../signing'
import { createPostgres, hasPostgres, type PostgresFixture, skipReason } from './helpers/postgres'

if (!hasPostgres) {
	console.warn(`postgres-schema.test.ts ${skipReason}`)
}

let fixture: PostgresFixture | null = null
let raw: PostgresDatabase
let db: IamRepositories

beforeAll(async () => {
	if (!hasPostgres) {
		return
	}
	fixture = await createPostgres('iam')
	raw = fixture.db
	db = createPostgresIamRepositories(raw)
})

afterAll(async () => {
	await fixture?.close()
})

/** Remove everything a test may have written. `principals` cascades to grants/credentials/sessions. */
async function reset(): Promise<void> {
	for (
		const table of [
			'principal_email_claims',
			'password_action_tokens',
			'password_credentials',
			'password_accounts',
			'password_login_throttles',
			'auth_codes',
			'app_return_origins',
			'auth_log',
			'audit_events',
			'credential_grants',
			'credentials',
			'sessions',
			'grants',
			'principals',
			'roles',
			'app_actions',
			'app_scopes',
			'contract_apps',
			'app_link_mounts',
			'app_delegated_endpoints',
			'membership_scopes',
			'delegation_grants',
			'membership_invitations',
			'app_presentation',
			'app_mail_templates',
			'app_schema_revisions',
			'installation_brand',
			'password_policy',
			'oauth_clients',
			'external_apps',
			'oauth_registry',
		]
	) {
		await raw.prepare(`DELETE FROM ${table}`).run()
	}
}

function now(): number {
	return Math.floor(Date.now() / 1000)
}

describe.skipIf(!hasPostgres)('migrations-postgres — the runner', () => {
	test('applies every shipped file and is a no-op on the second run', async () => {
		// The fixture already applied them once. `run.initCommands` re-runs this on EVERY container
		// start, so "already current" must be the normal, silent outcome and not an error.
		expect(await applyMigrations(raw)).toEqual([])
		const { results } = await raw
			.prepare('SELECT bundle, name FROM iam_schema_migrations ORDER BY name')
			.all<{ bundle: string; name: string }>()
		expect(results).toEqual([
			{ bundle: 'iam', name: '0001_init.sql' },
			{ bundle: 'iam', name: '0002_oauth.sql' },
			{ bundle: 'iam', name: '0003_contract_apps.sql' },
			{ bundle: 'iam', name: '0004_membership.sql' },
			{ bundle: 'iam', name: '0005_workloads.sql' },
			{ bundle: 'iam', name: '0006_membership_transport_keys.sql' },
			{ bundle: 'iam', name: '0007_member_directory.sql' },
			{ bundle: 'iam', name: '0008_durable_audit.sql' },
			{ bundle: 'iam', name: '0009_member_lookups.sql' },
			{ bundle: 'iam', name: '0010_workload_issues.sql' },
			{ bundle: 'iam', name: '0011_app_presentation.sql' },
			{ bundle: 'iam', name: '0012_external_principals.sql' },
			{ bundle: 'iam', name: '0013_app_mail_templates.sql' },
			{ bundle: 'iam', name: '0014_invitation_wording.sql' },
			{ bundle: 'iam', name: '0015_app_schema_revisions.sql' },
			{ bundle: 'iam', name: '0016_principal_grant_revision.sql' },
			{ bundle: 'iam', name: '0017_app_sign_ins.sql' },
			{ bundle: 'iam', name: '0018_app_members.sql' },
			{ bundle: 'iam', name: '0019_app_mail_html.sql' },
			{ bundle: 'iam', name: '0020_public_workloads.sql' },
			{ bundle: 'iam', name: '0021_installation_brand.sql' },
			{ bundle: 'iam', name: '0022_password_policy.sql' },
			{ bundle: 'iam', name: '0023_terminals.sql' },
			{ bundle: 'iam', name: '0024_app_terminals.sql' },
			{ bundle: 'iam', name: '0025_terminal_completion.sql' },
			{ bundle: 'iam', name: '0026_terminal_generation.sql' },
			{ bundle: 'iam', name: '0027_application_exact_actions.sql' },
			{ bundle: 'iam', name: '0028_oauth_client_assertions.sql' },
			{ bundle: 'iam', name: '0029_email_code_sign_in.sql' },
			{ bundle: 'iam', name: '0029_role_via.sql' },
			{ bundle: 'iam', name: '0030_membership_role_via.sql' },
			{ bundle: 'iam', name: '0031_person_locale.sql' },
			{ bundle: 'iam', name: '0032_second_factor.sql' },
			{ bundle: 'iam', name: '0033_oauth_grant_resources.sql' },
			{ bundle: 'iam', name: '0034_oauth_device_authorizations.sql' },
			{ bundle: 'iam', name: '0035_grant_requests.sql' },
			{ bundle: 'iam', name: '0036_grant_scope_sets.sql' },
			{ bundle: 'iam', name: '0037_scope_value_sources.sql' },
			{ bundle: 'iam', name: '0038_oauth_client_registry.sql' },
			{ bundle: 'iam', name: '0039_passkeys.sql' },
			{ bundle: 'iam', name: '0040_requested_api_keys.sql' },
			{ bundle: 'iam', name: '0041_credentials_mirror.sql' },
			{ bundle: 'iam', name: '0042_agent_grants.sql' },
			{ bundle: 'iam', name: '0043_auth_log_time.sql' },
			{ bundle: 'iam', name: '0044_scim_provisioning.sql' },
			{ bundle: 'iam', name: '0045_revocation_feed.sql' },
			{ bundle: 'iam', name: '0046_agent_write_mirror.sql' },
			{ bundle: 'iam', name: '0047_passkeys_on_iam.sql' },
			{ bundle: 'iam', name: '0048_agent_write_passkey.sql' },
			{ bundle: 'iam', name: '0049_agent_write_passkey_credential.sql' },
			{ bundle: 'iam', name: '0050_request_client.sql' },
		])
	})

	test('seeds the provisioning principal', async () => {
		const row = await db.principals.getPrincipalById('provisioning-admin')
		expect(row?.type).toBe('service')
		expect(row?.label).toBe('provisioning')
	})

	test('creates the tables the service reads/writes', async () => {
		const { results } = await raw
			.prepare(`SELECT table_name AS name FROM information_schema.tables WHERE table_schema = ?`)
			.bind(fixture?.schema ?? '')
			.all<{ name: string }>()
		const names = results.map((r) => r.name)
		for (
			const table of [
				'principals',
				'app_scopes',
				'app_actions',
				'roles',
				'grants',
				'audit_events',
				'auth_log',
				'credentials',
				'credential_grants',
				'sessions',
				'principal_email_claims',
				'password_accounts',
				'password_credentials',
				'password_action_tokens',
				'password_login_throttles',
				'auth_codes',
				'app_return_origins',
				'device_authorizations',
				'oauth_grants',
				'oauth_codes',
				'oauth_refresh_tokens',
				'oauth_client_assertions',
				'oauth_device_authorizations',
				'contract_apps',
				'app_link_mounts',
				'app_delegated_endpoints',
				'membership_scopes',
				'delegation_grants',
				'membership_invitations',
				'membership_transport_keys',
				'app_presentation',
				'app_mail_templates',
				'app_schema_revisions',
				'installation_brand',
				'password_policy',
				'terminals',
				'terminal_asserters',
				'terminal_identifications',
				'app_terminals',
				'external_apps',
				'oauth_clients',
				'oauth_registry',
				'passkeys',
				'passkey_challenges',
				'passkeys_rp_moved',
			]
		) {
			expect(names).toContain(table)
		}
	})
})

describe.skipIf(!hasPostgres)('the Postgres schema — column types the row shapes depend on', () => {
	test('every seconds-valued timestamp column is int4, so it decodes as a JS number', async () => {
		// The rule from the migration header: a column a row shape types `number` must be INTEGER,
		// because Bun decodes int8/numeric as a STRING by column OID. This asserts the schema side.
		const { results } = await raw
			.prepare(`SELECT table_name, column_name, data_type FROM information_schema.columns
				WHERE table_schema = ? AND column_name IN ('created_at','disabled_at','expires_at','revoked_at')
				ORDER BY table_name, column_name`)
			.bind(fixture?.schema ?? '')
			.all<{ table_name: string; column_name: string; data_type: string }>()
		expect(results.length).toBeGreaterThan(0)
		for (const column of results) {
			expect(`${column.table_name}.${column.column_name}:${column.data_type}`).toBe(`${column.table_name}.${column.column_name}:integer`)
		}
	})

	test('auth_log.id is the ONE bigint — and therefore decodes as a string', async () => {
		await reset()
		const principal = await db.principals.createUser('sub-bigint', 'bigint@x.cz')
		await db.audit.writeAuthLog({ requestId: 'r-bigint', app: 'opice', kind: 'authenticate', principalId: principal.id, decision: 'allow' })

		const { results } = await raw
			.prepare(`SELECT data_type FROM information_schema.columns WHERE table_schema = ? AND table_name = 'auth_log' AND column_name = 'id'`)
			.bind(fixture?.schema ?? '')
			.all<{ data_type: string }>()
		expect(results[0]?.data_type).toBe('bigint')

		// The consequence, pinned: `AuthLogRow.id` is `number | string` because of exactly this.
		const [row] = await db.audit.listAuthLog({ limit: 1 })
		expect(typeof row?.id).toBe('string')
		// …and it must still be a usable cursor after `toAuthLogDto` normalises it.
		expect(Number(row?.id)).toBeGreaterThan(0)
	})

	test('the identity default assigns ids when writeAuthLog omits the column', async () => {
		await reset()
		await db.audit.writeAuthLog({ requestId: 'r1', app: 'opice', kind: 'authenticate', principalId: null, decision: 'deny', reason: 'invalid_key' })
		await db.audit.writeAuthLog({ requestId: 'r2', app: 'opice', kind: 'authenticate', principalId: null, decision: 'allow' })
		const rows = await db.audit.listAuthLog({ limit: 10 })
		expect(rows).toHaveLength(2)
		// Descending by id — the keyset order the admin log pages by.
		expect(rows.map((r) => r.request_id)).toEqual(['r2', 'r1'])
		expect(Number(rows[0]?.id)).toBeGreaterThan(Number(rows[1]?.id))
	})
})

describe.skipIf(!hasPostgres)('the Postgres schema — constraints', () => {
	test('the partial unique indexes behave exactly as on SQLite', async () => {
		await reset()
		const p = await db.principals.createUser('sub-uq', 'uq@x.cz')

		await db.grants.createGrant({ principalId: p.id, roleKey: 'editor' })
		// A second GLOBAL role grant for the same (principal, role, app) — rejected despite NULL scope
		// and NULL app, because COALESCE(app,'*') folds the NULLs that would otherwise compare distinct.
		await expect(db.grants.createGrant({ principalId: p.id, roleKey: 'editor' })).rejects.toThrow()

		// The same role for a DIFFERENT app is fine; the same app twice is not.
		await db.grants.createGrant({ principalId: p.id, roleKey: 'editor', app: 'opice' })
		await expect(db.grants.createGrant({ principalId: p.id, roleKey: 'editor', app: 'opice' })).rejects.toThrow()

		// Scoped grants differ by scope value.
		await db.grants.createGrant({ principalId: p.id, roleKey: 'viewer', scopeType: 'team', scopeValue: 'acme' })
		await db.grants.createGrant({ principalId: p.id, roleKey: 'viewer', scopeType: 'team', scopeValue: 'globex' })
		await expect(db.grants.createGrant({ principalId: p.id, roleKey: 'viewer', scopeType: 'team', scopeValue: 'acme' })).rejects.toThrow()

		// The conflict-target insert infers the same partial indexes and answers null instead of throwing.
		expect(await db.grants.createRoleGrantUnlessHeld({ principalId: p.id, roleKey: 'editor' })).toBeNull()
		expect(await db.grants.createRoleGrantUnlessHeld({ principalId: p.id, roleKey: 'viewer', scopeType: 'team', scopeValue: 'acme' })).toBeNull()
		expect((await db.grants.createRoleGrantUnlessHeld({ principalId: p.id, roleKey: 'viewer', scopeType: 'team', scopeValue: 'initech' }))?.scope_value)
			.toBe('initech')

		// Inline grants are deliberately unconstrained — each is its own attachment.
		await db.grants.createGrant({ principalId: p.id, permissions: ['report.export'], scopeType: 'team', scopeValue: 'acme', app: 'opice' })
		await db.grants.createGrant({ principalId: p.id, permissions: ['report.export'], scopeType: 'team', scopeValue: 'acme', app: 'opice' })
	})

	test('0027 refuses while a contract application holds a wildcard, and applies once it holds exact actions', async () => {
		await reset()
		const p = await db.principals.createUser('sub-preflight', 'preflight@x.cz')
		await raw.prepare('INSERT INTO contract_apps (app, created_at) VALUES (?, ?)').bind('crm@prod', now()).run()
		const grant = await db.grants.createGrant({ principalId: p.id, app: 'crm@prod', permissions: ['crm.*'] })
		const file = readFileSync(join(import.meta.dir, '..', '..', 'migrations-postgres', '0027_application_exact_actions.sql'), 'utf8')
		const statements = file.split('\n').filter((line) => !line.startsWith('--')).join('\n').split(';').map((part) => part.trim()).filter((part) =>
			part !== ''
		)
		const apply = async (): Promise<void> => {
			for (const statement of statements) await raw.prepare(statement).run()
		}
		await expect(apply()).rejects.toThrow('contract app holds a wildcard')
		await raw.prepare('DELETE FROM iam_preflight_exact_actions').run()
		await raw.prepare('DELETE FROM grants WHERE id = ?').bind(grant.id).run()
		await apply()
		await raw.prepare('DELETE FROM contract_apps').run()
	})

	test('a grant carries EITHER a role_key OR inline permissions, and scope is both-or-neither', async () => {
		await reset()
		const p = await db.principals.createUser('sub-xor', 'xor@x.cz')
		await expect(db.grants.createGrant({ principalId: p.id, roleKey: 'editor', permissions: ['project.read'] })).rejects.toThrow()
		await expect(db.grants.createGrant({ principalId: p.id })).rejects.toThrow()
		await expect(db.grants.createGrant({ principalId: p.id, roleKey: 'editor', scopeType: 'team' })).rejects.toThrow()
		await expect(db.grants.createGrant({ principalId: p.id, roleKey: 'editor', scopeValue: 'acme' })).rejects.toThrow()
	})

	test('at most one user principal per email, and unique (type, external_id)', async () => {
		await reset()
		await db.principals.inviteUser('dup@x.cz')
		await expect(db.principals.inviteUser('dup@x.cz')).rejects.toThrow()
		// …but two INVITED users (external_id NULL) with different emails coexist: the partial index on
		// (type, external_id) skips NULLs, which is the whole reason it is partial.
		await db.principals.inviteUser('other@x.cz')
		await db.principals.createUser('sub-shared', 'first@x.cz')
		await expect(db.principals.createUser('sub-shared', 'second@x.cz')).rejects.toThrow()
	})

	// ── One mailbox rule, pinned against the SQLite twin in password-db.test.ts ──────────
	//
	// This is the half that could not be discovered on D1: `LOWER()` folds ASCII only there and all of
	// Unicode here, so the SAME input used to resolve to different principals per backend.

	test('the mailbox is stored normalized on every write path, the spelling stays in the label', async () => {
		await reset()
		const created = await db.principals.createUser('sub-case', 'Alice@X.cz')
		expect(created.email).toBe('alice@x.cz')
		expect(created.label).toBe('Alice@X.cz')
		expect((await db.principals.getUserByEmail('ALICE@x.CZ'))?.id).toBe(created.id)

		const invited = await db.principals.inviteUser('Bob@X.cz', 'Bob@X.cz')
		expect(invited.email).toBe('bob@x.cz')
		// Any spelling of a taken mailbox is the same human, so a second principal is refused.
		await expect(db.principals.createUser('sub-other', 'BOB@x.cz')).rejects.toThrow()
	})

	test('a non-ASCII mailbox resolves through the stored value, not the engine LOWER()', async () => {
		await reset()
		const principal = await db.principals.createUser('sub-jose', 'JOSÉ@x.cz')
		expect(principal.email).toBe('josé@x.cz')
		expect((await db.passwords.lookupActionUser('José@x.cz')).status).toBe('found')
		await expect(db.principals.inviteUser('josé@x.cz')).rejects.toThrow()
	})

	test('every user principal carries its mailbox reservation, and it moves when the address does', async () => {
		await reset()
		const created = await db.principals.createUser('sub-claim', 'Claim@x.cz')
		const claims = async (): Promise<{ normalized_email: string; principal_id: string }[]> =>
			(await raw.prepare('SELECT normalized_email, principal_id FROM principal_email_claims ORDER BY normalized_email')
				.all<{ normalized_email: string; principal_id: string }>()).results
		expect(await claims()).toEqual([{ normalized_email: 'claim@x.cz', principal_id: created.id }])

		// A stale claim would let the next invite of the new address create a second identity.
		await db.principals.refreshUserLabel(created.id, 'Moved@x.cz')
		expect(await claims()).toEqual([{ normalized_email: 'moved@x.cz', principal_id: created.id }])
		await expect(db.principals.inviteUser('moved@x.cz')).rejects.toThrow()
	})

	test('roles.permissions accepts junk — JSON validity is NOT a DB constraint on either dialect', async () => {
		await reset()
		await raw.prepare(`INSERT INTO roles (app, role_key, name, permissions, origin, created_at) VALUES (?, ?, ?, ?, ?, ?)`)
			.bind('opice', 'editor', 'Editor', 'not json', 'app', now())
			.run()
		// `origin`, by contrast, IS constrained: `CHECK (x IN (...))` is portable, so it stayed.
		await expect(
			raw.prepare(`INSERT INTO roles (app, role_key, name, permissions, origin, created_at) VALUES (?, ?, ?, ?, ?, ?)`)
				.bind('opice', 'viewer', 'Viewer', '[]', 'bogus', now())
				.run(),
		).rejects.toThrow()
	})

	test('the session method enum and its subject pairing admit the bypass, exactly as on SQLite', async () => {
		// `local_dev` joins the arm that requires a subject, because the bypass records its fixed one; a
		// row without it, or an unknown method, is refused.
		await reset()
		const p = await db.principals.createUser('local-dev-admin', 'dev@local.test')
		await db.sessions.createSession({
			tokenHash: 'h-local-dev',
			principalId: p.id,
			idpSub: 'local-dev-admin',
			authenticationMethod: 'local_dev',
			expiresAt: now() + 3_600,
		})
		expect((await db.sessions.getActiveSessionByHash('h-local-dev'))?.authentication_method).toBe('local_dev')

		const insert = (tokenHash: string, idpSub: string | null, method: string) =>
			raw.prepare(
				`INSERT INTO sessions (id, token_hash, principal_id, idp_sub, authentication_method, created_at, expires_at)
					VALUES (?, ?, ?, ?, ?, ?, ?)`,
			).bind(tokenHash, tokenHash, p.id, idpSub, method, now(), now() + 3_600).run()
		await expect(insert('h-no-subject', null, 'local_dev')).rejects.toThrow()
		await expect(insert('h-bogus', 'local-dev-admin', 'bypass')).rejects.toThrow()
	})

	test('credential_grants cascade-delete with their credential', async () => {
		await reset()
		const p = await db.principals.createUser('sub-casc', 'casc@x.cz')
		const id = await db.credentials.createCredential({ tokenHash: 'h-casc', issuedBy: p.id, grants: [{ action: 'report.read' }] })
		expect(await db.credentials.getCredentialGrants(id)).toHaveLength(1)
		await raw.prepare('DELETE FROM credentials WHERE id = ?').bind(id).run()
		expect(await db.credentials.getCredentialGrants(id)).toHaveLength(0)
	})
})

describe.skipIf(!hasPostgres)('src/db.ts — the whole query surface, unmodified, on Postgres', () => {
	test('principals: create, claim, lookup, search, refresh, disable/enable, delete', async () => {
		await reset()
		const created = await db.principals.createUser('sub-1', 'alice@x.cz')
		// The seconds-valued columns decode as numbers — the reason they are int4 and not bigint.
		expect(typeof created.created_at).toBe('number')
		expect(created.disabled_at).toBeNull()

		expect((await db.principals.getUserByExternalId('sub-1'))?.id).toBe(created.id)
		expect((await db.principals.getUserByEmail('alice@x.cz'))?.id).toBe(created.id)
		expect((await db.principals.getPrincipalById(created.id))?.label).toBe('alice@x.cz')
		expect(await db.principals.getServiceByExternalId('sub-1')).toBeNull()

		// LOWER() on both sides: Postgres LIKE is case-SENSITIVE where SQLite's folds ASCII.
		expect((await db.principals.listPrincipals({ limit: 50, q: 'ALICE' })).map((p) => p.id)).toEqual([created.id])
		expect(await db.principals.listPrincipals({ limit: 50, type: 'service' })).toHaveLength(0)

		// `IS DISTINCT FROM` (not SQLite's `IS NOT <expr>`) — a no-op when nothing changed.
		await db.principals.refreshUserLabel(created.id, 'alice2@x.cz')
		expect((await db.principals.getPrincipalById(created.id))?.email).toBe('alice2@x.cz')

		const invited = await db.principals.inviteUser('bob@x.cz')
		expect(invited.external_id).toBeNull()
		const claimed = await db.principals.claimInvitedUser(invited.id, 'sub-bob', 'bob@x.cz')
		expect(claimed?.external_id).toBe('sub-bob')
		// The guard is single-shot: a second claim of the same row matches nothing.
		expect(await db.principals.claimInvitedUser(invited.id, 'sub-bob2', 'bob@x.cz')).toBeNull()

		const service = await db.principals.createService('ci-runner')
		expect(service.type).toBe('service')

		expect(await db.principals.disablePrincipal(created.id)).toBe(true)
		expect(await db.principals.disablePrincipal(created.id)).toBe(false) // guarded UPDATE → changes 0
		expect(await db.principals.enablePrincipal(created.id)).toBe(true)
		expect(await db.principals.enablePrincipal(created.id)).toBe(false)
		expect(await db.principals.deletePrincipal(created.id)).toBe(true)
		expect(await db.principals.deletePrincipal(created.id)).toBe(false)
	})

	test('grants: create, list, expiry filtering, app filtering, delete, cascade', async () => {
		await reset()
		const p = await db.principals.createUser('sub-g', 'g@x.cz')
		const past = now() - 60
		const future = now() + 3600

		const global = await db.grants.createGrant({ principalId: p.id, roleKey: 'admin' })
		await db.grants.createGrant({ principalId: p.id, roleKey: 'editor', app: 'opice' })
		await db.grants.createGrant({ principalId: p.id, roleKey: 'viewer', app: 'reports', expiresAt: past })
		await db.grants.createGrant({ principalId: p.id, roleKey: 'auditor', app: 'opice', expiresAt: future })

		expect(await db.grants.listGrants(p.id)).toHaveLength(4)
		expect(await db.grants.getActiveGrants(p.id)).toHaveLength(3) // the expired one drops out
		expect((await db.grants.getActiveGrantsForApp(p.id, 'opice', { includeCrossApp: true })).map((g) => g.role_key).sort()).toEqual([
			'admin',
			'auditor',
			'editor',
		])
		// Without cross-app grants (every application token), only the app's own grants match.
		expect((await db.grants.getActiveGrantsForApp(p.id, 'opice', { includeCrossApp: false })).map((g) => g.role_key).sort()).toEqual([
			'auditor',
			'editor',
		])
		expect((await db.grants.getGrantById(global.id))?.role_key).toBe('admin')

		expect(await db.grants.deleteGrant(global.id)).toBe(true)
		expect(await db.grants.deleteGrant(global.id)).toBe(false)
		await db.grants.deleteGrantsForPrincipal(p.id)
		expect(await db.grants.listGrants(p.id)).toHaveLength(0)

		// The FK cascade: deleting the principal takes its grants with it.
		await db.grants.createGrant({ principalId: p.id, roleKey: 'admin' })
		await db.principals.deletePrincipal(p.id)
		expect(await db.grants.listGrants(p.id)).toHaveLength(0)
	})

	test('getPrincipalsForApp returns the app roster (users only, DISTINCT, ordered)', async () => {
		await reset()
		const alice = await db.principals.createUser('sub-a', 'alice@x.cz')
		const bob = await db.principals.createUser('sub-b', 'bob@x.cz')
		const svc = await db.principals.createService('machine')
		await db.grants.createGrant({ principalId: alice.id, roleKey: 'editor', app: 'opice' })
		// Two grants for one principal must still yield ONE row — that is what DISTINCT is for, and
		// `SELECT DISTINCT p.*` is also what keeps `ORDER BY p.label` legal on Postgres.
		await db.grants.createGrant({ principalId: alice.id, roleKey: 'viewer', app: 'opice', scopeType: 'team', scopeValue: 'acme' })
		await db.grants.createGrant({ principalId: bob.id, roleKey: 'admin' })
		await db.grants.createGrant({ principalId: svc.id, roleKey: 'editor', app: 'opice' })
		await db.grants.createGrant({
			principalId: (await db.principals.createUser('sub-x', 'expired@x.cz')).id,
			roleKey: 'editor',
			app: 'opice',
			expiresAt: now() - 1,
		})

		const roster = await db.principals.getPrincipalsForApp('opice', { includeCrossApp: true })
		expect(roster.map((p) => p.email)).toEqual(['alice@x.cz', 'bob@x.cz'])
		const ownApp = await db.principals.getPrincipalsForApp('opice', { includeCrossApp: false })
		expect(ownApp.map((p) => p.email)).toEqual(['alice@x.cz'])
	})

	test('app vocabulary: the contract flag and a membership role travel with the reconcile', async () => {
		await reset()
		await db.appSchema.reconcileAppSchema({
			app: 'notes@prod',
			scopes: [{ scopeType: 'workspace' }],
			actions: [{ action: 'note.read' }],
			roles: [{ roleKey: 'owner', name: 'Owner', permissions: ['note.read'], memberScope: 'workspace' }],
			contract: true,
		})
		expect(await db.appSchema.isContractApp('notes@prod')).toBe(true)
		expect((await db.appSchema.getRole('notes@prod', 'owner'))?.member_scope).toBe('workspace')
		await db.appSchema.reconcileAppSchema({ app: 'notes@prod', scopes: [], actions: [{ action: 'note.read' }], roles: [] })
		expect(await db.appSchema.isContractApp('notes@prod')).toBe(false)
	})

	test('app vocabulary: the presentation travels with the reconcile, and a vocabulary without one drops it', async () => {
		await reset()
		const vocabulary = { app: 'notes@prod', scopes: [], actions: [{ action: 'note.read' }], roles: [] }
		await db.appSchema.reconcileAppSchema({ ...vocabulary, presentation: { locale: 'cs', displayName: 'Poznámky' } })
		expect(await db.appSchema.getPresentation('notes@prod')).toEqual({ app: 'notes@prod', locale: 'cs', display_name: 'Poznámky' })
		await db.appSchema.reconcileAppSchema({ ...vocabulary, presentation: { locale: null, displayName: 'Notes' } })
		expect(await db.appSchema.getPresentation('notes@prod')).toEqual({ app: 'notes@prod', locale: null, display_name: 'Notes' })
		await db.appSchema.reconcileAppSchema(vocabulary)
		expect(await db.appSchema.getPresentation('notes@prod')).toBeNull()
	})

	test('app vocabulary: a membership declaration over a global grant of that role rolls the batch back', async () => {
		await reset()
		const vocabulary = { app: 'notes@prod', scopes: [{ scopeType: 'workspace' }], actions: [{ action: 'note.read' }] }
		await db.appSchema.reconcileAppSchema({ ...vocabulary, roles: [{ roleKey: 'reader', name: 'Reader', permissions: ['note.read'] }] })
		const user = await db.principals.createUser('sub-member', 'member@x.cz')
		await db.grants.createGrant({ principalId: user.id, roleKey: 'reader', app: 'notes@prod' })
		await expect(db.appSchema.reconcileAppSchema({
			...vocabulary,
			roles: [{ roleKey: 'reader', name: 'Reader', permissions: ['note.read'], memberScope: 'workspace' }],
			contract: true,
		})).rejects.toThrow()
		expect((await db.appSchema.getRole('notes@prod', 'reader'))?.member_scope).toBeNull()
		expect(await db.appSchema.isContractApp('notes@prod')).toBe(false)
	})

	test('app vocabulary: reconcile is atomic, prunes app-origin rows and preserves custom ones', async () => {
		await reset()
		await db.appSchema.upsertRole({ app: 'opice', roleKey: 'bespoke', name: 'Bespoke', permissions: ['report.export'], origin: 'custom' })

		await db.appSchema.reconcileAppSchema({
			app: 'opice',
			scopes: [{ scopeType: 'team', label: 'Team' }, { scopeType: 'organization' }],
			actions: [{ action: 'project.read', description: 'read' }, { action: 'project.write' }],
			roles: [{ roleKey: 'editor', name: 'Editor', permissions: ['project.*'] }],
		})
		expect((await db.appSchema.listAppScopes('opice')).map((s) => s.scope_type)).toEqual(['organization', 'team'])
		expect(await db.appSchema.listActionCatalog('opice')).toEqual(['project.read', 'project.write'])
		expect((await db.appSchema.listRoles('opice')).map((r) => r.role_key)).toEqual(['bespoke', 'editor'])

		// A second reconcile with a smaller set prunes the app-origin rows it dropped…
		await db.appSchema.reconcileAppSchema({ app: 'opice', scopes: [], actions: [{ action: 'project.read' }], roles: [] })
		expect(await db.appSchema.listAppScopes('opice')).toHaveLength(0)
		expect(await db.appSchema.listActionCatalog('opice')).toEqual(['project.read'])
		// …and leaves the admin-composed policy alone.
		expect((await db.appSchema.listRolesByOrigin('opice', 'custom')).map((r) => r.role_key)).toEqual(['bespoke'])
		expect(await db.appSchema.listRolesByOrigin('opice', 'app')).toHaveLength(0)

		// ON CONFLICT (app, role_key) DO UPDATE — the upsert path, and its RETURNING row.
		const updated = await db.appSchema.upsertRole({ app: 'opice', roleKey: 'bespoke', name: 'Renamed', permissions: [], origin: 'custom' })
		expect(updated.name).toBe('Renamed')
		expect((await db.appSchema.getRole('opice', 'bespoke'))?.permissions).toBe('[]')
		expect(await db.appSchema.deleteRole('opice', 'bespoke')).toBe(true)
		expect(await db.appSchema.deleteRole('opice', 'bespoke')).toBe(false)

		expect(await db.appSchema.listKnownApps()).toEqual(['opice'])
		expect(await db.appSchema.listAppActions('opice')).toHaveLength(1)
	})

	test('credentials: batch insert with grants, validity window, revoke (single and bulk)', async () => {
		await reset()
		const p = await db.principals.createUser('sub-c', 'c@x.cz')

		const bound = await db.credentials.createCredential({
			tokenHash: 'hash-bound',
			label: 'ci',
			principalId: p.id,
			issuedBy: p.id,
			grants: [{ action: 'report.read', scopeType: 'team', scopeValue: 'acme' }, { action: 'report.export' }],
		})
		// The credential row and its grant rows land in ONE transaction — the FK could not hold otherwise.
		expect(await db.credentials.getCredentialGrants(bound)).toHaveLength(2)
		expect((await db.credentials.getActiveCredentialByHash('hash-bound'))?.id).toBe(bound)
		expect((await db.credentials.getCredentialById(bound))?.label).toBe('ci')

		const anonymous = await db.credentials.createCredential({
			tokenHash: 'hash-anon',
			issuedBy: p.id,
			app: 'reports',
			grants: [{ action: 'report.read' }],
		})
		expect((await db.credentials.listAnonymousCredentials({ limit: 50 })).map((c) => c.id)).toEqual([anonymous])
		expect((await db.credentials.listAnonymousCredentials({ limit: 50, app: 'other' })).map((c) => c.id)).toEqual([])
		expect((await db.credentials.listCredentialsForPrincipal(p.id)).map((c) => c.id)).toEqual([bound])

		// Expired and revoked credentials are invisible to the resolve path.
		await db.credentials.createCredential({ tokenHash: 'hash-expired', issuedBy: p.id, expiresAt: now() - 1, grants: [] })
		expect(await db.credentials.getActiveCredentialByHash('hash-expired')).toBeNull()
		expect(await db.credentials.revokeCredential(anonymous)).toBe(true)
		expect(await db.credentials.revokeCredential(anonymous)).toBe(false)
		expect(await db.credentials.getActiveCredentialByHash('hash-anon')).toBeNull()
		// A revoked link is hidden from the console's default view but still readable on request.
		expect((await db.credentials.listAnonymousCredentials({ limit: 50 })).map((c) => c.id)).not.toContain(anonymous)
		expect((await db.credentials.listAnonymousCredentials({ limit: 50, includeRevoked: true })).map((c) => c.id)).toContain(anonymous)

		expect(await db.credentials.revokeCredentialsForPrincipal(p.id)).toBe(1)
		expect(await db.credentials.revokeCredentialsForPrincipal(p.id)).toBe(0)
	})

	test('sessions: create, validity window, revoke by hash, list, prune', async () => {
		await reset()
		const p = await db.principals.createUser('sub-s', 's@x.cz')
		const id = await db.sessions.createSession({ tokenHash: 'sess-1', principalId: p.id, idpSub: 'sub-s', email: 's@x.cz', expiresAt: now() + 3600 })
		const session = await db.sessions.getActiveSessionByHash('sess-1')
		expect(session?.id).toBe(id)
		expect(typeof session?.expires_at).toBe('number')

		await db.sessions.createSession({ tokenHash: 'sess-expired', principalId: p.id, idpSub: 'sub-s', expiresAt: now() - 1 })
		expect(await db.sessions.getActiveSessionByHash('sess-expired')).toBeNull()

		expect(await db.sessions.revokeSessionByHash('sess-1')).toBe(true)
		expect(await db.sessions.revokeSessionByHash('sess-1')).toBe(false)
		expect(await db.sessions.getActiveSessionByHash('sess-1')).toBeNull()
		expect(await db.sessions.listSessionsForPrincipal(p.id, { limit: 50 })).toHaveLength(2)

		// The expired one goes; the one just revoked stays for the revocation feed.
		expect(await db.sessions.pruneSessions(now())).toBe(1)
		expect(await db.sessions.listSessionsForPrincipal(p.id, { limit: 50 })).toHaveLength(1)
		expect(await db.sessions.pruneSessions(now() + REVOCATION_FEED_WINDOW_SECONDS + 1)).toBe(1)
		expect(await db.sessions.listSessionsForPrincipal(p.id, { limit: 50 })).toHaveLength(0)
	})

	test('sessions: the operator surface — read by id, keyset page, revoke one, revoke all, cascade', async () => {
		await reset()
		const p = await db.principals.createUser('sub-ops', 'ops@x.cz')
		const parent = await db.sessions.createSession({ tokenHash: 'ops-iam', principalId: p.id, idpSub: 'sub-ops', expiresAt: now() + 3600 })
		const child = await db.sessions.createSession({
			tokenHash: 'ops-app',
			principalId: p.id,
			idpSub: 'sub-ops',
			expiresAt: now() + 3600,
			app: 'opice',
			parentSessionId: parent,
		})
		const spare = await db.sessions.createSession({ tokenHash: 'ops-spare', principalId: p.id, idpSub: 'sub-ops', expiresAt: now() + 3600 })

		// The admin read returns a row whatever its state; the auth read filters.
		expect((await db.sessions.getSessionById(child))?.parent_session_id).toBe(parent)
		expect(await db.sessions.getSessionById('no-such-session')).toBeNull()

		// Keyset page, newest first, `before` as an exclusive cursor over the UUIDv7 id.
		const firstPage = await db.sessions.listSessionsForPrincipal(p.id, { limit: 2 })
		expect(firstPage.map((row) => row.id)).toEqual([spare, child])
		const rest = await db.sessions.listSessionsForPrincipal(p.id, { limit: 2, before: child })
		expect(rest.map((row) => row.id)).toEqual([parent])

		// Revoking the parent ends the derived app session WITHOUT rewriting its row.
		expect(await db.sessions.revokeSessionById(parent)).toBe(true)
		expect(await db.sessions.revokeSessionById(parent)).toBe(false)
		expect(await db.sessions.getActiveSessionByHash('ops-app')).toBeNull()
		expect((await db.sessions.getSessionById(child))?.revoked_at).toBeNull()
		expect(await db.sessions.getActiveSessionByHash('ops-spare')).not.toBeNull()

		expect(await db.sessions.revokeSessionsForPrincipal(p.id)).toBe(2)
		expect(await db.sessions.revokeSessionsForPrincipal(p.id)).toBe(0)
		expect(await db.sessions.getActiveSessionByHash('ops-spare')).toBeNull()
	})

	test('audit: write, filter, keyset-paginate, and prune the auth log', async () => {
		await reset()
		const p = await db.principals.createUser('sub-au', 'au@x.cz')
		await db.audit.writeAuditEvent({
			requestId: 'req-1',
			principalId: p.id,
			principalLabel: 'au@x.cz',
			app: 'opice',
			action: 'project.update',
			resourceType: 'project',
			resourceId: 'proj-1',
			diff: { name: ['old', 'new'] },
			metadata: { via: 'test' },
		})
		await db.audit.writeAuditEvent({
			requestId: 'req-2',
			principalId: null,
			principalLabel: 'anon',
			app: 'opice',
			action: 'report.read',
			resourceType: 'report',
		})

		expect(await db.audit.listAuditEvents({ limit: 10 })).toHaveLength(2)
		expect(await db.audit.listAuditEvents({ limit: 10, resourceType: 'project', resourceId: 'proj-1' })).toHaveLength(1)
		expect(await db.audit.listAuditEvents({ limit: 10, principalId: p.id })).toHaveLength(1)
		expect(await db.audit.listAuditEvents({ limit: 10, action: 'report.read' })).toHaveLength(1)
		expect(await db.audit.listAuditEvents({ limit: 10, requestId: 'req-1' })).toHaveLength(1)
		const [newest] = await db.audit.listAuditEvents({ limit: 1 })
		// The cursor is the UUIDv7 id — a TEXT comparison, so it works identically on both engines.
		expect(await db.audit.listAuditEvents({ limit: 10, before: newest?.id ?? '' })).toHaveLength(1)
		// The JSON-bearing TEXT columns round-trip verbatim; nothing in the DB parses or validates them.
		const [oldest] = await db.audit.listAuditEvents({ limit: 10, requestId: 'req-1' })
		expect(oldest?.diff).toBe('{"name":["old","new"]}')
		expect(oldest?.metadata).toBe('{"via":"test"}')
		expect(newest?.diff).toBeNull()

		await db.audit.writeAuthLog({ requestId: 'req-1', app: 'opice', kind: 'authenticate', principalId: p.id, decision: 'allow', reason: 'mint' })
		await db.audit.writeAuthLog({
			requestId: 'req-2',
			app: 'opice',
			kind: 'authenticate',
			principalId: null,
			credentialId: 'cred-1',
			decision: 'deny',
			reason: 'invalid_key',
		})
		expect(await db.audit.listAuthLog({ limit: 10, decision: 'deny' })).toHaveLength(1)
		expect(await db.audit.listAuthLog({ limit: 10, principalId: p.id })).toHaveLength(1)
		expect(await db.audit.listAuthLog({ limit: 10, requestId: 'req-2' })).toHaveLength(1)
		// The `before` cursor is a JS number bound against a BIGINT column — the bind that had to work.
		const [latest] = await db.audit.listAuthLog({ limit: 1 })
		expect(await db.audit.listAuthLog({ limit: 10, before: Number(latest?.id) })).toHaveLength(1)

		expect(await db.audit.pruneAuthLog(now() + 60)).toBe(2)
		expect(await db.audit.listAuthLog({ limit: 10 })).toHaveLength(0)
	})

	test('deleting a principal SETs NULL on its audit rows rather than removing them', async () => {
		await reset()
		const p = await db.principals.createUser('sub-del', 'del@x.cz')
		await db.audit.writeAuditEvent({ requestId: 'r', principalId: p.id, principalLabel: 'del@x.cz', app: 'opice', action: 'x.y', resourceType: 'x' })
		await db.audit.writeAuthLog({ requestId: 'r', app: 'opice', kind: 'authenticate', principalId: p.id, decision: 'allow' })
		await db.principals.deletePrincipal(p.id)
		// The label snapshot is why the audit trail survives the identity.
		const [event] = await db.audit.listAuditEvents({ limit: 10 })
		expect(event?.principal_id).toBeNull()
		expect(event?.principal_label).toBe('del@x.cz')
		expect((await db.audit.listAuthLog({ limit: 10 }))[0]?.principal_id).toBeNull()
	})
})

describe.skipIf(!hasPostgres)('HandoffRepository on Postgres — the ADR-0022 persistence layer', () => {
	// The half of `handoff.test.ts` that had never run on anything but SQLite. `consumeCode` is the
	// reason this block exists: its at-most-once guarantee is `changes === 0` on a guarded UPDATE, and
	// on Postgres that number comes from string-matching a command tag in `sql-postgres.ts`. Wrong in
	// either direction and it is silent — every redemption answers `invalid_code` and cross-host SSO is
	// dead, or single-use is lost and a code can be replayed.

	/** A user with a live IAM login, which every code has to hang off (`parent_session_id` is a FK). */
	async function login(suffix: string): Promise<{ principalId: string; sessionId: string }> {
		const principal = await db.principals.createUser(`sub-${suffix}`, `${suffix}@x.cz`)
		const sessionId = await db.sessions.createSession({
			tokenHash: `handoff-${suffix}`,
			principalId: principal.id,
			idpSub: `sub-${suffix}`,
			email: `${suffix}@x.cz`,
			expiresAt: now() + 3600,
		})
		return { principalId: principal.id, sessionId }
	}

	test('return origins: set, list, and replace — which is how an origin is REMOVED', async () => {
		await reset()
		expect(await db.handoff.listReturnOrigins('notes')).toEqual([])

		await db.handoff.setReturnOrigins('notes', ['https://b.test', 'https://a.test'])
		// Ordered by origin, so the registry reads the same on both engines.
		expect(await db.handoff.listReturnOrigins('notes')).toEqual(['https://a.test', 'https://b.test'])

		// Declarative replacement: stating a smaller set is how an operator un-registers one. The DELETE
		// and the INSERTs are one batch, so there is no window in which the app has no origin at all.
		await db.handoff.setReturnOrigins('notes', ['https://a.test'])
		expect(await db.handoff.listReturnOrigins('notes')).toEqual(['https://a.test'])

		// The registry is per app — one app's set never answers for another's.
		await db.handoff.setReturnOrigins('other', ['https://other.test'])
		expect(await db.handoff.listReturnOrigins('notes')).toEqual(['https://a.test'])
		expect(await db.handoff.listReturnOrigins('other')).toEqual(['https://other.test'])

		await db.handoff.setReturnOrigins('notes', [])
		expect(await db.handoff.listReturnOrigins('notes')).toEqual([])
	})

	test('a code is consumed AT MOST ONCE — the guarded UPDATE, read through a command tag', async () => {
		await reset()
		const { sessionId } = await login('consume')
		await db.handoff.issueCode({
			codeHash: 'hash-consume',
			app: 'notes',
			parentSessionId: sessionId,
			returnUrl: 'https://a.test/private',
			expiresAt: now() + 120,
		})

		const consumed = await db.handoff.consumeCode('hash-consume', now())
		expect(consumed?.app).toBe('notes')
		expect(consumed?.parent_session_id).toBe(sessionId)
		expect(consumed?.return_url).toBe('https://a.test/private')
		// The row is read only AFTER it has been marked, so `consumed_at` is already set on what comes back.
		expect(typeof consumed?.consumed_at).toBe('number')

		// The replay. `changes` must be 0 here; if the driver reported the SELECT-shaped count instead,
		// this would hand a second caller the same session.
		expect(await db.handoff.consumeCode('hash-consume', now())).toBeNull()
		// …and an unknown code is null too, which is what makes `findCode` necessary to tell them apart.
		expect(await db.handoff.consumeCode('hash-never-issued', now())).toBeNull()
	})

	test('an EXPIRED code cannot be consumed, and findCode is what tells it from an unknown one', async () => {
		await reset()
		const { sessionId } = await login('expiry')
		await db.handoff.issueCode({
			codeHash: 'hash-expired',
			app: 'notes',
			parentSessionId: sessionId,
			returnUrl: 'https://a.test/private',
			expiresAt: now() - 1,
		})

		expect(await db.handoff.consumeCode('hash-expired', now())).toBeNull()
		// The row still exists, which is the whole distinction: `expired_code` vs `invalid_code`.
		expect((await db.handoff.findCode('hash-expired'))?.app).toBe('notes')
		expect(await db.handoff.findCode('hash-never-issued')).toBeNull()
	})

	test('pruneCodes removes spent and expired codes and leaves a live one alone', async () => {
		await reset()
		const { sessionId } = await login('prune')
		const issue = (codeHash: string, expiresAt: number): Promise<string> =>
			db.handoff.issueCode({ codeHash, app: 'notes', parentSessionId: sessionId, returnUrl: 'https://a.test/', expiresAt })

		await issue('prune-live', now() + 120)
		await issue('prune-expired', now() - 1)
		await issue('prune-spent', now() + 120)
		await db.handoff.consumeCode('prune-spent', now())

		expect(await db.handoff.pruneCodes(now())).toBe(2)
		expect(await db.handoff.findCode('prune-live')).not.toBeNull()
		expect(await db.handoff.findCode('prune-expired')).toBeNull()
		expect(await db.handoff.findCode('prune-spent')).toBeNull()
		// Idempotent: the cron runs on every tick and must find nothing the second time.
		expect(await db.handoff.pruneCodes(now())).toBe(0)
	})

	test('getActiveSessionById is how a code reaches its login — and it dies with the parent', async () => {
		// The handoff holds the login by ID, not by a hash it must not store, so this is the read that
		// decides whether a code outlives a logout. Its LEFT JOIN and three-valued-logic guard are the
		// same ones behind "IAM logout revokes every app session".
		await reset()
		const { principalId, sessionId } = await login('by-id')
		expect((await db.sessions.getActiveSessionById(sessionId))?.principal_id).toBe(principalId)
		expect(await db.sessions.getActiveSessionById('no-such-session')).toBeNull()

		const child = await db.sessions.createSession({
			tokenHash: 'handoff-child',
			principalId,
			idpSub: 'sub-by-id',
			expiresAt: now() + 3600,
			app: 'notes',
			parentSessionId: sessionId,
		})
		expect((await db.sessions.getActiveSessionById(child))?.app).toBe('notes')

		await db.sessions.revokeSessionById(sessionId)
		expect(await db.sessions.getActiveSessionById(sessionId)).toBeNull()
		// The child's own row is untouched; it stops resolving because the JOIN re-checks the parent.
		expect((await db.sessions.getSessionById(child))?.revoked_at).toBeNull()
		expect(await db.sessions.getActiveSessionById(child)).toBeNull()
	})

	test('hasActiveChild answers whether a login holds a live session at one app', async () => {
		// It decides whether a handoff asks which account to use, so a revoked or expired child must not count.
		await reset()
		const { principalId, sessionId } = await login('chose-app')
		expect(await db.sessions.hasActiveChild(sessionId, 'notes')).toBe(false)
		const child = (tokenHash: string, app: string, expiresAt: number) =>
			db.sessions.createSession({ tokenHash, principalId, idpSub: 'sub-chose-app', expiresAt, app, parentSessionId: sessionId })
		await child('chose-other', 'other', now() + 3600)
		await child('chose-expired', 'notes', now() - 1)
		const revoked = await child('chose-revoked', 'notes', now() + 3600)
		await db.sessions.revokeSessionById(revoked)
		expect(await db.sessions.hasActiveChild(sessionId, 'notes')).toBe(false)
		await child('chose-live', 'notes', now() + 3600)
		expect(await db.sessions.hasActiveChild(sessionId, 'notes')).toBe(true)
		expect(await db.sessions.hasActiveChild('no-such-session', 'notes')).toBe(false)
	})

	test('a code dies with the login it was issued against — ON DELETE CASCADE, on this engine too', async () => {
		await reset()
		const { principalId, sessionId } = await login('cascade')
		await db.handoff.issueCode({
			codeHash: 'hash-cascade',
			app: 'notes',
			parentSessionId: sessionId,
			returnUrl: 'https://a.test/',
			expiresAt: now() + 120,
		})
		await db.principals.deletePrincipal(principalId)
		expect(await db.handoff.findCode('hash-cascade')).toBeNull()
	})
})

describe.skipIf(!hasPostgres)('password repository on Postgres', () => {
	test('completes an action atomically and preserves OIDC sessions', async () => {
		await reset()
		const principal = await db.principals.inviteUser('person@example.com')
		await db.passwords.enableEnrollment(principal.id)
		await db.passwords.issueActionToken({
			principalId: principal.id,
			purpose: 'enrollment',
			tokenHash: 'postgres-action-token',
			expiresAt: now() + 3_600,
			app: 'notes@prod',
		})
		expect((await db.passwords.inspectActionToken('postgres-action-token', 'enrollment'))?.app).toBe('notes@prod')
		await db.sessions.createSession({
			tokenHash: 'postgres-oidc-session',
			principalId: principal.id,
			idpSub: 'postgres-idp-sub',
			authenticationMethod: 'oidc',
			expiresAt: now() + 3_600,
		})
		await db.sessions.createSession({
			tokenHash: 'postgres-password-session',
			principalId: principal.id,
			authenticationMethod: 'password',
			expiresAt: now() + 3_600,
		})

		expect(
			await db.passwords.completeAction({
				tokenHash: 'postgres-action-token',
				purpose: 'enrollment',
				password: { algorithm: 'test', parameters: '{}', salt: 'salt', passwordHash: 'derived' },
			}),
		).toEqual({ principalId: principal.id })
		expect(
			await db.passwords.completeAction({
				tokenHash: 'postgres-action-token',
				purpose: 'enrollment',
				password: { algorithm: 'test', parameters: '{}', salt: 'salt', passwordHash: 'other' },
			}),
		).toBeNull()
		expect(await db.sessions.getActiveSessionByHash('postgres-oidc-session')).not.toBeNull()
		expect(await db.sessions.getActiveSessionByHash('postgres-password-session')).toBeNull()
	})

	test('serializes concurrent action issuance and applies the throttle UPSERT', async () => {
		await reset()
		const principal = await db.principals.inviteUser('race@example.com')
		await db.passwords.enableEnrollment(principal.id)
		await Promise.all([
			db.passwords.issueActionToken({
				principalId: principal.id,
				purpose: 'enrollment',
				tokenHash: 'postgres-race-a',
				expiresAt: now() + 3_600,
			}),
			db.passwords.issueActionToken({
				principalId: principal.id,
				purpose: 'enrollment',
				tokenHash: 'postgres-race-b',
				expiresAt: now() + 3_600,
			}),
		])
		const { results } = await raw.prepare(`SELECT token_hash FROM password_action_tokens
			WHERE principal_id = ? AND purpose = 'enrollment' AND consumed_at IS NULL`)
			.bind(principal.id)
			.all<{ token_hash: string }>()
		expect(results).toHaveLength(1)

		const throttle = { loginKeyHash: 'postgres-throttle', windowSeconds: 60, maxAttempts: 2, blockSeconds: 120 }
		expect((await db.passwords.recordLoginFailure(throttle)).attempt_count).toBe(1)
		const blocked = await db.passwords.recordLoginFailure(throttle)
		expect(blocked.attempt_count).toBe(2)
		expect(blocked.blocked_until).not.toBeNull()

		// The real concurrency proof for the per-client bucket (auth/routes.ts), which decides admission
		// from the RETURNING of the same statement that increments: on genuinely parallel connections no
		// two callers may observe the same count, or a burst crosses the limit before anyone records it.
		const burst = { loginKeyHash: 'postgres-burst', windowSeconds: 60, maxAttempts: 1_000, blockSeconds: 120 }
		const rows = await Promise.all(Array.from({ length: 50 }, () => db.passwords.recordLoginFailure(burst)))
		expect(rows.map((row) => row.attempt_count).sort((a, b) => a - b)).toEqual(Array.from({ length: 50 }, (_u, i) => i + 1))
	})
})

describe.skipIf(!hasPostgres)('the Bun entrypoint, end to end on Postgres', () => {
	const RPC_KEY = 'entrypoint-test-key-0123456789abcdef'
	const PROXY_KEY = 'entrypoint-proxy-key-0123456789abcdef'
	const BASE = 'http://localhost:18191'

	/**
	 * The runtime `node/server.ts` would build from `process.env`, assembled by hand so it binds the
	 * SCHEMA-SCOPED pool this fixture owns instead of opening a second one. Everything else — the
	 * routing, the RPC mount, and the shared application are exactly what runs in production.
	 */
	function runtime(): { handler: (request: Request) => Promise<Response>; drain: () => Promise<void> } {
		const tasks = createBackgroundTasks({ label: 'test' })
		const env: Env = {
			DB: raw,
			REPOSITORIES: db,
			HUMAN_EMAIL_DOMAINS: '[]',
			HUMAN_EMAILS: '[]',
			IAM_BOOTSTRAP_ADMINS: '[]',
			// 'local' + empty signing keys → an ephemeral signer, so the JWKS route works with no secrets.
			ENVIRONMENT: 'local',
			ISSUER: BASE,
			FABRIKA_IAM_SIGNING_KEYS: '',
			FABRIKA_IAM_PROVISIONING_KEY: '',
			OIDC_ISSUER: 'https://idp.test',
			OIDC_CLIENT_ID: 'client',
			OIDC_CLIENT_SECRET: 'dummy',
			OIDC_SCOPES: '',
			OIDC_REQUIRE_VERIFIED_EMAIL: 'true',
		}
		const assembled: Runtime = {
			env,
			ctx: { waitUntil: tasks.waitUntil },
			config: { port: 0, rpcKey: RPC_KEY, proxyKey: PROXY_KEY, proxySecret: '', clientAddressHeader: undefined },
			shutdown: () => tasks.drain(),
		}
		return { handler: createFetchHandler(assembled), drain: () => tasks.drain() }
	}

	test('serves liveness, the JWKS, admin routes and the RPC surface from one handler', async () => {
		const { handler } = runtime()

		expect((await handler(new Request(`${BASE}/healthz`))).status).toBe(200)

		// The public auth surface, unchanged from the Worker — same module, same routing.
		const jwks = await handler(new Request(`${BASE}/.well-known/jwks.json`))
		expect(jwks.status).toBe(200)
		const keys: unknown = await jwks.json()
		expect(Array.isArray(prop(keys, 'keys'))).toBe(true)

		// IAM is API-only; the unified console is served by control.
		expect((await handler(new Request(`${BASE}/principals/abc`))).status).toBe(404)

		// The RPC surface is mounted before the public IAM router, and it is gated.
		expect((await handler(new Request(`${BASE}/rpc/getJwks`, { method: 'POST' }))).status).toBe(401)
	})

	test('an authenticated RPC call reaches the real methods and writes to Postgres', async () => {
		await reset()
		const { handler, drain } = runtime()
		const principal = await db.principals.createUser('sub-rpc', 'rpc@x.cz')
		const issuedAt = Math.floor(Date.now() / 1000)
		// The same env as `runtime()`, so this is the process's own ephemeral signer.
		const signer = await getSigner({ FABRIKA_IAM_SIGNING_KEYS: '', ENVIRONMENT: 'local' })
		const credential = await signer.sign(accessTokenPayload(
			buildAccessClaims({
				iss: BASE,
				app: 'opice',
				subject: principal.id,
				type: 'user',
				label: 'rpc@x.cz',
				permissions: [],
				issuedAt,
				expiresAt: issuedAt + 300,
			}),
			'entries',
		))

		const res = await handler(
			new Request(`${BASE}/rpc/audit`, {
				method: 'POST',
				headers: { Authorization: `Bearer ${RPC_KEY}`, 'content-type': 'application/json' },
				body: JSON.stringify({
					credential,
					requestId: 'req-rpc',
					principalId: principal.id,
					principalLabel: 'rpc@x.cz',
					action: 'report.read',
					resourceType: 'report',
					resourceId: 'rep-9',
				}),
			}),
		)
		expect(res.status).toBe(204)

		// `audit` is fire-and-forget through `waitUntil`; draining is what a graceful shutdown does.
		await drain()
		const [event] = await db.audit.listAuditEvents({ limit: 10, requestId: 'req-rpc' })
		expect(event?.action).toBe('report.read')
		expect(event?.principal_id).toBe(principal.id)
		expect(event?.app).toBe('opice')
	})

	test('an unauthenticated mint attempt never touches the database', async () => {
		await reset()
		const { handler } = runtime()
		const res = await handler(
			new Request(`${BASE}/rpc/mintFromKey`, {
				method: 'POST',
				headers: { 'content-type': 'application/json' },
				body: JSON.stringify({ app: 'opice', key: 'px_guess', requestId: 'req-x' }),
			}),
		)
		expect(res.status).toBe(401)
		// A mint that reached the method would have written a deny row to auth_log; nothing did.
		expect(await db.audit.listAuthLog({ limit: 10 })).toHaveLength(0)
	})
})

describe.skipIf(!hasPostgres)('the proxy mint surface, end to end on Postgres', () => {
	// The contract in `packages/proxy/src/iam.ts` (`HttpIamGateway`), driven against a real database
	// through the real Bun handler. These paths and body shapes are load-bearing on BOTH sides: the
	// gateway maps any non-200 to `IamUnavailableError`, so a mismatch here becomes a 503 on every
	// request behind the proxy, with nothing in the message saying why.
	const PROXY_KEY = 'proxy-mint-key-0123456789abcdefghij'
	const RPC_KEY = 'proxy-mint-rpc-key-0123456789abcdef'
	const BASE = 'http://localhost:18191'

	function handler(options: { proxyKey?: string } = {}): (request: Request) => Promise<Response> {
		const tasks = createBackgroundTasks({ label: 'test' })
		const env: Env = {
			DB: raw,
			REPOSITORIES: db,
			HUMAN_EMAIL_DOMAINS: '[]',
			HUMAN_EMAILS: '[]',
			IAM_BOOTSTRAP_ADMINS: '[]',
			ENVIRONMENT: 'local',
			ISSUER: BASE,
			FABRIKA_IAM_SIGNING_KEYS: '',
			FABRIKA_IAM_PROVISIONING_KEY: '',
			OIDC_ISSUER: 'https://idp.test',
			OIDC_CLIENT_ID: 'client',
			OIDC_CLIENT_SECRET: 'dummy',
			OIDC_SCOPES: '',
			OIDC_REQUIRE_VERIFIED_EMAIL: 'true',
		}
		const assembled: Runtime = {
			env,
			ctx: { waitUntil: tasks.waitUntil },
			config: { port: 0, rpcKey: RPC_KEY, proxyKey: options.proxyKey ?? PROXY_KEY, proxySecret: '', clientAddressHeader: undefined },
			shutdown: () => tasks.drain(),
		}
		return createFetchHandler(assembled)
	}

	function mint(path: string, body: unknown, key: string | null = PROXY_KEY): Request {
		const headers = new Headers({ 'content-type': 'application/json', accept: 'application/json' })
		if (key !== null) {
			headers.set('authorization', `Bearer ${key}`)
		}
		return new Request(`${BASE}${path}`, { method: 'POST', headers, body: JSON.stringify(body) })
	}

	test('POST /auth/mint/session exchanges a live SSO session for a signed token', async () => {
		await reset()
		const principal = await db.principals.createUser('sub-mint', 'mint@x.cz')
		await db.grants.createGrant({ principalId: principal.id, roleKey: 'admin' })
		const session = 'session-plaintext-value'
		await db.sessions.createSession({
			tokenHash: await hashToken(session),
			principalId: principal.id,
			idpSub: 'sub-mint',
			email: 'mint@x.cz',
			expiresAt: now() + 3600,
		})

		const res = await handler()(mint(MINT_SESSION_PATH, { app: 'opice', session, requestId: 'req-mint-1' }))
		expect(res.status).toBe(200)
		const body: unknown = await res.json()
		expect(prop(body, 'ok')).toBe(true)
		expect(typeof prop(body, 'token')).toBe('string')
		expect(typeof prop(body, 'expiresAt')).toBe('number')
	})

	test('POST /auth/mint/key exchanges an opaque credential for a signed token', async () => {
		await reset()
		const principal = await db.principals.createUser('sub-key', 'key@x.cz')
		const key = 'px_opaque-credential-value'
		await db.credentials.createCredential({ tokenHash: await hashToken(key), principalId: principal.id, issuedBy: principal.id, grants: [] })

		const res = await handler()(mint(MINT_KEY_PATH, { app: 'opice', key, requestId: 'req-mint-2' }))
		expect(res.status).toBe(200)
		const body: unknown = await res.json()
		expect(prop(body, 'ok')).toBe(true)
		expect(typeof prop(body, 'token')).toBe('string')
	})

	test('POST /auth/mint/exchange redeems a handoff code for an app-bound session, once', async () => {
		// ADR-0022's cold path on the engine it exists FOR: the shared cookie is what a Cloudflare
		// installation falls back on, so on Zerops this is the only way a browser ever gets a session.
		await reset()
		const principal = await db.principals.createUser('sub-exchange', 'exchange@x.cz')
		const parentExpiresAt = now() + 3600
		const parent = await db.sessions.createSession({
			tokenHash: await hashToken('parent-session-plaintext'),
			principalId: principal.id,
			idpSub: 'sub-exchange',
			email: 'exchange@x.cz',
			expiresAt: parentExpiresAt,
		})
		// The code carries its own S256 challenge as a suffix, so redemption needs the browser's verifier
		// (ADR-0023). `issueAuthCode` builds this shape; here the row is written directly.
		const verifier = randomToken(32)
		const code = `handoff-code-plaintext.${await pkceChallenge(verifier)}`
		await db.handoff.issueCode({
			codeHash: await hashToken(code),
			app: 'opice',
			parentSessionId: parent,
			returnUrl: 'https://opice.test/private?page=2',
			expiresAt: now() + 120,
		})

		const h = handler()
		const res = await h(mint(MINT_EXCHANGE_PATH, { app: 'opice', code, verifier, requestId: 'req-exchange-1' }))
		expect(res.status).toBe(200)
		const body: unknown = await res.json()
		// The four fields `HttpIamGateway.exchangeAuthCode` reads; an empty or absent one is a 503 there.
		expect(prop(body, 'ok')).toBe(true)
		expect(prop(body, 'returnUrl')).toBe('https://opice.test/private?page=2')
		// The app session ends with the login it came from, never later.
		expect(prop(body, 'expiresAt')).toBe(parentExpiresAt)
		const session = prop(body, 'session')
		expect(typeof session).toBe('string')

		// The session it handed back is real, app-bound, and derived from the login.
		const child = await db.sessions.getActiveSessionByHash(await hashToken(typeof session === 'string' ? session : ''))
		expect(child?.app).toBe('opice')
		expect(child?.parent_session_id).toBe(parent)
		expect(child?.expires_at).toBe(parentExpiresAt)

		// Single use, through the guarded UPDATE — this is the assertion the command-tag decoding backs.
		const replay = await h(mint(MINT_EXCHANGE_PATH, { app: 'opice', code, verifier, requestId: 'req-exchange-2' }))
		expect(replay.status).toBe(200)
		const replayed: unknown = await replay.json()
		expect(prop(replayed, 'ok')).toBe(false)
		expect(prop(replayed, 'reason')).toBe('expired_code')
	})

	test('a DENIAL is a 200 result, never a status code — the gateway reads "no", not "unavailable"', async () => {
		await reset()
		const h = handler()
		for (
			const [path, body, reason] of [
				[MINT_SESSION_PATH, { app: 'opice', session: null, requestId: 'r' }, 'no_session'],
				[MINT_SESSION_PATH, { app: 'opice', session: 'nope', requestId: 'r' }, 'invalid_session'],
				[MINT_KEY_PATH, { app: 'opice', key: 'px_nope', requestId: 'r' }, 'invalid_key'],
				// The verifier is well-formed and never reached: an unknown code is spent-or-absent before it.
				[MINT_EXCHANGE_PATH, { app: 'opice', code: 'never-issued', verifier: randomToken(32), requestId: 'r' }, 'invalid_code'],
			] as const
		) {
			const res = await h(mint(path, body))
			expect(`${path}: ${res.status}`).toBe(`${path}: 200`)
			const decoded: unknown = await res.json()
			expect(prop(decoded, 'ok')).toBe(false)
			expect(prop(decoded, 'reason')).toBe(reason)
		}
	})

	test('the surface requires the proxy key, and the MANAGEMENT key does not open it', async () => {
		await reset()
		const h = handler()
		// No credential at all.
		expect((await h(mint(MINT_SESSION_PATH, { app: 'opice', session: 'x', requestId: 'r' }, null))).status).toBe(401)
		// The management key is a DIFFERENT secret — least privilege, so it must not work here either.
		expect((await h(mint(MINT_KEY_PATH, { app: 'opice', key: 'px_x', requestId: 'r' }, RPC_KEY))).status).toBe(401)
		// Nothing reached the methods: a mint that ran would have written an auth_log deny row.
		expect(await db.audit.listAuthLog({ limit: 10 })).toHaveLength(0)
	})

	test('an unset proxy key disables the surface entirely (404), it does not open it', async () => {
		const res = await handler({ proxyKey: '' })(mint(MINT_SESSION_PATH, { app: 'opice', session: 'x', requestId: 'r' }))
		expect(res.status).toBe(404)
	})

	test('a rejected mint still lands in the auth log, which is how a burst becomes visible', async () => {
		await reset()
		const h = handler()
		await h(mint(MINT_KEY_PATH, { app: 'opice', key: 'px_guess-1', requestId: 'req-burst' }))
		// The write is fire-and-forget through `waitUntil`; give it a turn to settle.
		await Bun.sleep(50)
		const [row] = await db.audit.listAuthLog({ limit: 10, requestId: 'req-burst' })
		expect(row?.decision).toBe('deny')
		expect(row?.reason).toBe('invalid_key')
		expect(row?.app).toBe('opice')
	})
})

describe.skipIf(!hasPostgres)('the Bun handler never leaks internals on an unhandled throw', () => {
	test('a throwing route answers an opaque 500, not Bun default error page', async () => {
		// Bun's default error page embeds the exception message AND the surrounding source lines in the
		// response body. The Workers runtime does not, so this is the one place the two entrypoints would
		// have differed in what they show an attacker. A malformed signing-key secret exercises it.
		const tasks = createBackgroundTasks({ label: 'test' })
		const env: Env = {
			DB: raw,
			REPOSITORIES: db,
			HUMAN_EMAIL_DOMAINS: '[]',
			HUMAN_EMAILS: '[]',
			IAM_BOOTSTRAP_ADMINS: '[]',
			ENVIRONMENT: 'local',
			ISSUER: 'http://localhost:18191',
			FABRIKA_IAM_SIGNING_KEYS: 'px_secret-looking-detail',
			FABRIKA_IAM_PROVISIONING_KEY: '',
			OIDC_ISSUER: 'https://idp.test',
			OIDC_CLIENT_ID: 'client',
			OIDC_CLIENT_SECRET: 'dummy',
			OIDC_SCOPES: '',
			OIDC_REQUIRE_VERIFIED_EMAIL: 'true',
		}
		const assembled: Runtime = {
			env,
			ctx: { waitUntil: tasks.waitUntil },
			config: { port: 0, rpcKey: '', proxyKey: '', proxySecret: '', clientAddressHeader: undefined },
			shutdown: () => tasks.drain(),
		}
		const res = await createFetchHandler(assembled)(new Request('http://localhost:18191/.well-known/jwks.json'))
		expect(res.status).toBe(500)
		const text = await res.text()
		expect(text).toBe('internal error')
		expect(text).not.toContain('px_secret')
	})
})
