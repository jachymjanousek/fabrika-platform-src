import { builtinEmailProviderVariables } from '@fabrika/email/providers'
import { D1Database, NO_IMPORTABLE_ENV_FLAG, NO_PROCESS_ENV_FLAG, Worker } from '@fabrika/provider-cloudflare'
import { afterAll, beforeEach, describe, expect, test } from 'bun:test'
import config, { buildIamWorker, iamPipelineSecrets, iamPipelineVars } from './fabrika.config'
import oblakaDefinition from './oblaka'
import { parseOAuthConfig } from './src/oauth-config'

const REMOTE_SOURCE: Record<string, string> = {
	FABRIKA_IAM_OIDC_ENABLED: 'true',
	FABRIKA_IAM_PASSWORD_ENABLED: 'false',
	FABRIKA_IAM_HUMAN_EMAIL_DOMAINS: '["example.com"]',
	FABRIKA_IAM_OIDC_ISSUER: 'https://oidc.example.com',
	FABRIKA_IAM_OIDC_CLIENT_ID: 'client-id',
	FABRIKA_IAM_SIGNING_KEYS: 'private-signing-key-material',
	FABRIKA_EMAIL_PROVIDER: 'none',
	OIDC_CLIENT_SECRET: 'private-oidc-secret',
}
const REMOTE_DOMAIN = 'iam.example.com'
const ENV_NAMES = [
	...Object.keys(REMOTE_SOURCE),
	'FABRIKA_IAM_HOSTNAME',
	'FABRIKA_IAM_ADMIN_AUDIENCES',
	'FABRIKA_IAM_OAUTH_CONFIG',
	'FABRIKA_IAM_AUTH_LOG_RETENTION_DAYS',
	'FABRIKA_IAM_AUDIT_RETENTION_DAYS',
	'FABRIKA_IAM_OIDC_SESSION_HOURS',
	'FABRIKA_IAM_OIDC_REQUIRE_VERIFIED_EMAIL',
	'FABRIKA_IAM_EMAIL_CODE_ENABLED',
	'FABRIKA_EMAIL_FROM',
	'FABRIKA_EMAIL_FROM_NAME',
	'FABRIKA_CONTROL_URL',
	'FABRIKA_IAM_PROVISIONING_KEY',
	'FABRIKA_PLATFORM_MCP_CLIENTS_JSON',
	'FABRIKA_PLATFORM_MCP_AUTHORING',
	...builtinEmailProviderVariables.map((variable) => variable.name),
]
const originalEnvironment = new Map(ENV_NAMES.map((name) => [name, process.env[name]]))

beforeEach(() => {
	for (const name of ENV_NAMES) {
		delete process.env[name]
	}
	for (const [name, value] of Object.entries(REMOTE_SOURCE)) {
		process.env[name] = value
	}
	process.env['FABRIKA_IAM_HOSTNAME'] = REMOTE_DOMAIN
})

afterAll(() => {
	for (const [name, value] of originalEnvironment) {
		if (value === undefined) {
			delete process.env[name]
		} else {
			process.env[name] = value
		}
	}
})

const requireWorker = (worker: Worker | undefined): Worker => {
	if (worker === undefined) {
		throw new Error('Oblaka definition did not materialize a Worker')
	}
	return worker
}

describe('IAM resource graph', () => {
	test('declares only canonical IAM pipeline inputs', () => {
		expect(iamPipelineVars(REMOTE_SOURCE)).toEqual([
			'FABRIKA_IAM_ADMIN_AUDIENCES',
			'FABRIKA_IAM_AUTH_LOG_RETENTION_DAYS',
			'FABRIKA_IAM_AUDIT_RETENTION_DAYS',
			'FABRIKA_IAM_OIDC_SESSION_HOURS',
			'FABRIKA_IAM_OIDC_ENABLED',
			'FABRIKA_IAM_PASSWORD_ENABLED',
			'FABRIKA_IAM_EMAIL_CODE_ENABLED',
			'FABRIKA_EMAIL_PROVIDER',
			'FABRIKA_CONTROL_URL',
			'FABRIKA_IAM_HUMAN_EMAIL_DOMAINS',
			'FABRIKA_IAM_OIDC_ISSUER',
			'FABRIKA_IAM_OIDC_CLIENT_ID',
		])
		expect(iamPipelineSecrets(REMOTE_SOURCE)).toEqual([
			'FABRIKA_IAM_SIGNING_KEYS',
			'FABRIKA_IAM_PROVISIONING_KEY',
			'OIDC_CLIENT_SECRET',
		])
	})

	test('declares the data key only when the environment holds one, so an installation without it keeps deploying', () => {
		expect(iamPipelineSecrets(REMOTE_SOURCE)).not.toContain('FABRIKA_IAM_DATA_KEY')
		expect(iamPipelineSecrets({ ...REMOTE_SOURCE, FABRIKA_IAM_DATA_KEY: '' })).not.toContain('FABRIKA_IAM_DATA_KEY')
		expect(iamPipelineSecrets({ ...REMOTE_SOURCE, FABRIKA_IAM_DATA_KEY: 'a2V5' })).toContain('FABRIKA_IAM_DATA_KEY')
	})

	test('local fabrika and Oblaka entries materialize the same Worker', () => {
		const fromFabrika = config.resources({ env: 'local' })
		const fromOblaka = requireWorker(oblakaDefinition({ env: 'local' }))

		expect(fromOblaka.options).toEqual(fromFabrika.options)
		expect(fromFabrika.options.routes).toEqual([])
		expect(fromFabrika.options.vars?.['ISSUER']).toBe('http://localhost:18191')
		// Local is PASSWORD-ONLY: OIDC is fatal when half-configured on both engines now, and a
		// `wrangler dev` has no client id or secret to hand it.
		expect(fromFabrika.options.vars?.['OIDC_ENABLED']).toBe('false')
		expect(fromFabrika.options.vars?.['PASSWORD_ENABLED']).toBe('true')
		expect(fromFabrika.options.vars?.['FABRIKA_EMAIL_PROVIDER']).toBe('none')
	})

	test('remote fabrika and Oblaka entries materialize the same routed Worker', () => {
		const fromFabrika = config.resources({ env: 'stage', domain: REMOTE_DOMAIN })
		const fromOblaka = requireWorker(oblakaDefinition({ env: 'stage' }))

		expect(fromOblaka.options).toEqual(fromFabrika.options)
		expect(fromFabrika.options.routes).toEqual([{ pattern: REMOTE_DOMAIN, custom_domain: true }])
		expect(fromFabrika.options.vars?.['ISSUER']).toBe(`https://${REMOTE_DOMAIN}`)
		expect(fromFabrika.options.bindings?.['DB']).toBeInstanceOf(D1Database)
	})

	test('remote OIDC materialization rejects every required input', () => {
		for (
			const name of [
				'FABRIKA_IAM_HUMAN_EMAIL_DOMAINS',
				'FABRIKA_IAM_OIDC_ISSUER',
				'FABRIKA_IAM_OIDC_CLIENT_ID',
				'FABRIKA_IAM_SIGNING_KEYS',
				'OIDC_CLIENT_SECRET',
			]
		) {
			const source = { ...REMOTE_SOURCE }
			delete source[name]
			expect(() => buildIamWorker({ env: 'stage', domain: REMOTE_DOMAIN }, source)).toThrow(name)
		}

		expect(() => buildIamWorker({ env: 'stage' }, REMOTE_SOURCE)).toThrow('FABRIKA_IAM_HOSTNAME')
	})

	test.each([
		[undefined, 'propustka-worker', 'propustka'],
		['legacy', 'propustka-worker', 'propustka'],
		['fabrika', 'fabrika-iam', 'fabrika-iam'],
	])('FABRIKA_CLOUDFLARE_NAMES=%p names the Worker and its database', (scheme, workerName, databaseName) => {
		const source = scheme === undefined ? REMOTE_SOURCE : { ...REMOTE_SOURCE, FABRIKA_CLOUDFLARE_NAMES: scheme }
		const worker = buildIamWorker({ env: 'prod', domain: REMOTE_DOMAIN }, source)
		expect(worker.options.name).toBe(workerName)
		const database = worker.options.bindings?.['DB']
		if (!(database instanceof D1Database)) throw new Error('DB must be a D1 database')
		expect(database.options.name).toBe(databaseName)
	})

	test('defaults missing authentication flags to OIDC-only', () => {
		const source = { ...REMOTE_SOURCE }
		delete source['FABRIKA_IAM_OIDC_ENABLED']
		delete source['FABRIKA_IAM_PASSWORD_ENABLED']
		const worker = buildIamWorker({ env: 'stage', domain: REMOTE_DOMAIN }, source)

		expect(worker.options.vars?.['OIDC_ENABLED']).toBe('true')
		expect(worker.options.vars?.['PASSWORD_ENABLED']).toBe('false')
	})

	test('keeps `process.env` and the importable `env` empty', () => {
		const flags = buildIamWorker({ env: 'stage', domain: REMOTE_DOMAIN }, REMOTE_SOURCE).options.compatibility_flags
		expect(flags).toContain(NO_PROCESS_ENV_FLAG)
		expect(flags).toContain(NO_IMPORTABLE_ENV_FLAG)
	})

	test('traces at the installation sampling rate, keeps its logs, and refuses a malformed rate', () => {
		const traced = (source: Record<string, string>) =>
			buildIamWorker({ env: 'stage', domain: REMOTE_DOMAIN }, { ...REMOTE_SOURCE, ...source }).options.observability
		expect(traced({})).toEqual({ enabled: true })
		expect(traced({ FABRIKA_CLOUDFLARE_TRACE_SAMPLING: '0.2' })).toEqual({ enabled: true, traces: { enabled: true, head_sampling_rate: 0.2 } })
		expect(traced({ FABRIKA_CLOUDFLARE_TRACE_SAMPLING: '0' })).toEqual({ enabled: true, traces: { enabled: false, head_sampling_rate: 0 } })
		expect(() => traced({ FABRIKA_CLOUDFLARE_TRACE_SAMPLING: '20%' })).toThrow('FABRIKA_CLOUDFLARE_TRACE_SAMPLING must be a decimal from 0 to 1')
	})

	test('omits ADMIN_AUDIENCES unless the deploy var names one', () => {
		// An empty value means "no JWT may administer", so the var must be ABSENT when unset —
		// IAM then falls back to the console's own app id instead of refusing the console.
		const unset = buildIamWorker({ env: 'stage', domain: REMOTE_DOMAIN }, REMOTE_SOURCE)
		expect(unset.options.vars?.['ADMIN_AUDIENCES']).toBeUndefined()

		const named = buildIamWorker({ env: 'stage', domain: REMOTE_DOMAIN }, {
			...REMOTE_SOURCE,
			FABRIKA_IAM_ADMIN_AUDIENCES: 'vozka,second-gateway',
		})
		expect(named.options.vars?.['ADMIN_AUDIENCES']).toBe('vozka,second-gateway')
	})

	test('passes the retention and OIDC session settings only where the deploy names them', () => {
		const unset = buildIamWorker({ env: 'stage', domain: REMOTE_DOMAIN }, REMOTE_SOURCE)
		expect(unset.options.vars?.['AUTH_LOG_RETENTION_DAYS']).toBeUndefined()
		expect(unset.options.vars?.['AUDIT_RETENTION_DAYS']).toBeUndefined()
		expect(unset.options.vars?.['OIDC_SESSION_HOURS']).toBeUndefined()

		const named = buildIamWorker({ env: 'stage', domain: REMOTE_DOMAIN }, {
			...REMOTE_SOURCE,
			FABRIKA_IAM_AUTH_LOG_RETENTION_DAYS: '14',
			FABRIKA_IAM_AUDIT_RETENTION_DAYS: '365',
			FABRIKA_IAM_OIDC_SESSION_HOURS: '8',
		})
		expect(named.options.vars?.['AUTH_LOG_RETENTION_DAYS']).toBe('14')
		expect(named.options.vars?.['AUDIT_RETENTION_DAYS']).toBe('365')
		expect(named.options.vars?.['OIDC_SESSION_HOURS']).toBe('8')
	})

	test('supports password-only authentication without OIDC configuration', () => {
		const source = {
			FABRIKA_IAM_OIDC_ENABLED: 'false',
			FABRIKA_IAM_PASSWORD_ENABLED: 'true',
			FABRIKA_IAM_SIGNING_KEYS: 'private-signing-key-material',
			FABRIKA_EMAIL_PROVIDER: 'none',
		}
		const worker = buildIamWorker({ env: 'stage', domain: REMOTE_DOMAIN }, source)

		expect(worker.options.vars?.['OIDC_ENABLED']).toBe('false')
		expect(worker.options.vars?.['PASSWORD_ENABLED']).toBe('true')
		expect(worker.options.vars?.['OIDC_ISSUER']).toBe('')
		expect(iamPipelineVars(source)).toEqual([
			'FABRIKA_IAM_ADMIN_AUDIENCES',
			'FABRIKA_IAM_AUTH_LOG_RETENTION_DAYS',
			'FABRIKA_IAM_AUDIT_RETENTION_DAYS',
			'FABRIKA_IAM_OIDC_SESSION_HOURS',
			'FABRIKA_IAM_OIDC_ENABLED',
			'FABRIKA_IAM_PASSWORD_ENABLED',
			'FABRIKA_IAM_EMAIL_CODE_ENABLED',
			'FABRIKA_EMAIL_PROVIDER',
			'FABRIKA_CONTROL_URL',
		])
		expect(iamPipelineSecrets(source)).toEqual(['FABRIKA_IAM_SIGNING_KEYS', 'FABRIKA_IAM_PROVISIONING_KEY'])
	})

	test('supports email-code-only authentication, which needs an email provider (joat fork)', () => {
		const source = {
			FABRIKA_IAM_OIDC_ENABLED: 'false',
			FABRIKA_IAM_PASSWORD_ENABLED: 'false',
			FABRIKA_IAM_EMAIL_CODE_ENABLED: 'true',
			FABRIKA_IAM_HUMAN_EMAIL_DOMAINS: '["*"]',
			FABRIKA_IAM_SIGNING_KEYS: 'private-signing-key-material',
			FABRIKA_EMAIL_PROVIDER: 'resend',
			FABRIKA_EMAIL_FROM: 'platform@example.com',
			FABRIKA_EMAIL_RESEND_API_KEY: 'resend-key',
		}
		const worker = buildIamWorker({ env: 'stage', domain: REMOTE_DOMAIN }, source)
		expect(worker.options.vars?.['EMAIL_CODE_ENABLED']).toBe('true')
		expect(worker.options.vars?.['OIDC_ENABLED']).toBe('false')
		expect(worker.options.vars?.['HUMAN_EMAIL_DOMAINS']).toBe('["*"]')
		expect(iamPipelineVars(source)).toContain('FABRIKA_IAM_HUMAN_EMAIL_DOMAINS')
		expect(() => buildIamWorker({ env: 'stage', domain: REMOTE_DOMAIN }, { ...source, FABRIKA_EMAIL_PROVIDER: 'none' })).toThrow(
			'FABRIKA_IAM_EMAIL_CODE_ENABLED needs an email provider',
		)
	})

	test('rejects disabled or invalid authentication methods', () => {
		expect(() =>
			buildIamWorker({ env: 'stage', domain: REMOTE_DOMAIN }, {
				...REMOTE_SOURCE,
				FABRIKA_IAM_OIDC_ENABLED: 'false',
				FABRIKA_IAM_PASSWORD_ENABLED: 'false',
			})
		).toThrow('At least one IAM authentication method must be enabled')
		expect(() => iamPipelineVars({ ...REMOTE_SOURCE, FABRIKA_IAM_PASSWORD_ENABLED: 'yes' })).toThrow(
			'FABRIKA_IAM_PASSWORD_ENABLED must be true or false',
		)
	})

	test('requires Resend configuration only when the provider is enabled', () => {
		const resend = {
			...REMOTE_SOURCE,
			FABRIKA_EMAIL_PROVIDER: 'resend',
			FABRIKA_EMAIL_FROM: 'Fabrika <auth@example.com>',
			FABRIKA_EMAIL_RESEND_API_KEY: 'private-resend-key',
		}
		const worker = buildIamWorker({ env: 'prod', domain: REMOTE_DOMAIN }, resend)

		expect(worker.options.vars?.['FABRIKA_EMAIL_PROVIDER']).toBe('resend')
		expect(worker.options.vars?.['FABRIKA_EMAIL_FROM']).toBe('auth@example.com')
		expect(worker.options.vars?.['FABRIKA_EMAIL_FROM_NAME']).toBe('Fabrika')
		expect(iamPipelineVars(resend)).toContain('FABRIKA_EMAIL_FROM')
		expect(iamPipelineVars(resend)).toContain('FABRIKA_EMAIL_FROM_NAME')
		expect(iamPipelineSecrets(resend)).toContain('FABRIKA_EMAIL_RESEND_API_KEY')
		expect(JSON.stringify(worker.options)).not.toContain('private-resend-key')

		const noFrom = { ...resend }
		delete noFrom['FABRIKA_EMAIL_FROM']
		expect(() => buildIamWorker({ env: 'prod', domain: REMOTE_DOMAIN }, noFrom)).toThrow('FABRIKA_EMAIL_FROM')
		const noKey = { ...resend }
		delete noKey['FABRIKA_EMAIL_RESEND_API_KEY']
		expect(() => buildIamWorker({ env: 'prod', domain: REMOTE_DOMAIN }, noKey)).toThrow('FABRIKA_EMAIL_RESEND_API_KEY')
		expect(() => iamPipelineVars({ ...REMOTE_SOURCE, FABRIKA_EMAIL_PROVIDER: 'smtp' })).toThrow(
			'FABRIKA_EMAIL_PROVIDER must be none or one of: ahasend, brevo, cloudflare, lettermint, postmark, resend, ses, smartemailing',
		)
	})

	test('takes the SmartEmailing variables from its declaration: credentials as secrets, the tag as a var', () => {
		const smartEmailing = {
			...REMOTE_SOURCE,
			FABRIKA_EMAIL_PROVIDER: 'smartemailing',
			FABRIKA_EMAIL_FROM: 'auth@example.com',
			FABRIKA_EMAIL_FROM_NAME: 'Fabrika',
			FABRIKA_EMAIL_SMARTEMAILING_USERNAME: 'private-smartemailing-user',
			FABRIKA_EMAIL_SMARTEMAILING_API_KEY: 'private-smartemailing-key',
			FABRIKA_EMAIL_SMARTEMAILING_TAG: 'iam',
		}
		const worker = buildIamWorker({ env: 'prod', domain: REMOTE_DOMAIN }, smartEmailing)

		expect(worker.options.vars).toMatchObject({
			FABRIKA_EMAIL_PROVIDER: 'smartemailing',
			FABRIKA_EMAIL_FROM: 'auth@example.com',
			FABRIKA_EMAIL_FROM_NAME: 'Fabrika',
			FABRIKA_EMAIL_SMARTEMAILING_TAG: 'iam',
		})
		expect(iamPipelineVars(smartEmailing)).toEqual(expect.arrayContaining(['FABRIKA_EMAIL_FROM', 'FABRIKA_EMAIL_SMARTEMAILING_TAG']))
		expect(iamPipelineSecrets(smartEmailing)).toEqual(
			expect.arrayContaining(['FABRIKA_EMAIL_SMARTEMAILING_USERNAME', 'FABRIKA_EMAIL_SMARTEMAILING_API_KEY']),
		)
		expect(iamPipelineVars(smartEmailing)).not.toContain('FABRIKA_EMAIL_SMARTEMAILING_API_KEY')
		expect(JSON.stringify(worker.options)).not.toContain('private-smartemailing')

		const noCredentials = { ...smartEmailing }
		delete noCredentials['FABRIKA_EMAIL_SMARTEMAILING_USERNAME']
		delete noCredentials['FABRIKA_EMAIL_SMARTEMAILING_API_KEY']
		expect(() => buildIamWorker({ env: 'prod', domain: REMOTE_DOMAIN }, noCredentials)).toThrow(
			'FABRIKA_EMAIL_SMARTEMAILING_USERNAME is missing; FABRIKA_EMAIL_SMARTEMAILING_API_KEY is missing',
		)
	})

	test('takes the Cloudflare variables from its declaration: the token as a secret, the account ID as a var', () => {
		const cloudflare = {
			...REMOTE_SOURCE,
			FABRIKA_EMAIL_PROVIDER: 'cloudflare',
			FABRIKA_EMAIL_FROM: 'auth@example.com',
			FABRIKA_EMAIL_CLOUDFLARE_API_TOKEN: 'private-cloudflare-token',
			FABRIKA_EMAIL_CLOUDFLARE_ACCOUNT_ID: '023e105f4ecef8ad9ca31a8372d0c353',
		}
		const worker = buildIamWorker({ env: 'prod', domain: REMOTE_DOMAIN }, cloudflare)

		expect(worker.options.vars).toMatchObject({
			FABRIKA_EMAIL_PROVIDER: 'cloudflare',
			FABRIKA_EMAIL_CLOUDFLARE_ACCOUNT_ID: '023e105f4ecef8ad9ca31a8372d0c353',
		})
		expect(iamPipelineVars(cloudflare)).toContain('FABRIKA_EMAIL_CLOUDFLARE_ACCOUNT_ID')
		expect(iamPipelineSecrets(cloudflare)).toContain('FABRIKA_EMAIL_CLOUDFLARE_API_TOKEN')
		expect(iamPipelineVars(cloudflare)).not.toContain('FABRIKA_EMAIL_CLOUDFLARE_API_TOKEN')
		expect(JSON.stringify(worker.options)).not.toContain('private-cloudflare-token')

		const noAccount = { ...cloudflare }
		delete noAccount['FABRIKA_EMAIL_CLOUDFLARE_ACCOUNT_ID']
		expect(() => buildIamWorker({ env: 'prod', domain: REMOTE_DOMAIN }, noAccount)).toThrow('FABRIKA_EMAIL_CLOUDFLARE_ACCOUNT_ID is missing')
	})

	test("writes Control's origin for the mail relay only where the deploy names one, beside the provisioning key", () => {
		const relayed = { ...REMOTE_SOURCE, FABRIKA_CONTROL_URL: 'https://control.example.com', FABRIKA_IAM_PROVISIONING_KEY: 'px_provisioning' }
		const worker = buildIamWorker({ env: 'prod', domain: REMOTE_DOMAIN }, relayed)
		expect(worker.options.vars?.['FABRIKA_CONTROL_URL']).toBe('https://control.example.com')
		expect(JSON.stringify(worker.options)).not.toContain('px_provisioning')
		expect(buildIamWorker({ env: 'prod', domain: REMOTE_DOMAIN }, REMOTE_SOURCE).options.vars?.['FABRIKA_CONTROL_URL']).toBeUndefined()

		const refused = ['control.example.com', 'https://control.example.com/', 'https://control.example.com/platform', 'http://control.example.com']
		for (const url of refused) {
			expect(() => buildIamWorker({ env: 'prod', domain: REMOTE_DOMAIN }, { ...relayed, FABRIKA_CONTROL_URL: url })).toThrow(
				'FABRIKA_CONTROL_URL must be an https origin',
			)
		}
		const keyless = { ...relayed }
		delete keyless['FABRIKA_IAM_PROVISIONING_KEY']
		for (const source of [keyless, { ...relayed, FABRIKA_IAM_PROVISIONING_KEY: ' \n' }]) {
			expect(() => buildIamWorker({ env: 'prod', domain: REMOTE_DOMAIN }, source)).toThrow(
				'FABRIKA_CONTROL_URL needs FABRIKA_IAM_PROVISIONING_KEY',
			)
		}
	})

	test("serves the command-line client's two console resources, from Control's origin, on every deploy", () => {
		const relayed = { ...REMOTE_SOURCE, FABRIKA_CONTROL_URL: 'https://console.example.com', FABRIKA_IAM_PROVISIONING_KEY: 'px_provisioning' }
		// A value left in the environment is not read: the config is recomputed from the release's own presets.
		const worker = buildIamWorker({ env: 'prod', domain: REMOTE_DOMAIN }, { ...relayed, FABRIKA_IAM_OAUTH_CONFIG: '{"clients":[],"resources":[]}' })
		const parsed = parseOAuthConfig(worker.options.vars?.['OAUTH_CONFIG'])
		expect(parsed?.resources.map(({ app, resource, client }) => ({ app, resource, client }))).toEqual([
			{ app: 'vozka', resource: 'https://console.example.com/api/rpc', client: 'cli' },
			{ app: 'vozka', resource: 'https://console.example.com/operations/api/rpc', client: 'cli' },
		])
		const operations = parsed?.resources[1]?.scopeGrants.map(({ scope, parameter }) => `${scope}:${parameter ?? '-'}`)
		expect(operations).toEqual(['read:app', 'deploy:app', 'operate:app'])

		expect(buildIamWorker({ env: 'prod', domain: REMOTE_DOMAIN }, REMOTE_SOURCE).options.vars?.['OAUTH_CONFIG']).toBe('')
	})

	test("names the installation's hosts in OAUTH_CONFIG, which IAM checks a registered external application against (ADR-0089)", () => {
		const relayed = { ...REMOTE_SOURCE, FABRIKA_CONTROL_URL: 'https://console.example.com', FABRIKA_IAM_PROVISIONING_KEY: 'px_provisioning' }
		const hostsOf = (source: Record<string, string>) =>
			parseOAuthConfig(buildIamWorker({ env: 'prod', domain: REMOTE_DOMAIN }, source).options.vars?.['OAUTH_CONFIG'])?.hosts
		expect(hostsOf(relayed)).toEqual([REMOTE_DOMAIN, 'console.example.com'])
		// Spelled as IAM's parser takes a hostname, whatever case the operator wrote.
		expect(hostsOf({ ...relayed, OPERATIONS_HOSTNAME: 'Operations.Example.com' })).toEqual([
			REMOTE_DOMAIN,
			'console.example.com',
			'operations.example.com',
		])
	})

	test('refuses MCP authoring switched on, which a Cloudflare installation does not support yet, and a malformed switch', () => {
		const relayed = { ...REMOTE_SOURCE, FABRIKA_CONTROL_URL: 'https://console.example.com', FABRIKA_IAM_PROVISIONING_KEY: 'px_provisioning' }
		const build = (value: string) => () => buildIamWorker({ env: 'prod', domain: REMOTE_DOMAIN }, { ...relayed, FABRIKA_PLATFORM_MCP_AUTHORING: value })
		expect(build('on')).toThrow('FABRIKA_PLATFORM_MCP_AUTHORING=on: a Cloudflare installation does not support MCP authoring yet')
		expect(build('enabled')).toThrow('FABRIKA_PLATFORM_MCP_AUTHORING must be on or off')
		expect(build('off')().options.vars?.['OAUTH_CONFIG']).not.toBe('')
	})

	test('refuses the former OAuth client list before it builds anything, whatever the rest of the input (ADR-0089)', () => {
		const relayed = { ...REMOTE_SOURCE, FABRIKA_CONTROL_URL: 'https://console.example.com', FABRIKA_IAM_PROVISIONING_KEY: 'px_provisioning' }
		for (const source of [relayed, REMOTE_SOURCE, {}]) {
			expect(() => buildIamWorker({ env: 'prod', domain: REMOTE_DOMAIN }, { ...source, FABRIKA_PLATFORM_MCP_CLIENTS_JSON: '[]' })).toThrow(
				'FABRIKA_PLATFORM_MCP_CLIENTS_JSON is set, and this release no longer reads it',
			)
		}
		// A workflow passes an unset variable as an empty string.
		const worker = buildIamWorker({ env: 'prod', domain: REMOTE_DOMAIN }, { ...relayed, FABRIKA_PLATFORM_MCP_CLIENTS_JSON: '' })
		expect(worker.options.vars?.['OAUTH_CONFIG']).not.toBe('')
	})

	test('remote secrets are required but never enter plaintext Worker vars', () => {
		const worker = buildIamWorker({ env: 'prod', domain: REMOTE_DOMAIN }, REMOTE_SOURCE)
		const serializedOptions = JSON.stringify(worker.options)

		expect(worker.options.vars?.['FABRIKA_IAM_SIGNING_KEYS']).toBeUndefined()
		expect(worker.options.vars?.['OIDC_CLIENT_SECRET']).toBeUndefined()
		expect(worker.options.vars?.['FABRIKA_EMAIL_RESEND_API_KEY']).toBeUndefined()
		expect(serializedOptions).not.toContain(REMOTE_SOURCE['FABRIKA_IAM_SIGNING_KEYS'])
		expect(serializedOptions).not.toContain(REMOTE_SOURCE['OIDC_CLIENT_SECRET'])
	})

	test('unknown environments fail through both entry paths', () => {
		expect(() => config.resources({ env: 'preview', domain: REMOTE_DOMAIN })).toThrow('Unknown environment preview')
		expect(() => oblakaDefinition({ env: 'preview' })).toThrow('Unknown environment preview')
	})
})
