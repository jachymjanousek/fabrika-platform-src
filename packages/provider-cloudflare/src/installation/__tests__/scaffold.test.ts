import { builtinEmailProviders, builtinEmailProviderVariables } from '@fabrika/email/providers'
import { describe, expect, test } from 'bun:test'
import { chmod, mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { z } from 'zod'
import { INITIAL_SCAFFOLD_COMMIT_MESSAGE, materializePlatformScaffold, REFRESH_SCAFFOLD_COMMIT_MESSAGE } from '../scaffold'

const GENERATED_FILES = ['.gitignore', 'README.md', 'fabrika.ref', '.github/workflows/platform.yml']
const FORBIDDEN_GENERATED_REFERENCES = [
	'contember/vozka',
	'contember/propustka',
	'vozka.ref',
	'propustka.ref',
	'packages/admin-ui',
	'packages/worker',
	'packages/engine/src/cli.ts',
	'bunx oblaka oblaka.ts --env=prod',
]

async function withTempDir(run: (dir: string) => Promise<void>): Promise<void> {
	const dir = await mkdtemp(join(tmpdir(), 'fabrika-cli-scaffold-'))
	try {
		await run(dir)
	} finally {
		await rm(dir, { recursive: true, force: true })
	}
}

const workflowStepsSchema = z.object({
	jobs: z.object({
		deploy: z.object({
			steps: z.array(
				z.object({
					id: z.string().optional(),
					name: z.string().optional(),
					uses: z.string().optional(),
					run: z.string().optional(),
					with: z.record(z.unknown()).optional(),
					'working-directory': z.string().optional(),
				}),
			),
		}),
	}),
})

const stepsOf = (workflow: string) => workflowStepsSchema.parse(Bun.YAML.parse(workflow)).jobs.deploy.steps

/** Run the workflow's `bun` step as Actions would, in a stand-in for the pinned checkout. */
async function resolveBunVersion(workflow: string, bunVersionFile: string | undefined): Promise<{ exitCode: number; version: string }> {
	const step = stepsOf(workflow).find((candidate) => candidate.id === 'bun')
	if (step?.run === undefined) {
		throw new Error('the workflow has no `bun` step')
	}
	const checkout = await mkdtemp(join(tmpdir(), 'fabrika-pinned-checkout-'))
	try {
		if (bunVersionFile !== undefined) {
			await Bun.write(join(checkout, '.bun-version'), bunVersionFile)
		}
		const output = join(checkout, 'github-output')
		await Bun.write(output, '')
		const child = Bun.spawn(['bash', '--noprofile', '--norc', '-eo', 'pipefail', '-c', step.run], {
			cwd: checkout,
			env: { PATH: process.env['PATH'] ?? '', GITHUB_OUTPUT: output, PINNED_REF: 'v0.4.3' },
			stdout: 'ignore',
			stderr: 'ignore',
		})
		const exitCode = await child.exited
		const version = (await Bun.file(output).text()).match(/^version=(.*)$/m)?.[1] ?? ''
		return { exitCode, version }
	} finally {
		await rm(checkout, { recursive: true, force: true })
	}
}

const NPM_GUARD_STEP = 'Refuse a release that is not on npm yet'

/**
 * Run the workflow's npm guard as Actions would, from its own `working-directory` in a stand-in workspace whose pinned
 * checkout (`fabrika-platform/`) has a `packages/check` at `checkVersion`, with a stub `npm` that answers `npmView`
 * (stdout and exit code) and records its arguments.
 */
async function runNpmGuard(
	workflow: string,
	checkVersion: string | undefined,
	npmView: { readonly stdout: string; readonly exitCode: number },
): Promise<{ exitCode: number; stderr: string; npmCalls: string }> {
	const step = stepsOf(workflow).find((candidate) => candidate.name === NPM_GUARD_STEP)
	if (step?.run === undefined) {
		throw new Error('the workflow has no npm guard step')
	}
	const root = await mkdtemp(join(tmpdir(), 'fabrika-npm-guard-'))
	try {
		const workspace = join(root, 'workspace')
		const checkout = join(workspace, 'fabrika-platform')
		if (checkVersion !== undefined) {
			await Bun.write(join(checkout, 'packages/check/package.json'), JSON.stringify({ name: '@fabrika/check', version: checkVersion }))
		} else {
			await Bun.write(join(checkout, 'package.json'), '{}')
		}
		const calls = join(root, 'npm-calls')
		await Bun.write(calls, '')
		const npm = join(root, 'bin/npm')
		await Bun.write(
			npm,
			`#!/bin/sh\necho "$*" >> '${calls}'\nprintf '%s' '${npmView.stdout}'\n[ ${npmView.exitCode} -eq 0 ] || echo 'npm error code E404' >&2\nexit ${npmView.exitCode}\n`,
		)
		await chmod(npm, 0o755)
		const child = Bun.spawn(['bash', '--noprofile', '--norc', '-eo', 'pipefail', '-c', step.run], {
			cwd: join(workspace, step['working-directory'] ?? '.'),
			env: { PATH: `${join(root, 'bin')}:${process.env['PATH'] ?? ''}`, PINNED_REF: 'v0.9.0' },
			stdout: 'ignore',
			stderr: 'pipe',
		})
		const exitCode = await child.exited
		return { exitCode, stderr: await new Response(child.stderr).text(), npmCalls: await Bun.file(calls).text() }
	} finally {
		await rm(root, { recursive: true, force: true })
	}
}

async function snapshot(dir: string): Promise<Record<string, string>> {
	const entries = await Promise.all(
		GENERATED_FILES.map(async (path) => [path, await Bun.file(join(dir, path)).text()] satisfies [string, string]),
	)
	return Object.fromEntries(entries)
}

describe('platform scaffold', () => {
	test('scaffold pushes cannot deploy before init configures the Environment', () => {
		expect(INITIAL_SCAFFOLD_COMMIT_MESSAGE).toEndWith('[skip ci]')
		expect(REFRESH_SCAFFOLD_COMMIT_MESSAGE).toEndWith('[skip ci]')
	})

	test('fresh creation renders one repository checkout and one source pin offline', async () => {
		await withTempDir(async (dir) => {
			await materializePlatformScaffold(dir, 'acme')

			const files = await snapshot(dir)
			expect(files['fabrika.ref']).toBe('main\n')
			expect(files['README.md']).toContain('# fabrika-platform (acme)')
			expect(files['.github/workflows/platform.yml']).toContain('repository: contember/fabrika-platform')
			expect(files['.github/workflows/platform.yml']).toContain('working-directory: fabrika-platform/packages/iam')
			// Every stage reads the installation's trace sampling rate: IAM writes it, Control sends it with each deploy.
			expect(files['.github/workflows/platform.yml']).toContain(
				'FABRIKA_CLOUDFLARE_TRACE_SAMPLING: ${{ vars.FABRIKA_CLOUDFLARE_TRACE_SAMPLING }}',
			)
			expect(files['.github/workflows/platform.yml']).toContain('working-directory: fabrika-platform/packages/operations')
			// Every stage names a platform resource, so none of them may go through `app deploy`.
			expect(files['.github/workflows/platform.yml']).not.toContain('fabrika app deploy')
			expect(files['.github/workflows/platform.yml']).toContain(
				'fabrika platform deploy --provider=cloudflare --env=prod --component-config=fabrika.config.ts',
			)
			expect(files['.github/workflows/platform.yml']).toContain('fabrika platform deploy --provider=cloudflare')
			expect(files['.github/workflows/platform.yml']).toContain('--runner-config=packages/runner-cloudflare/fabrika-runner.config.ts')
			expect(files['.github/workflows/platform.yml']).toContain('--worker-config=packages/control/fabrika.config.ts')
			const workflow = files['.github/workflows/platform.yml'] ?? ''
			expect(workflow).not.toContain('build_runner_image')
			expect(workflow).not.toContain('--build-runner-image')
			expect(workflow).toContain('id: platform')
			expect(workflow).toContain("steps.platform.outcome || 'not run'")
			expect(files['README.md']).toContain('Both paths rebuild the account-owned runner image')
			expect(workflow.indexOf('name: Deploy IAM')).toBeLessThan(workflow.indexOf('name: Deploy Operations'))
			expect(workflow.indexOf('name: Deploy Operations')).toBeLessThan(workflow.indexOf('name: Deploy fabrika runner + control plane'))
			const iamStep = workflow.slice(workflow.indexOf('name: Deploy IAM'), workflow.indexOf('name: Deploy Operations'))
			expect(iamStep).toContain('fabrika platform deploy --provider=cloudflare --env=prod --component-config=fabrika.config.ts')
			expect(iamStep).toContain('FABRIKA_IAM_SIGNING_KEYS: ${{ secrets.FABRIKA_IAM_SIGNING_KEYS }}')
			expect(iamStep).toContain('FABRIKA_IAM_DATA_KEY: ${{ secrets.FABRIKA_IAM_DATA_KEY }}')
			expect(iamStep).toContain('FABRIKA_IAM_PROVISIONING_KEY: ${{ secrets.FABRIKA_IAM_PROVISIONING_KEY }}')
			// IAM's mail goes through Control's relay, at the console's public origin.
			expect(iamStep).toContain('FABRIKA_CONTROL_URL: https://${{ vars.FABRIKA_CONTROL_DOMAIN }}')
			expect(iamStep).toContain('FABRIKA_IAM_OIDC_ENABLED: ${{ vars.FABRIKA_IAM_OIDC_ENABLED }}')
			expect(iamStep).toContain('FABRIKA_IAM_PASSWORD_ENABLED: ${{ vars.FABRIKA_IAM_PASSWORD_ENABLED }}')
			expect(iamStep).toContain('FABRIKA_IAM_EMAIL_CODE_ENABLED: ${{ vars.FABRIKA_IAM_EMAIL_CODE_ENABLED }}')
			expect(iamStep).toContain('FABRIKA_EMAIL_PROVIDER: ${{ vars.FABRIKA_EMAIL_PROVIDER }}')
			expect(iamStep).toContain('FABRIKA_EMAIL_RESEND_API_KEY: ${{ secrets.FABRIKA_EMAIL_RESEND_API_KEY }}')
			// Every built-in provider's variable reaches IAM, the secret ones from the Environment's secrets.
			for (const variable of builtinEmailProviderVariables) {
				expect(iamStep).toContain(`${variable.name}: \${{ ${variable.secret ? 'secrets' : 'vars'}.${variable.name} }}`)
			}
			expect(iamStep).toContain('FABRIKA_EMAIL_FROM_NAME: ${{ vars.FABRIKA_EMAIL_FROM_NAME }}')
			// The README names every provider and its variables from the same registry, and no placeholder is left.
			for (const [name, provider] of Object.entries(builtinEmailProviders)) {
				expect(files['README.md']).toContain(`- \`${name}\`: `)
				for (const variable of provider.variables) expect(files['README.md']).toContain(`\`${variable.name}\``)
			}
			expect(`${workflow}${files['README.md']}`).not.toContain('{{EMAIL_')
			const operationsStep = workflow.slice(
				workflow.indexOf('name: Deploy Operations'),
				workflow.indexOf('name: Deploy fabrika runner + control plane'),
			)
			expect(operationsStep).toContain('FABRIKA_IAM_ISSUER: ${{ vars.FABRIKA_IAM_ISSUER }}')
			// The command-line client's Operations resource is a path on the console's origin.
			expect(operationsStep).toContain('FABRIKA_CONTROL_URL: https://${{ vars.FABRIKA_CONTROL_DOMAIN }}')
			expect(operationsStep).toContain('fabrika platform deploy --provider=cloudflare --env=prod --component-config=fabrika.config.ts')
			const platformStep = workflow.slice(workflow.indexOf('name: Deploy fabrika runner + control plane'), workflow.indexOf('name: Summary'))
			// One value, one step — the step deploys both Workers, so both get the same runner key.
			expect(platformStep).toContain('FABRIKA_RUNNER_KEY: ${{ secrets.FABRIKA_RUNNER_KEY }}')
			expect(platformStep).toContain('--runner-config=packages/runner-cloudflare/fabrika-runner.config.ts')
			expect(platformStep).toContain('--worker-config=packages/control/fabrika.config.ts')
			// Both stages that refuse the former client list get it, and the MCP authoring switch, which they refuse `on` (ADR-0089).
			for (const step of [iamStep, platformStep]) {
				expect(step).toContain('FABRIKA_PLATFORM_MCP_CLIENTS_JSON: ${{ vars.FABRIKA_PLATFORM_MCP_CLIENTS_JSON }}')
				expect(step).toContain('FABRIKA_PLATFORM_MCP_AUTHORING: ${{ vars.FABRIKA_PLATFORM_MCP_AUTHORING }}')
			}
			// The control plane holds the same mail transport as IAM, to hand it to applications that send installation mail.
			for (const name of ['FABRIKA_EMAIL_PROVIDER', 'FABRIKA_EMAIL_FROM', 'FABRIKA_EMAIL_FROM_NAME']) {
				expect(platformStep).toContain(`${name}: \${{ vars.${name} }}`)
			}
			for (const variable of builtinEmailProviderVariables) {
				expect(platformStep).toContain(`${variable.name}: \${{ ${variable.secret ? 'secrets' : 'vars'}.${variable.name} }}`)
			}
			// Exactly the IAM and the control-plane steps hold a mail credential: Operations and the rest hold none.
			expect(operationsStep).not.toContain('FABRIKA_EMAIL_')
			for (const variable of builtinEmailProviderVariables.filter((candidate) => candidate.secret)) {
				const reference = `\${{ secrets.${variable.name} }}`
				expect(workflow.split(reference).length - 1).toBe(2)
				expect(iamStep).toContain(reference)
				expect(platformStep).toContain(reference)
			}
			expect(files['README.md']).toContain('hands the same set to IAM and to the control plane')
			expect(files['README.md']).toContain('FABRIKA_RUNNER_KEY')
			expect(workflow).toContain('FABRIKA_CONTROL_VAULT_KEY: ${{ secrets.FABRIKA_CONTROL_VAULT_KEY }}')
			expect(workflow).toContain('FABRIKA_CONTROL_DOMAIN: ${{ vars.FABRIKA_CONTROL_DOMAIN }}')
			expect(workflow).toContain('FABRIKA_CONTROL_BOOTSTRAP_ADMINS: ${{ vars.FABRIKA_CONTROL_BOOTSTRAP_ADMINS }}')
			expect(workflow).not.toContain('PROPUSTKA_')
			expect(workflow).not.toContain('VOZKA_')

			const generated = Object.values(files).join('\n')
			for (const forbidden of FORBIDDEN_GENERATED_REFERENCES) {
				expect(generated).not.toContain(forbidden)
			}
		})
	})

	test('the pipeline installs the Bun of the pinned checkout, never `latest`', async () => {
		await withTempDir(async (dir) => {
			await materializePlatformScaffold(dir, 'acme')
			const workflow = await Bun.file(join(dir, '.github/workflows/platform.yml')).text()

			const steps = stepsOf(workflow)
			const isSetupBun = (step: { readonly uses?: string | undefined }) => step.uses?.startsWith('oven-sh/setup-bun@') === true
			expect(steps.filter(isSetupBun).map((step) => step.with)).toEqual([{ 'bun-version': '${{ steps.bun.outputs.version }}' }])
			const checkout = steps.findIndex((step) => step.with?.['path'] === 'fabrika-platform')
			const resolve = steps.findIndex((step) => step.id === 'bun')
			expect(checkout).toBeGreaterThanOrEqual(0)
			expect(checkout).toBeLessThan(resolve)
			expect(resolve).toBeLessThan(steps.findIndex(isSetupBun))

			expect(await resolveBunVersion(workflow, '1.4.3\n')).toEqual({ exitCode: 0, version: '1.4.3' })
			// A tag up to v0.4.3 carries no `.bun-version`; every one of them was released with 1.3.14.
			expect(await resolveBunVersion(workflow, undefined)).toEqual({ exitCode: 0, version: '1.3.14' })
			expect((await resolveBunVersion(workflow, 'latest\n')).exitCode).not.toBe(0)
		})
	})

	test('the pipeline refuses a release whose checker npm does not have, before anything deploys', async () => {
		await withTempDir(async (dir) => {
			await materializePlatformScaffold(dir, 'acme')
			const workflow = await Bun.file(join(dir, '.github/workflows/platform.yml')).text()

			const steps = stepsOf(workflow)
			const guard = steps.findIndex((step) => step.name === NPM_GUARD_STEP)
			const checkout = steps.findIndex((step) => step.with?.['path'] === 'fabrika-platform')
			expect(checkout).toBeGreaterThanOrEqual(0)
			expect(guard).toBeGreaterThan(checkout)
			expect(guard).toBeLessThan(steps.findIndex((step) => step.name === 'Install fabrika'))

			const published = await runNpmGuard(workflow, '0.9.0', { stdout: '0.9.0\n', exitCode: 0 })
			expect(published.exitCode).toBe(0)
			expect(published.npmCalls).toBe('view @fabrika/check@0.9.0 version\n')

			const missing = await runNpmGuard(workflow, '0.9.0', { stdout: '', exitCode: 1 })
			expect(missing.exitCode).not.toBe(0)
			expect(missing.stderr).toContain('fabrika-platform@v0.9.0 is version 0.9.0, and npm has no @fabrika/check@0.9.0.')
			// An npm that answers a missing version with nothing and success refuses too.
			expect((await runNpmGuard(workflow, '0.9.0', { stdout: '', exitCode: 0 })).exitCode).not.toBe(0)

			// A tag without the checker package fetches no checker, so npm is not asked.
			const noChecker = await runNpmGuard(workflow, undefined, { stdout: '', exitCode: 1 })
			expect(noChecker.exitCode).toBe(0)
			expect(noChecker.npmCalls).toBe('')
		})
	})

	test('unchanged refresh is byte-identical and preserves the operator pin', async () => {
		await withTempDir(async (dir) => {
			await materializePlatformScaffold(dir, 'acme')
			await Bun.write(join(dir, 'fabrika.ref'), 'v1.2.3\n')
			const before = await snapshot(dir)

			await materializePlatformScaffold(dir, 'acme')

			expect(await snapshot(dir)).toEqual(before)
		})
	})

	test('the pipeline installs exactly the pinned lockfile', async () => {
		await withTempDir(async (dir) => {
			await materializePlatformScaffold(dir, 'acme')
			const workflow = await Bun.file(join(dir, '.github/workflows/platform.yml')).text()

			const installs = stepsOf(workflow).filter((step) => step.run?.startsWith('bun install') === true)
			expect(installs.map((step) => step.run)).toEqual(['bun install --frozen-lockfile'])
		})
	})

	// Cloudflare has no `platform upgrade`: a re-run of `init` is what converges an existing sidecar's workflow.
	test('a refresh rewrites a workflow an older CLI generated and keeps the operator pin', async () => {
		await withTempDir(async (dir) => {
			await materializePlatformScaffold(dir, 'acme')
			const current = await Bun.file(join(dir, '.github/workflows/platform.yml')).text()
			const stale = current.replace('run: bun install --frozen-lockfile', 'run: bun install')
			expect(stale).not.toBe(current)
			await Bun.write(join(dir, '.github/workflows/platform.yml'), stale)
			await Bun.write(join(dir, 'fabrika.ref'), 'v0.4.3\n')

			await materializePlatformScaffold(dir, 'acme')

			expect(await Bun.file(join(dir, '.github/workflows/platform.yml')).text()).toBe(current)
			expect(await Bun.file(join(dir, 'fabrika.ref')).text()).toBe('v0.4.3\n')
		})
	})

	test('legacy two-ref scaffolds stop with explicit migration guidance', async () => {
		await withTempDir(async (dir) => {
			await Bun.write(join(dir, 'vozka.ref'), 'old-vozka\n')
			await Bun.write(join(dir, 'propustka.ref'), 'old-propustka\n')

			await expect(materializePlatformScaffold(dir, 'acme')).rejects.toThrow(
				'Choose the matching contember/fabrika-platform commit or tag',
			)
			expect(await Bun.file(join(dir, 'vozka.ref')).text()).toBe('old-vozka\n')
			expect(await Bun.file(join(dir, 'propustka.ref')).text()).toBe('old-propustka\n')
			expect(await Bun.file(join(dir, 'README.md')).exists()).toBe(false)
			expect(await Bun.file(join(dir, 'fabrika.ref')).exists()).toBe(false)
		})
	})
})
