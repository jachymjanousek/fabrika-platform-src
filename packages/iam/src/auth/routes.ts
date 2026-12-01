/**
 * The public IAM-host auth surface. App session delivery uses a browser-bound handoff; `/auth/mint/*`
 * is intercepted upstream by `src/app.ts` for the proxy. Admin admission belongs to `admin/router.ts`.
 */
import { installationConsole } from '../app-presentation'
import { readRequestClient } from '../client-address'
import type { RequestContext } from '../env'
import { normalizeOrigin } from '../handoff'
import { TERMINAL_COMPLETE_PATH } from '../identification'
import { installationBrand } from '../installation-brand'
import { INVITATION_ACCEPT_PATH } from '../membership'
import { ACCOUNT_CHOICE_PATH, EMAIL_CODE_PATH, EMAIL_CODE_VERIFY_PATH, logoutPage, TERMINAL_ENROL_PATH } from '../password-pages'
import { readerLocale } from '../person-locale'
import type { RequestClient } from '../repositories/audit'
import { generateRequestId } from '../request-id'
import { SECOND_FACTOR_ENROL_PATH, SECOND_FACTOR_PATH } from '../second-factor-pages'
import type { Services } from '../services'
import { getSigner } from '../signing'
import { ACCOUNT_PATH, handleAccount, PASSKEYS_PATH } from './account'
import { handleEmailCodeRequest, handleEmailCodeVerify } from './email-code'
import { methodNotAllowed } from './http'
import { handleInvitation } from './invitations'
import { handleAccountChoice, handleLogin } from './login'
import { handleCallback, handleOidcStart } from './oidc'
import type { AuthEnv } from './oidc-flight'
import { handlePasskeys, handleStepUp, STEP_UP_PATH } from './passkey-pages'
import { handleForgotPassword, handlePasswordAction, handlePasswordLogin } from './password'
import { handleSecondFactor, handleSecondFactorEnrolment } from './second-factor'
import { handleLogout, logoutDestination } from './sessions'
import { handleTerminalCompletion, handleTerminalEnrolment, handleTerminalRelease, TERMINAL_RELEASE_PATH } from './terminals'

/**
 * `clientAddress` is what the composition's ingress observed, or `null` when it cannot see a client
 * (`src/client-address.ts`). It keys the per-client abuse bucket and NOTHING else — it is never an
 * identity, never a credential, and never stored in the clear. Defaulting to `null` is deliberate: a
 * caller that has not been given a trustworthy coordinate gets the account and deployment-wide buckets
 * alone, which is what existed before, rather than one keyed on a guess.
 *
 * `requestId` is the correlation id the composition root allowed (`src/request-id.ts`); a caller that
 * supplies none gets a generated one, never a header read here. `client` is where the request came from, for its
 * `auth_log` rows (`readRequestClient`); a caller that supplies none gets no address.
 */
export async function handleAuth(
	request: Request,
	services: Services,
	env: AuthEnv,
	ctx: RequestContext,
	clientAddress: string | null = null,
	requestId: string = generateRequestId(),
	client: RequestClient = readRequestClient(request, undefined, false),
): Promise<Response> {
	const url = new URL(request.url)

	if (url.pathname === '/.well-known/jwks.json') {
		return handleJwks(env)
	}
	if (url.pathname === '/auth/login') {
		if (request.method === 'POST') return handlePasswordLogin(request, services, env, ctx, clientAddress, requestId, client)
		if (request.method === 'GET') return handleLogin(request, services, env, ctx, requestId, client)
		return methodNotAllowed()
	}
	if (url.pathname === EMAIL_CODE_PATH) {
		return handleEmailCodeRequest(request, services, ctx, clientAddress, requestId, client)
	}
	if (url.pathname === EMAIL_CODE_VERIFY_PATH) {
		return handleEmailCodeVerify(request, services, env, ctx, clientAddress, requestId, client)
	}
	if (url.pathname === ACCOUNT_CHOICE_PATH) {
		return request.method === 'POST' ? handleAccountChoice(request, services, requestId, client) : methodNotAllowed()
	}
	if (url.pathname === '/auth/oidc/start') {
		return request.method === 'GET' ? handleOidcStart(request, services, env) : methodNotAllowed()
	}
	if (url.pathname === '/auth/callback') {
		return request.method === 'GET' ? handleCallback(request, services, env, ctx, requestId, client) : methodNotAllowed()
	}
	if (url.pathname === '/auth/forgot-password') {
		return handleForgotPassword(request, services, ctx, clientAddress, requestId)
	}
	if (url.pathname === '/auth/password/enroll') {
		return handlePasswordAction(request, services, env, ctx, 'enrollment', requestId, client)
	}
	if (url.pathname === '/auth/password/reset') {
		return handlePasswordAction(request, services, env, ctx, 'reset', requestId, client)
	}
	if (url.pathname === INVITATION_ACCEPT_PATH) {
		return handleInvitation(request, services, env, ctx, requestId, client)
	}
	if (url.pathname === TERMINAL_ENROL_PATH) {
		return request.method === 'GET' || request.method === 'POST' ? handleTerminalEnrolment(request, services, requestId, client) : methodNotAllowed()
	}
	if (url.pathname === TERMINAL_COMPLETE_PATH) {
		return request.method === 'GET' ? handleTerminalCompletion(request, services, requestId) : methodNotAllowed()
	}
	if (url.pathname === TERMINAL_RELEASE_PATH) {
		return request.method === 'GET' ? handleTerminalRelease(request, services, requestId, client) : methodNotAllowed()
	}
	if (url.pathname === SECOND_FACTOR_PATH) {
		return request.method === 'POST' ? handleSecondFactor(request, services, env, ctx, requestId, client) : methodNotAllowed()
	}
	if (url.pathname === SECOND_FACTOR_ENROL_PATH) {
		return request.method === 'GET' || request.method === 'POST' ? handleSecondFactorEnrolment(request, services, requestId) : methodNotAllowed()
	}
	if (url.pathname === ACCOUNT_PATH) {
		return request.method === 'GET' || request.method === 'POST' ? handleAccount(request, services, requestId) : methodNotAllowed()
	}
	if (url.pathname === PASSKEYS_PATH) {
		return request.method === 'POST' ? handlePasskeys(request, services, requestId) : methodNotAllowed()
	}
	if (url.pathname === STEP_UP_PATH) {
		return request.method === 'GET' || request.method === 'POST' ? handleStepUp(request, services, requestId) : methodNotAllowed()
	}
	if (url.pathname === '/auth/logout') {
		// Logging out is a state change, so it needs a method that can carry an origin check. A GET
		// stays usable — it renders the same-origin form that posts — because a cross-site
		// `location = '…/auth/logout'` used to revoke the login and every app session under it.
		if (request.method === 'POST') return handleLogout(request, services, requestId, client)
		if (request.method === 'GET') {
			const destination = await logoutDestination(url, services, request)
			if (destination.kind === 'refused') return destination.response
			if (destination.kind === 'app') {
				return logoutPage({
					redirect: destination.redirect,
					landingOrigin: normalizeOrigin(destination.redirect),
					brand: destination.presentation.brand,
					locale: destination.presentation.locale,
					app: destination.app,
				})
			}
			const redirect = destination.redirect
			return logoutPage({
				redirect,
				landingOrigin: redirect === null ? await installationConsole(services) : null,
				brand: await installationBrand(services),
				locale: readerLocale(request),
			})
		}
		return methodNotAllowed()
	}
	return new Response('Not found', { status: 404 })
}

async function handleJwks(env: AuthEnv): Promise<Response> {
	const signer = await getSigner(env)
	return Response.json(signer.jwks(), {
		headers: { 'cache-control': 'public, max-age=3600', 'access-control-allow-origin': '*' },
	})
}

export { safeRedirect } from './http'
