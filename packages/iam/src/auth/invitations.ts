import type { InstallationBrand } from '@fabrika/proxy-core/brand'
import { z } from 'zod'
import { actionLandingOrigin, type AppPresentation, appQuery, landingUrl, localeQuery, presentationFor, withPersonLocale } from '../app-presentation'
import { type InvitationRow, principalStatus } from '../db'
import { type RequestContext } from '../env'
import { acceptCreatingPrincipal, acceptInvitation, INVITATION_ACCEPT_PATH, invitationOffer } from '../membership'
import { passwordMinLength } from '../password-minimum'
import { authFailurePage, invitationOutcomePage, invitationPage, invitationPasswordPage } from '../password-pages'
import { validatePassword } from '../password-policy'
import { parseLocale, rememberLocaleCookie } from '../person-locale'
import type { RequestClient } from '../repositories/audit'
import type { Services } from '../services'
import { methodNotAllowed, readForm, redirectHeaders, sameOrigin, stringValue } from './http'
import type { AuthEnv } from './oidc-flight'
import { currentSession, issueSession } from './sessions'

const tokenSchema = z.string().max(512).regex(/^[A-Za-z0-9_-]{32,}$/)

/**
 * `GET|POST /auth/invitations/accept`. The emailed link opens the GET page; its fragment carries the
 * one-time token, which never reaches a server log. Accepting is a POST from that page, same-origin
 * only, by the principal signed in HERE, on IAM's host — the mailbox's owner, proven by the token.
 *
 * An invitation that creates its principal (`invitationOffer`) answers that POST with a set-password form instead;
 * its POST, with the password, creates the external principal and accepts in one transaction, then signs the browser
 * in on IAM. Neither the GET nor the POST without a password changes anything, so a mail scanner spends nothing. A
 * browser signed in here as anyone gets neither: it is told to sign out or use another browser profile first. An
 * invitation whose mailbox no principal holds and whose acceptance creates none (`no_account`, a role not declared
 * external among them) answers that the address has no account here instead of a sign-in it could not pass.
 *
 * The link's `?app=` picks the page's language; an accepted invitation lands on its own application's
 * registered origin, where the application's proxy signs the browser in through the normal handoff.
 */
export async function handleInvitation(
	request: Request,
	services: Services,
	env: AuthEnv,
	ctx: RequestContext,
	requestId: string,
	client: RequestClient,
): Promise<Response> {
	const linked = await presentationFor(services, new URL(request.url).searchParams.get('app'), { request })
	if (request.method === 'GET') {
		return invitationPage(linked)
	}
	if (request.method !== 'POST') {
		return methodNotAllowed()
	}
	if (!sameOrigin(request, services.config)) {
		return authFailurePage(linked, { kind: 'cross_origin' }, 403)
	}
	const form = await readForm(request)
	const token = tokenSchema.safeParse(stringValue(form?.get('token') ?? null))
	const invalid = () => invitationOutcomePage({ presentation: linked, title: (t) => t.invalidTitle, text: (t) => t.invalidText, status: 400 })
	if (!token.success) {
		return invalid()
	}
	const offer = await invitationOffer(services, token.data)
	if (offer.kind === 'invalid') {
		return invalid()
	}
	if (offer.kind === 'not_allowed') {
		return invitationOutcomePage({ presentation: linked, title: (t) => t.unavailableTitle, text: (t) => t.inviterCannotGrant, status: 403 })
	}
	if (offer.kind === 'create') {
		// The new account would replace the browser's session silently, and the application would keep the old identity.
		if ((await currentSession(request, services)) !== null) {
			return invitationOutcomePage({
				presentation: await presentationFor(services, offer.invitation.app, { request, brand: linked.brand, locale: offer.invitation.locale }),
				title: (t) => t.otherAccountTitle,
				text: (t) => t.otherAccountText(offer.invitation.email),
				status: 409,
				signOut: '/auth/logout',
			})
		}
		const password = stringValue(form?.get('password') ?? null)
		if (password !== null) {
			return createAndAccept(request, services, env, ctx, {
				invitation: offer.invitation,
				token: token.data,
				password,
				requestId,
				client,
				brand: linked.brand,
			})
		}
		const presentation = await presentationFor(services, offer.invitation.app, { request, brand: linked.brand, locale: offer.invitation.locale })
		return invitationPasswordPage({
			presentation,
			landingOrigin: await actionLandingOrigin(services, presentation),
			token: token.data,
			address: offer.invitation.email,
			minLength: await passwordMinLength(services),
		})
	}
	const session = await currentSession(request, services)
	if (session === null) {
		if (offer.kind === 'no_account') {
			// A sign-in form would be a dead end: no principal holds the mailbox and no sign-in here creates one.
			return invitationOutcomePage({
				presentation: await presentationFor(services, offer.invitation.app, { request, brand: linked.brand, locale: offer.invitation.locale }),
				title: (t) => t.noAccountTitle,
				text: (t) => t.noAccountText(offer.invitation.email),
				status: 403,
			})
		}
		// The invitation's own language beats the link's, as on every other page of this flow.
		return signInFirst(services, withPersonLocale(linked, parseLocale(offer.invitation.locale)), token.data)
	}
	const principal = await services.repositories.principals.getPrincipalById(session.principal_id)
	if (principal === null || principalStatus(principal) === 'disabled') {
		return invitationOutcomePage({ presentation: linked, title: (t) => t.unavailableTitle, text: (t) => t.accountCannotAccept, status: 403 })
	}
	const outcome = await acceptInvitation(services, principal, token.data, requestId)
	if (!outcome.ok) {
		switch (outcome.reason) {
			case 'invalid':
				return invalid()
			case 'wrong_principal':
				return invitationOutcomePage({ presentation: linked, title: (t) => t.wrongAddressTitle, text: (t) => t.wrongAddressText, status: 403 })
			case 'not_eligible':
				return invitationOutcomePage({ presentation: linked, title: (t) => t.unavailableTitle, text: (t) => t.roleNotEligible, status: 403 })
			case 'not_allowed':
				return invitationOutcomePage({ presentation: linked, title: (t) => t.unavailableTitle, text: (t) => t.inviterCannotGrant, status: 403 })
		}
	}
	const { invitation } = outcome
	const presentation = await presentationFor(services, invitation.app, { request, brand: linked.brand, locale: invitation.locale ?? principal.locale })
	const landing = landingUrl(presentation)
	if (landing !== null) {
		return new Response(null, { status: 302, headers: redirectHeaders(landing) })
	}
	const role = await services.repositories.appSchema.getRole(invitation.app, invitation.role_key)
	return invitationOutcomePage({
		presentation,
		title: (t) => t.acceptedTitle,
		text: (t) =>
			t.acceptedText({ role: role?.name ?? invitation.role_key, scope: invitation.scope_type, appName: presentation.displayName ?? invitation.app }),
		status: 200,
	})
}

/**
 * The set-password form's POST: the password policy, then the external principal, its password and the acceptance in
 * one transaction, then the IAM session, and the browser lands on the application, whose proxy hands the session off.
 */
async function createAndAccept(
	request: Request,
	services: Services,
	env: AuthEnv,
	ctx: RequestContext,
	input: {
		readonly invitation: InvitationRow
		readonly token: string
		readonly password: string
		readonly requestId: string
		readonly client: RequestClient
		/** The logo the request's page already read. */
		readonly brand: InstallationBrand | null
	},
): Promise<Response> {
	const { invitation } = input
	const presentation = await presentationFor(services, invitation.app, { request, brand: input.brand, locale: invitation.locale })
	const minLength = await passwordMinLength(services)
	const policy = validatePassword(input.password, minLength, { email: invitation.email, label: invitation.email })
	if (!policy.ok) {
		return invitationPasswordPage({
			presentation,
			landingOrigin: await actionLandingOrigin(services, presentation),
			token: input.token,
			address: invitation.email,
			minLength,
			problem: policy.problem,
		})
	}
	const outcome = await acceptCreatingPrincipal(services, invitation, await services.passwordHasher.hash(policy.password), input.requestId)
	if (!outcome.ok) {
		return creationRefused(services, presentation, outcome.reason, input.token)
	}
	return issueSession(request, services, env, ctx, {
		principalId: outcome.principal.id,
		email: outcome.principal.email,
		authenticationMethod: 'password',
		redirect: landingUrl(presentation),
		reason: 'invitation_enrollment',
		requestId: input.requestId,
		client: input.client,
	})
}

function creationRefused(
	services: Services,
	presentation: AppPresentation,
	reason: 'invalid' | 'not_allowed' | 'not_eligible' | 'sign_in',
	token: string,
): Response {
	switch (reason) {
		case 'invalid':
			return invitationOutcomePage({ presentation, title: (t) => t.invalidTitle, text: (t) => t.invalidText, status: 400 })
		case 'not_allowed':
			return invitationOutcomePage({ presentation, title: (t) => t.unavailableTitle, text: (t) => t.inviterCannotGrant, status: 403 })
		case 'not_eligible':
			return invitationOutcomePage({ presentation, title: (t) => t.unavailableTitle, text: (t) => t.roleNotEligible, status: 403 })
		case 'sign_in':
			return signInFirst(services, presentation, token)
	}
}

/**
 * The page that asks the person to sign in with the invited address. Its sign-in is always IAM's own, with the page's
 * language (`personLocale`) as `?locale=`, back to the invitation page, which accepts once the person returns. For an
 * application with an address, that language is also remembered for this browser (`rememberLocaleCookie`).
 */
function signInFirst(services: Services, presentation: AppPresentation, token: string): Response {
	// IAM's own sign-in, back to this page, which then accepts on its own: the page keeps the token in the tab's
	// sessionStorage (never in a URL, so never in a log). The application's address would sign the browser in
	// without the role, and its proxy would refuse it before the invitation was ever accepted (joat fork).
	const locale = presentation.personLocale
	const response = invitationOutcomePage({
		presentation,
		title: (t) => t.signInFirstTitle,
		text: (t) => t.signInFirstText,
		status: 401,
		signIn: ownSignIn(services, presentation),
		resumeToken: token,
	})
	// The application's pages after the acceptance speak the invitation's language too, as upstream keeps it.
	if (landingUrl(presentation) !== null && locale !== null) {
		response.headers.append('Set-Cookie', rememberLocaleCookie(locale))
	}
	return response
}

/** IAM's own sign-in, back to the invitation page, which resumes the acceptance from the tab's sessionStorage. */
function ownSignIn(services: Services, presentation: AppPresentation): string {
	const accept = new URL(`${INVITATION_ACCEPT_PATH}${appQuery(presentation)}`, services.config.issuer)
	// The sign-in page speaks the person's language too, not only the invitation page it returns to.
	const signIn = new URL(`/auth/login${localeQuery(presentation)}`, services.config.issuer)
	signIn.searchParams.set('redirect', accept.toString())
	return signIn.toString()
}
