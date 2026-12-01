// @fabrika/iam-contract — the runtime-neutral IAM administration contract.
//
// `IamAdminRpcContract` at the bottom is the WHOLE administration API: one transport, so policy,
// audit and hidden-object behaviour cannot diverge between two of them. What remains of `/admin/*`
// REST is machine provisioning — an app's schema reconcile (`PutAppSchemaRequest`) and the
// first-machine-caller bootstrap (`ProvisionApiKeyRequest`) — and it shares these same shapes.
//
// Shared by @fabrika/iam and its browser clients. Reuses @fabrika/auth-core types
// where they fit. Keep these clean and complete: they are the admin API contract.

import type { RpcProcedureContract } from '@fabrika/app'
import type {
	AppActionDef,
	AppDelegationDef,
	AppLinkMountDef,
	AppMemberItem,
	AppSchema,
	AppScopeDef,
	DimensionValue,
	Locale,
	PermissionEntry,
	PermissionSource,
	PrincipalAffiliation,
	PrincipalType,
	RoleDef,
	WorkloadKind,
} from '@fabrika/auth-core'
import type { InstallationBrand } from '@fabrika/proxy-core/brand'
import type {
	ExternalAppDto,
	ExternalAppInput,
	OAuthClientDto,
	OAuthClientInput,
	PutExternalAppRequest,
	PutOAuthClientRequest,
} from './oauth-registry'
import type {
	IssuePasskeyChallengeRequest,
	PasskeyDto,
	PasskeyResetResponse,
	PasskeyStepUpChallenge,
	VerifiedPasskeyAssertion,
	VerifyPasskeyAssertionRequest,
} from './passkeys'
import type { PasswordPolicyDto, SetPasswordPolicyRequest } from './password-policy'
import type { ProvisionRequestedApiKeyRequest, RequestedApiKey, RequestedApiKeyInput, RequestedApiKeyResponse } from './requested-keys'
import type { ScimSettingsDto, ScimTokenIssuedDto } from './scim'

// ── Common wrappers ───────────────────────────────────────────────────────────

/** A plain list response. */
export interface ListResponse<T> {
	items: T[]
}

/**
 * A cursor-paginated list. `nextCursor` is the opaque cursor to pass as `before`
 * for the next page; null when there are no more rows.
 */
export interface CursorList<T> {
	items: T[]
	nextCursor: string | null
}

// ── Principals ────────────────────────────────────────────────────────────────

/** Derived principal status — invited (unclaimed) → active → disabled. */
export type PrincipalStatus = 'invited' | 'active' | 'disabled'

export interface PrincipalListItem {
	id: string
	type: PrincipalType
	label: string
	email: string | null
	externalId: string | null
	status: PrincipalStatus
	/** `external`: a person from outside the organization, who holds only roles declared external (ADR-0051). */
	affiliation: PrincipalAffiliation
	createdAt: number
}

export interface GrantDto {
	id: string
	principalId: string
	/** Named role/policy key; null for an inline grant (then `permissions` is set). */
	roleKey: string | null
	/** Inline action-pattern set; null for a role-based grant (then `roleKey` is set). */
	permissions: string[] | null
	/** Scope dimension; null = global (both rise/fall together). */
	scopeType: string | null
	/** Opaque, app-owned scope value; null = global. The first of `scopeValues` (ADR-0085). */
	scopeValue: string | null
	/** Every value of `scopeType` the grant holds, sorted; null = global. A grant of one value lists one. */
	scopeValues: string[] | null
	/** App id this grant applies to; null = all apps (cross-app). */
	app: string | null
	grantedBy: string | null
	expiresAt: number | null
	createdAt: number
	/** True when `roleKey` is set but no longer resolves to a known role (zero perms). */
	dangling: boolean
}

export interface PrincipalDetail extends PrincipalListItem {
	/** The mailbox is listed in `IAM_BOOTSTRAP_ADMINS`: an internal user with it is an installation admin. */
	bootstrapMailbox: boolean
	grants: PrincipalGrantDto[]
	/** Permissions at IAM only. Prefer `access` for the per-application view. */
	permissions: PermissionEntry[]
	access: PrincipalAppAccess[]
	/** Presentation capabilities. Every mutation still checks the caller live. */
	management: { account: boolean; passwordLinks: boolean; audit: boolean }
	activatedAt: number | null
	disabledAt: number | null
	authentication: {
		/** OIDC is linked when this user has claimed an identity-provider subject. */
		oidc: { state: 'unavailable' | 'unlinked' | 'linked' }
		/** Password access is globally opt-in and then enabled per user. */
		password: {
			state: 'unavailable' | 'disabled' | 'pending' | 'enabled'
			delivery: 'email' | 'manual'
			latestAction: { purpose: 'enrollment' | 'reset'; createdAt: number; expiresAt: number; closedAt: number | null } | null
		}
	}
}

export interface PrincipalGrantDto extends GrantDto {
	roleName: string | null
	rolePermissions: string[]
	grantedByLabel: string | null
	canManage: boolean
}

export interface PrincipalAppAccess {
	app: string
	/** Resolved by IAM using the same per-app resolver as token issuance; empty for a disabled account. */
	permissions: PermissionEntry[]
	lastSignInAt: number | null
}

export interface InviteRequest {
	email: string
	/** Omitted: `internal`. An `external` user signs in by password only, and OIDC never claims it. */
	affiliation?: PrincipalAffiliation
}

export interface UpdatePrincipalRequest {
	disabled: boolean
}

// ── Sessions ──────────────────────────────────────────────────────────────────

/**
 * A browser session, as an operator sees it. Never the cookie or its hash — a session is addressed
 * by `id`, which is not a credential.
 */
export interface SessionDto {
	id: string
	principalId: string
	/**
	 * How the human proved who they were; `local_dev` is IAM's `LOCAL_DEV_LOGIN` bypass, `terminal_assertion` an
	 * application's word about who stands at an enrolled terminal.
	 */
	authenticationMethod: 'oidc' | 'password' | 'local_dev' | 'terminal_assertion' | 'email_code'
	/** The app this session is bound to (an ADR-0022 child); null = the IAM session itself. */
	app: string | null
	/** The IAM session this was derived from; null on an IAM session. Revoking that one revokes this. */
	parentSessionId: string | null
	/** `active` until it is revoked or its expiry passes. A revoked session reads `revoked`. */
	status: 'active' | 'revoked' | 'expired'
	createdAt: number
	expiresAt: number
	revokedAt: number | null
	/** Why this session cannot be used now, independently of its own stored lifecycle. */
	unavailableReason: 'revoked' | 'expired' | 'parent_ended' | 'account_disabled' | 'method_disabled' | null
}

export interface SessionList extends CursorList<SessionDto> {
	/** App sessions belonging to the sign-ins on this page, when `signInsOnly` is requested. */
	applications: SessionDto[]
}

// ── Grants ────────────────────────────────────────────────────────────────────

/** The most scope values one grant holds (ADR-0085). */
export const MAX_GRANT_SCOPE_VALUES = 100

export interface CreateGrantRequest {
	principalId: string
	/** A named role/policy key — XOR `permissions` (supply exactly one). */
	roleKey?: string
	/** An inline action-pattern set — XOR `roleKey` (supply exactly one). */
	permissions?: string[]
	/** Scope dimension; null / omitted = global. Both-or-neither with `scopeValue`. */
	scopeType?: string | null
	/** Opaque, app-owned scope value; null / omitted = global. */
	scopeValue?: string | null
	/** Several values of `scopeType`, one grant (ADR-0085); XOR `scopeValue`, at most `MAX_GRANT_SCOPE_VALUES`. */
	scopeValues?: string[]
	/** App id (a registered app id); null / omitted = all apps (cross-app). */
	app?: string | null
	expiresAt?: number | null
	/**
	 * The approval request in Control this grant carries out (ADR-0083 §8): an agent's grant, approved by the caller.
	 * IAM records it in the change's audit row, and in its grant request's where the application's grants wait. It is
	 * the caller's statement, recorded under the caller; it authorizes nothing.
	 */
	approvalRequest?: GrantApprovalRequestRef
}

/**
 * The Control approval request a console grant carries out, and who asked for it. IAM refuses ids over 200 characters, a
 * label over 500 and a client id over 2048.
 */
export interface GrantApprovalRequestRef {
	id: string
	requester: { id: string; label: string; clientId?: string }
}

/** Change access within its original application, preserving the grant's identity and author. */
export interface UpdateGrantInput extends Omit<CreateGrantRequest, 'principalId' | 'app' | 'approvalRequest'> {
	id: string
}

// ── Grant requests: a console grant that waits for a second administrator (ADR-0083) ───────

/** How long a grant request stays open for a decision. */
export const GRANT_REQUEST_TTL_SECONDS = 7 * 24 * 60 * 60

export const GRANT_REQUEST_KINDS = ['create', 'update', 'revoke'] as const
export type GrantRequestKind = (typeof GRANT_REQUEST_KINDS)[number]

/** `failed`: approved, but the change no longer applied when the approval wrote it. `expired`: no decision in time. */
export const GRANT_REQUEST_STATUSES = ['pending', 'approved', 'rejected', 'failed', 'expired'] as const
export type GrantRequestStatus = (typeof GRANT_REQUEST_STATUSES)[number]

/**
 * A grant, grant edit or revocation at an application whose console grants wait for approval: it has no effect until
 * another administrator of the application approves it (ADR-0083 §4). The grant fields are the change's: the new grant
 * for `create` and `update`, the revoked one for `revoke`.
 */
export interface GrantRequestDto {
	id: string
	app: string
	kind: GrantRequestKind
	principalId: string
	/** The principal's label as an administrator sees it; null when the principal is gone. */
	principalLabel: string | null
	/** The grant an `update` edits or a `revoke` removes; null for `create`. */
	grantId: string | null
	roleKey: string | null
	permissions: string[] | null
	scopeType: string | null
	/** The first requested value; `scopeValues` holds every one. */
	scopeValue: string | null
	/** Every requested value, sorted (ADR-0085); null for a global grant. */
	scopeValues: string[] | null
	/** The grant's own expiry; null for none. */
	grantExpiresAt: number | null
	requestedBy: string
	requestedByLabel: string | null
	requestedAt: number
	/** When the request lapses without a decision. */
	expiresAt: number
	status: GrantRequestStatus
	decidedBy: string | null
	decidedAt: number | null
}

/** What a grant change answers at an application whose grants wait: the request, and nothing changed. */
export interface PendingGrantChange {
	pending: GrantRequestDto
}

/** `grants.create` and `grants.update`: the grant, or the request when the application's grants wait. */
export type GrantChangeResponse = GrantDto | PendingGrantChange

export interface ListGrantRequestsInput {
	/** One application's requests; omitted, every application the caller administers. */
	app?: string
}

export interface DecideGrantRequestInput {
	id: string
	decision: 'approve' | 'reject'
}

/** An environment's `credentials` mode as IAM keeps it for its own key issuance to a machine caller (ADR-0083 §8). */
export const CREDENTIALS_MODES = ['off', 'person', 'refuse'] as const

export type CredentialsMode = (typeof CREDENTIALS_MODES)[number]

/**
 * What an environment does with an agent's `write` grant (ADR-0090 §5), as Control mirrors its `agent-write` category:
 * `open` serves it, `passkey` serves it when the approving person confirms with a passkey, `refuse` never serves it.
 */
export const AGENT_WRITE_GATES = ['open', 'passkey', 'refuse'] as const

export type AgentWriteGate = (typeof AGENT_WRITE_GATES)[number]

/**
 * Control's mirror of an application environment's approval gates in IAM, set with the provisioning key (ADR-0083 §4,
 * §8, ADR-0090 §5): whether its console grants wait (`required`), its `credentials` mode and its `agentWrite` gate.
 * `revision` is the environment's protection revision: IAM ignores one older than it holds, and answers what it holds. A
 * request without `credentials` (an older Control's) clears IAM's mode, which then reads as `person`; one without
 * `agentWrite` clears that gate, which then reads as `refuse`.
 */
export interface SetGrantApprovalRequest {
	app: string
	required: boolean
	revision: number
	credentials?: CredentialsMode
	agentWrite?: AgentWriteGate
}

// ── Apps (read-only; the live registry derived from the schema tables) ────────

/** The set of app ids IAM knows about — the choices for a grant's `app`. */
export interface AppDto {
	id: string
	/** The name the app's schema declares for people; null when it declares none. */
	displayName: string | null
	/** One of the installation's own apps (a platform audience): a user administrator grants nothing there (ADR-0058). */
	installation: boolean
	/** Registered in IAM as an external application (ADR-0089): it has no deploy target, only roles and OAuth clients. */
	externalApplication: boolean
}

// ── Roles & policies (per-app, DB-backed) ─────────────────────────────────────

/** A role available for the calling app — a built-in or a DB row (app/custom). */
export interface RoleDto extends RoleDef {
	key: string
	/** 'builtin' (cross-app, e.g. admin), 'app' (reconciled), or 'custom' (admin-made). */
	origin: 'builtin' | 'app' | 'custom'
}

// ── App schema (reconciled vocabulary) ────────────────────────────────────────

/**
 * The body of `PUT /admin/apps/:app/schema` — one of the two surviving REST operations, because a
 * deploy step reconciles an app's vocabulary from outside the installation. It IS the core
 * `AppSchema`; `reconcileSchema` in `@fabrika/auth` sends exactly this.
 */
export type PutAppSchemaRequest = AppSchema

/** GET schema response — the app's scopes, actions, and origin='app' roles. */
export interface AppSchemaDto {
	app: string
	scopes: AppScopeDef[]
	actions: AppActionDef[]
	/** role_key -> def, origin='app' only (reconciled from code). */
	roles: Record<string, RoleDef>
	/** Share-link mounts; absent when the app declares none. */
	links?: Record<string, AppLinkMountDef>
	/** Endpoints that may spend membership authority; absent when the app declares none. */
	delegations?: Record<string, AppDelegationDef>
	/** The language IAM speaks to the app's people; absent when the app declares none. */
	locale?: Locale
	/** The name IAM shows for the app; absent when the app declares none. */
	displayName?: string
	/** The actions that manage and list the app's own people; absent when the app declares none. */
	members?: { manage: string; list: string }
	/** `labels` when the app's directory shows labels to `members.list` holders. */
	directory?: 'labels'
	/** The app's identification page at a terminal (ADR-0067); absent when the app declares none. */
	terminal?: { identify: string }
}

// ── Policies (origin='custom' roles, admin-composed) ──────────────────────────

/** A custom policy (an origin='custom' role row) for an app. */
export interface PolicyDto {
	app: string
	key: string
	name: string
	description?: string
	permissions: string[]
	createdAt: number
}

export interface CreatePolicyRequest {
	key: string
	name: string
	description?: string
	permissions: string[]
}

export interface UpdatePolicyRequest {
	name: string
	description?: string
	permissions: string[]
}

// ── API keys (native service credentials) ─────────────────────────────────────

/** Metadata view of a service-principal API key (the secret is never returned here). */
export interface ApiKeyDto {
	principalId: string
	label: string
	status: PrincipalStatus
	grants: GrantDto[]
	createdAt: number
}

/**
 * One API key with its live credential, as `apiKeys.get` and each row of `apiKeys.list` answer it. Its permissions are
 * its grants, edited with `grants.create`, `grants.update` and `grants.delete` by an installation administrator and read again at every
 * token exchange. An IAM older than the list's credential answers list rows without `credential`.
 */
export interface ApiKeyDetail extends ApiKeyDto {
	/** The key's live credential, or null when none is live (a revoked key). */
	credential: ApiKeyCredentialDto | null
}

/** A grant of `apiKeys.get`'s key, naming who granted it. */
export interface ApiKeyGrantDto extends GrantDto {
	/** The granting principal's label, or its id when IAM no longer knows it; null when nobody granted it. */
	grantedByLabel: string | null
}

/** `apiKeys.get`: one key whose grants name who granted them. */
export interface GetApiKeyResponse extends ApiKeyDetail {
	grants: ApiKeyGrantDto[]
}

export interface ApiKeyCredentialDto {
	/** The app the key mints tokens for; null = every app. A grant at another app never reaches the key's token. */
	app: string | null
	expiresAt: number | null
}

export interface ProvisionApiKeyRequest {
	label: string
	type: 'service'
	/** A named role/policy key — XOR `permissions` (supply exactly one). */
	roleKey?: string
	/** An inline action-pattern set — XOR `roleKey` (supply exactly one). */
	permissions?: string[]
	/** Scope dimension; null / omitted = global. Both-or-neither with `scopeValue`. */
	scopeType?: string | null
	/** Opaque, app-owned scope value; null / omitted = global. */
	scopeValue?: string | null
	/** Several values of `scopeType`, one grant (ADR-0085); XOR `scopeValue`, at most `MAX_GRANT_SCOPE_VALUES`. */
	scopeValues?: string[]
	/** App id (a registered app id); null / omitted = all apps. */
	app?: string | null
	expiresAt?: number | null
}

/**
 * Provisioning result. `apiKey` (a `px_…` credential bound to the new service principal) is shown
 * exactly ONCE — copy it now, it is not retrievable later. Carried as a bearer (or a declared
 * header) directly to apps on the IAM-native path (`mintFromKey`), no Cloudflare Access in
 * front.
 */
export interface ProvisionApiKeyResponse {
	principalId: string
	apiKey: string
}

/** Rotation result — new key shown once; principal + grants unchanged, old key stops working. */
export interface RotateApiKeyResponse {
	principalId: string
	apiKey: string
}

// ── Share links (anonymous credentials) ─────────────────────────────────────────

/** Metadata only — never the token hash or plaintext. A share link is an anonymous credential. */
export interface ShareLinkListItem {
	id: string
	label: string | null
	/** The app this link mints for. Never null on a link issued after the app binding (SEC-2). */
	app: string | null
	issuedBy: string | null
	expiresAt: number | null
	revokedAt: number | null
	createdAt: number
	/** Frozen inline grants — matched by `permits` (action + optional scope), not exact resource. */
	grants: { action: string; scope: { type: string; value: string } | null }[]
}

export interface IssueShareLinkRequest {
	/**
	 * The app the link mints for. REQUIRED: an anonymous credential's grants are frozen at issue, so
	 * the app they were delegated against is the only thing that keeps them from being spent at every
	 * other app behind the proxy.
	 */
	app: string
	/** Each grant is delegation-checked against the issuer on its `scope` (omitted → global). */
	grants: { action: string; scope?: { type: string; value: string } | null }[]
	label?: string
	/** Absolute expiry (unix seconds). REQUIRED, and at most `MAX_KEY_LIFETIME_SECONDS` ahead: no key is permanent. */
	expiresAt: number
}

/** Issued share-link result — the plaintext `px_` token returned ONCE. */
export interface IssuedShareLinkResponse {
	id: string
	token: string
}

// ── Audit & auth log ──────────────────────────────────────────────────────────

export interface AuditEventDto {
	id: string
	requestId: string
	principalId: string | null
	principalLabel: string
	credentialId: string | null
	app: string
	action: string
	resourceType: string
	resourceId: string | null
	diff: unknown
	metadata: unknown
	createdAt: number
	/**
	 * The client's IP address as the installation's ingress saw it; null where IAM cannot see its clients, for a request
	 * no client made (a deploy's, a scheduled job's), and on records written before IAM stored it.
	 */
	clientIp: string | null
	/** The `User-Agent` the request sent, as the caller wrote it, bounded; null where none was sent or recorded. */
	userAgent: string | null
}

export interface AuthLogDto {
	id: number
	requestId: string
	app: string
	/** A login attempt or a mint (`authenticate`), or the end of a session (`logout`). */
	kind: 'authenticate' | 'logout'
	principalId: string | null
	credentialId: string | null
	decision: 'allow' | 'deny'
	reason: string | null
	/** The login opened a session of an installation administrator. */
	privileged: boolean
	createdAt: number
	/** As `AuditEventDto.clientIp`: null where IAM cannot see the client, and on token-only mint rows. */
	clientIp: string | null
	/** As `AuditEventDto.userAgent`. */
	userAgent: string | null
}

// ── Me ────────────────────────────────────────────────────────────────────────

export interface MeDto {
	id: string
	type: PrincipalType
	label: string
	permissions: PermissionEntry[]
}

// ── Typed admin RPC ──────────────────────────────────────────────────────────

export interface OkResponse {
	ok: true
}

/** Every admin list takes the same page coordinates: an opaque `before` cursor and a row `limit`. */
export interface PageInput {
	before?: string
	limit?: number
}

export interface ListPrincipalsInput extends PageInput {
	type?: PrincipalType
	status?: PrincipalStatus
	q?: string
}

export type ListApiKeysInput = PageInput

export interface ListShareLinksInput extends PageInput {
	/** Only links minting for this app. */
	app?: string
	/** Revoked links are hidden by default; the console asks for them explicitly. */
	includeRevoked?: boolean
}

export interface RotateApiKeyInput extends ApiKeyIdInput {
	/**
	 * New absolute expiry (unix seconds), or `null` for none. OMITTED carries the replaced
	 * credential's expiry forward — rotation replaces a secret, it does not extend a lifetime.
	 */
	expiresAt?: number | null
}

/** Every procedure that names a principal keys it as `principalId`; a bare `id` names some other resource. */
export interface PrincipalIdInput {
	principalId: string
}

export interface ListSessionsInput extends PageInput {
	/** Whose sessions to list. */
	principalId: string
	signInsOnly?: boolean
}

export interface SessionIdInput {
	id: string
}

/** How many rows the call actually revoked; an already-revoked session is not counted again. */
export interface RevokedSessionsResponse {
	revoked: number
}

export interface UpdatePrincipalInput extends UpdatePrincipalRequest, PrincipalIdInput {}

/** Password action sent by email, or a one-time URL shown only in this response. */
export type PasswordActionDelivery =
	| { delivery: 'email'; email: string; expiresAt: number }
	| { delivery: 'manual'; url: string; expiresAt: number }

export interface GrantIdInput {
	id: string
}

export interface AppInput {
	app: string
}

// ── Live scope values (ADR-0085 §4) ────────────────────────────────────────────

export interface ListScopeValuesInput {
	/** The application id, `<app>@<env>`. */
	app: string
	/** The dimension whose values the console offers. */
	scopeType: string
}

/**
 * Why the application's own list is not there, so the console falls back to the listed values or free text:
 * `no_source` (the dimension names no procedure), `not_held` (the administrator holds the procedure's action nowhere at
 * the application), `no_origin` (IAM knows no address of it), `refused` (its proxy or the application answered
 * 401/403/404), `timeout`, `unreachable` (any other failure to answer) or `malformed` (an answer that is no list).
 */
export type ScopeValuesUnavailable = 'no_source' | 'not_held' | 'no_origin' | 'refused' | 'timeout' | 'unreachable' | 'malformed'

/** What the application answered as the administrator, or why it could not be asked. Information, never a check. */
export type ScopeValuesResult =
	| { source: 'application'; values: DimensionValue[] }
	| { source: 'unavailable'; reason: ScopeValuesUnavailable }

/**
 * The public origins IAM will hand this app a session at (ADR-0022). Declarative: the whole set is
 * stated, so removing one is the same call as adding one and a stale entry cannot survive a deploy.
 */
export interface SetReturnOriginsRequest {
	app: string
	origins: string[]
}

export interface ReturnOriginsDto {
	app: string
	/** Canonicalized: lower-cased scheme and host, default port dropped, no path. */
	origins: string[]
}

export interface ListRolesInput {
	app?: string | null
}

export interface CreatePolicyInput {
	app: string
	policy: CreatePolicyRequest
}

export interface UpdatePolicyInput {
	app: string
	key: string
	policy: UpdatePolicyRequest
}

export interface PolicyIdInput {
	app: string
	key: string
}

export interface ApiKeyIdInput {
	principalId: string
}

export interface ShareLinkIdInput {
	id: string
}

export interface ListAuditInput {
	resourceType?: string
	resourceId?: string
	principalId?: string
	/** The person affected by the change, distinct from `principalId` (the actor). */
	subjectPrincipalId?: string
	action?: string
	/**
	 * Leave out the admin reads (`iam.admin.access`), which IAM writes for every `/admin/*` request, so a feed of what
	 * changed reads changes and not the reads that page through it. An IAM older than this field ignores it.
	 */
	changesOnly?: boolean
	requestId?: string
	before?: string
	limit?: number
}

export interface ListAuthLogInput {
	principalId?: string
	requestId?: string
	decision?: 'allow' | 'deny'
	before?: string
	limit?: number
}

type RpcProcedure<TInput, TOutput> = RpcProcedureContract<TInput, TOutput>

/** Browser-safe typed contract for the IAM administration API. */
// ── Workload keys (Control's reconcile of jobs, webhooks and public procedures) ──────────────────

/**
 * Issue a fresh key for one workload of an application (ADR-0022 "Principal kinds"). The key resolves to the actions
 * the app's reconciled schema declares for the workload. Every other key of the workload is revoked except `keep`.
 */
export interface IssueWorkloadKeyRequest {
	/** The IAM application id `<app>@<env>`. */
	app: string
	/**
	 * `public` is a public procedure, named by its endpoint id; `app` is the connector of the application named `name`,
	 * which consumes an export of `app`.
	 */
	kind: WorkloadKind
	name: string
	/** Absolute expiry (unix seconds), after now and at most 30 days ahead. */
	expiresAt: number
	/**
	 * The credential id of the key the caller has recorded as active, which stays valid until the caller replaces it; null
	 * when it has none. A key issued earlier and never recorded is an orphan, and is revoked.
	 */
	keep: string | null
}

/** The plaintext key is returned once. */
export interface IssueWorkloadKeyResponse {
	key: string
	credentialId: string
	principalId: string
	expiresAt: number
}

/**
 * Revoke every key of one workload of `app`, the key a rotation kept included: what Control asks when a consumer stops
 * importing from `app`. A workload with no principal has nothing to revoke.
 */
export interface RevokeWorkloadKeysRequest {
	app: string
	kind: WorkloadKind
	name: string
}

export interface RevokeWorkloadKeysResponse {
	revoked: number
}

// ── Membership transport keys (Control's reconcile of applications without an IAM binding) ──

/**
 * Issue a fresh membership transport key for one application environment (ADR-0022 rule 6). The key authenticates
 * IAM's `/membership/*` surface and pins the application id; it carries no authority. Every other key of the
 * application environment is deleted except `keep`.
 */
export interface IssueMembershipKeyRequest {
	/** The IAM application id `<app>@<env>`. */
	app: string
	/** Absolute expiry (unix seconds), after now and at most 30 days ahead. */
	expiresAt: number
	/** The id of the key the caller has recorded as active, which stays valid until the caller replaces it; null when it has none. */
	keep: string | null
}

/** The issued key, shown once. `id` is what a later issuance keeps. */
export interface IssueMembershipKeyResponse {
	key: string
	id: string
	expiresAt: number
}

// ── Terminals (ADR-0067) ──────────────────────────────────────────────────────

/** An application that may assert a person on a terminal, with the action patterns of the person that survive there. */
export interface TerminalAsserterDto {
	app: string
	ceiling: string[]
}

/**
 * An enrolled browser, as an operator sees it. Its own grants are ordinary grants on `terminalId`, which is its service
 * principal; the cookie is never shown.
 */
export interface TerminalDto {
	terminalId: string
	label: string
	/** The administrator who enrolled it; null once that principal is gone. */
	enrolledBy: string | null
	/** Seconds a person's session on it lasts. */
	sessionTtl: number
	asserters: TerminalAsserterDto[]
	status: 'active' | 'revoked'
	createdAt: number
	lastSeenAt: number | null
	revokedAt: number | null
}

export type ListTerminalsInput = PageInput

export interface TerminalIdInput {
	terminalId: string
}

/** Replace a terminal's whole profile. The ceiling is empty by default: the person brings only their identity. */
export interface SetTerminalProfileRequest extends TerminalIdInput {
	label: string
	sessionTtl: number
	asserters: TerminalAsserterDto[]
}

// ── An application's own people, administered by its own administrator ───────

/**
 * An application whose people the caller administers: it holds the application's `members.manage` globally there.
 * `roles` are the application's global roles the caller may grant, those whose every action it holds itself.
 */
export interface AdministeredAppDto {
	app: string
	displayName: string | null
	roles: { key: string; name: string; permissions: string[] }[]
}

export interface AppPeopleInput {
	app: string
	/** The previous page's `next`. */
	after?: string
}

/** One page of the application's people, as its administrator sees them: labels, addresses and last sign-ins. */
export interface AppPeopleDto {
	app: string
	members: AppMemberItem[]
	next: string | null
}

/**
 * How many principals hold each role of the application now: an active grant of the role, global or in a value, as
 * `appPeople.list` reads them, but only of principals not disabled, which the list shows marked. A role nobody holds is
 * absent.
 */
export interface RoleHoldersDto {
	app: string
	roles: { role: string; holders: number }[]
}

/**
 * Give a person who already has an IAM principal one of the application's global roles, by its address (the people
 * list answers each person's). An address IAM knows no person for is a 404: an IAM administrator invites people, an
 * application's administrator does not. Holding the role already answers the same.
 */
export interface GrantAppRoleRequest {
	app: string
	role: string
	email: string
}

export interface GrantAppRoleResponse {
	principalId: string
	role: string
	/** False when the person held the role already, or the grant waits for approval (`pending`). */
	granted: boolean
	/** The grant request, when the application's grants wait for approval (ADR-0083). */
	pending?: GrantRequestDto
}

/** Remove the global grant of `role` from a person. Repeating it answers the same. */
export interface RevokeAppRoleRequest {
	app: string
	role: string
	principalId: string
}

export interface RevokeAppRoleResponse {
	/** False when the person held no such grant, or the revocation waits for approval (`pending`). */
	revoked: boolean
	/** The grant request, when the application's grants wait for approval (ADR-0083). */
	pending?: GrantRequestDto
}

/**
 * The installation's client logo on fabrika's own pages (ADR-0066): IAM's sign-in, account and invitation pages, and the
 * proxy's error pages on every application host. `null` shows the fabrika mark. An installation serves one client, so
 * this is one setting of the installation, kept by IAM.
 */
export interface InstallationBrandDto {
	brand: InstallationBrand | null
	/** When it was last set or cleared, in epoch seconds; null when it never was. */
	updatedAt: number | null
}

export interface SetInstallationBrandRequest {
	brand: InstallationBrand
}

export interface IamAdminRpcContract {
	me: RpcProcedure<void, MeDto>
	principals: {
		list: RpcProcedure<ListPrincipalsInput, CursorList<PrincipalListItem>>
		get: RpcProcedure<PrincipalIdInput, PrincipalDetail>
		invite: RpcProcedure<InviteRequest, PrincipalListItem>
		update: RpcProcedure<UpdatePrincipalInput, PrincipalListItem>
		/**
		 * Make an external user internal, revoking its sessions and pending password actions. A bootstrap mailbox becomes
		 * an installation admin. There is no way back; promoting an internal principal is a 409.
		 */
		promote: RpcProcedure<PrincipalIdInput, PrincipalListItem>
	}
	/**
	 * Sessions an operator no longer trusts. Revoking an IAM session also ends every app session
	 * derived from it — a child is only valid while its parent is — so this is one call, not a sweep.
	 */
	sessions: {
		list: RpcProcedure<ListSessionsInput, SessionList>
		revoke: RpcProcedure<SessionIdInput, RevokedSessionsResponse>
		revokeAll: RpcProcedure<PrincipalIdInput, RevokedSessionsResponse>
	}
	passwords: {
		issueEnrollment: RpcProcedure<PrincipalIdInput, PasswordActionDelivery>
		issueReset: RpcProcedure<PrincipalIdInput, PasswordActionDelivery>
		disable: RpcProcedure<PrincipalIdInput, OkResponse>
	}
	/**
	 * At an application whose grants wait for approval (ADR-0083), each change runs its checks and answers `pending`
	 * with a grant request instead of changing anything.
	 */
	grants: {
		/** A role grant the principal already holds — same role, scope and app — answers 409 naming it. */
		create: RpcProcedure<CreateGrantRequest, GrantChangeResponse>
		update: RpcProcedure<UpdateGrantInput, GrantChangeResponse>
		delete: RpcProcedure<GrantIdInput, OkResponse & Partial<PendingGrantChange>>
	}
	/**
	 * The open grant requests at the applications the caller administers, and their decision: an administrator of the
	 * application, a person in a signed-in session, approves another's request, and approving makes the change with the
	 * approver's own checks. The requester may reject (withdraw) their own.
	 */
	grantRequests: {
		list: RpcProcedure<ListGrantRequestsInput, ListResponse<GrantRequestDto>>
		decide: RpcProcedure<DecideGrantRequestInput, GrantRequestDto>
	}
	/** An application environment's approval gates in IAM: the provisioning key's alone, which Control holds. */
	grantApproval: {
		set: RpcProcedure<SetGrantApprovalRequest, SetGrantApprovalRequest>
	}
	connections: {
		list: RpcProcedure<ListSessionsInput, CursorList<UserConnectionDto>>
		revoke: RpcProcedure<GrantIdInput, OkResponse>
	}
	/** A dimension's values, asked of the application as the signed-in administrator (ADR-0085 §4). */
	scopeValues: {
		list: RpcProcedure<ListScopeValuesInput, ScopeValuesResult>
	}
	apps: {
		list: RpcProcedure<void, ListResponse<AppDto>>
		getSchema: RpcProcedure<AppInput, AppSchemaDto>
		setReturnOrigins: RpcProcedure<SetReturnOriginsRequest, ReturnOriginsDto>
	}
	roles: {
		list: RpcProcedure<ListRolesInput, ListResponse<RoleDto>>
	}
	/**
	 * Applications outside the installation that sign people in through IAM (ADR-0089), an installation administrator's
	 * (`iam.admin`). `put` replaces the whole application, its roles and its clients in one transaction; removing a client
	 * or the application revokes its OAuth grants there.
	 */
	externalApps: {
		list: RpcProcedure<void, ListResponse<ExternalAppDto>>
		get: RpcProcedure<ExternalAppInput, ExternalAppDto>
		put: RpcProcedure<PutExternalAppRequest, ExternalAppDto>
		delete: RpcProcedure<ExternalAppInput, OkResponse>
	}
	/**
	 * Every registered OAuth client, listed for an installation administrator. An MCP authoring client is written with
	 * the provisioning key only; a client of an external application only through `externalApps.put`.
	 */
	oauthClients: {
		list: RpcProcedure<void, ListResponse<OAuthClientDto>>
		put: RpcProcedure<PutOAuthClientRequest, OAuthClientDto>
		delete: RpcProcedure<OAuthClientInput, OkResponse>
	}
	policies: {
		list: RpcProcedure<AppInput, ListResponse<PolicyDto>>
		create: RpcProcedure<CreatePolicyInput, PolicyDto>
		update: RpcProcedure<UpdatePolicyInput, PolicyDto>
		delete: RpcProcedure<PolicyIdInput, OkResponse>
	}
	apiKeys: {
		list: RpcProcedure<ListApiKeysInput, CursorList<ApiKeyDetail>>
		get: RpcProcedure<ApiKeyIdInput, GetApiKeyResponse>
		provision: RpcProcedure<ProvisionApiKeyRequest, ProvisionApiKeyResponse>
		/**
		 * A key a person approved in Control for the agent that asked (ADR-0083 §8): a person in a signed-in session only,
		 * idempotent by the approval request's id, answered encrypted to the agent's public key.
		 */
		provisionRequested: RpcProcedure<ProvisionRequestedApiKeyRequest, RequestedApiKey>
		/** The key an approval request issued, by its id: how Control follows an execution whose outcome it did not see. */
		requested: RpcProcedure<RequestedApiKeyInput, RequestedApiKeyResponse>
		rotate: RpcProcedure<RotateApiKeyInput, RotateApiKeyResponse>
		revoke: RpcProcedure<ApiKeyIdInput, OkResponse>
	}
	workloads: {
		issueKey: RpcProcedure<IssueWorkloadKeyRequest, IssueWorkloadKeyResponse>
		revokeKeys: RpcProcedure<RevokeWorkloadKeysRequest, RevokeWorkloadKeysResponse>
	}
	membershipKeys: {
		issue: RpcProcedure<IssueMembershipKeyRequest, IssueMembershipKeyResponse>
	}
	shareLinks: {
		list: RpcProcedure<ListShareLinksInput, CursorList<ShareLinkListItem>>
		issue: RpcProcedure<IssueShareLinkRequest, IssuedShareLinkResponse>
		revoke: RpcProcedure<ShareLinkIdInput, OkResponse>
	}
	audit: {
		list: RpcProcedure<ListAuditInput, CursorList<AuditEventDto>>
		listAuthLog: RpcProcedure<ListAuthLogInput, CursorList<AuthLogDto>>
	}
	/**
	 * Enrolled terminals. A browser is enrolled at IAM's `/auth/terminals/enroll`, never here. Revoking a terminal ends
	 * every session issued on it.
	 */
	terminals: {
		list: RpcProcedure<ListTerminalsInput, CursorList<TerminalDto>>
		setProfile: RpcProcedure<SetTerminalProfileRequest, TerminalDto>
		revoke: RpcProcedure<TerminalIdInput, OkResponse>
	}
	/**
	 * An application's own people, administered by whoever holds the application's `members.manage` globally there: no
	 * installation admin needed. Each change writes its audit row under the application.
	 */
	appPeople: {
		apps: RpcProcedure<void, ListResponse<AdministeredAppDto>>
		list: RpcProcedure<AppPeopleInput, AppPeopleDto>
		/**
		 * How many hold each role of the application, in one read: to an IAM administration that manages the application
		 * (an installation administrator, or a user administrator in its scope), and to the application's own
		 * administrator. IAM records each call (`iam.admin.access`).
		 */
		holders: RpcProcedure<AppInput, RoleHoldersDto>
		grant: RpcProcedure<GrantAppRoleRequest, GrantAppRoleResponse>
		revoke: RpcProcedure<RevokeAppRoleRequest, RevokeAppRoleResponse>
	}
	/**
	 * The installation's client logo (ADR-0066), an installation administrator's (`iam.admin`) to read and to change. A
	 * change writes `iam.brand.update` in its own transaction. IAM's pages show it on their next render; the proxy's
	 * pages once Control republishes their manifests.
	 */
	brand: {
		get: RpcProcedure<void, InstallationBrandDto>
		set: RpcProcedure<SetInstallationBrandRequest, InstallationBrandDto>
		clear: RpcProcedure<void, InstallationBrandDto>
	}
	/**
	 * The installation's minimum password length (ADR-0020), an installation administrator's (`iam.admin`) to read and to
	 * change. A change writes `iam.password_policy.update` in its own transaction and applies to the next password set,
	 * reset or chosen at an invitation; stored passwords stay as they are.
	 */
	passwordPolicy: {
		get: RpcProcedure<void, PasswordPolicyDto>
		set: RpcProcedure<SetPasswordPolicyRequest, PasswordPolicyDto>
	}
	/**
	 * SCIM provisioning by the organization's identity provider (ADR-0091), an installation administrator's in a signed-in
	 * session. `rotateToken` creates the installation's one token or replaces it (the old one stops working at once) and
	 * answers the secret once; `revokeToken` removes it, after which every SCIM request is refused. Each writes
	 * `iam.scim.token.rotate` or `iam.scim.token.revoke`.
	 */
	scim: {
		get: RpcProcedure<void, ScimSettingsDto>
		rotateToken: RpcProcedure<void, ScimTokenIssuedDto>
		revokeToken: RpcProcedure<void, ScimSettingsDto>
	}
	/**
	 * A person's second factor (TOTP), an installation administrator's (`iam.admin`) to read and to reset. The person
	 * enrols at IAM's `SECOND_FACTOR_ENROL_PATH`, never here. A reset removes the authenticator and its recovery codes
	 * and writes `iam.second_factor.reset`; the next sign-in asks for no code.
	 */
	secondFactor: {
		get: RpcProcedure<PrincipalIdInput, SecondFactorDto>
		reset: RpcProcedure<PrincipalIdInput, SecondFactorDto>
	}
	/**
	 * A person's passkeys. A person registers and removes their own on IAM's account page (`ACCOUNT_PAGE_PATH`).
	 * `challenge` and `verify` are the step-up seam, for a person in a signed-in session, never a `px_` key: a challenge
	 * bound to an opaque string, which the person answers on IAM's page at its `url`, and its verification against the
	 * same string. `listOf` and `reset` are an installation administrator's (`iam.admin`); the reset removes every
	 * passkey and writes `iam.passkey.reset`.
	 */
	passkeys: {
		challenge: RpcProcedure<IssuePasskeyChallengeRequest, PasskeyStepUpChallenge>
		verify: RpcProcedure<VerifyPasskeyAssertionRequest, VerifiedPasskeyAssertion>
		listOf: RpcProcedure<PrincipalIdInput, ListResponse<PasskeyDto>>
		reset: RpcProcedure<PrincipalIdInput, PasskeyResetResponse>
	}
}

/** The signed-in person's own page on IAM's origin: their connections and their passkeys. */
export const ACCOUNT_PAGE_PATH = '/auth/account'

/** Where a signed-in administrator enrols an authenticator app, on IAM's own origin. */
export const SECOND_FACTOR_ENROL_PATH = '/auth/second-factor/enrol'

/** A person's second factor as an installation administrator sees it. */
export interface SecondFactorDto {
	/** When the person confirmed the authenticator, in epoch seconds; null when none is enrolled. */
	enrolledAt: number | null
	/** Recovery codes not used yet; 0 without an authenticator. */
	recoveryCodesLeft: number
	/** Whether this installation can enrol an authenticator at all: it holds the key that seals the secrets. */
	available: boolean
}

export interface UserConnectionDto {
	id: string
	clientId: string
	app: string
	resource: string
	scopes: string[]
	createdAt: number
	expiresAt: number
	status: 'active' | 'revoked' | 'expired' | 'unavailable'
}

export type {
	AppActionDef,
	AppMemberItem,
	AppSchema,
	AppScopeDef,
	DimensionValue,
	PermissionEntry,
	PermissionSource,
	PrincipalAffiliation,
	PrincipalType,
	RoleDef,
}
export * from './access'
export * from './oauth'
export * from './oauth-registry'
export * from './passkeys'
export * from './password-policy'
export * from './requested-keys'
export * from './scim'
