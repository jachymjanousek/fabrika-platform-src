# joat fork: port of the joat patches to v0.9.0-dev.57

Status: done (2026-12-01). Branch `joat/dev57`, from `v0.9.0-dev.57`. Target tag `v0.9.0-dev.57-joat.1`.

## Why

The JOAT installation runs `v0.9.0-dev.11-joat.5`: upstream dev.11 plus 12 joat commits. Upstream is at dev.57 (2,064
commits later). None of the joat patches is upstream. Seven of the 12 conflict with dev.57, mostly in IAM, which now has
an administrator second factor (TOTP), passkeys and new session code.

The installation signs people in **only** by email code (`FABRIKA_IAM_EMAIL_CODE_ENABLED=true`, OIDC and password
off). Plain dev.57 refuses to boot with that configuration ("At least one IAM authentication method must be enabled").
So the first dev.57 deploy must already carry the email code. There is one deploy: the sidecar bumps `fabrika.ref`
from `v0.9.0-dev.11-joat.5` to `v0.9.0-dev.57-joat.1`.

## Method

Each patch is made again on top of dev.57, as its own commit. The joat.5 commits are the spec, not the source of a
cherry-pick: a commit that applies cleanly is taken as is, and a conflicting one is written again against the dev.57
code. Before each one, check whether dev.57 already solves the same problem in another way; if it does, drop the patch.

| joat.5 commit                                          | dev.57 trial pick | Result                      |
| ------------------------------------------------------ | ----------------- | --------------------------- |
| `fix(iam)` invitation accepted after sign-in           | conflict          | written again (1)           |
| `fix(iam)` logout behind Cloudflare Access             | applies           | **dropped** (2)             |
| `fix(control)` deleted env registers again             | applies           | written again, narrower (3) |
| `docs(iam)` email-code design                          | applies           | taken                       |
| `feat(iam)` email-code sign-in                         | conflict          | written again (4)           |
| `feat(dashboard)` email-code label                     | applies           | taken                       |
| `feat(provider-cloudflare)` workflow passes the switch | applies           | taken                       |
| `docs(iam)` reference: email code                      | conflict          | written again               |
| `docs(iam)` sign-out design                            | applies           | taken                       |
| `feat(iam)` sign-out with `?app=`                      | conflict          | written again (5)           |
| `feat(proxy-core)` sign in with another account        | conflict          | written again               |
| `docs(iam)` reference: sign-out                        | conflict          | written again               |

1. dev.57 still sent "Sign in" to the application's address. The fix keeps dev.57's `?locale=` on IAM's sign-in and
   its language cookie for an application with an address, and adds the `uk` text.
2. OIDC is off since 2026-11-24, so `services.oidc` is null and the code never runs. With OIDC on, its provider logout
   would win over the sign-out back to the application. If OIDC with Cloudflare Access comes back, port it again and
   let `?app=` win.
3. dev.57's guard also refuses a namespace change while a deploy is in progress. That check stays for every
   environment; only the successful-deploy check skips a deleted one.
4. See "Email code and the administrator second factor" below. Also new against dev.57: `RequestClient` on every
   login and refusal, the sign-in signals, and the `uk` catalog.
5. dev.57's logout page speaks the reader's language; with `?app=` it speaks the application's.

## Key decisions

### The D1 migration keeps its name `0029_email_code_sign_in.sql`

IAM's D1 migrations run through `wrangler d1 migrations apply`, which records each applied migration by file name in
`d1_migrations`. The live IAM database already holds `0029_email_code_sign_in`.

- Same name: live D1 skips it. The upstream migrations `0029_role_via` … `0050_request_client` are new names and run
  after it. A fresh database runs `0029_email_code_sign_in` first too (`e` sorts before `r`), so live and fresh get the
  same order and the same schema.
- A new number (`0051_…`) would run the `sessions` rebuild a second time on live D1, with no gain.

Checked: no upstream migration from 0029 to 0050 drops, rebuilds or renames a table, and none changes the
`authentication_method` CHECK. 0034 adds a foreign key to `sessions(id)` and 0045 adds an index on `sessions`; both
work on the rebuilt table. Nothing in dev.57 refuses two migration files with the same number. The Postgres bundle
(`migrations-postgres/`) keeps the same name for the same reason; its runner test lists it beside the upstream files.

Risk for later upgrades: an upstream migration that rebuilds `sessions` with a new CHECK would drop `email_code`. Each
later port must check this.

### Email code and the administrator second factor

dev.57 gates every login in `issueSession`: a principal with a confirmed TOTP factor gets the code form, not a session.
The gate named `oidc` and `password` only, so the port adds `email_code` to it, to the pending-login cookie
(`second-factor-challenge.ts`) and to its "method still on" check (`second-factor.ts`). An
administrator who enrols TOTP then signs in with the mailed code and the TOTP code. This is intended: the mailbox is one
factor, the phone the second.

`FABRIKA_IAM_DATA_KEY` (new in dev.57) seals the TOTP secret. Without it IAM offers no enrolment and nothing else
changes. The sidecar gets it by running `fabrika platform init` again with the dev.57 CLI.

### Only one sign-in method

The installation has no password and no OIDC. If the email code fails after the deploy, nobody can sign in to the
console or to an application. So:

- the IAM test suite runs the email-code flow end to end before the tag is made;
- the sidecar PR lists a check right after the deploy: a sign-in by code to the console;
- the way back is to set `fabrika.ref` to `v0.9.0-dev.11-joat.5` again. Checked: the upstream migrations 0029–0050
  add tables, indexes and nullable columns only. 0030 moves `roles.via` through a copy column, and 0047 empties the
  passkey tables, which JOAT does not use. So dev.11-joat.5 code still runs on that schema. D1 does not roll a
  migration back, so the schema stays at dev.57.

## Done when

- every row of the table is taken, written again or dropped with a reason;
- `bun test` is green in `packages/iam`, `packages/proxy-core`, `packages/control`, `packages/dashboard` and
  `packages/provider-cloudflare`, and `bun run typecheck` is clean;
- the tag `v0.9.0-dev.57-joat.1` is on the fork.
