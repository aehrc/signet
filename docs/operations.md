# Running Signet

What an operator needs after the first deployment: how keys are rotated, what the
master key protects, what each configuration value does, and what to do when
something is wrong.

## Configuration

| Variable                                | Required           | What it does                                                                                                                                                                                                                                                                                                                                                                       |
| --------------------------------------- | ------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `PORT`                                  | no                 | Listen port. Defaults to 3000.                                                                                                                                                                                                                                                                                                                                                     |
| `SIGNET_PUBLIC_URL`                     | yes                | The origin Signet is reached on. **Every issuer identifier is derived from it**, so changing it invalidates every issuer already published to FHIR servers and registered with apps.                                                                                                                                                                                               |
| `SIGNET_DATABASE_URL`                   | yes                | Postgres connection string, naming the **serving role** - which must own none of Signet's tables. `SIGNET_DATABASE_HOST`/`_PORT`/`_NAME`/`_USER`/`_PASSWORD` are accepted instead, which is what the Helm chart uses when it wires up the bundled subchart.                                                                                                                        |
| `SIGNET_DATABASE_OWNER_URL`             | `migrate`, `sweep` | The **owning identity**, read by those two commands and by nothing else. See [the two database identities](#the-two-database-identities).                                                                                                                                                                                                                                          |
| `SIGNET_SWEEP_ACCESS_TOKEN_GRACE`       | no                 | How far the `sweep` command's access token cut-off lags the present, as a whole number and a unit - `24h`, `30m`, `7d`. Defaults to `24h`. See [the expiry sweep](#the-expiry-sweep).                                                                                                                                                                                              |
| `SIGNET_MASTER_KEY`                     | yes                | Encrypts endpoint signing keys and upstream client secrets at rest. At least 32 characters. See below.                                                                                                                                                                                                                                                                             |
| `SIGNET_LOG_LEVEL`                      | no                 | `debug`, `info`, `warn` or `error`. Defaults to `info`.                                                                                                                                                                                                                                                                                                                            |
| `SIGNET_WEB_ROOT`                       | no                 | Directory of the built console. Set in the image; unset in development, where Vite serves it.                                                                                                                                                                                                                                                                                      |
| `SIGNET_ALLOW_PRIVATE_OUTBOUND_FETCHES` | no                 | Turns off the SSRF guard on outbound fetches. For a development or connectathon stack whose identity provider is on a private address. **Never set this in production** - see `apps/server/src/security/outboundFetch.ts` for exactly what it disables.                                                                                                                            |
| `SIGNET_SIGN_IN_RATE_LIMIT`             | no                 | Sign-in attempts one client address may make per minute on each sign-in surface - the end-user login, the management page and the console - counted separately. Defaults to 10; zero or anything that is not a whole number fails startup. **Raising it widens online password guessing by the same factor**; it exists for a test stack that signs in faster than a person would. |

Commands, all on the same image:

```sh
node dist/index.js            # serve
node dist/index.js migrate    # apply migrations, then exit
node dist/index.js bootstrap  # create the first tenant and administrator, then exit
node dist/index.js sweep      # delete expired rows across every tenant, then exit
```

None of the three sub-commands needs the public URL or the master key - a job's
manifest stays minimal - but they do not all need the same identity. `migrate` and `sweep` need
the one owning the schema, for different reasons: migrations are DDL, and the
sweep acts across tenants. `bootstrap` runs as the serving role like the server
does. See [the two database identities](#the-two-database-identities).

## Tenant isolation in the database

Signet enforces tenancy twice, and the two layers fail in different ways on
purpose.

The first is the type system. Every function in
`packages/db/src/repositories/` demands a `TenantScope`, `EndpointScope` or
`ClientScope`, and none of those can be written down by hand - they are only
produced by resolving a tenant. A query that has not proved which tenant it
belongs to does not compile. This is the layer that matters most, because it
fails at build time in every environment whether or not anybody configured
anything.

The second is Postgres row-level security. Migration
`0006_tenant_row_level_security` enables RLS on all 21 tenant-owned tables and
creates a `signet_tenant_isolation` policy on each, comparing against
`current_setting('signet.tenant_id', true)`. Because the second argument makes a
missing setting return NULL, and a NULL comparison is not true, a connection that
never set the variable sees no tenant-owned rows at all. Forgetting it yields an
obviously empty result rather than a quietly cross-tenant one.

You get the policies by running migrations. There is nothing extra to install:

```bash
node dist/index.js migrate
```

Verify them on any database you are unsure about:

```sql
select tablename from pg_policies where policyname = 'signet_tenant_isolation';
```

### The two database identities

This is the part to get right before relying on the policies, because **Postgres
exempts a table's owner from that table's policies**. A Signet connecting as the
owner of its tables would have the policies installed and be unconstrained by
them. So a deployment runs two identities:

| Identity            | Owns the schema | Policies apply | Used by                            |
| ------------------- | --------------- | -------------- | ---------------------------------- |
| **Owning identity** | yes             | no             | `migrate` and `sweep`              |
| **Serving role**    | no              | yes            | the server, `bootstrap`, the suite |

`SIGNET_DATABASE_URL` names the serving role - it keeps the meaning it always
had, and what changed is that the role it names must be non-owning.
`SIGNET_DATABASE_OWNER_URL` names the owning identity and is read by `migrate`
and `sweep` alone, so the owner credential reaches a job rather than sitting in
the running pod. `migrate` reads both: it connects as the owner, and it takes the
serving role's _name_ from `SIGNET_DATABASE_URL` in order to grant it - it never
uses that role's password. Two URLs naming the same role are refused, because that
deployment could not enforce isolation. `sweep` reads only the owner URL, and
checks that the role it names is in fact exempt before it deletes anything.

Creating the serving role, if you are not using the bundled compose stack or the
Helm chart. Nothing is granted here - `migrate` issues the grants, as the owning
identity, immediately after applying the migrations, so a table added by a later
migration cannot ship ungranted:

```sql
create role signet_app login password '...';
```

Then, once per deployment and on every upgrade:

```bash
SIGNET_DATABASE_OWNER_URL=postgres://owner:...@host/signet \
SIGNET_DATABASE_URL=postgres://signet_app:...@host/signet \
  node dist/index.js migrate
```

The bundled compose stack does this itself: `deploy/compose/initdb` creates the
role on first initialisation and the `migrate` service applies the migrations as
the owner. The Helm chart needs no role created at all - the bundled PostgreSQL
subchart's superuser owns the schema and its custom user, which the server
connects as, owns nothing.

### The server refuses to serve when it cannot enforce

Which identity a server holds is configuration, so it is something a deployment
can get wrong without any code being wrong. The server therefore checks, on the
connection it is about to serve on, before it begins listening, and reports the
outcome either way:

```
{"level":"info","message":"signet.enforcement.verified","role":"signet_app","tablesVerified":21}
```

Three outcomes are refusals, and they exit 1 with different remedies because they
have different causes:

| Refusal                   | What it means                                                                  | What to do                                      |
| ------------------------- | ------------------------------------------------------------------------------ | ----------------------------------------------- |
| **Schema absent**         | The covered tables do not exist, or row-level security is off on one           | Run `migrate` with the owning identity          |
| **Role exempt**           | The role owns a covered table, belongs to a role that does, or has `BYPASSRLS` | Point `SIGNET_DATABASE_URL` at the serving role |
| **Role under-privileged** | The role is bound by the policies but cannot reach a table it needs            | Re-run `migrate`, which issues the grants       |

The middle one is the one worth reading closely: it names the exemption it found,
and it is what a deployment given the owner credential by mistake gets instead of
months of appearing to work.

### Verifying enforcement on a running deployment

From outside the process, which is the point - the server's own report is only
worth as much as the process making it. Both questions, as the owning identity:

```sql
-- 1. The role the server connects as must hold no bypass and own nothing.
select rolname, rolbypassrls, rolsuper from pg_roles where rolname = 'signet_app';

select count(*) as covered_tables_owned
  from pg_class c
  join pg_namespace n on n.oid = c.relnamespace
 where n.nspname = 'public'
   and c.relkind = 'r'
   and pg_has_role('signet_app', c.relowner, 'usage');

-- 2. Every covered table must have row-level security enabled and the policy on it.
select count(*) as policies from pg_policies
 where policyname = 'signet_tenant_isolation';
```

Enforcement holds when the first returns `f`/`f`, the second returns 0, and the
third returns 21. The membership test in the second is not a formality: a role
added to the owning role inherits the owner's exemption while looking correct in
every other respect, which is why it asks `pg_has_role` rather than comparing
names.

You can also see it directly. As the serving role, a query that has named no
tenant returns nothing, and naming one returns only that tenant's rows:

```sql
select count(*) from endpoints;                                  -- 0
select set_config('signet.tenant_id', '<tenant uuid>', false);
select count(*) from endpoints;                                  -- that tenant's
```

### What the process can still do without a tenant

The exemption is not zero, and it is a list rather than a capability. Three
`security definer` routines, created by migration `0007_serving_role_privileges`
and declared with a justification each in `packages/db/src/privileges.ts`, turn an
identifier a request already carried into a tenant - which necessarily precedes
knowing one:

```sql
select routine_name from information_schema.routines
 where routine_schema = 'public' and routine_name like 'signet\_%';
```

Each takes an identifier and returns identifiers only. None returns
configuration, so an endpoint's audience, TTLs and capability flags stay out of
reach of an unbound caller. The suite asserts that what the serving role may
execute equals that declared set exactly, so a fourth routine fails a test rather
than widening the exemption quietly.

### Other connections to the database

The policies bind every connection whose role is not exempt, which now includes
Signet's own. That leaves the connections a mistake is most likely to reach the
data through and least likely to have gone through the repositories: a `psql`
session, a reporting job, an analytics tool, a backup verification script, a
service added later. **Give each of them a non-owning role**, because connecting
as the owner is a way past the isolation that no code review will catch:

```sql
create role signet_reader login password '...';
grant usage on schema public to signet_reader;
grant select on all tables in schema public to signet_reader;
alter default privileges in schema public
  grant select on tables to signet_reader;
```

A `signet_reader` session then sees nothing until it names a tenant, and only
that tenant's rows afterwards:

```sql
select set_config('signet.tenant_id', '<tenant uuid>', false);
select slug from endpoints;
```

### The expiry sweep

`node dist/index.js sweep` deletes expired authorization codes, sessions, tokens,
consents, `jti` records, unused end user invitations and passkey ceremony
challenges. It operates on rows from every tenant, which is what a maintenance job
is for, and is therefore the one path besides `migrate` that **needs the owning
identity**. Attempted with the serving role it deletes nothing at all rather than
partially succeeding - the policies hide every row from a connection that has
declared no tenant - so its existence gives the server no cross-tenant capability.
Both directions are asserted in
`packages/db/src/repositories/repositories.integration.test.ts`.

Every row it removes is already expired and refused on the strength of its own
`expires_at`, so the sweep reclaims storage and can grant or revoke nothing, and
nothing breaks on a deployment that skips a run. What makes it worth scheduling is
`admin_passkey_challenges` and `end_user_passkey_challenges`: a row is written
whenever a sign-in or registration ceremony starts and deleted only when one
completes, so every browser prompt somebody dismisses leaves one behind, and the
tables grow in ordinary use.

The Helm chart runs it as a CronJob at 03:17 daily in the cluster's timezone -
UTC unless the control plane says otherwise, since the chart sets no `timeZone` -
which `signet.sweep.enabled` turns off and `signet.sweep.schedule` moves.
Elsewhere, run it on whatever scheduler the deployment has:

```sh
SIGNET_DATABASE_OWNER_URL=postgres://signet:...@db:5432/signet \
  node dist/index.js sweep
```

It writes two lines and nothing else - the role it verified, and what each table
gave up:

```json
{ "message": "signet.sweep.identity-verified", "role": "signet" }
{ "message": "signet.sweep.completed", "deleted": 412, "launchContexts": 3, ... }
```

**Given the serving role it refuses rather than running.** Every count would come
back zero, which is indistinguishable from a database with nothing to reclaim, so
a job configured that way would report success nightly while the tables it was
meant to be trimming grew. The command observes the role it was actually given -
the same observation the server makes at startup, read the other way round - and
exits non-zero naming the role and the remedy. Ownership is not enough on its own:
where the policies were installed with `force`, which binds the owner too, the
sweep needs a role holding `BYPASSRLS` and refuses anything less.

Access token records lag behind the rest. They are a revocation list rather than
runtime state: an introspection arriving a moment after a token expired should be
answered with `active: false` and the token's metadata rather than as an unknown
token, and a resource server's clock may be behind Signet's. So their cut-off is
`SIGNET_SWEEP_ACCESS_TOKEN_GRACE` behind the present, defaulting to `24h`.

## End user accounts and endpoint access

End users and personas belong to a tenant. An account has one username, unique within
the tenant, and one password, which is checked at every endpoint of the tenant in
`local` auth mode that the account has been given access to. The console manages
accounts on the tenant's Users page; the admin API's routes are
`/api/v1/tenants/{tenant}/users`.

Access to an endpoint is explicit. An account signs in only at an endpoint it has
been given access to, and an account with none is refused there exactly as a wrong
password is. A persona is offered in an endpoint's picker only when it has access to
that endpoint. Access is granted and withdrawn with `PUT` and `DELETE` on
`/api/v1/tenants/{tenant}/endpoints/{endpoint}/users/{userId}`, recorded in the audit
trail as `end-user.access-granted` and `end-user.access-revoked`.

An account's `fhirUser` reference and a persona's default launch context live on its
access to an endpoint rather than on the account, because each names a resource on
that endpoint's FHIR server. One account can be `Practitioner/1` at one endpoint and
`Practitioner/77` at another, and each endpoint's tokens carry its own. Both are
refused on an OAuth / OpenID Connect endpoint.

Withdrawing an account's access to an endpoint deletes its consents, management-page
sessions and in-flight authorizations there, and revokes its refresh tokens there, so a
refresh is answered with `invalid_grant`. The tokens stay revoked if access is given
back later: each app has to be authorised again. Access tokens already issued there run
to their expiry. Its access to the tenant's other endpoints is untouched. Disabling or
deleting the account acts at every endpoint at once.

A federated sign-in creates the account, named `{issuer}#{sub}`, or refreshes it, and
gives it access to the endpoint it signed in at. A sign-in at another endpoint of the
tenant that trusts the same provider reaches the same account and gives it access
there too.

### Upgrading from per-endpoint accounts

Before this release, an account belonged to one endpoint and its username was unique
only within that endpoint. Migration `0014_tenant_end_users` moves every account to its
endpoint's tenant, keeping its identifier, password, consents and sessions, and gives
it access to the endpoint it came from, carrying its `fhirUser` and default context
there. Nobody is merged: where two endpoints of one tenant held the same username, the
oldest account keeps it and each later one is renamed `{username}@{endpoint-slug}`. A
person whose account was renamed signs in with the new name; tell them before you
upgrade.

Federated accounts follow the same rule. Where two endpoints of one tenant trusted the
same identity provider, the person held an `{issuer}#{sub}` account at each; the older
keeps the name and the other becomes `{issuer}#{sub}@{endpoint-slug}`. Their next
federated sign-in at either endpoint lands on the older account and gives it access
there, so at the second endpoint they consent again and apps see a different `sub`. The
renamed account can no longer be signed in to and can be deleted once nothing refers to
it.

Invitation links issued before the upgrade point at `{issuer}/invitation`. That path now
redirects to the tenant's invitation page, carrying the token, so outstanding links keep
working until they expire.

This is a breaking change to the admin API. The account routes moved from
`/api/v1/tenants/{tenant}/endpoints/{endpoint}/users` to
`/api/v1/tenants/{tenant}/users`, the create and edit bodies no longer accept
`fhirUserReference` or `defaultContext`, which are set with the access `PUT` instead,
and the invitation routes moved with the accounts. A script that creates users needs
updating; `scripts/seedStack.mjs` is a worked example.

## Inviting end users

An administrator can create a local account without a password and send its holder a
link to choose one. Signet sends no mail: the console shows the link once, with a
button that opens the administrator's own mail client with the message filled in and
another that copies the link. The email address typed into that dialog is used for the
message's recipient and is not sent to Signet. The same link resets a password that has
been forgotten, and the console's user page offers it for any local account. A person
who has registered a passkey can also reset a forgotten password themselves; see
[Passkeys and passwords for end users](#passkeys-and-passwords-for-end-users).

An invitation belongs to the tenant, as the account does. The link is
`{public URL}/t/{tenant}/invitation#{token}`, a page branded with the tenant's logo, and
the password chosen there works at every endpoint in `local` auth mode the account has
access to. The token is in the fragment, which browsers do not send to the server, so
it does not appear in access logs; the invitation page presents it to
`/t/{tenant}/invitation/details` and `/t/{tenant}/invitation/accept` in a request body.
Both routes are rate limited as sign-in is. `end_user_invitations` holds a SHA-256
digest of the token and at most one row per account, so issuing a new link invalidates
the previous one.

A link works once and for seven days. Issuing one is refused for a persona, for a
disabled account, and for an account none of whose endpoints is in `local` auth mode,
since the password it chose would never be checked - give it access to such an endpoint
first. A link is refused, with one message for every case, once it has been used,
replaced or cancelled, once it has expired, and when any of those conditions has
become true since it was issued. Choosing a password through a link ends the account's
management-page sessions, since the person who held the old password may hold one of
those too. Issuing, cancelling and accepting are recorded in the audit trail against
the tenant as `end-user.invited`, `end-user.invitation-cancelled` and
`end-user.invitation-accepted`; the token never is.

## Branding a tenant's pages

A tenant can upload a logo, which replaces the Signet wordmark on every end-user page
under its endpoints - sign in, the patient picker, consent, the management page and the
developer portal - and on its invitation page. While a tenant has a logo, those
end-user pages are titled with the tenant's name and the logo's alternative text is
that name. Without one, they carry the Signet wordmark and title, and the tenant's name
is not shown. The console's own sign-in page belongs to no tenant and always says
Signet. The console's top bar names the tenant in text and shows no logo.

An owner or admin uploads it from the console's tenant settings, or with the admin API:

```sh
curl -X PUT --data-binary @logo.svg \
  -H "Authorization: Bearer $SIGNET_TOKEN" \
  https://signet.example.org/api/v1/tenants/acme/logo/light
```

The logo is a PNG, JPEG, WebP or SVG of at most 256 KB. An optional second logo,
uploaded as `dark`, is shown instead when the reader's system prefers a dark colour
scheme; it can only be added once there is a `light` logo, and removing the `light` logo
with `DELETE .../logo/light` removes both. Uploads and removals are recorded in the audit
trail as `tenant-logo.updated` and `tenant-logo.removed`.

The pages read `/t/{tenant}/branding` and load the image from
`/t/{tenant}/logo/{light|dark}?v={version}`; both answer without a credential. The
version changes with every upload, so a browser caches each logo URL indefinitely and
still sees a replacement on the next page load.

A logo is served from the same origin as the console, so it is served defensively. Its
media type is decided from the file's bytes rather than from the upload's
`Content-Type`, and it is served with `X-Content-Type-Options: nosniff` and
`Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; sandbox`. An
SVG containing script is accepted, but the script does not run - not inside the pages'
`<img>`, and not when the logo's URL is opened directly.

### The tenant's name in discovery

Every endpoint's discovery documents - `openid-configuration`, and
`smart-configuration` on a SMART endpoint - carry the tenant's name as
`display_name`, whether or not the tenant has a logo. A relying party uses it to
label its sign-in button, as in "Sign in with Acme Health". The field is defined
by [OpenID Federation 1.0, section 5.2.2](https://openid.net/specs/openid-federation-1_0.html#name-oauth-authorization-server-)
and registered in the [IANA OAuth Authorization Server Metadata
registry](https://www.iana.org/assignments/oauth-parameters/oauth-parameters.xhtml#authorization-server-metadata).
Leading and trailing whitespace is trimmed, and a name that is blank is left out.

Renaming the tenant with `PATCH /api/v1/tenants/{tenant}` and a `name` needs no
restart. Signet reads the
tenant on every discovery request and caches nothing itself, so the next document
served carries the new name. A relying party that honours
`Cache-Control: public, max-age=300` sees it within five minutes.

## Passkeys on console accounts

A console user may register up to ten WebAuthn passkeys and thereafter sign in with
one gesture - no email, password or verification code typed. The password stays
mandatory on every account: it is the fallback, and it is what gates every change to
the passkey list, so no passkey can lock anybody out.

### What is stored, and why none of it is encrypted

`admin_passkeys` holds the credential identifier, the COSE public key, a signature
counter, the transports the browser reported and a name, all in the clear. That is
the first stored credential material in Signet that is neither hashed nor encrypted,
and it is deliberate rather than an oversight of the hash-or-encrypt rule: a WebAuthn
public key is not a secret. Possessing it grants nothing - the private half never
leaves the authenticator - hashing it would make verification impossible, and
encrypting it would spend the master key on material the browser hands to anybody who
asks. `admin_passkey_challenges` holds short-lived random values that are deleted the
moment they are used.

Neither table carries a tenant isolation policy. Both hang off `admin_users`, which
the schema already treats as a person rather than a tenant's property, and a sign-in
challenge belongs to nobody at all until the assertion names an account. They are
listed in `RLS_EXEMPT_TABLES` with those reasons, and a test fails if a new table is
neither covered nor listed.

### The relying party comes from `SIGNET_PUBLIC_URL`

The RP ID is that URL's hostname and the expected origin is its origin. Nothing is
read from a request header, deliberately: a `Host`-derived RP ID would let a misrouted
request bind credentials to an identity the operator did not choose, and the origin
check is the whole of the phishing resistance a passkey buys.

Two consequences for a deployment:

- **Changing `SIGNET_PUBLIC_URL`'s hostname invalidates every registered passkey.**
  The credentials are scoped to the old hostname and the browser will not offer them
  for the new one. Everybody signs in with their password and registers again. A
  change of scheme or port does not, since neither is part of the RP ID - but the
  origin check will refuse a ceremony from the wrong one.
- **Passkeys need a secure context.** Browsers offer them over HTTPS, and on
  `localhost` for development. Production already requires HTTPS for the session
  cookie, so this adds no new requirement; a deployment served over plain HTTP simply
  never shows the passkey button, and the password form is unaffected.

### Removing a credential for somebody who is locked out

The console has no cross-user passkey management, deliberately: a passkey is managed
by the person who owns it, from inside their own session. An operator dealing with a
departed colleague, or somebody who has lost the only device they registered, does it
against the database as the serving role:

```sql
-- What the account holds, so the right row is removed.
select p.id, p.name, p.created_at, p.last_used_at
from admin_passkeys p
join admin_users u on u.id = p.admin_user_id
where lower(u.email) = lower('person@example.org');

-- Remove one.
delete from admin_passkeys where id = '<the id above>';
```

Removing a passkey never locks anybody out - the password still signs them in - so
this is safe to do without warning the person first. Deleting or disabling the account
itself removes its passkeys with it, by cascade.

## Passkeys and passwords for end users

An end user with a password manages their own passkeys and password from the
management page of any endpoint in `local` auth mode they have access to,
`{issuer}/manage`. The page's Account security section applies to the account, so a
change made at one endpoint applies at every endpoint of the tenant. The authorization
sign-in page links to the management page as "Manage your account", in a new tab so
the app launch in progress is not abandoned.

The password stays mandatory. A passkey is an additional way in, never a replacement,
so no change to the passkey list can lock anybody out. Personas and federated accounts
have no password and cannot hold passkeys.

| Action                         | What it asks for                                                                                            |
| ------------------------------ | ----------------------------------------------------------------------------------------------------------- |
| Sign in                        | A passkey, at the management page or the authorization sign-in page                                         |
| Register a passkey (up to ten) | The current password                                                                                        |
| Remove a passkey               | The current password                                                                                        |
| Change the password            | The current password, or a passkey gesture in its place                                                     |
| Reset a forgotten password     | A passkey: the new password is typed twice, then confirmed with one gesture, which also signs the person in |

Changing or resetting a password ends the account's other management-page sessions at
every endpoint; a change keeps the session it was made from. Consents and tokens are
untouched. A person without a passkey who has forgotten their password still needs an
invitation link from an administrator.

A passkey works only at endpoints in `local` auth mode that the account has access to.
The relying party is derived from `SIGNET_PUBLIC_URL` exactly as for console accounts
(see [The relying party comes from `SIGNET_PUBLIC_URL`](#the-relying-party-comes-from-signet_public_url)),
so every tenant and the console share one RP ID. A browser may therefore offer a
console passkey or another tenant's on an endpoint's sign-in page; the server refuses
any credential that is not an account of this tenant with access to this endpoint, with
the same sentence a wrong password gets. Passkeys are registered under the name
`{username} ({tenant name})` so a person can tell them apart in the browser's list.

`end_user_passkeys` and `end_user_passkey_challenges` are tenant-owned and carry
isolation policies: a passkey reaches its tenant through its account, and a challenge
through the endpoint it was minted at. Public keys are stored in the clear, for the
reasons given for console passkeys. Expired challenges are removed by the expiry sweep.

Every route that checks a password or verifies a passkey is rate limited as sign-in
is, as is the unauthenticated route that mints sign-in challenges. The audit trail
records `end-user.passkey-registered`, `end-user.passkey-removed`,
`end-user.password-changed` and `end-user.password-recovered`; a passkey sign-in is
`end-user.login` or `end-user.login-failed` with `method: "passkey"` in its detail.

An administrator sees an account's passkeys on its page in the console, with when each
was added and last used, and can remove one for a person who has lost the device; the
removal is audited with the administrator as actor. Nobody but the person can register
one. The admin API's routes are `GET /api/v1/tenants/{tenant}/users/{userId}/passkeys`
and `DELETE /api/v1/tenants/{tenant}/users/{userId}/passkeys/{passkeyId}`. Disabling an
account stops its passkeys signing in; deleting it removes them.

## The master key

`SIGNET_MASTER_KEY` is the envelope key for every endpoint's private signing key
and for the client secrets Signet presents to upstream identity providers. It is
the one secret whose loss cannot be recovered from inside the system:

- **Losing it** makes every stored signing key undecryptable. Endpoints stop
  issuing tokens until new keys are generated, which changes every `kid` and
  invalidates every token already in flight.
- **Disclosing it** is equivalent to disclosing every endpoint's private key,
  because the ciphertext is in a database that more people can read than can read
  the key.

So: manage it outside the chart, back it up somewhere other than the database it
protects, and rotate it deliberately rather than incidentally. There is no
"rotate the master key" command yet; doing it today means generating new endpoint
keys under the new master key and retiring the old ones, which is the rotation
runbook below with an extra step.

## Rotating an endpoint's signing key

Rotation is three actions rather than one button, and the gaps between them are
the point. A relying party caches a JWKS; a key that appears and immediately signs
is a key nobody has cached, and every token it signs is rejected until the cache
expires.

**1. Generate.** Console → the endpoint → Keys → _Generate_, or
`POST /api/v1/tenants/{tenant}/endpoints/{endpoint}/keys` with an algorithm. The
new key is created as `next`: published in the JWKS immediately, signing nothing.

**2. Wait.** Long enough for every relying party to have refetched the JWKS.
Signet serves discovery and JWKS with `Cache-Control: public, max-age=300`, so
five minutes covers anything that honours it; an hour covers most things that do
not. There is no cost to waiting longer.

**3. Promote.** Console → Keys → _Promote_, or
`POST .../keys/promote`. This is a swap inside one transaction: the `next` key
becomes `active` and the previous `active` becomes `retired`. There is never an
instant with two active keys or none.

**4. Retire, later.** A retired key stops being published, so any token it signed
becomes unverifiable. Wait for the longest access token lifetime the endpoint
issues - one hour by default - before
`POST .../keys/{kid}/retire`. Retiring early does not break anything a relying
party has already cached; it breaks tokens still in use.

If a key is believed compromised, do steps 1 and 3 immediately and step 4 straight
after. Every token the old key signed becomes unverifiable, which is the intended
outcome: revoking the tokens themselves through
`POST {iss}/revoke` is cleaner where the list of tokens is known.

### Choosing an algorithm

`ES384` by default, `RS384` where a relying party asks for RSA, and `RS256` only
for a resource server whose JWT decoder accepts nothing else. That last case is
not hypothetical: Spring Security's decoder defaults to RS256, and several FHIR
servers - Pathling among them - build theirs from an issuer URL without
configuring the algorithm. Such a server rejects an RS384 token with "another
algorithm expected", which sends an operator looking at their keys rather than at
a default they cannot see.

The endpoint's discovery document advertises the algorithms its published keys
actually use, so a relying party configuring a verifier from it accepts what the
endpoint signs with.

## Trusting an outside issuer

Two capabilities let an endpoint act on something a third party signed: dynamic
client registration vouched by a **trust anchor**, and access granted by a
**permission ticket** from a ticket issuer. Permission tickets are a SMART
capability, so an OAuth / OpenID Connect endpoint offers only the trust anchor. Neither is on anywhere until an
administrator names the issuer, and naming it is the whole of turning it on -
there is no separate switch, and removing the rule turns the capability off.

Both are configured on the endpoint's **Trust & tickets** tab in the console, or
through the admin API at
`/api/v1/tenants/{tenant}/endpoints/{endpoint}/trust/anchor` and
`.../trust/ticket-issuer` (`GET`, `PUT`, `DELETE`, and `POST .../check`). The
routes are in `apps/server/src/admin/trustRoutes.ts`.

### The refusing default

An endpoint with no trust anchor answers **404** at `{iss}/register` and
advertises no `registration_endpoint`. An endpoint with no ticket issuer refuses
the exchange grant with `unsupported_grant_type` and advertises no
`smart_permission_ticket_types_supported`. Neither is a setting you can forget to
turn off: it is what the code does when the rule is absent.

Proved in both directions rather than asserted: the conformance suite
(`apps/server/src/conformance.integration.test.ts`) asserts each of the two
advertisements against an endpoint that has the rule and one that does not, and
the end-to-end suite looks at a real endpoint before configuring anything -
`bun run test:e2e`, `e2e/tests/trust.spec.ts`, "refuse registration and ticket
exchange until an issuer is named".

### Configuring a trust anchor

Console → the endpoint → **Trust & tickets** → _Dynamic client registration_:

| Field                     | What it is                                                                                                                                                                                      |
| ------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Trust anchor issuer       | Matched **exactly** against a statement's `iss`. A trailing slash matters.                                                                                                                      |
| JWKS address              | Fetched through the outbound guard every time a signature is checked.                                                                                                                           |
| Maximum vouching lifetime | Days; 30 by default, 365 at the outside. A statement vouching for longer is refused rather than shortened - a registration capped without the anchor's knowledge is not the one it vouched for. |

Then press **Fetch the published keys**, which resolves the address through the
same resolver a registration will use and reports the key identifiers it found.
Do it before telling anybody the registration endpoint exists: an anchor Signet
cannot reach fails at the moment an app tries to register, where the app
developer sees a refusal and the operator sees nothing.

Registration is at `{iss}/register`, which the endpoint now advertises. The
console echoes the address back, because deriving it by hand from the issuer is
exactly the transcription that goes wrong.

### Configuring a ticket issuer

Console → the endpoint → **Trust & tickets** → _Permission ticket exchange_:

| Field                            | What it is                                                          |
| -------------------------------- | ------------------------------------------------------------------- |
| Ticket issuer                    | Matched exactly against a ticket's `iss`.                           |
| JWKS address                     | As above.                                                           |
| Accepted ticket types            | The types this endpoint honours, and the list discovery advertises. |
| Maximum exchanged-token lifetime | Seconds; 300 by default. One of the three ceilings below.           |

An empty list of types is accepted and means every ticket is refused, which is
the only safe reading of "no type was chosen". Reading silence as "all types"
would have a half-configured endpoint honouring types nobody picked.

Tickets are presented at the endpoint's existing token endpoint with
`grant_type=urn:ietf:params:oauth:grant-type:token-exchange`. **The presenting
client must authenticate**: a public client is refused, because a ticket names a
patient and is not accepted from a caller whose identity cannot be verified.

One thing to check before enabling it: the exchange resolves the ticket's subject
identifier to a patient by searching the endpoint's FHIR server, with a token
Signet issues to itself for `system/Patient.rs` through the endpoint's own policy.
An endpoint whose published policy grants no system read cannot look a subject up,
and every exchange refuses saying so. See
[what each resource server wants in a token](resource-servers.md) for what that
token has to carry for your server to accept it.

### Security posture

**Keys are never assumed current.** A fetched key set is reused for at most 300
seconds and then not consulted at all, so a key the anchor withdraws stops
verifying within a window you can state. Inside that window, a signature naming a
`kid` the cached document does not hold forces exactly one refetch - so an anchor
that rotates keys keeps working, and a statement signed with a key nobody
publishes costs one outbound request rather than one per attempt. A fetch that
fails **refuses**; it never falls back to a stale document, and an anchor's outage
takes registration down rather than accepting statements against keys nobody can
confirm. `apps/server/src/oauth/remoteJwks.ts`, asserted in
`apps/server/src/oauth/remoteJwks.test.ts` (`bun run test`).

**Every fetch goes through the outbound guard.** Both addresses are supplied by an
endpoint administrator rather than by you, so they are exactly the untrusted-URL
case `apps/server/src/security/outboundFetch.ts` exists for. An address that
resolves to a private or internal one is refused, and the console's key check
reports it. On a development or connectathon stack where the issuer really is on a
private address, `SIGNET_ALLOW_PRIVATE_OUTBOUND_FETCHES` turns the guard off -
never in production.

**A statement vouches for one registration.** The statement's `jti` is recorded
per endpoint under a unique constraint, so a replayed statement is refused and two
registrations racing on one statement produce exactly one client - the database
arbitrates rather than a check-then-insert that can interleave. Asserted in
`apps/server/src/oauth/register.integration.test.ts`, race included.

**The statement's metadata is the whole registration.** Metadata sent alongside
the statement is refused, not merged: the anchor vouches for what it signed. What
it signed must still pass the same validation any other client is registered
under, so a statement carrying an unusable redirect URI is refused - the anchor
vouches for the metadata's origin, not for its validity.

**Vouching expires, and expiry is enforced rather than swept.** A vouched client
carries the statement's own expiry, and **every** grant type refuses once it
passes - the check is at the
one issuance chokepoint all grants go through
(`apps/server/src/oauth/issuance.ts`), so it does not depend on the expiry sweep
having run. Removing the anchor rule is not revocation: clients it vouched for
keep working until their own expiry. Both halves are asserted in
`apps/server/src/oauth/tokenLifecycle.integration.test.ts`. The console shows the
anchor, the statement identifier and the remaining time on the client's detail
page.

**An exchanged token is bounded three ways.** Its scopes are the intersection of
what the client asked for, what the ticket permits and what the endpoint's policy
grants that client; an empty intersection refuses rather than minting a scopeless
token. Its lifetime is the least of the ticket's remaining validity, the
endpoint's access token lifetime and the rule's maximum. No refresh token is
issued - a ticket authorises one piece of work, and a refresh token would turn it
into a standing grant nobody reviewed.
`apps/server/src/oauth/tokenExchange.integration.test.ts`, and end to end against
a real FHIR server in `e2e/tests/trust.spec.ts` ("exchange a permission ticket for
a token bounded by what the ticket permits"), where the resource type the ticket
allowed answers 200 and the one it did not is refused by the FHIR server.

**A subject resolves to exactly one patient, or not at all.** Zero matches and
more than one are different refusals, because they need different fixes - a record
that is not there, and a duplicate that is. Neither mints a token against a
guessed patient. `apps/server/src/oauth/subjectResolution.ts`.

**Both surfaces are rate limited and audited.** `{iss}/register` has its own limit
of 30 a minute per client address, the token endpoint keeps its existing 60.
Registration attempts are audited as `client.registration-attempted` and exchanges
as `token.ticket-exchanged`, each carrying the outcome, the issuer and the
statement or ticket identifier - and never the statement, the ticket, or a client
secret.

**Reproducing all of it.** `bun run test` covers the unit and integration
assertions above; `bun run stack:up && bun run test:e2e` runs the browser-level
proof against Signet, Pathling and a stub app in containers, including a client
that no human approved completing a SMART launch.

## Deploying on Kubernetes

```sh
helm install signet deploy/helm/signet \
  --set signet.config.SIGNET_PUBLIC_URL=https://signet.example.org
```

That brings up Signet with a bundled PostgreSQL, a single replica with no
backups. For a longer-lived deployment, point at a managed instance and supply
all three secrets from outside the chart. Two database URLs, because a
deployment runs two database identities - see the tenant isolation section above
for the statements that create the serving role:

```sh
kubectl create secret generic signet-db --from-literal=url='postgres://…'
kubectl create secret generic signet-db-owner --from-literal=ownerUrl='postgres://…'
kubectl create secret generic signet-master-key --from-literal=masterKey='…'

helm install signet deploy/helm/signet \
  --set signet.postgres.enabled=false \
  --set signet.database.existingSecret=signet-db \
  --set signet.database.ownerExistingSecret=signet-db-owner \
  --set signet.masterKey.existingSecret=signet-master-key \
  --set signet.config.SIGNET_PUBLIC_URL=https://signet.example.org
```

Every value is documented in `deploy/helm/signet/README.md`. What the chart does
that is worth knowing:

- **Migrations run as a hook**, before new pods roll out. An upgrade whose
  migration fails does not replace the running pods. The exception is the first
  install with the bundled PostgreSQL, where the database is created in the same
  operation and the migration runs after it; the server's pods fail readiness
  until it has.
- **Probes are separate.** `/healthz` is liveness and answers from the process
  alone; `/readyz` is readiness and consults the database, so a pod that has lost
  its connection is taken out of the load balancer rather than restarted.
- **The root filesystem is read-only** and the container runs unprivileged, with
  `/tmp` mounted as the one writable path, and no service account token is
  mounted.
- **Replicas spread across nodes** by default, and a PodDisruptionBudget keeps one
  available through a drain. An authorization server that is down takes every app
  in front of it with it.
- **Autoscaling is off by default.** Turn it on with
  `signet.autoscaling.enabled=true`; the defaults scale on CPU between two and
  ten replicas.
- **Resource requests and limits are unset by default**, which leaves the pods in
  the BestEffort QoS class. Set `signet.resources` on any cluster with contention
  on it.
- **The chart ships no Ingress.** What belongs there is specific to the cluster,
  and the next section is what it has to do.

### What to put in front of it

Signet expects to be behind something that terminates TLS. Two consequences:

- **Declare your proxies.** Set `SIGNET_TRUSTED_PROXY_COUNT` to the number of
  proxies that sit between Signet and the caller, each appending to
  `X-Forwarded-For`. Signet reads that header for the audit trail and for
  rate-limit keys, and trusts it only that far back: with the default of zero it
  is ignored entirely and the socket address is used, so a value a caller wrote
  never reaches either. Count the proxies that append to the header, not every
  layer in front.
- **Rate limiting is per process.** With `n` replicas the effective limit is up to
  `n` times what is configured. It is there to defeat online guessing, which a
  small integer factor does not rescue; a deployment that needs an exact global
  limit should set it at the ingress.

## When something is wrong

**An app gets `invalid_client`.** The client's `client_id` is unknown at that
endpoint, or its secret is wrong, or it is suspended. The audit trail records
`token.denied` with the reason; the console's audit browser filters by action.

**A FHIR server or an API rejects every token.** Compare three things: the `iss`
in the token against the issuer the server is configured with (exact string match,
trailing slash included), the `aud` against its expected audience, and the
algorithm in the token header against what its verifier accepts. The conformance
suite asserts the first two are consistent within Signet; the third is the RS256
case above. On an OAuth / OpenID Connect endpoint the `aud` is always the
endpoint's audience - see [OAuth and OpenID Connect endpoints](oauth-endpoints.md).

**A token request is refused with `invalid_target`.** The client named a
`resource` (or an `aud` on `/authorize`) that is not the endpoint's audience. An
OAuth / OpenID Connect endpoint mints tokens for one audience only; leave the
parameter out, or create an endpoint for the other API.

**A federated sign-in fails.** Console → the endpoint → Identity → _Check the
provider_. It fetches the discovery document through the same guard the sign-in
uses and reports exactly what it found. Failures are also in the audit trail as
`end-user.login-failed` with `surface: federation` and a specific reason, which
the browser deliberately never sees.

**Everything is 500.** Almost always an unmigrated database. `/readyz` fails too;
`node dist/index.js migrate` fixes it.
