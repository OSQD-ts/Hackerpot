# SCIM provisioning

The identity provider keeps the list of people who may sign in to the dashboard, and deactivating
somebody there ends their dashboard sessions at once.

← [Documentation](../index.md) · [Operations](index.md)

---

Experimental. Single sign-on decides who somebody is when they sign in; it says nothing about the
person who signed in an hour ago and left the company since. Their session runs until it times out
(`session_max_ms`, twelve hours by default), and forward auth admits whatever the proxy still says.
SCIM 2.0 ([RFC 7643](https://www.rfc-editor.org/rfc/rfc7643) and
[RFC 7644](https://www.rfc-editor.org/rfc/rfc7644)) lets the identity provider push the change the
moment it happens:

- **Sign-in needs a provisioned, active user.** With SCIM enabled, an OpenID Connect, SAML or
  forward-auth sign-in is refused unless the directory holds the person and they are active.
- **Every request re-checks it.** A session is tied to the directory entry it signed in as; once that
  entry is deactivated or deleted, the next request is refused.
- **Deactivation ends sessions at once**, and so does deletion, a change of `userName`, and a change
  to the person's groups, so a new role or tenant takes effect at the next sign-in rather than at the
  session's timeout.
- **SCIM groups add to the sign-in's groups** for [roles and tenants](single-sign-on.md#roles): a group
  matches by its `displayName` and by its `externalId`.

```toml
[dashboard]
auth = "saml"                     # or "oidc" or "forward_auth"

[dashboard.scim]
enabled = true
# token from DASHBOARD_SCIM_TOKEN, or token_sha256 = "<sha256 hex of the token>"
store = "file"
path = "/var/lib/hackerpot/scim.json"
```

The endpoint is the dashboard's `<base>/scim/v2`, for example `https://hackerpot.example.com/scim/v2`.

## Why on the dashboard, not the management API

What SCIM governs lives in the dashboard: its sign-in and its sessions. A separate `hackerpot dashboard`
process keeps its own sessions, and deactivating somebody has to end those, in the process that holds
them. The management API's keys and scopes govern the engine, and nothing it does would reach a
dashboard session. So the endpoint is served by the dashboard, with a credential of its own that no
dashboard viewer and no management key holds.

## Authentication

One bearer token, `Authorization: Bearer <token>`, at least 32 characters from a random source
(`openssl rand -hex 32`). Give it as `token` (a [secret reference](secrets.md) works),
`DASHBOARD_SCIM_TOKEN`, or as `token_sha256`, its SHA-256 in hex, so the configuration never holds the
token itself. A presented token is hashed and compared in constant time. A wrong token answers `401`,
counts toward the dashboard's [credential throttle](dashboard.md#before-credentials-are-looked-at), and
is reported as a refused sign-in. SCIM requests are not subject to the dashboard's same-origin check:
a browser never attaches a bearer token on its own, so there is nothing to forge.

Changing the token needs a restart of the dashboard (or the service); it is not swapped on SIGHUP.

## What is supported

| Endpoint | Operations |
| --- | --- |
| `/Users` | `POST`; `GET` with `filter` (`userName eq`, `externalId eq`, `id eq`, `emails.value eq`), `startIndex`, `count` (at most 200) |
| `/Users/{id}` | `GET`, `PUT`, `PATCH`, `DELETE` |
| `/Groups` | `POST`; `GET` with `filter` (`displayName eq`, `externalId eq`, `id eq`, optionally `and members[value eq "…"]`), `excludedAttributes=members` |
| `/Groups/{id}` | `GET`, `PUT`, `PATCH`, `DELETE` |
| `/ServiceProviderConfig`, `/ResourceTypes`, `/Schemas` | `GET` |

PATCH takes `add`, `replace` and `remove` in any letter case (Entra ID writes `Replace`), booleans as
`"True"` and `"False"` strings, operations with or without a `path`, and member removal by
`members[value eq "<id>"]`. A user keeps `userName`, `externalId`, `displayName`, `name`, `emails` and
`active`; other attributes (a title, a manager, the enterprise extension) are accepted and not kept.
`userName` is unique regardless of case, and so is a group's `displayName`. A group's members must be
provisioned users: provision users before their groups. A `PUT` that leaves `active` out keeps the
person's standing rather than reactivating them. Bulk, sorting, ETags and `/Me` are not supported.

## Matching a sign-in to a user

The names a sign-in carries are tried, in order, against `userName` (regardless of case), then against
email addresses:

| Sign-in | Names tried |
| --- | --- |
| OpenID Connect | `preferred_username`, `email`, `sub`, `upn` |
| SAML | the `name_attribute` value, the NameID, the `email_attribute` value |
| Forward auth | the user header, the email header |

An email address two users share admits neither. Make `userName` at the identity provider the same
value the sign-in carries: the username for authentik, the UPN or email for Entra ID and Okta.

## Where the directory is kept

| `store` | |
| --- | --- |
| `memory` | the default. A restart forgets every user, and nobody can sign in until the identity provider pushes again (most do on their next cycle, within an hour) |
| `file` | one JSON file at `path`, written whole through a temporary file and a rename after each change, mode `0600`. A file that does not parse stops the directory loading rather than starting empty |
| `redis` | two hashes and a version counter under `[store.redis]`'s key prefix (`scim:users`, `scim:groups`, `scim:version`). Several dashboards sharing it notice each other's changes within a second, and each ends the sessions it holds for somebody deactivated elsewhere |

Until the store has loaded, nobody is admitted and SCIM answers `503`: with SCIM on, the directory is
what says who may sign in. A shared store that is briefly unreachable after loading keeps the copy in
memory. Limits: `max_users` (10,000), `max_groups` (1,000), `max_members` per group (10,000), request
bodies of 512 KB, 200 operations per PATCH.

From TypeScript, pass `scim: { token, store }` to `startDashboard`; the stores are `MemoryScimStore`,
`FileScimStore` and `RedisScimStore`, or any object implementing `ScimDirectoryStore`.

## Auditing and metrics

Every change is an [operator log](operator-log.md) entry with actor `scim`: `scim.user.create`,
`scim.user.update` (with `deactivated`, `reactivated` or `renamedFrom` when they apply),
`scim.user.delete`, `scim.group.create`, `scim.group.update`, `scim.group.delete`, and `sessionsEnded`
when the change ended any. Refusals count in `hackerpot_dashboard_refusals_total`: `kind="scim"` for
SCIM requests refused (`token`, or the HTTP status), `kind="directory"` for sign-ins the directory
turned away (`not-provisioned`, `inactive`, `ambiguous`, `unavailable`). See [metrics](metrics.md).

## Identity providers

| Provider | Setup |
| --- | --- |
| authentik | *Applications → Providers → Create → SCIM Provider*: URL `https://hackerpot.example.com/scim/v2`, token the SCIM token. Attach it to the dashboard's application as a backchannel provider. |
| Microsoft Entra ID | *Enterprise application → Provisioning → Automatic*: Tenant URL `https://hackerpot.example.com/scim/v2`, Secret Token the SCIM token. Map `userPrincipalName` to `userName`. Entra provisions every 40 minutes, and deactivates by `PATCH active = "False"`. |
| Okta | On the app integration, enable *SCIM provisioning*: base URL `https://hackerpot.example.com/scim/v2`, unique identifier `userName`, authentication *HTTP Header* with the token. Turn on *Create Users*, *Update User Attributes* and *Deactivate Users*, and push the groups the roles read. |
| Keycloak | No SCIM client of its own; use a SCIM extension, or keep Keycloak for sign-in and provision from your directory. |

## Related

- [Single sign-on](single-sign-on.md): OpenID Connect, SAML and forward auth
- [Configuration](../reference/configuration.md#dashboardscim): every key in `[dashboard.scim]`
- [Design decisions](../design/decisions.md#saml-and-scim-without-libraries-on-the-dashboard): why it lives where it does
