# Single sign-on

The dashboard signed in through your identity provider, with roles from its groups.

← [Documentation](../index.md) · [Operations](index.md)

---

A password or a token shared by a team says nothing about who used it, and cannot be taken from one
person without changing it for everybody. Two modes hand the question to the identity provider the
organisation already runs:

| Mode | When | What the dashboard trusts |
| --- | --- | --- |
| [OpenID Connect](#openid-connect) (`auth = "oidc"`) | the dashboard is reached directly, or through a proxy that does not authenticate | an ID token it verified itself, then a session it keeps |
| [Forward auth](#forward-auth-behind-a-proxy-that-signs-people-in) (`auth = "forward_auth"`) | a reverse proxy already signs people in (authentik's proxy outpost, oauth2-proxy, Authelia) | identity headers, and only from the proxies you name |

Both bring a **role** from the provider's groups, which narrows what the person may do on the page:

| Role | May |
| --- | --- |
| `viewer` | read every section this dashboard shows |
| `analyst` | also try a request and preview a policy (`test_request`, `preview_policy`), and save filters |
| `admin` | also replace the running policy (`edit_policy`) |

A role never grants a control the deployment did not switch on in `[dashboard.controls]`; it only takes
them away. See [roles](dashboard.md#roles) for the model and how it applies to the other auth modes.

---

## OpenID Connect

```toml
[dashboard]
enabled = true
host = "0.0.0.0"
allowed_hosts = ["hackerpot.example.com"]
auth = "oidc"

[dashboard.controls]
test_request = true
preview_policy = true
edit_policy = true

[dashboard.oidc]
issuer = "https://auth.example.com/application/o/hackerpot/"
client_id = "hackerpot-dashboard"
# client_secret from DASHBOARD_OIDC_CLIENT_SECRET
redirect_uri = "https://hackerpot.example.com/auth/callback"

[dashboard.oidc.roles]
admin = ["hackerpot-admins"]
analyst = ["soc"]
viewer = ["staff"]
```

Opening the page without a session sends the browser to `/auth/login`, which sends it to the provider.
The provider sends it back to `/auth/callback`, the dashboard checks what came back, starts a session,
and opens the page. The header shows who is signed in, their role, and **Sign out**.

### What is checked

The flow is the authorization code flow with **PKCE** (S256), a fresh **state** and **nonce** per
sign-in, and the client secret presented with `client_secret_basic` (the default with a secret),
`client_secret_post`, or not at all for a public client. It is implemented with `node:crypto` and
`fetch`, without a client library.

| Check | Why |
| --- | --- |
| The `state` in the callback is the one this browser was given (a short-lived `hackerpot-login` cookie), and is used once | otherwise somebody could finish *their* sign-in in your browser by sending you their callback link, and you would be using the dashboard as them |
| Signature against the provider's JWKS, found by discovery from `issuer` | the key comes from the provider, never from the token |
| Algorithm is RS256/384/512, PS256/384/512, ES256/384/512 or EdDSA (not in [FIPS mode](fips.md)), and the key's type fits it | `alg: none` is an unsigned token; an HMAC "signed" with the provider's *public* key would let anybody holding that key sign |
| `iss` equals the issuer the provider publishes | a token from another provider, or another authentik application, is not one for this dashboard |
| `aud` contains `client_id`; `azp` is `client_id` when present, and present when there are several audiences | a token minted for another client of the same provider is refused |
| `exp`, `iat`, `nbf`, with `clock_skew_ms` (60 s) of tolerance | an expired or future token is refused |
| `nonce` equals the one this sign-in sent | a token captured elsewhere cannot be replayed into a new session |
| `allowed_domains` and `required_claims`, when set | an organisation-wide provider can admit only some of its people |

A token naming a key the dashboard has not seen fetches the JWKS again, so the provider can rotate its
keys; at most once a minute, so a token naming keys that never exist cannot make every callback fetch.
Discovery and keys are cached for `discovery_ttl_ms` (an hour). Every call to the provider has a
10-second deadline and a 512 KB cap.

The configured issuer has to match the provider's own spelling modulo one trailing slash — authentik
publishes `https://host/application/o/<slug>/` *with* the slash and people copy it either way — and
the token's `iss` is then held to the provider's spelling exactly.

### Sessions

| Property | Value |
| --- | --- |
| Kept | on the server; the browser holds 256 random bits and nothing else |
| Cookie | `HttpOnly`, `SameSite=Lax`, `Path=/`; with an `https` redirect URI also `Secure` and named `__Host-hackerpot-session`, so a sibling subdomain can neither read nor overwrite it |
| Idle timeout | `session_idle_ms`, 30 minutes |
| Absolute lifetime | `session_max_ms`, 12 hours, however busy |
| How many | `max_sessions`, 1000; past it the oldest ends |
| Writes | carry the page's CSRF token in `x-hackerpot-csrf`, on top of the same-origin check |
| Sign-out | `POST /auth/logout` from the page; the provider's `end_session_endpoint` too when it offers one, with `id_token_hint` and `post_logout_redirect_uri` |

`http` is accepted for the redirect URI only on a loopback host, where there is no wire to read a cookie
off; anywhere else the dashboard refuses to start.

The role is read at sign-in. **Somebody removed from the admins' group stays an admin until their
session ends**, which is at most `session_max_ms` later: the cost of not asking the provider on every
request. Shorten it if that window matters more than signing in again.

### Refusals

A sign-in that fails any check answers `403` with a fixed sentence naming the check, in `text/plain`;
nothing the caller sent is repeated. `/auth/login` starts at most 20 sign-ins per address per minute,
sign-ins in progress are capped at 2,000, and a failed callback counts toward the
[credential throttle](dashboard.md#before-credentials-are-looked-at). A browser without a session
opening the page is sent to sign in; an API call without one is `401`. A lapsed session never counts
as a failure: its page fires a burst of requests that would otherwise lock its own person out.

### Roles

```toml
[dashboard.oidc]
role_claim = "groups"           # a dotted path: "realm_access.roles" for Keycloak realm roles
default_role = "none"           # somebody matching no group is refused

[dashboard.oidc.roles]
admin = ["hackerpot-admins"]
analyst = ["soc"]
viewer = ["staff"]
```

The claim may be a string or an array; up to 256 values are read. The **strongest** matching role
wins, so a person in both `staff` and `hackerpot-admins` is an admin. `default_role = "none"` refuses
somebody whose groups match nothing, which is the safe answer for a provider shared with other
applications; set `"viewer"` to let everybody the provider admits read.

### Tenants

On an installation serving several customers (see
[multiple customers on one installation](multi-tenancy.md)), the same claim also says which
customers' incidents a person reads:

```toml
[dashboard.oidc.tenants]
"*" = ["soc-analysts"]          # the provider's own staff: every tenant
acme = ["acme-security"]
globex = ["globex-security"]
```

A person is bound to every tenant one of their groups maps to; `"*"` lifts the binding. With any
entry in the table, a person in none of its groups is refused (`"none of their groups maps to a
tenant"`) rather than shown every tenant. Without the table nobody is bound, as before. Forward auth
takes the same table as `[dashboard.forward_auth.tenants]`, read from its groups header, and an
`authorize` hook may answer `{ name, role, tenants }`.

A bound person sees only their tenants' incidents, statistics and sensors; the engine's own
controls, its notices and the shared saved filters are not offered to them, whatever their role.

### Every key

| Key | Default | |
| --- | --- | --- |
| `provider` | `"generic"` | `"authentik"` pins authentik's scopes and `groups` claim; explicit keys still win |
| `issuer` | required | exactly as the provider publishes it; `https` except on loopback |
| `client_id` | required | |
| `client_secret` | `""` | or `DASHBOARD_OIDC_CLIENT_SECRET`; empty for a public client |
| `redirect_uri` | required | `<base_path>/auth/callback` as a browser reaches it |
| `scopes` | openid, profile, email | `openid` is always sent |
| `token_endpoint_auth` | automatic | `client_secret_basic`, `client_secret_post` or `none` |
| `role_claim` | `"groups"` | dotted path |
| `default_role` | `"none"` | |
| `tenants` | `{}` | tenant id (or `"*"`) to the groups that read it; see [tenants](#tenants) |
| `allowed_domains` | `[]` | verified email domains admitted |
| `required_claims` | `{}` | `{ email_verified = "true" }`; an array claim must contain the value |
| `post_logout_redirect_uri` | the dashboard | where the provider returns the browser after signing out; register it there |
| `session_idle_ms`, `session_max_ms`, `max_sessions` | 30 min, 12 h, 1000 | |
| `clock_skew_ms`, `discovery_ttl_ms` | 60 s, 1 h | |

In code, the same as `auth: { oidc: { issuer, clientId, clientSecret, redirectUri, roles, … } }`; see
`DashboardOidcOptions` in the [API reference](../reference/api.md).

---

## Provider examples

### authentik

1. **Applications → Providers → Create → OAuth2/OpenID Provider.**
   - *Client type*: Confidential. Copy the client ID and secret.
   - *Redirect URIs*: `https://hackerpot.example.com/auth/callback` (strict).
   - *Signing key*: pick a certificate, such as *authentik Self-signed Certificate*. **This is
     required**: without one authentik signs ID tokens with HS256 keyed by the client secret, which
     the dashboard refuses, because a symmetric signature proves nothing to anybody else who holds
     the secret.
   - *Scopes*: keep the default `openid`, `email` and `profile` mappings. authentik's `profile`
     mapping carries the `groups` claim the roles read.
   - *Issuer mode*: the default, "Each provider has a different issuer, based on the application slug".
2. **Applications → Applications → Create**, with slug `hackerpot` and the provider above. Bind the
   groups allowed in under *Policy / Group / User Bindings*.
3. **Directory → Groups**: create `hackerpot-admins`, `soc`, `staff`, or map the groups you have.
4. Configure the dashboard:

```toml
[dashboard]
auth = "oidc"

[dashboard.oidc]
provider = "authentik"
issuer = "https://auth.example.com/application/o/hackerpot/"
client_id = "…"
redirect_uri = "https://hackerpot.example.com/auth/callback"

[dashboard.oidc.roles]
admin = ["hackerpot-admins"]
analyst = ["soc"]
viewer = ["staff"]
```

The issuer ends in a slash, as authentik publishes it; discovery is
`https://auth.example.com/application/o/hackerpot/.well-known/openid-configuration`. The header shows
`preferred_username` (the authentik username), falling back to `email`. Sign-out ends the authentik
session too, through the application's own `end-session/` endpoint; add the dashboard's URL (or
`post_logout_redirect_uri`) to the provider's redirect URIs so authentik sends people back.

### Keycloak

Create a client with *Client authentication* on and *Standard flow* only, valid redirect URI
`https://hackerpot.example.com/auth/callback`. Realm roles arrive as `realm_access.roles`; a *Group
Membership* mapper (full group path off) gives a `groups` claim instead.

```toml
[dashboard.oidc]
issuer = "https://keycloak.example.com/realms/ops"
client_id = "hackerpot"
redirect_uri = "https://hackerpot.example.com/auth/callback"
role_claim = "realm_access.roles"

[dashboard.oidc.roles]
admin = ["hackerpot-admin"]
viewer = ["hackerpot-viewer"]
```

### Okta

Create an *OIDC Web Application* with sign-in redirect URI `https://hackerpot.example.com/auth/callback`.
On the authorization server (*Security → API → default → Claims*), add a `groups` claim of type ID
Token, value type Groups, with a filter such as *starts with* `hackerpot-`.

```toml
[dashboard.oidc]
issuer = "https://example.okta.com/oauth2/default"
client_id = "0oa…"
redirect_uri = "https://hackerpot.example.com/auth/callback"
allowed_domains = ["example.com"]

[dashboard.oidc.roles]
admin = ["hackerpot-admins"]
analyst = ["hackerpot-soc"]
```

### Microsoft Entra ID

Register an application with a *Web* redirect URI `https://hackerpot.example.com/auth/callback` and a
client secret. Define **app roles** (`Hackerpot.Admin`, `Hackerpot.Analyst`, `Hackerpot.Viewer`) and
assign them under *Enterprise applications*: they arrive in the `roles` claim. App roles are better
than the `groups` claim here, which carries object IDs and is replaced by an "overage" link past 200
groups.

```toml
[dashboard.oidc]
issuer = "https://login.microsoftonline.com/<tenant-id>/v2.0"
client_id = "<application-id>"
redirect_uri = "https://hackerpot.example.com/auth/callback"
role_claim = "roles"

[dashboard.oidc.roles]
admin = ["Hackerpot.Admin"]
analyst = ["Hackerpot.Analyst"]
viewer = ["Hackerpot.Viewer"]
```

---

## Forward auth: behind a proxy that signs people in

When a reverse proxy already authenticates every request — authentik's proxy outpost behind nginx
`auth_request` or Traefik `forwardAuth`, oauth2-proxy, Authelia — the dashboard reads who it is from
the headers the proxy sets:

```toml
[dashboard]
enabled = true
host = "10.0.0.20"                     # reachable by the proxy, not by the world
allowed_hosts = ["hackerpot.example.com"]
auth = "forward_auth"

[dashboard.forward_auth]
trusted_proxies = ["10.0.0.5"]         # required: the proxy's address as the dashboard sees it

[dashboard.forward_auth.roles]
admin = ["hackerpot-admins"]
analyst = ["soc"]
viewer = ["staff"]
```

**The headers are believed only from `trusted_proxies`.** A request from any other peer is refused,
whatever it carries — falling back to "anonymous" would turn a request that went around the proxy into
an admission — and reported to `onAccess` as a refused sign-in when it carried identity headers. A
request from the proxy that names nobody, or whose groups map to no role, is refused too. Failures
from a trusted proxy never count toward the credential throttle, since every person shares its
address. The dashboard refuses to start without `trusted_proxies`.

Bind the dashboard where only the proxy reaches it, and make the proxy **replace** the identity
headers rather than pass a client's along: both examples below do (`proxy_set_header`, and Traefik's
`authResponseHeaders`). A user header longer than 512 characters, a groups header longer than 16 KB,
or a value with control characters is not read; at most 256 groups are.

| Key | Default | |
| --- | --- | --- |
| `trusted_proxies` | required | addresses or CIDRs |
| `user_header` | `x-authentik-username` | Authelia `Remote-User`; oauth2-proxy `X-Forwarded-User` |
| `email_header` | `x-authentik-email` | the name when the user header is empty |
| `groups_header` | `x-authentik-groups` | Authelia `Remote-Groups`; oauth2-proxy `X-Forwarded-Groups` |
| `groups_separator` | `\|` | authentik joins groups with `\|`; Authelia and oauth2-proxy with `,` |
| `default_role` | `"none"` | |

In code: `auth: { forwardAuth: { trustedProxies: ["10.0.0.5"], roles } }`.

### authentik's proxy outpost

1. **Applications → Providers → Create → Proxy Provider**, mode *Forward auth (single application)*,
   external host `https://hackerpot.example.com`.
2. **Applications → Applications → Create** with that provider, and bind the groups allowed in.
3. **Applications → Outposts**: add the application to the embedded outpost (or a dedicated one).
4. Put the proxy in front of the dashboard.

nginx, with the outpost at `authentik-outpost:9000`:

```nginx
server {
    listen 443 ssl;
    server_name hackerpot.example.com;

    location / {
        proxy_pass              http://10.0.0.20:9501;
        auth_request            /outpost.goauthentik.io/auth/nginx;
        error_page              401 = @goauthentik_proxy_signin;
        auth_request_set        $auth_cookie $upstream_http_set_cookie;
        add_header              Set-Cookie $auth_cookie;

        # Set from the outpost's answer, replacing anything the client sent.
        auth_request_set        $authentik_username $upstream_http_x_authentik_username;
        auth_request_set        $authentik_groups $upstream_http_x_authentik_groups;
        auth_request_set        $authentik_email $upstream_http_x_authentik_email;
        proxy_set_header        X-authentik-username $authentik_username;
        proxy_set_header        X-authentik-groups $authentik_groups;
        proxy_set_header        X-authentik-email $authentik_email;
        proxy_set_header        Host $host;
        proxy_buffering         off;        # the live feed is an event stream
    }

    location /outpost.goauthentik.io {
        proxy_pass              http://authentik-outpost:9000/outpost.goauthentik.io;
        proxy_set_header        Host $host;
        proxy_set_header        X-Original-URL $scheme://$http_host$request_uri;
        add_header              Set-Cookie $auth_cookie;
        auth_request_set        $auth_cookie $upstream_http_set_cookie;
        proxy_pass_request_body off;
        proxy_set_header        Content-Length "";
    }

    location @goauthentik_proxy_signin {
        internal;
        add_header Set-Cookie $auth_cookie;
        return 302 /outpost.goauthentik.io/start?rd=$scheme://$http_host$request_uri;
    }
}
```

Traefik (file provider), with the dashboard as a service:

```yaml
http:
  middlewares:
    authentik:
      forwardAuth:
        address: http://authentik-outpost:9000/outpost.goauthentik.io/auth/traefik
        trustForwardHeader: true
        authResponseHeaders:
          - X-authentik-username
          - X-authentik-groups
          - X-authentik-email
  routers:
    hackerpot:
      rule: Host(`hackerpot.example.com`)
      middlewares: [authentik]
      service: hackerpot
      tls: {}
  services:
    hackerpot:
      loadBalancer:
        servers:
          - url: http://10.0.0.20:9501
```

`trusted_proxies` is then the address nginx or Traefik connects from — in Docker, the proxy
container's address or the network's CIDR. Signing out is the provider's business in this mode: the
dashboard holds no session, so the header shows who is signed in and no **Sign out** button. authentik's
is `/outpost.goauthentik.io/sign_out`; add it to [`links`](dashboard.md#options) if you want one on the
page.

---

## Auditing access

`onAccess(event)` reports `login`, `logout`, `login-failed` (with the reason) and `denied` (a signed-in
person reaching for a control their role lacks), with the address and, when known, the identity. The
standalone service writes each as a log line:

```json
{"kind":"dashboard-access","event":"denied","at":"2026-12-01T12:00:00.000Z","address":"10.0.0.5","identity":"jo","role":"viewer","via":"forward-auth","control":"editPolicy","reason":"the viewer role does not include it"}
```

The shape is in [data shapes](../reference/data-shapes.md#dashboard-access-events).

---

## Related

- [The dashboard](dashboard.md): authentication, roles, controls and the security model
- [Embedding the dashboard](embedding.md): roles through your own `authorize` hook
- [Configuration](../reference/configuration.md#dashboardoidc): every key in `[dashboard.oidc]` and `[dashboard.forward_auth]`
- [Environment](../reference/environment.md): `DASHBOARD_OIDC_CLIENT_SECRET`
- [Design decisions](../design/decisions.md#roles-narrow-controls-and-come-from-the-identity-provider): why roles, and what they cost
- [Multiple customers on one installation](multi-tenancy.md): binding people to tenants
- [Integration tests](../testing/integration.md): the sign-in run against a real Keycloak
