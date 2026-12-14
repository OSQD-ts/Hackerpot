# Vendor test accounts

The block push connectors, the PagerDuty adapter and identity-provider tokens, against the real
services, on test accounts you create.

← [Documentation](../index.md) · [Testing](index.md)

---

The unit suites check every connector against a fake of its vendor's API, written from the vendor's
documentation. A fake agrees with the code written against it; it cannot say whether Cloudflare
still accepts that bulk request, whether an IAM policy with two actions is really enough, or
whether authentik's tokens verify. `tests/integration/vendors/` answers those, one suite per
service, each skipped unless its variables are set.

## Running them

```bash
export HACKERPOT_IT_CLOUDFLARE_TOKEN=... HACKERPOT_IT_CLOUDFLARE_ACCOUNT_ID=... HACKERPOT_IT_CLOUDFLARE_LIST_ID=...
npm run test:integration -- tests/integration/vendors
```

Set the variables for the suites you want; the others report themselves as skipped, naming what
would have run them. They run with the rest of the integration suite (`npm run test:integration`),
but CI's `HP_IT_REQUIRE=1` does not apply to them: no container can stand in for a vendor account.
`HACKERPOT_IT_VENDORS_REQUIRE=1` makes a missing variable fail instead, for a pipeline that holds the
accounts as secrets.

Each suite touches only the list, set, rule or service its variables name, adds addresses from
TEST-NET-3 (`203.0.113.0/24`, never routed, so an entry a crashed run leaves behind blocks nobody),
reads the result back with its own API call rather than trusting the connector, and removes what it
added, in the test and again in `afterAll`. Use dedicated test resources anyway: a list, IP set or
policy in production is not the place to find out a connector has a bug.

## The suites, their variables, and the least privilege

### Cloudflare (`cloudflare.test.ts`)

| Variable | |
| --- | --- |
| `HACKERPOT_IT_CLOUDFLARE_TOKEN` | an API token (not the global key) |
| `HACKERPOT_IT_CLOUDFLARE_ACCOUNT_ID` | the account |
| `HACKERPOT_IT_CLOUDFLARE_LIST_ID` | an IP list made for the test (Manage Account → Configurations → Lists) |
| `HACKERPOT_IT_CLOUDFLARE_ZONE_ID` | optional: a test zone, for the access-rules mode |

Permissions on the token: **Account → Account Filter Lists → Edit** on that account for the list
mode; **Zone → Firewall Services → Edit** on that zone for the access-rules mode. Nothing else. The
list test waits up to a minute for Cloudflare's asynchronous bulk operation to apply.

### AWS WAF v2 (`aws-waf.test.ts`)

| Variable | |
| --- | --- |
| `HACKERPOT_IT_AWS_IPSET_NAME`, `HACKERPOT_IT_AWS_IPSET_ID` | an IPv4 IP set made for the test |
| `HACKERPOT_IT_AWS_SCOPE` | optional: `REGIONAL` (default) or `CLOUDFRONT` (then the region is us-east-1) |
| `AWS_REGION` | the set's region |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` | the standard chain, as `[secrets.aws]` resolves it; web identity and the instance role work too |

IAM policy for the test identity, scoped to the one set:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": ["wafv2:GetIPSet", "wafv2:UpdateIPSet"],
    "Resource": "arn:aws:wafv2:<region>:<account>:regional/ipset/<name>/<id>"
  }]
}
```

The test records the set's addresses before it starts and checks the set is exactly that again at
the end, so addresses already in it are proven untouched.

### Azure WAF (`azure-waf.test.ts`)

| Variable | |
| --- | --- |
| `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET` | an app registration's client credentials, as `[secrets.azure] auth = "client-credentials"` uses them |
| `HACKERPOT_IT_AZURE_SUBSCRIPTION_ID`, `HACKERPOT_IT_AZURE_RESOURCE_GROUP`, `HACKERPOT_IT_AZURE_POLICY` | a WAF policy made for the test |
| `HACKERPOT_IT_AZURE_KIND` | optional: `front-door` (default) or `application-gateway` |
| `HACKERPOT_IT_AZURE_PRIORITY` | optional: the test rule's priority, default 97; must not collide with a rule in the policy |

Role for the app registration: **Network Contributor** assigned on that one policy resource (not
the resource group), or a custom role with
`Microsoft.Network/frontdoorWebApplicationFirewallPolicies/read` and `/write` (or the
`ApplicationGatewayWebApplicationFirewallPolicies` pair). The test creates a custom rule named
`hackerpotit<random>`, checks its values, removes it, and checks every other custom rule in the
policy is still there. A policy update can take a minute or two; the test allows three.

### PagerDuty (`pagerduty.test.ts`)

| Variable | |
| --- | --- |
| `HACKERPOT_IT_PAGERDUTY_ROUTING_KEY` | the Events API v2 integration key of a test service |
| `HACKERPOT_IT_PAGERDUTY_API_TOKEN` | optional: a **read-only** REST API key, to find the incident and see it resolved |
| `HACKERPOT_IT_PAGERDUTY_EVENTS_URL` | optional: `https://events.eu.pagerduty.com/v2/enqueue` for an EU account |

Create a service with no escalation policy that pages anybody (or one routed to a test user), and
an Events API v2 integration on it; the routing key can raise and resolve alerts on that service
and nothing else. The test triggers, updates with the same dedup key, and resolves in `finally`, so
a failure never leaves the service open.

### authentik (`authentik.test.ts`)

| Variable | |
| --- | --- |
| `HACKERPOT_IT_AUTHENTIK_ISSUER` | the provider's issuer, e.g. `https://auth.example.com/application/o/hackerpot-it/` |
| `HACKERPOT_IT_AUTHENTIK_CLIENT_ID` | the OAuth2 provider's client id |
| `HACKERPOT_IT_AUTHENTIK_CLIENT_SECRET` | the provider's client secret, **or** |
| `HACKERPOT_IT_AUTHENTIK_USERNAME`, `HACKERPOT_IT_AUTHENTIK_PASSWORD` | a service account and its app password, authentik's machine-to-machine form of the client-credentials grant |

In authentik: an OAuth2/OpenID provider (confidential client, signing key set, the `openid` and
`profile` scope mappings) bound to an application, and, for the username form, a service account
with an app password that may use that application. The account needs no group and no admin
rights. The test reads discovery, gets a token with the client-credentials grant, verifies it with
`ManagementJwtVerifier` against authentik's JWKS exactly as `[management.jwt]` does, and checks
that a token with its signature altered is refused.

## Related

- [Block push](../responses/block-push.md) — the connectors and what each needs in production
- [Paging and ticketing](../operations/paging.md) — the PagerDuty sink
- [Management API](../operations/management-api.md) — `[management.jwt]`
- [Integration tests](integration.md) — the backends that do run in containers
