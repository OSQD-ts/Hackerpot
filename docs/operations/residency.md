# Data residency

Refusing a configuration that would send data outside the region it has to stay in, and what that
check cannot prove.

← [Documentation](../index.md) · [Operations](index.md)

---

Experimental. A contract or a regulator says "the data stays in the EU". The usual way that breaks
is not an attack: a webhook to a chat tool hosted elsewhere is added on a Friday, a reputation
lookup is turned on, a SIEM endpoint is copied from another deployment. `[residency]` makes the
service refuse to start when its configuration would do that.

```toml
[residency]
region = "eu"
allowed_hosts = [".corp.example"]                 # your own hosts in the region
hosts = { "acme.atlassian.net" = "eu" }           # a SaaS whose name does not say, checked by you
exceptions = []                                   # sections allowed out on purpose
```

## What is checked

Every place this process sends data, when that part is enabled:

| Section | Endpoint |
| --- | --- |
| `store.redis`, `store.elastic`, `store.postgres` | the Redis URL, the Elasticsearch node, the Postgres URL's host |
| `store.redis`, `store.elastic`, `store.clickhouse` | the Redis URL, the Elasticsearch node, the ClickHouse URL (ClickHouse Cloud hosts name their region) |
| `syslog`, `splunk`, `kafka`, `otel` | the collector, HEC URL, each broker, the OTLP endpoint |
| `webhooks`, `management.webhooks` | each URL |
| `pagerduty`, `opsgenie`, `servicenow`, `jira` | the Events API, the Opsgenie API (by `region` or `url`), the instance, the site |
| `reputation.abuseipdb`, `reputation.greynoise` | their APIs |
| `blockpush.cloudflare`, `blockpush.aws`, `blockpush.azure` | the [block push](../responses/block-push.md) connectors' API endpoints (AWS WAF from its region); the EDL feed sends nothing |
| `archive.s3`, `archive.gcs`, `archive.azure` | the [archive](archive.md) bucket's endpoint: `s3.<region>.amazonaws.com` (or the configured endpoint), the Cloud Storage endpoint, the Azure account's blob endpoint |
| `store.file.kms` | the key service endpoint, and the key's own location (an AWS ARN's region, a Cloud KMS key's location) |
| `secrets.vault`, `secrets.aws`, `secrets.gcp`, `secrets.azure` | the providers a secret reference actually uses |

The check runs when the config is loaded, after the environment is applied, and again once secret
references are resolved, so a webhook URL kept in Vault is checked too. A failing endpoint is a
config error naming its key; `hackerpot residency check` prints the whole table without starting
anything and exits `1` when something is out:

```
region: eu
ok     store.redis.url                    10.1.2.3                                 local (private address)
ok     splunk.url                         splunk.corp.example                      eu (allowed_hosts)
OUT    pagerduty.url                      events.pagerduty.com                     us (host name) — PagerDuty's default Events API is its US service region; EU accounts use events.eu.pagerduty.com
except reputation.abuseipdb               api.abuseipdb.com                        us (host name) — AbuseIPDB serves lookups from the US only; each lookup sends the address
```

Not checked: identity endpoints (AWS STS, Entra ID, Google OAuth), which receive credentials and
no captured data; peer IOC feeds and the dashboard's other sensors, which this process reads from
rather than sends to; and the dashboard's single sign-on provider.

## How a host is placed

In order, the first that answers wins:

1. **`hosts`**: an exact host or a `.suffix`, mapped to a region. The most specific entry wins, and a
   declaration overrides every rule below, so a built-in rule can be corrected.
2. **`allowed_hosts`**: an exact host or a `.suffix`, in `region`.
3. **A private address** (`private_is_local = true`, the default): loopback, RFC 1918, carrier-grade
   NAT, link-local and IPv6 unique-local addresses, and `localhost`, count as in the region. They
   are your network, which you deployed. Turn this off when a private address can be a tunnel to
   somewhere else.
4. **What the name says**: AWS regional, VPC and RDS endpoints (`kms.eu-central-1.amazonaws.com`, `db.abc123.eu-central-1.rds.amazonaws.com`), Google
   regional endpoints (`cloudkms.europe-west3.rep.googleapis.com`), Elastic Cloud deployments
   (`….eu-west-1.aws.found.io`), `api.eu.opsgenie.com`, `events.eu.pagerduty.com`. Their US
   counterparts are placed in `us`, and AbuseIPDB and GreyNoise, which serve from the US only, too.
   London (`eu-west-2`, `europe-west2`) is placed in `uk` and Zurich (`eu-central-2`,
   `europe-west6`) in `ch`: neither is the EU. If your agreement allows them, declare them.
5. Anything else is **undeclared**, and refused. A global name such as `cloudkms.googleapis.com`,
   `secretmanager.googleapis.com`, `<vault>.vault.azure.net`, `acme.atlassian.net` or
   `acme.service-now.com` says nothing about where the service keeps data. Check the service's own
   data-residency setting, then declare the host in `hosts`, or point the endpoint at a regional
   one (`[secrets.gcp] kms_endpoint = "https://cloudkms.europe-west3.rep.googleapis.com"`).

A key service is checked twice: its endpoint, and the key's own location. An EU endpoint in front
of a `us-east1` Cloud KMS key, or a `kms_endpoint` override in front of a `us-east-1` key ARN, is
refused, unless the endpoint host is declared explicitly.

## Exceptions

Some endpoints leave the region on purpose: the paging service your on-call already uses, a
reputation lookup you have a legal basis for. List the section:

```toml
[residency]
region = "eu"
exceptions = ["reputation.abuseipdb", "pagerduty"]
```

The endpoint is then allowed, and each start logs a warning naming it, so the exception is a
reviewed line in the config and in the log rather than a check switched off. A reputation lookup
sends the attacker's address to the provider; pseudonymisation does not apply to it, because the
provider needs the real address to answer.

## Tenants

`tenant_regions = { acme = "us" }` holds a sensor whose `[sensor] tenant` is `acme` to `us` instead
of `region`. Each sensor is checked against its own tenant's region; one process serves one tenant's
sensor stamp, so there is no per-incident routing to check.

## What this cannot prove

This reads configuration. It does not, and cannot:

- see where a SaaS stores, replicates, backs up or processes what it receives, or which subprocessors
  it uses. A host name with `eu` in it is a front door; the contract with the provider is what says
  where the data goes behind it;
- follow DNS: a declared host can resolve elsewhere tomorrow, and a CDN in front of an EU service
  terminates TLS wherever the client is;
- see what a private address routes to, or what a proxy in between does;
- cover data that leaves by other means: someone exporting from the dashboard, a backup bundle
  copied to another region, logs shipped by the platform the service runs on.

Treat a passing check as "the configuration matches what was declared", and keep the declarations
(`hosts`, `allowed_hosts`, `exceptions`) under review with the agreements they stand for.

## Related

- [Configuration](../reference/configuration.md#residency) — every `[residency]` key
- [Privacy and data governance](privacy.md) — pseudonymisation, retention, keys in a key service
- [Secrets and key rotation](secrets.md) — the providers whose endpoints are checked
- [Multiple customers on one installation](multi-tenancy.md) — tenant stamps and their settings
- [Backup and restore](backup.md) — a bundle is data too; where it is copied is your decision
- [Compliance evidence](compliance.md) — the evidence pack for auditors
