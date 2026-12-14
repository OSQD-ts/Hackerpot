# Block push

Putting the addresses the honeypot caught on your own edge's blocklist: a Cloudflare list, an AWS
WAF IP set, an Azure WAF custom rule, or a feed your firewall polls.

← [Documentation](../index.md) · [Responses](index.md)

---

Experimental, and off by default.

The `block` action refuses an address only where hackerpot answers. A scanner caught on a trap path
keeps probing the real application behind the same edge at full speed, and the edge is the cheapest
place to stop it. Block push watches recorded hits, decides which addresses belong on each list,
and keeps those lists in step: entries are added in batches, removed when they expire, and kept
within a size limit. Every change goes into the [operator log](../operations/operator-log.md).

It changes only lists that belong to you, on infrastructure you run, for traffic aimed at your
own systems. It never contacts the attacker. See [the threat model](../concepts/threat-model.md#out-of-scope).

Other ways to block at the edge: [edge bans](../operations/edge-bans.md) (fail2ban reads the log
and the honeypot stays offline) and [firewall enforcement](../operations/firewall.md) (a host
command or webhook for each block). Use block push when the edge is a managed service with an API.

## What gets pushed

An address is pushed only when every test below passes, in this order:

1. **It is a real address.** Hits with no usable IP are skipped (`not-ip`).
2. **It is not in a never-block range.** These ranges are built in: private, loopback,
   link-local, CGNAT, benchmarking, multicast and reserved space (`BLOCK_PUSH_SPECIAL_RANGES`).
   Add your own with `never_block`: your offices, partners and monitoring. The engine's
   `[allowlist]` counts too, and so do the published crawler ranges when `skip_crawlers` is on
   and the crawler-verification detector has loaded them (`never-block`, `allowlisted`, `crawler`).
3. **The hit was proof.** By default (`require_proof = true`) one detection must be
   [certain](../concepts/the-guard.md): a replayed honeytoken, a tool naming itself, a trap, a
   signed rule marked `certain`. Scores are sums of guesses. A guess pushed to the edge refuses a
   customer the whole site, not one honeypot path (`no-proof`).
4. **The cumulative score reaches `min_score`.** The default is 0 (`low-score`).
5. **The connector can hold it.** An AWS IP set holds one address family, so an IPv6 address
   needs `ip_set_v6_*` (`unsupported`).
6. **Nobody took it off recently.** An address unblocked or rejected by hand stays held back for
   `approval_ttl` (`held-back`).

Each connector applies tests 3 to 5 with its own settings. So an EDL feed can take scored
suspicion while Cloudflare takes only proof. Skipped hits are counted by reason in
`hackerpot_blockpush_skipped_total{reason}`.

Every new hit from a listed address resets the entry's expiry and moves it to the back of the
eviction queue. When a list grows past `max_entries`, the entry with the oldest hit is removed
first.

## Four-eyes approval

With `require_approval = true`, a candidate waits in a queue instead of being pushed. It is pushed
once `approvers_min` different people have approved it. If too few approve within
`approval_ttl`, it expires. People approve with their management keys. The admitted key's
**name** is the identity, compared the same way as for
[policy changes](policy-changes.md#four-eyes-approval). The proposer cannot approve their own
nomination, and a key that cannot be told apart from another (`client_cert_auth_only`) cannot
approve.

You can nominate an address by hand (`POST /blockpush/pending`). A hand nomination always needs
somebody else's approval, even when `require_approval` is off. It skips the proof and score tests
because it is a human judgement, so a second person checks it. The never-block ranges still
apply.

An address that is already on every list it qualifies for skips the queue. A fresh hit then only
extends its entry.

## Safety and failure

- **Fails open.** The hit path does only an in-memory update. It never waits on a vendor and never
  throws. A timer flushes changes every `flush_interval_ms`, in batches of at most `batch_size`,
  and makes at most `max_calls_per_minute` calls per connector. Removals go before additions, so a
  full list makes room first.
- **Retries, then drops.** A failed call is retried on the next flush. After `max_attempts`
  failures the batch is dropped. The drop is logged with `outcome: "failed"` and counted in
  `hackerpot_blockpush_dropped_total`.
- **Dry run.** With `dry_run = true` (on `[blockpush]` or on one connector) every decision is made
  and logged, but no vendor is called. Turn it on first and read the operator log for a week.
- **Restarts.** With `state_path` set, the entries and their expiry times are written to a 0600
  file, so a restart still removes what it added. Without it, entries pushed before a restart stay
  on the vendor's list until you remove them there. A startup warning names this. The EDL feed is
  held in memory and is rebuilt from the state file.
- **One process pushes.** If replicas each ran block push, each would add its own entries and each
  would remove only what it had added. Turn it on in one process only.

## Connectors

### Cloudflare

| Mode | What changes | Token permission |
| --- | --- | --- |
| `list` (default) | items on an account-level [IP list](https://developers.cloudflare.com/waf/tools/lists/), which a WAF custom rule references (`ip.src in $hackerpot`) | Account Filter Lists: Edit |
| `access_rules` | one IP Access Rule (`mode: block`) per address, on a zone (`zone_id`) or the account | Zone or Account Firewall Access Rules: Edit |

Create the list and the rule that blocks it yourself. Block push changes only the items. An IPv6
address is pushed as its /64, because Cloudflare lists hold IPv6 at /64 and wider. A list holds
10,000 items, so `max_entries` cannot go higher. Give the token in `api_token`, preferably as a
[secret reference](../reference/configuration.md#secret-references), or in `CLOUDFLARE_API_TOKEN`.

### AWS WAF

Changes one [IP set](https://docs.aws.amazon.com/waf/latest/APIReference/API_UpdateIPSet.html),
or two: an IP set holds one address family, so IPv6 needs its own set in `ip_set_v6_name` and
`ip_set_v6_id`. Each update reads the set and writes it back with its `LockToken`. If somebody
else changed the set in between, the update is retried with a fresh read, so your own entries in
the same set are kept. Credentials are the ones [`[secrets.aws]`](../operations/secrets.md)
resolves (keys from the environment, a web identity, or the instance role). They need
`wafv2:GetIPSet` and `wafv2:UpdateIPSet` on the set. With `scope = "CLOUDFRONT"` the region is
`us-east-1`. An IP set holds 10,000 addresses.

### Azure WAF

Keeps one custom rule (`rule_name`, priority `priority`) in a WAF policy. The rule matches
`RemoteAddr` and blocks the listed addresses. With `kind = "front-door"` it is a Front Door policy
(`Microsoft.Network/FrontDoorWebApplicationFirewallPolicies`). With `"application-gateway"` it is
an Application Gateway policy, where the priority runs from 1 to 100. Each update reads the policy
and writes it back with `If-Match` on its etag. The rule is created when the first address is
added and removed when the last one goes. The other rules in the policy are left alone. The token
comes from [`[secrets.azure]`](../operations/secrets.md) (client credentials, workload identity or
managed identity) with Resource Manager as its audience. The identity needs write access to the
policy, for example the Network Contributor role on it. One match condition holds 600 values.

### EDL feed

A plain-text list at `GET /blockpush/edl.txt` on the management API: one address per line and
nothing else. Palo Alto External Dynamic Lists, Fortinet external threat feeds, Check Point,
OPNsense URL tables and an `ipset` refreshed by cron all read this format. Nothing is called. A
push changes what the next poll reads.

- The route has its own scope, `edl:read`, so the key a firewall holds reads this list and
  nothing else. Firewalls that accept only a username and password can send the key as the
  password with HTTP Basic auth. This route is the only one that reads Basic credentials.
- `ETag` is a SHA-256 of the body. A poller that sends `If-None-Match` gets `304` while nothing
  has changed.
- With `secret` set, `X-Hackerpot-Signature: sha256=<hex>` is an HMAC-SHA256 of the body, for
  fetchers that can check it.

```toml
[[management.keys]]
name = "pan-edl"
scopes = ["edl:read"]
```

## Configuration

```toml
[blockpush]
enabled = true
dry_run = true                    # read the operator log first
never_block = ["198.51.100.0/24"] # your own ranges
state_path = "data/blockpush.json"
require_approval = true
approvers_min = 1

[blockpush.cloudflare]
enabled = true
account_id = "…"
list_id = "…"
# api_token from CLOUDFLARE_API_TOKEN

[blockpush.edl]
enabled = true
require_proof = false             # the feed may take scored suspicion
min_score = 30
ttl = "6h"
```

Every key and its range is in [the configuration reference](../reference/configuration.md#blockpush).
The policy keys (`dry_run`, `require_proof`, `min_score`, `ttl`, `max_entries`,
`max_calls_per_minute`) can be set on `[blockpush]` and overridden on each connector. Changing
`[blockpush]` needs a restart. A value out of range is refused, not clamped.

## Management routes

| Route | Scope | |
| --- | --- | --- |
| `GET /blockpush` | `blocks:read` | each connector's settings and counters, the pending count, skip counts |
| `GET /blockpush/entries[?connector=&limit=]` | `blocks:read` | what is on each list, with expiry and the hit that put it there |
| `GET /blockpush/pending` | `blocks:read` | the approval queue |
| `POST /blockpush/pending` `{"address","reason"}` | `blocks:write` | nominate an address by hand |
| `POST /blockpush/pending/:id/approve` `{"note"}` | `blocks:write` | approve |
| `POST /blockpush/pending/:id/reject` `{"note"}` | `blocks:write` | reject, and hold the address back for `approval_ttl` |
| `DELETE /blockpush/entries/:address` | `blocks:write` | take an address off every list now, and hold it back |
| `GET /blockpush/edl.txt` | `edl:read` | the feed |

These routes apply to the whole process. A tenant-bound key is refused, because a list on the
edge does not belong to one tenant.

```bash
curl -s -H "Authorization: Bearer $READ_KEY" http://127.0.0.1:9500/blockpush/pending
curl -s -X POST -H "Authorization: Bearer $BOB_KEY" http://127.0.0.1:9500/blockpush/pending/bp-3f9a0c12de04/approve
curl -s -X DELETE -H "Authorization: Bearer $ALICE_KEY" http://127.0.0.1:9500/blockpush/entries/203.0.113.7
```

## Operator log and metrics

| Action | Actor | When |
| --- | --- | --- |
| `blockpush.propose` | `system`, or the nominating key | a candidate entered the approval queue |
| `blockpush.approve`, `blockpush.reject` | the key's name | a decision. A refused approval (own nomination, indistinct identity) is `outcome: "refused"` |
| `blockpush.expire` | `system` | a candidate was not approved in time |
| `blockpush.push`, `blockpush.remove` | the last approver, or `system` | a batch sent to a connector (`target`). `detail` has the count, the first addresses, the reason for a removal (`expired`, `evicted`, `manual`), `dryRun`, and the error on failure |
| `blockpush.unblock` | the key's name | an address taken off by hand |

`/metrics` exposes `hackerpot_blockpush_pushed_total`, `_removed_total{reason}`, `_failed_total`,
`_dropped_total`, `_calls_total`, `_throttled_total`, `_entries`, `_queued` and `_dry_run`, each
labelled with `connector`. It also exposes `hackerpot_blockpush_pending` and
`hackerpot_blockpush_skipped_total{reason}`.

## In code

```ts
import { BlockPushService, cloudflareConnector } from "@osqd/hackerpot";

const service = new BlockPushService({
  connectors: [{
    connector: cloudflareConnector({ mode: "list", apiToken, accountId, listId }),
    policy: { requireProof: true, minScore: 0, ttlMs: 86_400_000, maxEntries: 5000, dryRun: false },
    maxCallsPerMinute: 30,
  }],
  neverBlock: ["198.51.100.0/24"],
});
await service.start();
// for each recorded hit:
service.observe(hit);
```

## Related

- [Response actions](actions.md): the `block` action, which refuses an address where hackerpot answers
- [Edge bans](../operations/edge-bans.md) · [Firewall enforcement](../operations/firewall.md)
- [Controlled policy changes](policy-changes.md): the same four-eyes rules for policies
- [Secrets](../operations/secrets.md): where the AWS and Azure credentials come from
