# HackerPot for Google Security Operations (Chronicle)

YARA-L 2.0 rules for incidents the `[chronicle]` sink sends as UDM events.

**These are starting points.** Each rule is written to be read, saved and then tuned against your
own traffic before it alerts anybody. Run each as a retrohunt first.

| File | What it is |
| --- | --- |
| [`rules/hackerpot_proof_guarded_hit.yaral`](rules/hackerpot_proof_guarded_hit.yaral) | A detection carried proof. One per source and sensor per 10 minutes. |
| [`rules/hackerpot_honeytoken_use.yaral`](rules/hackerpot_honeytoken_use.yaral) | A planted honeytoken was used. |
| [`rules/hackerpot_protocol_credential_stuffing.yaral`](rules/hackerpot_protocol_credential_stuffing.yaral) | One source brute-forcing two or more emulated protocols; a commented distributed variant (many sources, one protocol). |
| [`rules/hackerpot_blockpush_event.yaral`](rules/hackerpot_blockpush_event.yaral) | Block push entries from the operator log (`[oplog] ship = true`). |

## Deploying

The rules match UDM fields, so they need the sink's default `format = "udm"`. With
`format = "unstructured"` the records arrive as raw JSON under your log type, and a parser has to
map them to UDM first, to the fields listed in
[Detection content](../../docs/integration/detection-content.md).

Paste each file into **Detections → Rules editor**, or create them through the Detection Engine
API, then enable live rule and alerting once a retrohunt over a few days of data looks right.
