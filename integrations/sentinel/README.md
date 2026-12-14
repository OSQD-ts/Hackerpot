# HackerPot for Microsoft Sentinel

Detection content for incidents the `[sentinel]` sink sends through the Logs Ingestion API.

**These are starting points.** Each rule is written to be read, deployed and then tuned against
your own traffic before it pages anybody. The thresholds sit at the top of each query.

| File | What it is |
| --- | --- |
| [`dcr-table.json`](dcr-table.json) | ARM template: the `HackerPot_CL` custom table and the Data Collection Rule with stream `Custom-HackerPot_CL` (transform `source`). Outputs the rule's immutable id and the stream name. |
| [`rules/proof-guarded-hit.json`](rules/proof-guarded-hit.json) | Scheduled analytics rule: a detection carried proof. High. |
| [`rules/honeytoken-use.json`](rules/honeytoken-use.json) | Scheduled analytics rule: a planted honeytoken was used. High. |
| [`rules/protocol-credential-stuffing.json`](rules/protocol-credential-stuffing.json) | Scheduled analytics rule: login brute force on the SSH, FTP, Telnet and SMTP emulators, from many sources or one source across protocols. Medium. |
| [`rules/blockpush-events.json`](rules/blockpush-events.json) | Scheduled analytics rule: block push entries from the operator log (`[oplog] ship = true`). Low. |

## Deploying

1. Create a Data Collection Endpoint in the workspace's region (or reuse one).
2. Deploy the table and the rule into the workspace's resource group:

   ```sh
   az deployment group create -g <rg> --template-file dcr-table.json \
     --parameters workspaceResourceId=<workspace id> dataCollectionEndpointId=<dce id>
   ```

3. Give the app registration HackerPot authenticates as the **Monitoring Metrics Publisher** role
   on the Data Collection Rule.
4. Set `[sentinel]` from the outputs: `dcr_immutable_id` and `stream`, with `endpoint` the
   endpoint's logs ingestion URL.
5. Deploy each rule with the workspace name:

   ```sh
   az deployment group create -g <rg> --template-file rules/proof-guarded-hit.json --parameters workspace=<name>
   ```

The field mapping and each rule's tuning knobs are in
[Detection content](../../docs/integration/detection-content.md).
