# Elastic Observability Backend

DefenseClaw exports structured telemetry via OpenTelemetry (OTLP). This
guide shows how to send that data to Elastic for dashboards, alerting,
and audit compliance.

## Prerequisites

- Elastic Cloud account or self-managed Elasticsearch + Kibana
- APM Server endpoint (included with Elastic Cloud)

## Configuration

Add to `~/.defenseclaw/config.yaml`:

    otel:
      enabled: true
      traces:
        endpoint: "https://<your-apm-server>:443"
        headers:
          Authorization: "Bearer <your-apm-secret-token>"
      logs:
        endpoint: "https://<your-apm-server>:443"
        headers:
          Authorization: "Bearer <your-apm-secret-token>"
      metrics:
        endpoint: "https://<your-apm-server>:443"
        headers:
          Authorization: "Bearer <your-apm-secret-token>"

For Elastic Cloud, the APM endpoint and secret token are available in
the Kibana APM integration settings.

## What Gets Exported

### Logs
- Scan results with finding summaries
- Asset lifecycle events (install, block, allow, quarantine)
- Runtime alerts (guardrail blocks, prompt injection, dangerous commands)
- Policy decisions (deny, block, reject)

### Traces
- Tool call execution spans
- LLM call spans with token counts
- Approval request flows
- Policy evaluation spans

### Metrics
- `defenseclaw.scan.count`, `defenseclaw.scan.duration`, `defenseclaw.scan.findings`
- `defenseclaw.tool.calls`, `defenseclaw.tool.duration`
- `defenseclaw.alert.count`
- `defenseclaw.guardrail.evaluations`, `defenseclaw.guardrail.latency`
- `defenseclaw.policy.evaluations`, `defenseclaw.policy.latency`

## Kibana Data Views

Create data views in Kibana matching `traces-apm*` and `logs-apm*` to
query DefenseClaw telemetry. Key fields to filter on:

- `service.name: "defenseclaw"`
- `event.domain: "defenseclaw.scan"` — scan results
- `event.domain: "defenseclaw.asset"` — lifecycle events
- `defenseclaw.alert.type` — runtime alerts
- `defenseclaw.scan.verdict` — scan verdicts (clean/warning/blocked)

## Verifying

After enabling OTel, run a scan and check Kibana:

    defenseclaw scan code ./my-project
    # Check Kibana APM > Services > defenseclaw
