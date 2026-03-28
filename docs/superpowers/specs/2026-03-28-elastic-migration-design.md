# DefenseClaw: Remove Commercial Dependencies & Support Elastic

**Date:** 2026-03-28
**Status:** Approved

## Goal

Make DefenseClaw fully functional without commercial software dependencies. Cisco AI Defense, cisco-ai-skill-scanner, and cisco-ai-mcp-scanner become optional add-ons. Elastic becomes the recommended observability backend via the existing OTel integration.

## Current Commercial Dependencies

| Dependency | Type | What it does |
|---|---|---|
| Cisco AI Defense API | Content classifier | Real-time chat inspection (prompt injection, hate speech, etc.) in guardrail proxy |
| cisco-ai-skill-scanner | Skill scanner | Vulnerability scanning of OpenClaw skills (PyPI package) |
| cisco-ai-mcp-scanner | MCP scanner | Security scanning of MCP server configs (PyPI package) |
| Splunk HEC | SIEM forwarding | Audit event forwarding (already optional, disabled by default) |
| NVIDIA OpenShell | Sandbox runtime | Kernel-level isolation (open source, not a commercial dep) |
| VirusTotal | Malware signatures | Pass-through flag to skill-scanner (already optional) |

## What Changes

### 1. Content Classifier Interface (`internal/gateway/`)

**Problem:** The guardrail proxy is hardcoded to `CiscoInspectClient` for content classification.

**Solution:** Extract a `ContentClassifier` interface and build an open-source default.

```go
// internal/gateway/classifier.go
type ContentClassifier interface {
    Name() string
    Classify(ctx context.Context, messages []ChatMessage) *ScanVerdict
}
```

**Implementations:**

| Name | File | Description |
|---|---|---|
| `CiscoClassifier` | `cisco_classify.go` (new adapter wrapping existing `CiscoInspectClient`) | Cisco AI Defense API — optional commercial add-on |
| `PatternClassifier` | `pattern_classify.go` (new) | Regex/heuristic detection — open-source default |
| `CompositeClassifier` | `composite_classify.go` (new) | Chains multiple classifiers, worst-verdict-wins |

**PatternClassifier coverage:**

- **Prompt injection** — common injection patterns (ignore previous instructions, system prompt extraction, role-play attacks, delimiter injection)
- **Credential exposure** — reuses CodeGuard credential patterns (API keys, AWS keys, private keys) applied to chat content
- **Dangerous commands** — destructive operations in chat (rm -rf, DROP TABLE, format, shutdown)
- **Data exfiltration** — base64-encoded blocks, suspiciously long hex/encoded strings in prompts

**What it does NOT cover** (compared to Cisco AI Defense):

- ML-based hate speech / harassment detection
- ML-based profanity classification
- Sexual content detection
- Social division / polarization detection

These require ML models and are out of scope for the regex-based default. The `CompositeClassifier` allows stacking the pattern classifier with Cisco or a future ML backend.

**Config:**

```yaml
content_classifier:
  backend: pattern          # "pattern" (default) | "cisco" | "composite"
  pattern:
    custom_patterns_dir: ""   # optional dir with additional regex pattern files
    severity_overrides: {}    # map of pattern ID to severity (e.g., "PI-001": "CRITICAL")
  cisco_ai_defense:         # only needed if backend includes "cisco"
    endpoint: "https://us.api.inspect.aidefense.security.cisco.com"
    api_key_env: CISCO_AI_DEFENSE_API_KEY
    timeout_ms: 3000
    enabled_rules: []
```

### 2. Open-Source Skill Scanner (`internal/scanner/`)

**Problem:** Skill scanning depends on `cisco-ai-skill-scanner` (proprietary PyPI package).

**Solution:** Build a Go-native skill scanner implementing the existing `Scanner` interface.

**File:** `internal/scanner/skill_open.go`
**Name:** `"skill-scanner-open"`

**Checks performed:**

- **Manifest validation** — missing/malformed skill metadata, undeclared permissions
- **Dependency risk** — unpinned versions, known-risky packages (bundled deny-list)
- **CodeGuard delegation** — runs existing CodeGuard regex rules against all source files in the skill directory
- **Permission analysis** — flags skills requesting network, filesystem, or exec permissions without justification patterns
- **Behavioral heuristics** — dynamic code generation, runtime imports, obfuscated strings, eval/exec patterns

Returns standard `*ScanResult` with `[]Finding`. Coexists with the Cisco scanner.

### 3. Open-Source MCP Scanner (`internal/scanner/`)

**Problem:** MCP scanning depends on `cisco-ai-mcp-scanner` (proprietary PyPI package).

**Solution:** Build a Go-native MCP scanner implementing the existing `Scanner` interface.

**File:** `internal/scanner/mcp_open.go`
**Name:** `"mcp-scanner-open"`

**Checks performed:**

- **Transport security** — flags HTTP (non-TLS) endpoints, missing authentication
- **Tool definition analysis** — dangerous tool names/descriptions (exec, shell, eval), overly broad permissions
- **Config validation** — secrets in plaintext env vars, missing required fields
- **Endpoint allowlisting** — flags connections to unknown/untrusted hosts
- **CodeGuard delegation** — if MCP server source is local, scan source files

Returns standard `*ScanResult` with `[]Finding`. Coexists with the Cisco scanner.

### 4. Scanner Selection Config

```yaml
scanners:
  skill:
    backend: open           # "open" (default) | "cisco" | "both"
  mcp:
    backend: open           # "open" (default) | "cisco" | "both"
```

When `backend: both`, both scanners run and findings are merged (deduped by title+location). Cisco backends fail gracefully if binaries aren't installed.

### 5. Sandbox Interface Abstraction (`internal/sandbox/`)

**Problem:** The sandbox package is hardcoded to OpenShell. While OpenShell is open source, the interface should support alternative sandbox runtimes.

**Solution:** Extract a `Sandbox` interface from the existing `OpenShell` struct.

```go
// internal/sandbox/sandbox.go
type Sandbox interface {
    Name() string
    IsAvailable() bool
    LoadPolicy() (*Policy, error)
    SavePolicy(p *Policy) error
    ReloadPolicy() error
    Start(policyPath string) error
    Stop() error
    IsRunning() bool
}
```

**Implementations:**

| Name | File | Description |
|---|---|---|
| `OpenShell` | `openshell.go` (existing, unchanged) | NVIDIA OpenShell — default |
| `NoopSandbox` | `noop.go` (new) | Null-object pattern — logs warnings, returns success. Used on macOS or when no sandbox is available |

The `NoopSandbox` replaces scattered `if !o.IsAvailable()` checks with a clean null-object pattern.

**Callers updated:** `internal/enforce/sandbox.go` and `internal/watcher/watcher.go` switch from `*sandbox.OpenShell` to `sandbox.Sandbox`.

**Config:**

```yaml
sandbox:
  backend: openshell        # "openshell" (default) | "noop"
  openshell:
    binary: openshell
    policy_dir: /etc/openshell/policies
```

**Policy struct** (`internal/sandbox/policy.go`) remains unchanged — it's already a generic YAML format (allowed/denied endpoints, skills, permissions) not tied to OpenShell internals.

### 6. Elastic as Observability Backend (Documentation Only)

**No code changes needed.** The existing OTel integration already exports structured logs, traces, and metrics via OTLP. The OTel exporter is a strict superset of the Splunk HEC data.

**Documentation deliverable:** A guide for pointing DefenseClaw's OTel config at Elastic:

```yaml
otel:
  traces:
    endpoint: "https://<elastic-apm-host>:443"
    headers:
      Authorization: "Bearer <apm-secret-token>"
  logs:
    endpoint: "https://<elastic-apm-host>:443"
  metrics:
    endpoint: "https://<elastic-apm-host>:443"
```

Plus recommended Kibana dashboards for DefenseClaw audit events, scan results, and runtime alerts.

## What Does NOT Change

- **Splunk HEC** — stays as-is, optional, disabled by default
- **VirusTotal** — stays as-is, pass-through flag to external scanner
- **AIBOM** — already custom Python, not a commercial dependency
- **OpenShell** — stays as default sandbox, it's open source (github.com/NVIDIA/OpenShell)
- **CodeGuard** — already Go-native, stays as-is
- **Plugin scanner** — already TypeScript, built from source
- **Copyright headers** — Apache 2.0, unchanged
- **Existing Cisco scanner wrappers** — stay in codebase as optional backends

## Branch Strategy

Each workstream is a self-contained feature branch that can be independently merged or cherry-picked back to the upstream repo.

| Branch | Scope | Dependencies |
|---|---|---|
| `feature/content-classifier-interface` | `ContentClassifier` interface, `PatternClassifier`, `CompositeClassifier`, proxy updated | None |
| `feature/open-skill-scanner` | `skill-scanner-open` implementation, `backend` config for skills | None |
| `feature/open-mcp-scanner` | `mcp-scanner-open` implementation, `backend` config for MCP | None |
| `feature/sandbox-interface` | `Sandbox` interface, `NoopSandbox`, callers updated | None |
| `feature/config-defaults` | Config structs updated, defaults to open backends, docs, Elastic guide | After the above 4 |

**Branch rules:**
- Each branch is independently mergeable to `main` without breaking anything
- No existing Cisco/commercial code is removed — only interfaces + open implementations added alongside
- Each branch includes tests for new code
- All existing tests must pass on each branch

## Testing Strategy

Each new component gets table-driven tests following existing conventions:

- **PatternClassifier** — test each detection category (injection, credentials, dangerous commands, exfiltration) with positive and negative cases
- **skill-scanner-open** — test against fixture skill directories with known issues
- **mcp-scanner-open** — test against fixture MCP configs with known issues
- **CompositeClassifier** — test verdict merging (worst-wins), empty classifier list, mixed allow/block
- **NoopSandbox** — verify it satisfies the interface and returns expected defaults
- **Scanner selection** — test `backend: open`, `backend: cisco`, `backend: both` config paths
