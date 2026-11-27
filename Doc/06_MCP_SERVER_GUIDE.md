# BountyScope MCP Server Guide

**Document Version:** 0.17.1  
**Target Binary:** `bountyscope` (`v0.17.1`)  
**Protocol Support:** Model Context Protocol (MCP) / JSON-RPC 2.0 over `stdio` (`rmcp v3.10.0`, negotiated `protocolVersion: "2025-11-25"`)  
**License:** Apache-2.0

---

## 1. Overview & Transport Architecture

BountyScope provides a native Model Context Protocol (MCP) server built directly into its compiled Rust binary (`bountyscope mcp`). Rather than requiring a Node.js wrapper, Python runtime, or external sidecar process, BountyScope embeds the MCP server (`BountyScopeMcpServer` in [`src/mcp/mod.rs`](../src/mcp/mod.rs)) alongside an embedded SQLite storage engine (`rusqlite` with `bundled` SQLite) and TLS client (`rustls-tls`) inside a single static executable.

### Key Runtime Properties
- **Single Static Binary:** Compiles to a standalone executable with zero external runtime dependencies and minimal memory overhead.
- **Native `stdio` JSON-RPC 2.0 Transport:** Uses `rmcp::transport::io::stdio()` to exchange newline-delimited JSON-RPC 2.0 messages with MCP hosts.
- **Strict Stream Isolation (`stdout` vs. `stderr`):**
  - `stdout` is reserved exclusively for JSON-RPC 2.0 protocol frames. Any extraneous text on `stdout` would corrupt MCP framing.
  - `stderr` receives all `tracing_subscriber` structured logs (`tracing` with `EnvFilter`, defaulting to `info`) and startup/shutdown diagnostics (such as `"BountyScope MCP server initialized..."`).
- **Local-Only MCP Execution (`openWorldHint: false`):** All 8 registered MCP tools operate strictly on the local `scope.yaml` rules and local SQLite database (`data/<program_name>.db` or `--db`). None of the MCP tools initiate live outbound HTTP traffic.

### MCP Session & Message Exchange Flow

When an MCP host (`Claude Code`, `Claude Desktop`, `Cursor`, `OpenCode`, or `neuricodeIDE`) starts the BountyScope server, it spawns `bountyscope mcp` as a child process and communicates over standard I/O:

```mermaid
sequenceDiagram
    autonumber
    participant Host as MCP Host (Claude / Cursor / OpenCode / neuricodeIDE)
    participant Server as bountyscope mcp (stdio)
    participant Scope as ScopeEnforcer (scope.yaml)
    participant DB as StorageEngine (SQLite WAL)

    Host->>Server: Spawn child process (`bountyscope mcp --config ... --db ...`)
    Note over Server: Load YAML, upsert program scope in SQLite, log status to stderr

    Host->>Server: JSON-RPC Request: `initialize` (id: 1)
    Server-->>Host: JSON-RPC Response: `protocolVersion: "2025-11-25"`, `capabilities.tools`, `serverInfo`
    Host->>Server: JSON-RPC Notification: `notifications/initialized`

    Host->>Server: JSON-RPC Request: `tools/list` (id: 2)
    Server-->>Host: JSON-RPC Response: 8 tools + JSON Schemas + `ToolAnnotations`

    loop Triage & Scope Verification
        Host->>Server: JSON-RPC Request: `tools/call` (`check_target_scope` / `validate_scope`)
        Server->>Scope: Validate URL / strict scope guardrails
        Server-->>Host: `CallToolResult` (`content` + `structuredContent`)

        Host->>Server: JSON-RPC Request: `tools/call` (`list_*` / `generate_assessment_report` / `diff_latest_scans`)
        Server->>DB: Read-only SQLite query
        Server-->>Host: `CallToolResult` (`content` + `structuredContent`)
    end

    Host->>Server: Close stdin (EOF)
    Note over Server: Clean shutdown message on stderr & exit 0
```

---

## 2. Installation & Binary Verification

Ensure the Rust toolchain (`rustc` and `cargo`, Rust 2021 edition) is installed and available on your `PATH`.

### Build Release Binary from Source

```bash
git clone https://github.com/Rohinthan/BountyScope.git
cd BountyScope
cargo build --release
```

This builds the optimized release executable at `./target/release/bountyscope`.

### Install Globally into Cargo Binaries

```bash
cargo install --path .
```

This installs `bountyscope` into `~/.cargo/bin/bountyscope`. Make sure `~/.cargo/bin` is included in your shell `PATH`.

### Verify Installation & MCP CLI Options

```bash
# Confirm version matches 0.17.1
bountyscope --version
# Expected output: bountyscope 0.17.1

# List all subcommands
bountyscope --help

# Inspect exact MCP server options
bountyscope mcp --help
```

Exact options accepted by `bountyscope mcp` (from `src/main.rs`):

| Flag | Short | Environment Variable | Default | Description |
|---|---|---|---|---|
| `--config <CONFIG>` | `-c` | `BOUNTYSCOPE_CONFIG` | `configs/scope.example.yaml` | Path to target scope YAML configuration file |
| `--db <DB>` | `-d` | — | `data/<sanitized_program_name>.db` | Path to local SQLite database file |
| `--help` | `-h` | — | — | Print help information |

---

## 3. MCP Client Configuration Snippets

> [!IMPORTANT]
> GUI and IDE MCP hosts frequently run with a working directory different from your repository root (for example `/` or `$HOME`) and with a minimal `PATH`. Always use **absolute paths** for `--config`, `--db`, and (recommended) the `bountyscope` binary itself so the host locates the correct scope YAML and SQLite database reliably.

Before starting an MCP triage session for a target, initialize the database with at least one CLI workflow run (for example, `bountyscope scan --config /abs/path/to/scope.yaml --db /abs/path/to/bountyscope.db --url https://example.com/`) if you plan to query mapped endpoints, findings, technologies, subdomains, or diffs. Even without a prior scan, `check_target_scope` and `validate_scope` work immediately because `bountyscope mcp` loads the scope YAML and upserts the program record at startup.

### Claude Desktop / Claude Code

- **Claude Desktop:** `~/Library/Application Support/Claude/claude_desktop_config.json` (macOS) or `~/.config/Claude/claude_desktop_config.json` (Linux)
- **Claude Code:** `.mcp.json` in your project root or `~/.claude.json`

```json
{
  "mcpServers": {
    "bountyscope": {
      "command": "/home/user/.cargo/bin/bountyscope",
      "args": [
        "mcp",
        "--config",
        "/abs/path/to/BountyScope/configs/scope.example.yaml",
        "--db",
        "/abs/path/to/BountyScope/data/example_security_program.db"
      ],
      "env": {
        "RUST_LOG": "info"
      }
    }
  }
}
```

### Cursor

Add to `.cursor/mcp.json` in your workspace (or `~/.cursor/mcp.json` globally):

```json
{
  "mcpServers": {
    "bountyscope": {
      "command": "/home/user/.cargo/bin/bountyscope",
      "args": [
        "mcp",
        "--config",
        "/abs/path/to/BountyScope/configs/scope.example.yaml",
        "--db",
        "/abs/path/to/BountyScope/data/example_security_program.db"
      ]
    }
  }
}
```

### OpenCode CLI

Add to `opencode.json` in your project root (or `~/.config/opencode/opencode.json`):

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "bountyscope": {
      "type": "local",
      "command": [
        "/home/user/.cargo/bin/bountyscope",
        "mcp",
        "--config",
        "/abs/path/to/BountyScope/configs/scope.example.yaml",
        "--db",
        "/abs/path/to/BountyScope/data/example_security_program.db"
      ],
      "enabled": true,
      "environment": {
        "RUST_LOG": "info"
      }
    }
  }
}
```

### `neuricodeIDE`

Add to your `neuricodeIDE` MCP server configuration file (`mcp_config.json` / workspace MCP settings):

```json
{
  "mcpServers": {
    "bountyscope": {
      "command": "/home/user/.cargo/bin/bountyscope",
      "args": [
        "mcp",
        "--config",
        "/abs/path/to/BountyScope/configs/scope.example.yaml",
        "--db",
        "/abs/path/to/BountyScope/data/example_security_program.db"
      ],
      "env": {
        "BOUNTYSCOPE_CONFIG": "/abs/path/to/BountyScope/configs/scope.example.yaml",
        "RUST_LOG": "info"
      }
    }
  }
}
```

---

## 4. Complete MCP Tools Reference

All 8 tools are registered on `BountyScopeMcpServer` in [`src/mcp/mod.rs`](../src/mcp/mod.rs). Successful invocations return a `CallToolResult` containing `content` (serialized text), `structuredContent` (typed JSON object), and `isError: false`. Failures (such as database query errors or fewer than two scan runs when diffing) return `isError: true` with structured `{ "error": "...", "message": "..." }` diagnostics.

### Tools Overview

| # | Tool Name | Purpose | `readOnlyHint` | `destructiveHint` | `idempotentHint` | `openWorldHint` |
|---|---|---|---|---|---|---|
| 1 | `check_target_scope` | Verify whether a URL is within authorized scope | `true` | `false` | `true` | `false` |
| 2 | `list_mapped_endpoints` | List discovered endpoints from SQLite | `true` | `false` | `true` | `false` |
| 3 | `list_security_findings` | Query security findings with optional severity filter | `true` | `false` | `true` | `false` |
| 4 | `generate_assessment_report` | Render full Markdown security assessment report | `true` | `false` | `true` | `false` |
| 5 | `diff_latest_scans` | Compare historical scan runs for regressions | `true` | `false` | `true` | `false` |
| 6 | `validate_scope` | Validate YAML scope syntax and strict guardrails | `true` | `false` | `true` | `false` |
| 7 | `list_detected_technologies` | Query passively fingerprinted stack/WAF/CDN | `true` | `false` | `true` | `false` |
| 8 | `list_discovered_subdomains` | Query discovered in-scope subdomains | `true` | `false` | `true` | `false` |

---

### 4.1 `check_target_scope`

Evaluates whether a target URL is within authorized scope boundaries and returns canonicalization details (`ScopeEnforcer::validate_url`). Rejects non-HTTP(S) schemes, path traversal sequences (`/../`, `/%2e%2e/`), excluded domains, excluded paths, and out-of-scope domains.

#### MCP `ToolAnnotations`

| Annotation | Value |
|---|---|
| `title` | `"Check Target Scope"` |
| `readOnlyHint` | `true` |
| `destructiveHint` | `false` |
| `idempotentHint` | `true` |
| `openWorldHint` | `false` |

#### Input Schema Parameters (`CheckTargetScopeRequest`)

| Parameter | Type | Required | Default | Description |
|---|---|---|---|---|
| `url` | `string` | Yes | — | Target URL string to evaluate against authorized scope boundaries. |

#### Example `tools/call` Request

```json
{
  "jsonrpc": "2.0",
  "id": 10,
  "method": "tools/call",
  "params": {
    "name": "check_target_scope",
    "arguments": {
      "url": "https://example.com/api/v1/users"
    }
  }
}
```

#### Example JSON-RPC Response

```json
{
  "jsonrpc": "2.0",
  "id": 10,
  "result": {
    "content": [
      {
        "type": "text",
        "text": "{\"allowed\":true,\"normalized_url\":\"https://example.com/api/v1/users\"}"
      }
    ],
    "structuredContent": {
      "allowed": true,
      "normalized_url": "https://example.com/api/v1/users"
    },
    "isError": false
  }
}
```

*(When denied, `structuredContent` returns `{"allowed": false, "reason": "Domain is explicitly excluded from scope: auth.example.com"}` and omits `normalized_url`.)*

---

### 4.2 `list_mapped_endpoints`

Queries stored surface endpoints for the active program from the SQLite database.

#### MCP `ToolAnnotations`

| Annotation | Value |
|---|---|
| `title` | `"List Mapped Endpoints"` |
| `readOnlyHint` | `true` |
| `destructiveHint` | `false` |
| `idempotentHint` | `true` |
| `openWorldHint` | `false` |

#### Input Schema Parameters (`ListMappedEndpointsRequest`)

| Parameter | Type | Required | Default | Description |
|---|---|---|---|---|
| `limit` | `integer \| null` (`uint`, `>= 0`) | No | `null` (returns all) | Maximum number of endpoint records to return. |

#### Example `tools/call` Request

```json
{
  "jsonrpc": "2.0",
  "id": 11,
  "method": "tools/call",
  "params": {
    "name": "list_mapped_endpoints",
    "arguments": {
      "limit": 2
    }
  }
}
```

#### Example JSON-RPC Response

```json
{
  "jsonrpc": "2.0",
  "id": 11,
  "result": {
    "content": [
      {
        "type": "text",
        "text": "{\"count\":2,\"endpoints\":[{\"discovered_via\":\"seed\",\"host\":\"example.com\",\"path\":\"/\",\"status_code\":200,\"url\":\"https://example.com/\"},{\"discovered_via\":\"js_route\",\"host\":\"example.com\",\"path\":\"/api/v1/users\",\"status_code\":200,\"url\":\"https://example.com/api/v1/users\"}]}"
      }
    ],
    "structuredContent": {
      "count": 2,
      "endpoints": [
        {
          "url": "https://example.com/",
          "host": "example.com",
          "path": "/",
          "status_code": 200,
          "discovered_via": "seed"
        },
        {
          "url": "https://example.com/api/v1/users",
          "host": "example.com",
          "path": "/api/v1/users",
          "status_code": 200,
          "discovered_via": "js_route"
        }
      ]
    },
    "isError": false
  }
}
```

---

### 4.3 `list_security_findings`

Queries security verification findings from SQLite storage, optionally filtered by case-insensitive severity level. Secret findings returned here strictly contain redacted evidence snippets (e.g., `AKIA****MPLE`, `AIza****5P6Q`).

#### MCP `ToolAnnotations`

| Annotation | Value |
|---|---|
| `title` | `"List Security Findings"` |
| `readOnlyHint` | `true` |
| `destructiveHint` | `false` |
| `idempotentHint` | `true` |
| `openWorldHint` | `false` |

#### Input Schema Parameters (`ListSecurityFindingsRequest`)

| Parameter | Type | Required | Default | Description |
|---|---|---|---|---|
| `severity` | `string \| null` | No | `null` (returns all) | Optional severity filter (e.g., `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`). |

#### Example `tools/call` Request

```json
{
  "jsonrpc": "2.0",
  "id": 12,
  "method": "tools/call",
  "params": {
    "name": "list_security_findings",
    "arguments": {
      "severity": "HIGH"
    }
  }
}
```

#### Example JSON-RPC Response

```json
{
  "jsonrpc": "2.0",
  "id": 12,
  "result": {
    "content": [
      {
        "type": "text",
        "text": "{\"count\":1,\"findings\":[{\"evidence\":\"{\\\"masked_secret\\\":\\\"AKIA****MPLE\\\",\\\"match_offset\\\":42,\\\"rule_id\\\":\\\"exposed_aws_access_key\\\",\\\"secret_type\\\":\\\"AwsAccessKey\\\",\\\"url\\\":\\\"https://example.com/assets/app.js\\\"}\",\"finding_type\":\"exposed_aws_access_key\",\"id\":\"f47ac10b-58cc-4372-a567-0e02b2c3d479\",\"remediation\":\"Rotate the exposed AWS access key immediately and revoke the compromised credentials. Store secrets server-side or in AWS Secrets Manager.\",\"severity\":\"HIGH\",\"target_url\":\"https://example.com/assets/app.js\",\"title\":\"Exposed AWS Access Key ID\"}]}"
      }
    ],
    "structuredContent": {
      "count": 1,
      "findings": [
        {
          "id": "f47ac10b-58cc-4372-a567-0e02b2c3d479",
          "finding_type": "exposed_aws_access_key",
          "severity": "HIGH",
          "title": "Exposed AWS Access Key ID",
          "target_url": "https://example.com/assets/app.js",
          "evidence": "{\"masked_secret\":\"AKIA****MPLE\",\"match_offset\":42,\"rule_id\":\"exposed_aws_access_key\",\"secret_type\":\"AwsAccessKey\",\"url\":\"https://example.com/assets/app.js\"}",
          "remediation": "Rotate the exposed AWS access key immediately and revoke the compromised credentials. Store secrets server-side or in AWS Secrets Manager."
        }
      ]
    },
    "isError": false
  }
}
```

---

### 4.4 `generate_assessment_report`

Generates the complete Markdown assessment report summarizing program metadata, mapped endpoints, security verification findings, detected technologies, and discovered subdomains for the active program.

#### MCP `ToolAnnotations`

| Annotation | Value |
|---|---|
| `title` | `"Generate Assessment Report"` |
| `readOnlyHint` | `true` |
| `destructiveHint` | `false` |
| `idempotentHint` | `true` |
| `openWorldHint` | `false` |

#### Input Schema Parameters (`GenerateAssessmentReportRequest`)

Takes an empty object `{}` (no parameters).

#### Example `tools/call` Request

```json
{
  "jsonrpc": "2.0",
  "id": 13,
  "method": "tools/call",
  "params": {
    "name": "generate_assessment_report",
    "arguments": {}
  }
}
```

#### Example JSON-RPC Response

```json
{
  "jsonrpc": "2.0",
  "id": 13,
  "result": {
    "content": [
      {
        "type": "text",
        "text": "{\"report\":\"# Security Assessment Report: example-security-program\\n\\n**Platform:** hackerone\\n...\"}"
      }
    ],
    "structuredContent": {
      "report": "# Security Assessment Report: example-security-program\n\n**Platform:** hackerone\n..."
    },
    "isError": false
  }
}
```

---

### 4.5 `diff_latest_scans`

Computes regressions and attack surface differences between historical scan runs stored in SQLite (`scan_runs` / `scan_snapshot_items`). Returns structured deltas for endpoints, HTTP status transitions, findings, technologies, subdomains, and a rendered Markdown diff report.

#### MCP `ToolAnnotations`

| Annotation | Value |
|---|---|
| `title` | `"Diff Latest Scans"` |
| `readOnlyHint` | `true` |
| `destructiveHint` | `false` |
| `idempotentHint` | `true` |
| `openWorldHint` | `false` |

#### Input Schema Parameters (`DiffLatestScansRequest`)

| Parameter | Type | Required | Default | Description |
|---|---|---|---|---|
| `from_run_id` | `integer \| null` (`int64`) | No | `null` | Baseline scan run ID (defaults to previous scan run relative to `to_run_id` or latest). |
| `to_run_id` | `integer \| null` (`int64`) | No | `null` | Target scan run ID (defaults to latest scan run). |

#### Example `tools/call` Request

```json
{
  "jsonrpc": "2.0",
  "id": 14,
  "method": "tools/call",
  "params": {
    "name": "diff_latest_scans",
    "arguments": {
      "from_run_id": 1,
      "to_run_id": 2
    }
  }
}
```

#### Example JSON-RPC Response

```json
{
  "jsonrpc": "2.0",
  "id": 14,
  "result": {
    "content": [
      {
        "type": "text",
        "text": "{\"baseline_run\":{\"created_at\":\"2026-11-20 10:00:00\",\"endpoints_count\":12,\"findings_count\":2,\"id\":1,\"program_id\":\"prog-1\",\"subdomains_count\":2,\"technologies_count\":3},\"current_run\":{\"created_at\":\"2026-11-20 12:00:00\",\"endpoints_count\":13,\"findings_count\":3,\"id\":2,\"program_id\":\"prog-1\",\"subdomains_count\":3,\"technologies_count\":3},\"markdown_report\":\"# Scan Regression & Attack Surface Diff: example-security-program\\n...\",\"new_endpoints\":[\"https://example.com/api/v2/export\"],\"new_findings\":[],\"new_subdomains\":[{\"hostname\":\"api.example.com\",\"source\":\"ct_log\",\"url\":\"https://api.example.com/\"}],\"new_technologies\":[],\"program_name\":\"example-security-program\",\"removed_endpoints\":[],\"removed_subdomains\":[],\"removed_technologies\":[],\"resolved_findings\":[],\"status_changes\":[]}"
      }
    ],
    "structuredContent": {
      "program_name": "example-security-program",
      "baseline_run": {
        "id": 1,
        "program_id": "prog-1",
        "created_at": "2026-11-20 10:00:00",
        "endpoints_count": 12,
        "findings_count": 2,
        "technologies_count": 3,
        "subdomains_count": 2
      },
      "current_run": {
        "id": 2,
        "program_id": "prog-1",
        "created_at": "2026-11-20 12:00:00",
        "endpoints_count": 13,
        "findings_count": 3,
        "technologies_count": 3,
        "subdomains_count": 3
      },
      "new_endpoints": ["https://example.com/api/v2/export"],
      "removed_endpoints": [],
      "status_changes": [],
      "new_findings": [],
      "resolved_findings": [],
      "new_technologies": [],
      "removed_technologies": [],
      "new_subdomains": [
        {
          "hostname": "api.example.com",
          "source": "ct_log",
          "url": "https://api.example.com/"
        }
      ],
      "removed_subdomains": [],
      "markdown_report": "# Scan Regression & Attack Surface Diff: example-security-program\n..."
    },
    "isError": false
  }
}
```

---

### 4.6 `validate_scope`

Validates scope configuration syntax (`ScopeConfig::from_yaml_str`) and safety constraints (`ScopeConfig::lint_strict`) with optional strict operator guardrails.

#### MCP `ToolAnnotations`

| Annotation | Value |
|---|---|
| `title` | `"Validate Scope"` |
| `readOnlyHint` | `true` |
| `destructiveHint` | `false` |
| `idempotentHint` | `true` |
| `openWorldHint` | `false` |

#### Input Schema Parameters (`ValidateScopeRequest`)

| Parameter | Type | Required | Default | Description |
|---|---|---|---|---|
| `config_yaml` | `string \| null` | No | `null` (uses active server config) | Optional YAML configuration string to validate. |
| `strict` | `boolean \| null` | No | `true` (when omitted) | Whether to enforce strict safety guardrails. |

#### Example `tools/call` Request

```json
{
  "jsonrpc": "2.0",
  "id": 15,
  "method": "tools/call",
  "params": {
    "name": "validate_scope",
    "arguments": {
      "config_yaml": "program_name: \"example-app\"\nplatform: \"hackerone\"\nallowed_domains:\n  - \"example.com\"\nexcluded_paths:\n  - \"/logout\"\n  - \"/signout\"\n  - \"/unsubscribe\"\n  - \"/delete\"\nrate_limit_rps: 2\nsafe_mode: true\nresearcher_handle: \"analyst\"\n",
      "strict": true
    }
  }
}
```

#### Example JSON-RPC Response

```json
{
  "jsonrpc": "2.0",
  "id": 15,
  "result": {
    "content": [
      {
        "type": "text",
        "text": "{\"errors\":[],\"program_name\":\"example-app\",\"strict\":true,\"valid\":true,\"warnings\":[]}"
      }
    ],
    "structuredContent": {
      "valid": true,
      "strict": true,
      "program_name": "example-app",
      "errors": [],
      "warnings": []
    },
    "isError": false
  }
}
```

---

### 4.7 `list_detected_technologies`

Queries passively detected technologies, frameworks, and WAF/CDN infrastructure from SQLite storage, optionally filtered by category (supports canonical enum names `WafCdn`, `WebServer`, `Framework`, `Cms`, `HostingPlatform` as well as aliases like `waf`, `cdn`, `waf_cdn`, `waf/cdn`, `server`, `web_server`, `hosting`, `hosting_platform`).

#### MCP `ToolAnnotations`

| Annotation | Value |
|---|---|
| `title` | `"List Detected Technologies"` |
| `readOnlyHint` | `true` |
| `destructiveHint` | `false` |
| `idempotentHint` | `true` |
| `openWorldHint` | `false` |

#### Input Schema Parameters (`ListDetectedTechnologiesRequest`)

| Parameter | Type | Required | Default | Description |
|---|---|---|---|---|
| `category` | `string \| null` | No | `null` (returns all) | Optional category filter (`WafCdn`, `WebServer`, `Framework`, `Cms`, `HostingPlatform`). |

#### Example `tools/call` Request

```json
{
  "jsonrpc": "2.0",
  "id": 16,
  "method": "tools/call",
  "params": {
    "name": "list_detected_technologies",
    "arguments": {
      "category": "WafCdn"
    }
  }
}
```

#### Example JSON-RPC Response

```json
{
  "jsonrpc": "2.0",
  "id": 16,
  "result": {
    "content": [
      {
        "type": "text",
        "text": "{\"count\":1,\"technologies\":[{\"category\":\"WafCdn\",\"endpoint\":\"https://example.com/\",\"evidence\":\"Header cf-ray\",\"name\":\"Cloudflare\"}]}"
      }
    ],
    "structuredContent": {
      "count": 1,
      "technologies": [
        {
          "name": "Cloudflare",
          "category": "WafCdn",
          "evidence": "Header cf-ray",
          "endpoint": "https://example.com/"
        }
      ]
    },
    "isError": false
  }
}
```

---

### 4.8 `list_discovered_subdomains`

Queries discovered in-scope subdomains for the active program from SQLite storage, optionally filtered by discovery source (`ct_log`, `js_subdomain`, `sitemap_xml`, etc., matched case-insensitively).

#### MCP `ToolAnnotations`

| Annotation | Value |
|---|---|
| `title` | `"List Discovered Subdomains"` |
| `readOnlyHint` | `true` |
| `destructiveHint` | `false` |
| `idempotentHint` | `true` |
| `openWorldHint` | `false` |

#### Input Schema Parameters (`ListDiscoveredSubdomainsRequest`)

| Parameter | Type | Required | Default | Description |
|---|---|---|---|---|
| `source` | `string \| null` | No | `null` (returns all) | Optional discovery source filter (e.g., `ct_log`, `js_subdomain`, `sitemap_xml`). |

#### Example `tools/call` Request

```json
{
  "jsonrpc": "2.0",
  "id": 17,
  "method": "tools/call",
  "params": {
    "name": "list_discovered_subdomains",
    "arguments": {
      "source": "ct_log"
    }
  }
}
```

#### Example JSON-RPC Response

```json
{
  "jsonrpc": "2.0",
  "id": 17,
  "result": {
    "content": [
      {
        "type": "text",
        "text": "{\"count\":1,\"subdomains\":[{\"hostname\":\"api.example.com\",\"source\":\"ct_log\",\"url\":\"https://api.example.com/\"}]}"
      }
    ],
    "structuredContent": {
      "count": 1,
      "subdomains": [
        {
          "hostname": "api.example.com",
          "source": "ct_log",
          "url": "https://api.example.com/"
        }
      ]
    },
    "isError": false
  }
}
```

---

## 5. Security, Scope Enforcement & Safe Usage Policy

BountyScope enforces safety at compile time, runtime, and data-persistence boundaries before any telemetry reaches an AI agent through MCP:

1. **Authorized Scope Boundaries & Compile-Time Scope Lock (`VerifiedScopeUrl`):**
   - `ScopeConfig` (`#[serde(deny_unknown_fields)]`) enforces `safe_mode: true`, `rate_limit_rps` within `1..=100`, non-empty `program_name`/`platform`/`allowed_domains`, and rejects unknown YAML keys.
   - Strict linting (`validate-scope --strict` and MCP `validate_scope`) rejects global wildcards (`*`), TLD/public-suffix wildcards (`*.com`), raw IPs/CIDRs unless `allow_raw_ip_targets: true`, `rate_limit_rps > 10` or `max_depth > 5` in safe mode, and contradictory allow/exclude domain rules.
   - `ScopeEnforcer::validate_url()` is the sole constructor of `VerifiedScopeUrl`, guaranteeing no active HTTP probe can target unauthorized hosts, excluded subdomains, excluded paths, or traversal paths (`/../`, `/%2e%2e/`).

2. **Network Transport, DNS & Rate/Timeout Guardrails (CLI Data Collection):**
   - Active collection stages (`scan`, `map`, `probe`, `audit`, `ct`) only perform HTTP `GET` requests, disable HTTP redirects (`reqwest::redirect::Policy::none()`), enforce a 5 MiB response body ceiling (`MAX_RESPONSE_BODY_BYTES`), and throttle requests at `rate_limit_rps` (bounded backoff up to 5s / 2 retries on HTTP 429/503).
   - `ScopeAwareDnsResolver` blocks connections resolving to loopback, RFC 1918 private, link-local, CGNAT, or IPv4-mapped IPv6 addresses unless explicitly allowlisted.
   - `CtLogDiscoverer` uses a 10-second request timeout for `crt.sh` and degrades gracefully on HTTP 429/503 or timeouts.
   - Within `bountyscope mcp` itself, every exposed tool is marked `readOnlyHint: true`, `destructiveHint: false`, `openWorldHint: false`—it only evaluates scope locally or reads SQLite.

3. **Mandatory Secret Redaction & Cookie Isolation:**
   - `SecretScanner` (`src/secrets/mod.rs`) scans JS bundles, source maps, and inline scripts passively and redacts all detected credentials via `redact_secret()` (preserving at most 4 prefix and 4 suffix characters, e.g., `AKIA****MPLE`, `AIza****5P6Q`). Raw secrets never enter SQLite, logs, reports, or MCP tool payloads.
   - `PassiveFingerprinter::extract_cookie_names` strips values at `=`, ensuring session cookie values never enter technology evidence returned by `list_detected_technologies`.
   - Operators may exclude checks via `excluded_checks` in YAML (e.g., `"secrets"`, `"exposed_secrets"`, or rule-specific IDs).

> [!CAUTION]
> **Authorized Testing Notice:** Run active CLI scanning, probing, mapping, and verification (`bountyscope scan`, `map`, `probe`, `audit`, `ct`) **only** against systems explicitly covered by a published bug bounty program policy or written authorization from the asset owner. Unauthorized scanning of third-party infrastructure is strictly prohibited.

---

## 6. Manual `stdio` Handshake Testing & Troubleshooting

### Single-Line `stdio` Handshake Verification

Test `initialize`, `notifications/initialized`, and `tools/list` directly against `./target/release/bountyscope` in a Linux terminal (requires `jq`):

```bash
printf '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"cli-smoke-test","version":"1.0.0"}}}\n{"jsonrpc":"2.0","method":"notifications/initialized"}\n{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}\n' | ./target/release/bountyscope mcp --config configs/scope.local.yaml --db /tmp/bountyscope_mcp_smoke.db 2>/dev/null | jq .
```

Remove `2>/dev/null` if you want to inspect the `stderr` startup banner and `tracing` lifecycle logs alongside the formatted JSON-RPC output. Clean up `/tmp/bountyscope_mcp_smoke.db` afterward if desired.

### Common Setup Fixes

| Symptom / Error | Root Cause | Resolution |
|---|---|---|
| Host reports `spawn bountyscope ENOENT` | `~/.cargo/bin` is not in the GUI application's `PATH` | Set `"command"` to the full absolute path (e.g., `/home/<user>/.cargo/bin/bountyscope` or `/path/to/target/release/bountyscope`). |
| `Failed to load scope configuration from "configs/scope.example.yaml"` | Client spawned `bountyscope` from `/` or `$HOME`, so the relative `--config` default does not resolve | Pass an explicit absolute path via `--config /abs/path/to/scope.yaml` or set `"BOUNTYSCOPE_CONFIG"` in the MCP `env` block. |
| `ProgramNotFound` error from `list_*`, `generate_assessment_report`, or `diff_latest_scans` | SQLite `--db` path points to a different database file than the one populated by `scan` / `map` | Verify `--db` points to the exact `.db` path created during scanning (note: default DB path is relative `data/<sanitized_program_name>.db` from the host's CWD). |
| `validate_scope` reports `Raw IP address or CIDR target '127.0.0.1' ... is prohibited` | Using `configs/scope.example.yaml` with `allow_raw_ip_targets: false` while `127.0.0.1` is listed in `allowed_domains` | Use `configs/scope.local.yaml` for loopback testing (`allow_raw_ip_targets: true`), or remove `127.0.0.1` from production `scope.yaml`. |
| `DiffCalculationError` when calling `diff_latest_scans` | Fewer than 2 scan snapshots recorded in SQLite | Run `bountyscope scan` twice so at least two runs exist in `scan_runs`. |
| Slow CT discovery or tool timeouts during CLI pre-scan | Upstream `crt.sh` rate limiting (`429`/`503`) or large target timeouts | `CtLogDiscoverer` enforces a fixed 10s request timeout and falls back gracefully; for slow targets in `scope.yaml`, reduce surface scope or tune `rate_limit_rps`. Keep `bountyscope mcp` tools responsive since they read SQLite directly (`openWorldHint: false`). |
| Debugging silent MCP startup failures | Host hides `stderr` or suppresses `tracing` | Set `"RUST_LOG": "debug"` in the MCP client `env` block and test manually with the `printf` command above without `2>/dev/null`. |
