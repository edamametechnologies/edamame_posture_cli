# EDAMAME Posture: Free CI/CD and AI Agent CLI

> **EDAMAME** is the trust layer for AI agents and the machines they run on, proven by both security posture and runtime behavior. **EDAMAME Posture** secures CI/CD runners and any server running AI agents, cloud or self-hosted, **EDAMAME Security** protects workstations and the AI agents on them, **EDAMAME Hub** gives teams fleet visibility, AI governance and proof, and **EDAMAME Portal** handles account access and the managed LLM subscription.

## What is it?
EDAMAME Posture is a lightweight, developer-first CLI for runner and build-host trust gates, posture checks, runtime network enforcement, and any server running AI agents, cloud or self-hosted, without slowing down development.

Watch: [Gate a GitHub Actions build on its runner's posture, its egress and attacks](https://youtu.be/rwHbr6JwHp8) · [An API key for EDAMAME Posture in your CI/CD](https://youtu.be/c7XXrqBRAKE) · AI agent attacks that EDAMAME Posture's detectors catch, in the [Attack Simulator playlist](https://www.youtube.com/playlist?list=PLO8OBTXPWuyc)

## Table of Contents
- [What is it?](#what-is-it)
- [Quick Start: Background Mode with AI Security Assistant & Unified Notifications](#quick-start-background-mode-with-ai-security-assistant--unified-notifications)
- [Overview](#overview)
  - [Security Without Undermining Productivity](#security-without-undermining-productivity)
  - [Security Beyond Compliance](#security-beyond-compliance)
- [Key Features](#key-features)
- [Targeted Use Cases](#targeted-use-cases)
- [How It Works](#how-it-works)
- [Security Posture Assessment Methods](#security-posture-assessment-methods)
  - [1. Local Policy Check (check-policy)](#1-local-policy-check-check-policy)
  - [2. Domain-Based Policy Check (check-policy-for-domain)](#2-domain-based-policy-check-check-policy-for-domain)
  - [3. Continuous Monitoring with Access Control (start)](#3-continuous-monitoring-with-access-control-start)
  - [Usage Statistics and Crash Reports](#usage-statistics-and-crash-reports)
  - [What is Shared with the Hub about AI Agents](#what-is-shared-with-the-hub-about-ai-agents)
- [Threat Models and Security Assessment](#threat-models-and-security-assessment)
  - [Threat Dimensions](#threat-dimensions)
  - [Compliance Frameworks](#compliance-frameworks)
  - [Assessment Methods](#assessment-methods)
  - [Whitelist Database](#whitelist-database)
- [Automation Options](#automation-options)
  - [Overview of Automation Capabilities](#overview-of-automation-capabilities)
  - [1. Auto-Remediation (One-Shot)](#1-auto-remediation-one-shot)
  - [2. Security Assistant (Continuous Remediation)](#2-security-assistant-continuous-remediation)
  - [3. Network Violation Detection & Exit Codes](#3-network-violation-detection--exit-codes)
  - [4. Pipeline Cancellation (Real-Time)](#4-pipeline-cancellation-real-time)
  - [5. Agent Kill Switch](#5-agent-kill-switch)
  - [Combining Automation Options](#combining-automation-options)
- [CI/CD Integration and Workflow Controls](#cicd-integration-and-workflow-controls)
  - [1. Local-Only Assessment](#1-local-only-assessment)
  - [2. Domain-Based Policy Management](#2-domain-based-policy-management)
  - [3. Full Access Control Integration](#3-full-access-control-integration)
  - [4. Disconnected Background Mode](#4-disconnected-background-mode)
- [Preventing Supply Chain Attacks](#preventing-supply-chain-attacks)
- [CI/CD Integration Best Practices & Example Workflow](#cicd-integration-best-practices--example-workflow)
  - [1. Setup at Workflow Beginning](#1-setup-at-workflow-beginning)
  - [2. Perform Initial Assessment and Remediation](#2-perform-initial-assessment-and-remediation)
  - [3. Enforce Security Policies](#3-enforce-security-policies)
  - [4. Verify Network Conformance](#4-verify-network-conformance)
- [Jenkins Pipeline Integration](#jenkins-pipeline-integration)
- [Installation](#installation)
  - [Linux (Debian/Ubuntu)](#linux-debianubuntu)
  - [macOS](#macos)
  - [Windows](#windows)
  - [Fleet Deployment (MDM)](#fleet-deployment-mdm)
- [Usage](#usage)
  - [Common Commands](#common-commands)
  - [All Available Commands](#all-available-commands)
- [Exit Codes and CI/CD Pipelines](#exit-codes-and-cicd-pipelines)
  - [Key Commands and Exit Codes](#key-commands-and-exit-codes)
  - [CI/CD Integration Example](#cicd-integration-example)
- [Whitelist System](#whitelist-system)
  - [Overview](#overview-1)
  - [Whitelist Structure](#whitelist-structure)
  - [Whitelist Building and Inheritance](#whitelist-building-and-inheritance)
  - [Matching Algorithm](#matching-algorithm)
  - [Domain Wildcard Matching](#domain-wildcard-matching)
  - [IP Address Matching](#ip-address-matching)
  - [AS Information Matching](#as-information-matching)
  - [Matching Process in Detail](#matching-process-in-detail)
  - [Best Practices for Whitelists](#best-practices-for-whitelists)
  - [Testing and Validation](#testing-and-validation)
  - [Troubleshooting](#troubleshooting)
  - [Reference](#reference)
  - [Embedded Whitelists](#embedded-whitelists)
    - [Base Whitelists](#base-whitelists)
    - [Development Whitelists](#development-whitelists)
    - [GitHub Workflow Whitelists](#github-workflow-whitelists)
      - [OS-Specific GitHub Whitelists](#os-specific-github-whitelists)
    - [Whitelist Inheritance Example](#whitelist-inheritance-example)
- [Blacklist System](#blacklist-system)
  - [Overview](#overview-2)
  - [Blacklist Structure](#blacklist-structure)
  - [IP Matching Algorithm](#ip-matching-algorithm)
  - [IPv4 and IPv6 Support](#ipv4-and-ipv6-support)
  - [Blacklist Usage Status](#blacklist-usage-status)
- [Network Behavior Anomaly Detection (NBAD)](#network-behavior-anomaly-detection-nbad)
  - [Overview](#overview-3)
  - [How NBAD Works](#how-nbad-works)
  - [Session Criticality Classification](#session-criticality-classification)
  - [Example Output](#example-output)
  - [NBAD Status and Integration](#nbad-status-and-integration)
  - [Autonomous Learning](#autonomous-learning)
- [Historical Security Posture Verification](#historical-security-posture-verification)
  - [Understanding Signatures and Historical Verification](#understanding-signatures-and-historical-verification)
  - [Signature Generation Methods](#signature-generation-methods)
  - [Git Integration Workflow Example](#git-integration-workflow-example)
  - [CI/CD Implementation Example](#cicd-implementation-example)
  - [Signature Verification in Release Processes](#signature-verification-in-release-processes)
- [Business Rules](#business-rules)
  - [Business Rules Visualization and Principles](#business-rules-visualization-and-principles)
- [Requirements](#requirements)
  - [eBPF Process Attribution (Linux)](#ebpf-process-attribution-linux)
- [Error Handling](#error-handling)
- [Release-time Performance and Attack Pattern Detection Reporting](#release-time-performance-and-attack-pattern-detection-reporting)
- [EDAMAME Ecosystem](#edamame-ecosystem)
- [License](#license)
- [Author](#author)

## Quick Start: Background Mode with AI Security Assistant & Unified Notifications

This guide walks you through the most common use case: running EDAMAME Posture in background mode with **EDAMAME Portal LLM** for AI-powered security remediation and **unified Slack/Telegram alerts** for real-time notifications.

### What You'll Get

- **Continuous security monitoring** with automatic threat detection
- **AI-powered remediation** that analyzes and fixes security issues automatically
- **Network visibility** with LAN scanning and traffic capture
- **Unified notifications** for agentic actions and divergence/vulnerability alerts
- **CVE and divergence detection** -- see the [EDAMAME Agentic User Guide](../edamame_core/docs/ai-security/03-architecture.md) for detection architecture and [E2E tests](tests/e2e/E2E_TESTS.md) for coverage details

### Prerequisites

- EDAMAME Posture installed (see [Installation](#installation))
- Root/administrator privileges (required for network capture)
- A Slack workspace and/or Telegram bot (for notifications)

### Step 1: Create an EDAMAME Portal Account

1. Go to **[portal.edamame.tech](https://portal.edamame.tech)**
2. Sign up for a free account
3. Verify your email address

### Step 2: Generate an API Key

1. Log in to **[portal.edamame.tech](https://portal.edamame.tech)**
2. Navigate to **API Keys** in the dashboard
3. Click **Create New API Key**
4. Give it a descriptive name (e.g., "workstation-security" or "ci-runner-prod")
5. Copy the generated key (it starts with `edm_` or `edak_`)

**Important**: Store your API key securely! It cannot be retrieved after creation.

### Step 3: Configure Environment Variables

Store your API key in a secure location and set it as an environment variable:

```bash
# Add to your shell profile (~/.bashrc, ~/.zshrc, or ~/.profile)
export EDAMAME_LLM_API_KEY="edm_live_your_api_key_here"

# Reload your shell profile
source ~/.bashrc  # or ~/.zshrc
```

For CI/CD environments, store the API key as a secret:
- **GitHub Actions**: Add as a repository secret named `EDAMAME_LLM_API_KEY`
- **GitLab CI**: Add as a CI/CD variable (masked)
- **Jenkins**: Add as a credential

### Step 4: Configure Notification Integration (Slack and/or Telegram)

To receive Slack notifications, create a Slack Bot and set up channels:

#### 4.1 Create a Slack App

1. Go to **[api.slack.com/apps](https://api.slack.com/apps)**
2. Click **Create New App** → **From scratch**
3. Name it (e.g., "EDAMAME Security") and select your workspace
4. Under **OAuth & Permissions**, add these Bot Token Scopes:
   - `chat:write` - Post messages
   - `chat:write.public` - Post to public channels without joining
5. Click **Install to Workspace** and authorize
6. Copy the **Bot User OAuth Token** (starts with `xoxb-`)

#### 4.2 Create Slack Channels

Create two channels in your Slack workspace:
- `#security-actions` - For automated security actions (low/medium risk fixes)
- `#security-escalations` - For high-risk items requiring human review

Get the channel IDs:
1. Open each channel in Slack
2. Click the channel name → **View channel details**
3. Scroll to the bottom to find the **Channel ID** (starts with `C`)

#### 4.3 Set Slack Environment Variables

```bash
# Add to your shell profile
export EDAMAME_AGENTIC_SLACK_BOT_TOKEN="xoxb-your-bot-token"
export EDAMAME_AGENTIC_SLACK_ACTIONS_CHANNEL="C01234567890"        # #security-actions channel ID
export EDAMAME_AGENTIC_SLACK_ESCALATIONS_CHANNEL="C09876543210"   # #security-escalations channel ID
```

#### 4.4 Optional Telegram Environment Variables

```bash
# Add to your shell profile (can be used with or without Slack)
export EDAMAME_TELEGRAM_BOT_TOKEN="123456:ABCDEF..."
export EDAMAME_TELEGRAM_CHAT_ID="-1001234567890"
```

When configured, Telegram receives the same EDAMAME notifications used by the
agentic and divergence/vulnerability loops.

### Step 5: Start EDAMAME Posture with Network Monitoring

Now start EDAMAME Posture in background mode with all features enabled.

**Choose your agentic mode:**

| Mode | Description | Best For |
|------|-------------|----------|
| `auto` | AI automatically remediates low-risk issues, escalates high-risk to notification channels | Hands-off security automation |
| `analyze` | AI analyzes and recommends fixes, but waits for human confirmation | Review-first approach, learning the system |

**Option A: Auto mode (recommended for production)**

```bash
sudo -E edamame_posture background-start-disconnected \
  --network-scan \
  --packet-capture \
  --agentic-mode auto \
  --agentic-provider edamame \
  --agentic-interval 300
```

In `auto` mode, the AI assistant will:
- Automatically fix low-risk security issues (e.g., enable firewall, update settings)
- Send notifications for actions taken
- Escalate high-risk items to notification channels for human review before acting

**Option B: Analyze mode (recommended for initial setup)**

```bash
sudo -E edamame_posture background-start-disconnected \
  --network-scan \
  --packet-capture \
  --agentic-mode analyze \
  --agentic-provider edamame \
  --agentic-interval 300
```

In `analyze` mode, the AI assistant will:
- Analyze all security issues and provide recommendations
- Send all recommendations to notification channels for review
- Wait for human confirmation before taking any action
- Good for understanding what the AI would do before enabling auto mode

**Command breakdown:**
| Flag | Description |
|------|-------------|
| `sudo -E` | Run with root privileges, preserving environment variables. On systems whose `sudo` is sudo-rs (Ubuntu 25.10 and later), `-E` is ignored: name the variables instead, `sudo --preserve-env=EDAMAME_LLM_API_KEY edamame_posture ...` |
| `background-start-disconnected` | Run in background without connecting to EDAMAME Hub |
| `--network-scan` | Enable LAN device discovery (find devices on your network) |
| `--packet-capture` | Enable network traffic capture (monitor all connections) |
| `--name-lookup public/system/none` | Who the capture asks for the names of network addresses: see [Who Names the Network Addresses](#who-names-the-network-addresses) |
| `--agentic-mode auto/analyze/off` | Set AI behavior (see above); `off` turns agentic protection off (before the daemon starts its packet capture, which keeps running), `disabled` (default) leaves it as last set |
| `--agentic-provider edamame` | Use EDAMAME Portal LLM for AI analysis (or `claude`, `openai`, `ollama`, `bedrock`, `mistral` to bring your own model) |
| `--agentic-interval 300` | Check for new security todos every 5 minutes |
| `--export-to-portal` | Export agentic action history to EDAMAME Portal |
| `--no-usage-statistics`, `--no-crash-reports` | Send EDAMAME no usage statistics, or no crash report: see [Usage Statistics and Crash Reports](#usage-statistics-and-crash-reports) |

With a daemon connected to EDAMAME Hub, `--export-ai-failure-details` and `--export-ai-details` choose which details of the AI checks are shared with it: see [What is Shared with the Hub about AI Agents](#what-is-shared-with-the-hub-about-ai-agents).

### Step 6: Verify the Daemon is Running

```bash
# Check if daemon is responding (returns connection and AI assistant status)
edamame_posture background-status

# View real-time logs to confirm startup
edamame_posture background-logs
```

If the daemon is running, `background-status` will return:
- **Connection status**: user, domain, connection state, last report time
- **Security assistant status**: mode (disabled/analyze/auto), interval, enabled state, last/next run times

If it answers "No background process is running.", the daemon is not running.

#### Who May Command the Daemon

A daemon that runs as root (SYSTEM on Windows) answers the administrators of the computer and nobody else:

| System | Who is answered |
|---|---|
| Linux | root, the members of the `sudo`, `wheel` or `admin` group, and the account that started the daemon with `sudo` or `doas` |
| macOS | root, the members of the `admin` group, and the account that started the daemon with `sudo` |
| Windows | SYSTEM, and an administrator's window opened with "Run as administrator" |

- Another account can read the version and the score, with the state of each check but not what it found. Every other command is refused, says so, and ends with an error: run it with `sudo`, or from an elevated window on Windows.
- An account that may use `sudo` without being in one of these groups runs the commands with `sudo`. The account of GitHub's Ubuntu machines is one: `sudo edamame_posture get-sessions --fail-on-blacklist`. The EDAMAME Posture action and `install.sh` do it themselves.
- A daemon that runs as an ordinary account answers that account and root (an administrator on Windows).
- In a container that shares the network of the host (`--network host`), a command that runs as root counts as root.
- On Linux the EDAMAME Security app is a client of this daemon: it works for the accounts of this table, and tells the others that the service does not answer them.
- There is no setting for this. An account that is added to one of the groups, or taken out of it, is answered or refused within about two minutes.

### Step 7: Monitor Agentic Behavior

Watch the AI assistant in action:

```bash
# Get a comprehensive summary of agentic status
edamame_posture agentic-summary

# Follow logs in real-time (Ctrl+C to stop)
edamame_posture background-logs -f
```

The `agentic-summary` command shows:
- LLM provider configuration and test status
- Auto-processing mode, interval, and next run time
- Subscription plan and usage
- Security todos breakdown by type (threats, policies, network issues, etc.)
- Action history counts (pending, executed, escalated, failed)
- Recent actions with timestamps
- Token usage statistics
- Slack integration status

### Loop Lifecycle Controls (CLI-only)

Loop lifecycle controls are intentionally managed through `edamame_posture` CLI
commands and are **not** exposed on the MCP tool surface.

```bash
# Agentic todo loop lifecycle
edamame_posture agentic-start analyze 300
edamame_posture agentic-start auto 300
edamame_posture agentic-stop
edamame_posture agentic-status

# Attack pattern detector lifecycle
edamame_posture vulnerability-start 60
edamame_posture vulnerability-stop
edamame_posture vulnerability-adjudication-mode <auto|llm|advisory|deterministic>  # publication without the LLM, see below
edamame_posture vulnerability-status
edamame_posture vulnerability-status --fail-on-findings  # CI gate: non-zero when HIGH/CRITICAL findings exist,
                                                         # when the detector loop is stalled (`ticker_stalled`), or when the
                                                         # latest tick is still withheld (LLM did not answer) after waiting one
                                                         # detector interval (120 s floor) -- fail closed, never silently green
edamame_posture vulnerability-status --fail-on-findings --since 2026-09-29T08:00:00Z  # the same gate for one CI job on a persistent
                                                         # runner: only findings first seen at or after --since fail it; older
                                                         # active findings print as warnings and stay in the history
edamame_posture vulnerability-dismiss <FINDING_KEY>
edamame_posture vulnerability-undismiss <FINDING_KEY>
edamame_posture vulnerability-reset-suppressions

# Divergence engine lifecycle
edamame_posture divergence-start 120
edamame_posture divergence-stop
edamame_posture divergence-adjudication-mode <auto|llm|deterministic>  # consult the LLM or not
edamame_posture divergence-status
edamame_posture divergence-dismiss <FINDING_KEY>
edamame_posture divergence-undismiss <FINDING_KEY>
edamame_posture divergence-reset-suppressions

# File Integrity Monitoring lifecycle
edamame_posture start-file-monitor [--paths /etc,/home/user/.ssh]
edamame_posture stop-file-monitor
edamame_posture file-monitor-status
edamame_posture get-file-events [--fail-on-suspicious]
edamame_posture clear-file-events
```

The attack pattern detector's checks are model-independent: packet capture, blacklist/anomaly evidence, file integrity events and process lineage produce the raw findings without any LLM. **Publication is not:** every tick with raw findings is adjudicated by the configured LLM (KEEP / DEMOTE / SUPPRESS per finding, bounded by the evidence-floor guardrails), and a tick whose adjudication fails, times out, or has no provider configured is withheld -- `vulnerability-status` reports `adjudication_status: error` or `unavailable` and zero findings until an adjudicator answers. That is the pinned `llm` mode; under the 2.0 default (`auto`) a daemon without an LLM provider runs `deterministic` and publishes its findings without review. See [`07-attack-pattern-detector.md`](../edamame_core/docs/ai-security/07-attack-pattern-detector.md), "What the adjudicator adds, and publication without it".

**Adjudication modes** (`vulnerability-adjudication-mode`, persisted; the core
default since 2.0.0 is `auto`, and the daemon pins `llm` at start when
`--agentic-mode` asked for the LLM so a gate fails closed):
`auto` -- follow the LLM connection: `advisory` while credentials are
configured, `deterministic` without (the status reports the resolved mode as
`adjudication_mode` and `adjudication_auto: true`);
`llm` -- every tick with raw findings is adjudicated and a tick the LLM did not
answer is withheld (empty report, `adjudication_status: error|unavailable`);
`advisory` -- the LLM is consulted, and when it fails or is not configured the
deterministic result is published with `decision_source: DETERMINISTIC_ONLY`
and `adjudication_status: deterministic`; `deterministic` -- the LLM is never
consulted, no API key is needed, and every tick publishes the deterministic
result. The evidence-floor tier publishes identically in all three modes (the
LLM never had authority over it); the two other tiers publish at their graded
severity, which already carries the CRS clamp. The divergence engine takes the
same switch (`divergence-adjudication-mode`), where `llm` already falls back to
the deterministic verdict on failure and `deterministic` skips the LLM entirely.
The measured trade -- what the adjudicator quiets, what it costs -- is in
[`07-attack-pattern-detector.md`](../edamame_core/docs/ai-security/07-attack-pattern-detector.md).

### Agent Telemetry: Metrics History (read-only, LLM-free)

These reads project EDAMAME's durable metrics-history database. They never
call an LLM -- the metrics are computed by the core from per-agent transcripts
and EDAMAME's own provider call telemetry. They back the EDAMAME app's
**Agents -> Behavior** telemetry trends.

```bash
# Durable metrics-history time-series (JSON). FAMILY is optional ('all' = every family).
# Common families: tokens_total_by_agent, est_cost_usd_by_agent, llm_calls_total_by_model,
#                  mcp_calls_by_server, net_bytes_out_by_domain, files_by_event_type
edamame_posture background-metrics-history                       # all families, hourly, last 24h
edamame_posture background-metrics-history tokens_total_by_agent --granularity hourly --range-minutes 1440
edamame_posture background-metrics-history est_cost_usd_by_agent --granularity daily  --range-minutes 43200
edamame_posture metrics-history net_bytes_out_by_domain -g daily -r 10080   # short alias, last 7 days
```

`background-metrics-history` accepts `--granularity hourly|daily` (default
`hourly`; daily history is retained ~365 days, hourly ~14 days) and
`--range-minutes` (default 1440 = 24h). It emits JSON for piping into `jq` or
CI dashboards.


### Step 8: Stop the Daemon (When Needed)

```bash
# Stop the background daemon
edamame_posture background-stop
```

### Complete Example Script

Here's a complete setup script you can save and run:

```bash
#!/bin/bash
# setup-edamame-security.sh

# Ensure environment variables are set
if [ -z "$EDAMAME_LLM_API_KEY" ]; then
    echo "Error: EDAMAME_LLM_API_KEY not set"
    echo "Get your API key at https://portal.edamame.tech/api-keys"
    exit 1
fi

if [ -z "$EDAMAME_AGENTIC_SLACK_BOT_TOKEN" ]; then
    echo "Warning: Slack integration not configured"
    echo "Set EDAMAME_AGENTIC_SLACK_BOT_TOKEN for notifications"
fi

# Start EDAMAME Posture with all features
sudo -E edamame_posture background-start-disconnected \
  --network-scan \
  --packet-capture \
  --agentic-mode auto \
  --agentic-provider edamame \
  --agentic-interval 300

# Verify it's running
sleep 2
edamame_posture background-status

echo ""
echo "EDAMAME Posture is now monitoring your system"
echo "View logs: edamame_posture background-logs -f"
echo "Stop: edamame_posture background-stop"
```

### Troubleshooting

| Issue | Solution |
|-------|----------|
| "EDAMAME_LLM_API_KEY not set" | Ensure you exported the variable and used `sudo -E` (or `sudo --preserve-env=EDAMAME_LLM_API_KEY` where `sudo` is sudo-rs, which ignores `-E`) |
| "Permission denied" | Run with `sudo` for network capture features |
| No Slack messages | Verify bot token and channel IDs; check bot is in channels |
| "Daemon not running" | Check logs for errors: `edamame_posture background-logs` |

### Next Steps

- **Add whitelist enforcement**: Use `--whitelist github_ubuntu --fail-on-whitelist` for stricter network control
- **Enable blacklist checking**: Add `--fail-on-blacklist` to block known malicious IPs
- **Connect to EDAMAME Hub**: Use `start` command with `--user`, `--domain`, `--pin` for centralized management

---

## Alternative: MCP Server Mode with AI Assistants

Instead of (or in addition to) automatic background processing, you can use EDAMAME Posture as an **MCP (Model Context Protocol) server**. This lets AI assistants like **Claude Desktop**, **n8n**, or other MCP-compatible tools interact with your security posture directly.

### What is MCP?

MCP (Model Context Protocol) is an open standard for connecting AI assistants to external tools and data sources. EDAMAME Posture implements an MCP server that exposes security tools across posture, telemetry, divergence observability, and remediation workflows. See the [EDAMAME Core API MCP Reference](https://github.com/edamametechnologies/edamame_core_api/blob/main/MCP.md) for complete tool documentation with parameters, return types, and L7 session field details.

Key tools include:
- `advisor_get_todos` - List security issues that need attention
- `get_sessions` - All network sessions with deep L7 process attribution
- `get_anomalous_sessions` - ML-flagged anomalous sessions
- `get_score` - Full security posture score with sub-scores
- `add_pwned_email` / `get_pwned_emails` - Add and inspect breach-monitored emails
- `agentic_process_todos` - AI-powered security auto-remediation
- `get_divergence_verdict` - Read reasoning-plane versus system-plane correlation
- `get_attack_pattern_findings` - Read attack-pattern findings

Security boundary: loop lifecycle controls (`agentic-*`, `vulnerability-*`,
`divergence-*`, `start-file-monitor`, `stop-file-monitor`) are CLI-only and
intentionally not exposed through MCP. Changing LAN auto-scan, removing a
breach-monitored identity, and undoing one or all advisor actions are likewise
operator-only through the `set_auto_scan`, `remove_pwned_email`,
`agentic_undo_action`, and `agentic_undo_all_actions` RPCs.

### Step 1: Start the MCP Server

```bash
# Generate a secure pre-shared key (PSK) for authentication
edamame_posture mcp-generate-psk
# Output: YourSecurePSK123456789012345678901234

# Start the MCP server (localhost only, default)
sudo -E edamame_posture mcp-start --port 3000

# Or listen on all interfaces (for remote access, e.g., n8n on another host)
sudo -E edamame_posture mcp-start --port 3000 --all-interfaces
```

The server runs at `http://127.0.0.1:3000/mcp` by default, or `http://0.0.0.0:3000/mcp` with `--all-interfaces`.

**MCP Authentication**: The server supports dual-mode authentication. The shared PSK (Bearer token) described above is the recommended approach for CLI/headless use (edamame_posture, provisioning scripts, automation). Per-client credentials (app-mediated pairing via `/mcp/pair`, yielding `edm_mcp_...` tokens) are also available for MCP clients on workstations. The auth middleware accepts both.

### MCP Server Options

| Option | Description |
|--------|-------------|
| `--port <PORT>` | Port to listen on (default: 3000) |
| `--all-interfaces` | Listen on all network interfaces (0.0.0.0) instead of localhost only |
| `--enable-cors` | Enable CORS for browser-based clients |

### Integration Option A: Claude Desktop

Add the following to your Claude Desktop configuration file:

**macOS**: `~/Library/Application Support/Claude/claude_desktop_config.json`
**Windows**: `%APPDATA%\Claude\claude_desktop_config.json`
**Linux**: `~/.config/Claude/claude_desktop_config.json`

```json
{
  "mcpServers": {
    "edamame": {
      "command": "npx",
      "args": [
        "mcp-remote",
        "http://127.0.0.1:3000/mcp",
        "--header",
        "Authorization: Bearer YourSecurePSK123456789012345678901234"
      ]
    }
  }
}
```

Replace `YourSecurePSK123456789012345678901234` with the PSK generated in Step 1. Restart Claude Desktop after updating the config.

### Integration Option B: n8n Workflow Automation

n8n is a workflow automation tool that can integrate with MCP servers for building security automation workflows.

**1. Start MCP server with network access (if n8n is on a different host):**

```bash
# On the EDAMAME host
sudo -E edamame_posture mcp-start --port 3000 --all-interfaces
```

**2. In n8n, use the HTTP Request node to call MCP tools:**

```
URL: http://<edamame-host>:3000/mcp/tools/advisor.get_todos
Method: POST
Headers:
  Authorization: Bearer YourSecurePSK123456789012345678901234
  Content-Type: application/json
Body: {}
```

**3. Example n8n workflow ideas:**
- Periodic security check: Schedule `advisor.get_todos` every hour, send results to Slack/email
- Auto-remediation pipeline: Get todos, filter by risk level, call `agentic.process_todos` for low-risk items
- Security dashboard: Aggregate security status across multiple EDAMAME endpoints
- Incident response: Trigger alerts when high-risk items are detected

### Example Conversations with Claude

Once connected, you can ask Claude to help with security:

**"What security issues need attention?"**
> Claude uses `advisor.get_todos` to list threats, vulnerable network devices, suspicious sessions, etc.

**"Fix all low-risk security issues"**
> Claude uses `agentic.process_todos` with auto mode to remediate safe issues.

**"Show me what security actions were taken today"**
> Claude uses `advisor.get_action_history` to display recent automated fixes.

**"Undo the last security action"**
> Undo is operator-only: roll back from the EDAMAME app or `edamame_cli rpc agentic_undo_action`; MCP clients cannot undo (observer-independence).

### MCP Server Commands

| Command | Description |
|---------|-------------|
| `mcp-start --port <PORT>` | Start MCP server on specified port |
| `mcp-start --all-interfaces` | Listen on all interfaces (for remote access) |
| `mcp-stop` | Stop the MCP server |
| `mcp-status` | Check if MCP server is running |
| `mcp-generate-psk` | Generate a secure pre-shared key |

### L7 Session Enrichment

Sessions returned through MCP tools (`get_sessions`, `get_anomalous_sessions`, `get_blacklisted_sessions`, `get_exceptions`) include deep Layer 7 process attribution:

- **Process identity**: `pid`, `process_name`, `process_path`, `cmd`, `cwd`, `username`
- **Parent process lineage**: `parent_pid`, `parent_process_name`, `parent_process_path`, `parent_cmd`
- **Script detection**: `parent_script_path` (extracted when parent is bash, python, etc.)
- **Temp-origin detection**: `spawned_from_tmp` (true for processes from `/tmp/`, `/var/tmp/`, `/dev/shm/`)
- **Sensitive file tracking**: `open_files` (SSH keys, credentials, keychains preserved across refresh cycles)
- **Resource usage**: `memory`, `cpu_usage`, `disk_usage` (read/write bytes)

Refresh cycles: full L7 update every 5 min; sensitive files every 30s (Linux), 60s (macOS), 120s (Windows).

For the complete field reference, see the [EDAMAME Core API MCP Reference](https://github.com/edamametechnologies/edamame_core_api/blob/main/MCP.md#l7-session-enrichment-fields).

### Identity Monitoring via MCP

EDAMAME exposes observation-strengthening identity operations through MCP:
- `add_pwned_email` - Register an email for HIBP breach monitoring
- `get_pwned_emails` - List all monitored emails with breach counts

Removing an email weakens future observation, so `remove_pwned_email` is available
only through the operator RPC surface.

### Security Considerations

- The MCP server binds to `127.0.0.1` (localhost) by default for security
- Use `--all-interfaces` only when remote access is required (e.g., n8n on another host)
- PSK authentication is required - never share your PSK
- When using `--all-interfaces`, ensure proper firewall rules are in place
- All tool calls are logged for audit purposes
- Use with `sudo -E` to enable full security scanning capabilities

### Combining MCP with Background Mode

You can run both modes simultaneously:

```bash
# Terminal 1: Start background monitoring with Slack alerts
sudo -E edamame_posture background-start-disconnected \
  --network-scan \
  --packet-capture \
  --agentic-mode auto \
  --agentic-provider edamame \
  --agentic-interval 300

# Terminal 2: Start MCP server for interactive AI access
sudo -E edamame_posture mcp-start --port 3000
```

This gives you the best of both worlds:
- **Background mode**: Automatic continuous monitoring with unified Slack/Telegram notifications
- **MCP mode**: On-demand AI-assisted security queries via Claude Desktop or n8n

---

## Overview
EDAMAME Posture is a cross-platform CLI that safeguards every machine that touches your code, making it easy to:
- Assess the security posture of your device, CI/CD environment, or AI agent infrastructure
- Harden against common misconfigurations at the click of a button
- Monitor network traffic to detect and prevent supply chain attacks
- Generate compliance or audit reports, providing proof of a hardened setup

Whether you're an individual developer or part of a larger team, EDAMAME Posture offers flexible security options that grow with your needs—from completely local, disconnected controls to centralized policy management through EDAMAME Hub.

### Security Without Undermining Productivity
One of the key strengths of EDAMAME Posture is that it provides powerful security controls that work entirely locally, without requiring any external connectivity or registration:
- **Local Policy Checks**: Use the check-policy command to enforce security standards based on minimum score thresholds, specific threat detections, and security tag prefixes.
- **CI/CD Pipeline Gates**: Non-zero exit codes returned by these checks allow you to automatically fail pipelines when security requirements aren't met.
- **Disconnected Network Monitoring**: Monitor and enforce network traffic whitelists in air-gapped or restricted environments.
- **Zero-Configuration Integration**: Add security gates to your personal repositories with minimal setup.

This means you can immediately integrate security controls into your workflows, even before deciding to connect to EDAMAME Hub for more advanced features.

### Security Beyond Compliance
EDAMAME Posture enables powerful reporting and verification use cases:
- **Point-in-Time Signatures**: Generate cryptographically verifiable signatures that capture the security state of a device at a specific moment.
- **Historical Verification**: Verify that code was committed or released from environments that met security requirements.
- **Development Workflow Integration**: Embed signatures in Git commits, pull requests, or release artifacts for security traceability.
- **Continuous Compliance**: Maintain an audit trail of security posture across your development lifecycle.

These capabilities allow you not only to enforce security at build time but also to track and verify security posture throughout your entire development process.

## Key Features
- **Developer-Friendly CLI** – Straightforward commands allow you to quickly get things done with minimal fuss.
- **Cross-Platform Support** – Runs on macOS, Windows, and a variety of Linux environments.
- **Automated Remediation** – Resolve many security risks automatically with a single command.
- **Network & Egress Tracking** – Get clear visibility into local devices and outbound connections, detecting suspicious traffic that could indicate supply chain attacks.
- **Pipeline Security Gates** – Fail builds when security posture doesn't meet requirements, preventing insecure code deployment.
- **Compliance Reporting** – Generate tamper-proof reports for audits or personal assurance.
- **Optional Hub Integration** – Connect to EDAMAME Hub when you're ready for shared visibility and policy enforcement.
- **Versatile for CI/CD, AI Agents and Workstations** – Seamlessly integrates into CI/CD pipelines, AI agent infrastructure, and workstations, via CLI, MCP, and GitHub/GitLab Actions.

## Targeted Use Cases
- **Personal Device Hardening**: Quickly validate and remediate workstation security—ensuring it's safe for development work.
- **CI/CD Pipeline Security**: Insert edamame_posture checks to ensure ephemeral CI runners are properly secured before building or deploying code.
- **AI Agent Security**: Harden the server running your AI agent with the CLI, or let the agent monitor its own posture via [MCP integration](https://www.edamame.tech/agents).
- **On-Demand Compliance Demonstrations**: Produce signed posture reports when working with clients or partners who require evidence of strong security practices.
- **Local Network Insights**: Run flodbadd to see what's on your subnet—no need for bulky network security tools.

## How It Works
1. **Install**: Place the edamame_posture binary in your system PATH (for example, /usr/local/bin on Linux/macOS) and make it executable.
2. **Run**: Use commands like `score` to check security posture or `remediate` to fix common issues automatically.
3. **Report**: Generate a signed report using `request-signature` and `request-report` to capture the current security posture in a verifiable format.
4. **Workflows**: Integrate EDAMAME Posture into CI pipelines. Check out the associated GitHub action to see how to integrate edamame_posture in GitHub workflows, and the associated GitLab workflow for GitLab CI/CD integration.

## Security Posture Assessment Methods
EDAMAME Posture offers three distinct approaches to ensure a device is compliant:

### 1. Local Policy Check (check-policy)
The `check-policy` command allows you to define and enforce security policies directly on your local system:

```
edamame_posture check-policy <MINIMUM_SCORE> "<THREAT_IDS>" "[TAG_PREFIXES]"
```

Example:
```
edamame_posture check-policy 2.0 "encrypted disk disabled" "SOC-2"
```

This command returns a non-zero exit code if the policy requirements are not met, making it suitable for gating CI/CD pipelines (fail the build if security requirements aren't satisfied).

### 2. Domain-Based Policy Check (check-policy-for-domain)
The `check-policy-for-domain` command validates the device's security posture against a policy defined for a specific domain in EDAMAME Hub:

```
edamame_posture check-policy-for-domain <DOMAIN> <POLICY_NAME>
```

Example:
```
edamame_posture check-policy-for-domain example.com standard_policy
```

This command also returns a non-zero exit code when the policy is not met, allowing CI/CD pipelines to halt if organization-wide security requirements aren't satisfied.

### 3. Continuous Monitoring with Access Control (start)
The `start` command initiates a background process that continuously monitors the device's security posture and can enable conditional access controls as defined in the EDAMAME Hub:

```
edamame_posture start --user <USER> --domain <DOMAIN> --pin <PIN> [--device-id <DEVICE_ID>] [--network-scan] [--packet-capture] [--whitelist <NAME>] [--fail-on-whitelist] [--fail-on-blacklist] [--fail-on-findings] [--include-local-traffic] [--cancel-on-violation] [--agentic-mode MODE] [--agentic-provider PROVIDER] [--agentic-interval SECONDS] [--agent-kill-switch-policy MODE] [--agent-kill-switch-attacks MODE] [--name-lookup WHO] [--no-usage-statistics] [--no-crash-reports] [--export-to-portal] [--export-ai-failure-details] [--export-ai-details CATEGORIES]
```

Example:
```
edamame_posture start --user user --domain example.com --pin 123456
```

**Keep the PIN off the command line.** Any local account can read a process's
arguments (`ps`, `/proc/<pid>/cmdline`, Task Manager). Since 2.0.2 the PIN can
come from the `EDAMAME_PIN` environment variable or from a file, and `--pin`
prints a warning:

```
# Environment variable (sudo -E keeps it)
EDAMAME_PIN=123456 sudo -E edamame_posture start --user user --domain example.com

# Owner-only file (a warning is printed if group/others can read it)
install -m 600 /dev/null /root/edamame.pin && echo 123456 > /root/edamame.pin
sudo edamame_posture start --user user --domain example.com --pin-file /root/edamame.pin
```

`--pin-file` and `--pin` are mutually exclusive; `EDAMAME_PIN` is used when
neither is given. The daemon removes `EDAMAME_PIN` from its environment once
read and hands the PIN to its background process the same way, never on its
command line.

This mode runs persistently (until stopped) and enforces policies in real-time, providing active protection of the environment.

> Tip: combine `--fail-on-whitelist` (and related checks) with `--cancel-on-violation` to automatically cancel CI pipelines whenever policy violations are detected.

> Using EDAMAME Posture inside managed or cloud AI agents (Cursor background agents, Claude Code sandboxes, CI runners) to gate private-repository access and monitor the agent's environment is covered in [CLOUD_AGENTS.md](CLOUD_AGENTS.md).

### Usage Statistics and Crash Reports

`edamame_posture` sends EDAMAME usage statistics (which features are used) and crash reports (its crashes and errors). Both are on by default, and a daemon started with `background-start-disconnected` sends neither. From EDAMAME Posture 2.4.3 you can turn each of them off where you start it:

| | Usage statistics | Crash reports |
|-|------------------|---------------|
| Option of every start command | `--no-usage-statistics` | `--no-crash-reports` |
| Environment variable, for every command | `EDAMAME_USAGE_STATISTICS=off` | `EDAMAME_CRASH_REPORTS=off` |
| Service configuration | `usage_statistics: "off"` | `crash_reports: "off"` |
| `install.sh` | `--no-usage-statistics` | `--no-crash-reports` |

```bash
# The daemon
sudo -E edamame_posture start --user <USER> --domain <DOMAIN> \
  --no-usage-statistics --no-crash-reports

# A command that starts no daemon
sudo EDAMAME_USAGE_STATISTICS=off EDAMAME_CRASH_REPORTS=off edamame_posture score
```

- What is off is off from the start of the program: nothing is sent before it, not even for a crash during the start.
- "Off" always wins: an option, the service configuration, the environment or the stored setting, whichever says it. `on` in the environment or in the configuration does not turn back on what was turned off elsewhere.
- The options, the variables and the service configuration hold for that run and are not stored. To store the choice for the account the daemon runs under, turn it off in the running daemon: `sudo edamame_cli rpc set_analytics_enabled '[false]'` and `sudo edamame_cli rpc set_crash_reports_enabled '[false]'`.
- The daemon and your other `edamame_posture` commands are separate programs: the daemon's options and its configuration do not reach a command you run yourself. Set the variables where you run it. `sudo` does not pass them on unless they are on its command line, as above, or you use `sudo -E`.
- The variables take `on` or `off` (also `true`, `false`, `yes`, `no`, `1`, `0`, in any case). Another value counts as off. In the service configuration another value stops the start with an error.
- `install.sh` writes its options to the service configuration, and an upgrade without them keeps what is there. `--usage-statistics on` and `--crash-reports on` set it back. Where the installer starts the daemon without a service, give the options each time.
- The daemon says both at start, on the terminal and in its log, when one of them is off. `edamame_posture get-privacy` shows both for the running daemon, and says when its start options decided.

### What is Shared with the Hub about AI Agents

A connected device reports its score and which checks fail. The details behind the AI checks (which agent, which MCP server) stay on the device unless you share them:

| Flag | Environment variable | What it does |
|------|----------------------|--------------|
| `--export-ai-failure-details` | `EDAMAME_EXPORT_AI_FAILURE_DETAILS` | Shares every category below. The variable alone leaves out `folders` |
| `--export-ai-details CATEGORIES` | `EDAMAME_EXPORT_AI_DETAILS` | Shares only the categories of this comma-separated list. It turns the sharing on by itself, and narrows the flag above |

| Category | What is sent |
|----------|--------------|
| `agents` | The AI agents on the device |
| `mcp` | The MCP servers they use |
| `programs` | The critical programs the agents started, by name |
| `folders` | The names of the folders each agent used in the last 30 days, such as `~/Clients/acme`, with when, and whether files were read or changed. From EDAMAME Posture 2.4.3 |
| `secrets` | The kinds of secrets the agents can reach, never a secret |
| `findings` | The attack and divergence findings about the agents, with the names of the programs and sensitive files they concern and their public destinations, also when `programs` and `secrets` are left out |

The content of a file is never sent, and neither are the names of the files in a folder. EDAMAME Hub keeps the list of folders for 30 days. The folders a list refuses, up to 20 per agent, are also named in the access history of your organization and in its e-mails, which are kept longer.

```bash
# Everything but the folders
sudo -E edamame_posture start --user <USER> --domain <DOMAIN> \
  --export-ai-details agents,mcp,programs,secrets,findings
```

- As a service, set `export_ai_details` in the service configuration, or give `--export-ai-details` to `install.sh`.
- A name that is no category is refused when the command line is read.
- The daemon says at start, on the terminal and in its log, what is shared and that folder names are when they are.
- `edamame_posture get-privacy` shows what the running daemon shares, category by category, and who decided it: this command line, the person, or the organization.
- An organization can set the categories through its device management or EDAMAME Hub (`ShareAIDetailCategories`). Its list and the one of the command line then both apply: a category is shared when both name it.
- To share folder names through the environment (a service, a container, a CI job), name `folders` in `EDAMAME_EXPORT_AI_DETAILS`.
- In a CI job the same flags apply. The checkout (`GITHUB_WORKSPACE`, `CI_PROJECT_DIR` or `BUILD_SOURCESDIRECTORY`) counts as one folder, whatever parts of it an agent used.
- A Hub that does not know folders yet is not sent any.

## Threat Models and Security Assessment
EDAMAME Posture's security assessment capabilities are powered by comprehensive threat models that evaluate security across five key dimensions:

### Threat Dimensions

| Dimension | Description |
|-----------|-------------|
| Applications | Application authorizations, EPP/antivirus status, etc. |
| Network | Network configuration, exposed services, firewall settings... |
| Credentials | Password policies, biometric usage, 2FA enforcement, etc. |
| System Integrity | MDM profiles, signs of jailbreaking, unauthorized admin access |
| System Services | OS configuration, known service vulnerabilities, etc. |

### Compliance Frameworks
Security assessments incorporate industry-standard compliance frameworks, including:
- **CIS Benchmarks**: Center for Internet Security configuration guidelines
- **SOC 2**: Service Organization Control criteria for security, availability, and privacy
- **ISO 27001**: Information security management system requirements

Each threat detected by EDAMAME Posture is mapped to these compliance frameworks, allowing you to demonstrate alignment with specific security standards.

### Assessment Methods
EDAMAME Posture employs multiple assessment techniques to evaluate threats:
- **System Checks**: Direct inspection of system configurations, file presence, or settings.
- **Command Line Checks**: Safe, predefined system commands that gather security state information (with no malicious side effects).
- **Business Rules**: Optional custom script execution in user space for organization-specific policies or checks.

### Whitelist Database
Network security assessments leverage comprehensive whitelist databases that define allowable network connections. These whitelists can be tailored by environment and platform:
- **Base Whitelists**: Core connectivity needed for essential functionality.
- **Environment-Specific Whitelists**: Rules specialized for development or CI/CD environments.
- **Platform-Specific Whitelists**: Tailored allowed endpoints for macOS, Linux, and Windows.

Note: The whitelist system supports advanced pattern matching for domains, IP addresses (including CIDR ranges), ports, and protocols, enabling precise control over network communications.

## Automation Options

EDAMAME Posture provides multiple automation capabilities that can be combined to create a comprehensive, hands-off security workflow. These options range from one-time remediation to continuous AI-powered management and automatic pipeline enforcement.

### Overview of Automation Capabilities

| Capability | Type | Trigger | Scope | Use Case |
|-----------|------|---------|-------|----------|
| **Auto-Remediation** | One-shot | Manual command | Security posture | Fix security issues before/during build |
| **Security assistant (agentic)** | Continuous | Background daemon | Security findings | Automated security remediation |
| **Network Violation Detection** | One-shot | Command exit | Network traffic | Detect supply chain attacks, unauthorized connections |
| **Pipeline Cancellation** | Real-time | Violation detected | CI/CD pipeline | Stop builds immediately on security violations |
| **Agent Kill Switch** | Real-time | AI policy failure that names an agent, or a confirmed attack attributed to it | An AI agent's own processes | Stop an AI agent that breaks the AI policy; the job or the session goes on |

### 1. Auto-Remediation (One-Shot)

**Purpose**: Automatically fix common security issues in a single pass.

**How it works**: The `remediate` command scans for security threats and applies known-safe fixes immediately.

```bash
# Fix all security issues except remote login and firewall
edamame_posture remediate

# Fix ALL issues including potentially disruptive ones
edamame_posture remediate-all-threats-force

# Fix a specific threat by ID
edamame_posture remediate-threat "threat-id"
```

**Best for**:
- CI/CD pipeline initialization (harden the runner before build)
- Quick security posture improvement
- Automated compliance enforcement

**Limitations**:
- One-time action only (doesn't monitor for new issues)
- Skips potentially disruptive fixes by default (remote login, local firewall)

### 2. Security Assistant (Continuous Remediation)

**Purpose**: Continuous security auto-remediation using LLM intelligence.

**How it works**: The background daemon monitors security todos and automatically processes them using AI reasoning.

**Modes**:
- **`auto`**: Automatically resolves safe/low-risk items; escalates high-risk items
- **`analyze`**: Provides recommendations without executing actions
- **`disabled`**: No AI processing (default)

```bash
# Option 1: EDAMAME Portal LLM (recommended for simplicity)
# Create an API key at portal.edamame.tech
edamame_posture start \
  --user myuser \
  --domain example.com \
  --pin 123456 \
  --network-scan \
  --packet-capture \
  --agentic-mode auto \
  --agentic-provider edamame \
  --agentic-interval 300

# Option 2: Bring Your Own LLM (e.g., Claude)
edamame_posture start \
  --user myuser \
  --domain example.com \
  --pin 123456 \
  --network-scan \
  --packet-capture \
  --agentic-mode auto \
  --agentic-provider claude \
  --agentic-interval 300

# Or in disconnected mode (no Hub connection)
edamame_posture background-start-disconnected \
  --network-scan \
  --packet-capture \
  --agentic-mode auto
```

**Environment Variables** (based on `--agentic-provider`):
```bash
# For --agentic-provider edamame (recommended - create API key at portal.edamame.tech)
export EDAMAME_LLM_API_KEY="edm_live_..."

# For --agentic-provider claude or openai (BYOLLM)
export EDAMAME_LLM_API_KEY="sk-ant-..."

# For --agentic-provider ollama
export EDAMAME_LLM_BASE_URL="http://localhost:11434"

# For --agentic-provider bedrock (Amazon Bedrock API key, its region, a model it can call)
export EDAMAME_LLM_API_KEY="ABSK..."
export EDAMAME_LLM_REGION="eu-west-1"
export EDAMAME_LLM_MODEL="eu.anthropic.claude-sonnet-5-5"

# For --agentic-provider mistral (a Mistral AI API key; EDAMAME 2.3.4 and later)
export EDAMAME_LLM_API_KEY="your-mistral-api-key"

# Slack integration (optional)
export EDAMAME_AGENTIC_SLACK_BOT_TOKEN="xoxb-..."
export EDAMAME_AGENTIC_SLACK_ACTIONS_CHANNEL="C01234567"
export EDAMAME_AGENTIC_SLACK_ESCALATIONS_CHANNEL="C07654321"
```

**Best for**:
- Long-running workstations or CI/CD runners
- Environments that need continuous security adaptation
- Teams wanting to reduce manual security work

**Cost**: ~$1-3/day for 24/7 operation with cloud LLMs; $0 with Ollama (local)

### 3. Network Violation Detection & Exit Codes

**Purpose**: Detect unauthorized network connections and fail pipelines when violations occur.

**How it works**: Compares captured network traffic against whitelists/blacklists and exits with non-zero code on violations.

**Detection Flags**:
```bash
# Fail if traffic doesn't conform to whitelist
sudo edamame_posture get-sessions --fail-on-whitelist

# Fail if blacklisted IPs are contacted
sudo edamame_posture get-sessions --fail-on-blacklist

# Fail if ML detects anomalous connections
sudo edamame_posture get-sessions --fail-on-anomalous

# Combine all checks
sudo edamame_posture get-sessions \
  --fail-on-whitelist \
  --fail-on-blacklist \
  --fail-on-anomalous

# On a runner that outlives jobs: only the sessions active since this job's start fail the checks
sudo edamame_posture get-sessions --fail-on-blacklist --since 2026-09-29T08:00:00Z
```

**Prevention During Capture**: You can also enable these checks when starting the background process:
```bash
edamame_posture start \
  --user myuser \
  --domain example.com \
  --pin 123456 \
  --network-scan \
  --packet-capture \
  --whitelist github_ubuntu \
  --fail-on-whitelist \
  --fail-on-blacklist \
  --fail-on-anomalous
```

**Exit Codes**:
- `0`: No violation, and every selected check could certify it
- `1`: Violation detected (whitelist/blacklist/anomalous as specified). A violation wins over a check that could not certify.
- `2`: A selected check could not certify and none found a violation: the packet capture (`--packet-capture`) is not running (a whitelist is active, or no blacklisted or anomalous session is held, or, with `--since`, held in the scope), or the daemon did not answer. A command line the CLI cannot parse also exits 2 (a usage error): `--since` without a `--fail-on-*` flag, `--since` without a value, or `--since` given to an edamame_posture older than 2.3.5.
- `3`: `--since` is not an RFC 3339 date-time, or is in the future

The checks need the packet capture: without it, the daemon still reports the blacklisted and anomalous sessions it saw before the capture stopped (exit 1), but it cannot rule them out (exit 2), and it cannot certify whitelist conformance (exit 2).

**A fresh session list (2.3.5)**: with any `--fail-on-*` flag, `get-sessions` first asks the daemon for a capture pass and waits for it, up to 30 s, so the checks read the traffic up to the call: at the end of a CI job, its last minute too, which the daemon's once-a-minute pass may not have taken in yet. A daemon older than 2.3.5, a capture that is not running, demo mode or a pass that does not end within 30 s add one line on stderr, and the checks read the sessions as the daemon's last pass left them; the exit code is the checks' alone.

**`--fail-on-anomalous` during the warm-up (2.3.5)**: the anomaly model judges no session until it has trained, about 180 s and 200 samples after the capture starts (or after a session filter change resets it). A check that finds no anomalous session while the model still warms up passes (exit 0) with one warning line on stderr: that no session was judged yet, the model's progress and, since 2.4.3, until when it learns (a time, and the samples it needs when some are missing). When the model's state cannot be read, the line says it is unknown, with the same exit code. To have the anomalies of a whole job judged, start the capture at least three minutes before the check. An anomalous session the daemon holds still fails the check (exit 1), and "none" with the capture off still exits 2.

**Scoping to one job (`--since`)**: on a runner that outlives jobs the daemon keeps the sessions of earlier jobs. With `--since <RFC3339>` (the job's start), a check fails only on a session whose last activity is at or after that time; a session that started before and is still active counts. Older sessions are printed as warnings (stderr, at most ten per check) and fail nothing; nothing is dismissed. A session without a readable last activity counts, and so do the sessions behind a positive check when the daemon does not list them. `--since` applies to the `--fail-on-*` flags and needs at least one of them.

**Best for**:
- Supply chain attack prevention (like CVE-2025-30066)
- Zero-trust CI/CD networking
- Detecting malicious dependencies or compromised build steps

### 4. Pipeline Cancellation (Real-Time)

**Purpose**: Immediately stop CI/CD pipelines when security violations are detected during execution.

**How it works**: When `--cancel-on-violation` is enabled, EDAMAME actively monitors traffic in real-time and attempts to cancel the pipeline if violations occur.

A blacklisted session the daemon holds cancels the pipeline, including one it saw before the packet capture stopped. With the capture (`--packet-capture`) not running and no such session held, the blacklist check cannot rule them out; the whitelist check, while a whitelist is active, cannot certify conformance without the capture. Each check decides on its own: a read the daemon does not answer leaves only the check that needed it uncertified, and the attack pattern check (`--fail-on-findings`) runs whatever the session reads answered. A check that cannot certify cancels nothing: the daemon writes a warning to its log when that starts, when its reason changes, and once when it ends. Before a cancel, the daemon writes to its log what each check found (counts, not the sessions).

The live whitelist and blacklist checks count every session the daemon holds, which covers everything it captured since it started; they are not scoped to a job as `get-sessions --since` is. On a runner whose daemon outlives jobs, a session an earlier job left (a blacklisted one, for instance) still counts in a later job's live checks.

The live whitelist check (`--fail-on-whitelist`) checks the whitelist the daemon has loaded at each check: the one `--whitelist` named, or one set later (`set-whitelist`, `set-custom-whitelists`). Since 2.3.5 `--fail-on-whitelist` no longer needs `--whitelist`: without one, there is nothing to check until a list is loaded. The daemon's log says which list the check reads when it first reads one and whenever it changes (a named list, the custom whitelist, or none); `start`, `background-start-disconnected` and `foreground-start` say it on stderr at start, with or without `--cancel-on-violation` (without it no live check runs, and `get-sessions --fail-on-whitelist` checks that list).

**A stop of the capture cancels (2.3.5)**: a daemon started with `--packet-capture` and `--cancel-on-violation` cancels the pipeline when the capture it was running stops or cannot be restarted: once the capture has been seen running, a cycle that finds it not running and no longer wanted (stopped by an operator's `stop_capture`, by agentic protection turned off, or by a managed policy) cancels at once, with the same log lines as the other cancels; a cycle that finds it not running but still wanted (a start or restart of it failed, which the daemon would try again within 5 minutes) cancels at once too, and its line says the capture could not be restarted. A capture restart under way or one that worked (an interface change, a whitelist, blacklist or filter change) never reads as stopped and cancels nothing. Nothing cancels on the daemon's own shutdown (`background-stop`, the service stopping), a capture that never started, or a read the daemon does not answer.

**A capture that ends by itself cancels (2.4.3)**: with the same options, the gate also reads what of the capture ended without being asked: its task was ended by something else, reading an interface kept failing, or an interface gave no more packets. Such an end cancels at the next check (about 10 seconds), also when the daemon has started the capture again since: the traffic in between was not captured, so the job cannot be certified. The cancel line and the reason given to the CI provider name the interface, the time and the cause. An interface that goes away (a VPN or container tunnel that closes, an adapter that is removed) has no traffic left to miss: it is a warning in the daemon's log and cancels nothing, unless it carried the default route or no interface is left captured. The exit code is the one of the other live cancels. What the capture runs on now, and its last ends with their cause and time: `edamame_cli rpc get_capture_run` on the machine.

```bash
# Start with automatic cancellation on violation
edamame_posture start \
  --user myuser \
  --domain example.com \
  --pin 123456 \
  --network-scan \
  --packet-capture \
  --whitelist github_ubuntu \
  --fail-on-whitelist \
  --fail-on-blacklist \
  --cancel-on-violation

# Or in disconnected mode
edamame_posture background-start-disconnected \
  --network-scan \
  --packet-capture \
  --whitelist github_ubuntu \
  --fail-on-whitelist \
  --cancel-on-violation
```

**Security Model**: The daemon executes an external cancellation script instead of having direct token access:
- **Script Location**: `$HOME/cancel_pipeline.sh` (default) or custom path via `EDAMAME_CANCEL_PIPELINE_SCRIPT`
- **Ownership**: The script runs only when it is a regular file with a single name (no hard link), owned by root (SYSTEM or Administrators on Windows) or by the account that started the daemon, and no other account can write to it. Otherwise the daemon logs why and uses its built-in cancellation
- **Environment**: Script inherits original CI environment including `GITHUB_TOKEN` or `GITLAB_TOKEN`
- **Cross-Platform**: Uses bash even on Windows (Git Bash), macOS, and Linux
- **Auto-Detection**: Script automatically detects GitHub Actions vs GitLab CI and uses appropriate cancellation method
- **Secure by Design**: Daemon never has direct access to authentication tokens

**Environment Variables**:
- `EDAMAME_CANCEL_PIPELINE_SCRIPT`: Path to custom cancellation script (optional)
  - Default: `$HOME/cancel_pipeline.sh`; with `HOME` unset there is no default
  - Script receives violation reason as first argument: `$1`
  - Must be executable (`chmod +x`)
  - Should exit 0 on success, non-zero on failure

**Example Custom Script**:
```bash
#!/bin/bash
# Custom cancellation with Slack notification
REASON="$1"

# Send alert to Slack
curl -X POST https://hooks.slack.com/... \
  -d "{\"text\":\"🚨 Pipeline cancelled: $REASON\"}"

# Cancel the pipeline
if [[ -n "$GITHUB_ACTIONS" ]]; then
  gh run cancel "$GITHUB_RUN_ID" --repo "$GITHUB_REPOSITORY"
fi
```

**Best for**:
- High-security environments where violations must stop immediately
- Preventing data exfiltration in progress
- Reducing wasted compute time on compromised builds

**Detection Interval**: The daemon checks for violations every 10 seconds, so cancellation typically occurs within 10-15 seconds of a violation.

**Note**: This provides defense-in-depth beyond exit code checking at workflow end.

### 5. Agent Kill Switch

**Purpose**: Stop an AI agent (a coding assistant, an agent runtime) that runs on this machine when it breaks your organization's AI policy, or when a confirmed attack is attributed to it. The daemon stops the agent's own processes; the rest of the machine, and a CI job, go on. Available from EDAMAME Posture 2.4.1.

**Off by default.** Nothing is stopped until you turn a trigger on.

**The two triggers**, each with its own mode:

| Flag | Trigger |
|------|---------|
| `--agent-kill-switch-policy MODE` | The organization's AI policy check fails on this device, and a cause of the failure names the agent (the agent itself, or for instance an MCP server it uses). The verdict comes from EDAMAME Hub: this trigger needs a daemon connected to a domain (`start`, `foreground-start`). |
| `--agent-kill-switch-attacks MODE` | A confirmed Critical attack pattern finding is attributed to the agent. The findings are the attack pattern detector's, and a finding is confirmed by the model that adjudicates them: this trigger needs the detector to run and a model configured (EDAMAME Portal or your own), with an adjudication mode other than `deterministic`. |

**Folders** (from EDAMAME Posture 2.4.3): when an allow list of your organization restricts the folders AI agents may use, an agent that used another one breaks the policy like an agent that is not allowed. This needs the `folders` category to be [shared with the Hub](#what-is-shared-with-the-hub-about-ai-agents). An agent is warned about, stopped or quarantined only for a use this device recorded itself and is certain of, later than the list and later than the day this device first had it: what an agent did last week is never held against it. A folder that is only probably used is shown and stops nothing on this device; EDAMAME Hub counts it as outside the list like any other. The status names the folder (`causes`, `kind` `folder`) and the list (`source`), and tells which folders could not be judged and why (`folders_not_judged`); the log says both without the names of the folders.

A device older than 2.4.3 reports no folder. Until it is updated it does not satisfy a list that restricts folders, so a policy or an access rule that uses the list fails there; no agent is stopped for it. Update your devices before you restrict folders. The same holds for a device that keeps the `folders` category to itself.

**The modes**, in lower case:

| Mode | What the daemon does |
|------|----------------------|
| `off` | Nothing: the trigger is off |
| `warn` | Reports the agent and what it would stop; stops nothing |
| `enforce` | Stops the agent's own processes |
| `quarantine` | The policy trigger only, from EDAMAME Posture 2.4.2: what `enforce` does, and the agent's own programs are made non-runnable until the cause is fixed. See [Quarantine](#quarantine) |

Any other value is refused when the command line is read, with the modes the flag takes. Start with `warn` to see what `enforce` would stop.

```bash
# Connected (the PIN in EDAMAME_PIN): stop an agent the AI policy names, only report on attacks
sudo -E edamame_posture start \
  --user <USER> --domain <DOMAIN> \
  --agentic-mode analyze --agentic-provider edamame \
  --agent-kill-switch-policy enforce \
  --agent-kill-switch-attacks warn

# Disconnected (no Hub, so no AI policy verdict): the attacks trigger
sudo -E edamame_posture background-start-disconnected \
  --agentic-mode analyze --agentic-provider edamame \
  --agent-kill-switch-attacks enforce

# Read the kill switch's status from the running daemon (JSON, exit code 0)
edamame_posture agent-kill-switch-status
```

`start`, `foreground-start` and `background-start-disconnected` take both flags. As a service, set `agent_kill_switch_policy` and `agent_kill_switch_attacks` in the service configuration file (see [INSTALL.md](INSTALL.md)); `install.sh` takes the same two options.

**A flag that is not given changes nothing.** The setting is stored with the daemon's other settings: a start without `--agent-kill-switch-policy` leaves the policy trigger as it was set last (off on a new install), and the same for `--agent-kill-switch-attacks`. To turn a trigger off, pass `off`.

**The kill switch is in force only while agentic protection is on**: the AI Assistant (`--agentic-mode auto` or `analyze`), the attack pattern detector or the divergence engine runs. With protection off, the modes are kept and nothing is stopped; the status and the log say so, and the log says it again when protection comes on.

**Whose agents, on Linux**: a daemon that runs as root looks for the AI agents installed in one account's home directory, the account that is logged in. When nobody is logged in, or several accounts are, it looks in the home directory of its own `HOME`, which is root's. On a server where agents run in an account that does not log in, name that account's home directory in the service. The daemon's own settings stay where they are.

```bash
sudo systemctl edit edamame_posture.service
# In the editor, then save:
#   [Service]
#   Environment=HOME=/home/<USER>
sudo systemctl restart edamame_posture.service
```

**What happens to an agent**:

- **Policy trigger**: the first time, the agent gets a notice (60 seconds, `notice_secs` in the status), then it is stopped. From then on it is blocked: it is stopped each time it starts, until the cause is fixed and EDAMAME Hub gives a passing verdict. A daemon that cannot reach the Hub keeps the block for three days after the last answer that named the agent, then the agent is allowed again: the log and one notification say so, and the agent is blocked again when the Hub says so (from EDAMAME Posture 2.4.3; earlier versions keep the block).
- **Attacks trigger**: the agent the finding is attributed to is stopped once for that finding, at once, or after the same notice when stopping it closes the application it runs in.

#### Quarantine

`enforce` stops an agent a few seconds after it starts. `--agent-kill-switch-policy quarantine` also keeps it from starting: once the agent is stopped, the daemon takes the permission to run away from the agent's own programs, and starting the agent then fails with "permission denied" (Linux, macOS) or "access denied" (Windows).

- **What is locked**: the agent's own launch programs, as EDAMAME publishes them for each agent. Never a shell, a shared runtime such as Node.js or Python, a program of the system or a program of EDAMAME. Nothing is moved, changed inside or deleted.
- **Where it acts**: for an agent and a system where EDAMAME has measured it on real installs. Elsewhere `quarantine` acts as `enforce`, and the status says `not_validated`.
- **On Windows** the service keeps its record of the locks in `%ProgramData%\EDAMAME`, a folder that SYSTEM or the Administrators must own. `install-service` and the service itself see to that when an administrator made the folder. One that another account made is not used, and nothing is locked: look at what is in it, then run `icacls "%ProgramData%\EDAMAME" /setowner *S-1-5-32-544` as an administrator.
- **It is checked** every 30 seconds, and at once when a process of the agent is seen. A program made runnable again by hand, by a reinstall or by the agent's own update is locked again, and that is reported.
- **It ends** when the AI policy passes again, when the agent is allowed again (by you, unless your organization locks the setting), when no answer of the Hub has confirmed the block for three days, when the trigger is set to another mode, or when protection is turned off. The programs get back the permissions they had.
- **It outlives the daemon.** Stopping or restarting the daemon, or upgrading EDAMAME Posture, leaves the quarantine as it is. Removing the package (or `uninstall-service`) ends it. To end it by hand, with the daemon stopped:

```bash
sudo edamame_posture agent-quarantine-release-all
```

The command says how many programs were released and exits non-zero when one is left or could not be reached. On Windows it also starts again the background services that ended with a stopped agent. A daemon that runs with the trigger still at `quarantine` locks them again within a minute.

A program in a folder that is not there at that moment (a home directory that is not mounted, for example) stays locked, and removing the package does not change that. The command names the place it had when it was locked. Once the folder is back, any one of these releases it:

- run the command again;
- if the package is gone, install it again: the daemon releases the program when it starts;
- by hand, on the file itself. Linux: `chmod a+x FILE`, then `setfattr -x user.edamame.agent-quarantine FILE`. macOS: `chmod a+x FILE`, then `xattr -d com.edamametechnologies.agent-quarantine FILE`. Windows: remove the entry that denies `Everyone` the right to execute the file, in its security settings.

When both the record of the locks and the mark on the file are gone (the folder of the record was deleted and the attributes of the file removed, on Linux or macOS), nothing says that the daemon took the permission away, and no release finds the program. `chmod a+x FILE` gives it back; so does installing the agent again.

Before you go back to a version older than 2.4.2, end the quarantine: set the trigger to another mode and wait for the status to say that nothing is left, or stop the daemon and run the command above. Older versions know nothing of a locked program. The `.deb` package does this itself.

When the EDAMAME application runs on the same machine, both use the same locks. The one that starts can remove a lock the other wants, once; the other applies it again within 30 seconds and reports it as undone.

An administrator of the machine can always undo a quarantine: it keeps an agent out of use and shows who tries to bring it back, it is not a barrier against someone who controls the machine.

**How it differs from `--cancel-on-violation`**:

| | `--cancel-on-violation` | Agent kill switch |
|---|---|---|
| Acts on | The pipeline: it is cancelled | The agent: its own processes are stopped |
| The job | Stops | Goes on |
| Triggered by | The daemon's live checks (`--fail-on-whitelist`, `--fail-on-blacklist`, `--fail-on-findings`, a capture that stopped) | An AI policy failure that names the agent; a confirmed Critical attack pattern finding attributed to the agent |

The two are independent and can be combined; `--cancel-on-violation` and the `--fail-on-*` flags work as before.

**Reading the status**: `edamame_posture agent-kill-switch-status` prints the status of the running daemon as JSON and exits 0; with no daemon running it prints an error and exits non-zero, like the other status commands. The fields to read first:

| Field | Meaning |
|-------|---------|
| `policy_mode`, `attack_mode` | The modes as set |
| `policy_effective`, `attack_effective` | The modes in force now (`off` while something holds the switch off) |
| `managed`, `locked` | Your organization sets a mode, and locks it |
| `state`, `state_detail` | `ready`; `inactive` (both modes off, or protection off); `degraded` (the running agents cannot be read, an agent has no stop plan on this platform, or the lock of a blocked agent is not in force); `cannot_tell` (a trigger cannot do its work: the AI policy check gave no verdict or its first answer has not come yet, or nothing can confirm an attack pattern finding because the detector is off or no model adjudicates). `state_detail` says which |
| `blocked` | The agents the policy names: `notice`, `blocked`, `quarantined`, or `would_block` in `warn` mode |
| `blocked[].quarantine`, `blocked[].quarantine_detail` | In `quarantine` mode, the state of the lock: `applied`, or why it is not (fully) in force (`wanted`, `partial`, `failed`, `not_validated`, `unsupported`, `cannot_tell`). An agent whose lock is not in force stays `blocked` |
| `blocked[].quarantine_files`, `blocked[].quarantine_restored` | The programs locked now, and how many times a lock was undone and applied again |
| `waiting_stops` | The stops that wait for the end of their notice, the next one first: the agent, the trigger, and the seconds left when the status was read (`remaining_secs`). From EDAMAME Posture 2.4.3 |
| `quarantine_releases_pending` | Agents that may run again and whose programs are still locked: the removal is tried again until it is done |
| `recent_stops` | The last stops, with the number of processes and the `outcome`: `stopped`, `forced`, `partly`, `refused`, `failed`, or `would_stop` in `warn` mode |

A `state` of `degraded` or `cannot_tell` means the kill switch could not do its work: do not read it as "nothing to stop".

**In the log**: the daemon's lines about the kill switch start with `Kill switch:` (`edamame_posture logs`). It says the modes in force at start and why they are not in force, a notice, a block, a stop, what `warn` would have stopped, a check that could not tell, a block lifted, and a block that ended because the Hub did not confirm it. The lines carry agent names and counts, never a command line, a path or an account name.

```
Kill switch: in force: policy enforce, attacks warn
Kill switch: violation: claude_code breaks the AI policy (agent claude_code on a host with admin_user). It is stopped after a notice of 60 seconds, and each time it starts until the cause is fixed
Kill switch: violation: claude_code stopped (AI policy check): 3 process(es), outcome stopped
Kill switch: block lifted: claude_code may run again
```

**Notifications**: with Slack or Telegram configured (see [Security Assistant](#2-security-assistant-continuous-remediation)), the kill switch's notifications go there: a notice, a stop (or a stop that could not be made), what `warn` would have stopped, a quarantine that begins or ends, a block that ended because the Hub did not confirm it, a kill switch that cannot do its work, and a kill switch that was turned down. The EDAMAME Security app sends them too when it is the one that runs the kill switch (from version 2.4.3).

**Managed devices**: your organization can set the two modes, and lock them, through its device management or EDAMAME Hub. A locked mode is not changed by the flags: the daemon logs the refusal, starts as usual, and the status shows `managed` and `locked`.

**Limits**:

- The kill switch stops an agent a few seconds after it starts. It does not prevent the start: what the agent did in those seconds is done.
- On Linux and Windows an agent is identified by its name; on macOS by its name or its code signature. A program that runs under another name is not recognized as the agent.
- An agent that runs as root or SYSTEM is stopped too (from EDAMAME Posture 2.4.3) when the place of its program or the script it runs identifies it. One that only has the name of an agent is left running, and the outcome says `refused`. A service or a program of the system, and EDAMAME itself, are never stopped.
- On macOS and Linux the agent's processes are asked to end, and those that still run 5 seconds later are killed (outcome `forced`). On Windows a program with a window is asked to close it and has the same 5 seconds (from EDAMAME Posture 2.4.3), when it runs in the session of the user; a command line program is terminated at once. Either way, what the agent had not saved is lost.
- On Windows, a stop by the policy trigger also ends the background service that Claude Desktop installs (`CoworkVMService`), which would otherwise go on after the application. The daemon starts it again when the agent is allowed again, if the daemon ended it; a start that fails is tried again every hour. The removal of EDAMAME Posture starts it again too (from EDAMAME Posture 2.4.3). A service that an administrator turned off stays off. Available from EDAMAME Posture 2.4.2.
- A daemon that does not run as root (as an administrator on Windows) cannot stop an agent that runs under another account. The stop is then recorded with the outcome `refused` or `failed` and the log says so; it is not reported as stopped.
- When the daemon cannot read the running agents, or the AI policy check gives no verdict, nothing is stopped and no block is lifted. The status and the log say it.
- With Slack or Telegram, at most 12 notifications of one kind are sent in 10 minutes; when there are more, one message says that the next ones are held back. The status and the log still hold them all. A notification that certainly did not arrive (no connection, for example) is sent again up to three times, within about six minutes; one that may have arrived is not, so that none arrives twice. A notification that still waits when the daemon ends is not sent later.
- `warn` stops nothing: it reports.

### Combining Automation Options

You can combine these capabilities for comprehensive automation:

```bash
# Example: Full automation workflow

# 1. One-shot remediation at workflow start
edamame_posture remediate

# 2. Start continuous monitoring with AI assistant and real-time cancellation
edamame_posture start \
  --user myuser \
  --domain example.com \
  --pin 123456 \
  --network-scan \
  --packet-capture \
  --whitelist github_ubuntu \
  --fail-on-whitelist \
  --fail-on-blacklist \
  --fail-on-findings \
  --cancel-on-violation \
  --agentic-mode auto \
  --agentic-provider claude \
  --agentic-interval 600

# 3. Run your build/test steps
# ...

# 4. Final verification with network violation detection
sudo edamame_posture get-sessions \
  --fail-on-whitelist \
  --fail-on-blacklist \
  --fail-on-anomalous
```

**Recommended Patterns**:

| Environment | Remediation | Security assistant | Network Detection | Cancellation |
|------------|-------------|--------------|-------------------|--------------|
| **Personal Workstation** | Manual | `auto` mode | Optional | No |
| **Development CI** | Auto | `analyze` mode | `--fail-on-whitelist` | No |
| **Production CI** | Auto | `disabled` | All flags | Yes |
| **Air-Gapped CI** | Auto | `auto` (Ollama) | `--fail-on-whitelist` | Yes |

## Agent Plugin Registry (retired 1.7.0)

Install/provision/uninstall agent-plugin commands were **removed in 1.7.0**,
and the plugins themselves were closed with 2.4.0, their last version.
Host-side transcript observation is the default path; no plugin install is
required. The CLI retains read-only registry listing:

```bash
edamame_posture list-agent-plugins
```

## Agent Inventory

Dump every supported agent with a footprint on this host, along with its
`installed` / `installed_on_host` / `discovered` / `observer_enabled` state and
per-agent MCP endpoint, component, and alertable-finding counts:

```bash
edamame_posture agent-inventory
```

An agent that is on disk with `observer_enabled: false` is running unobserved;
the same condition is reported as the `unsecured_<agent>` internal threat. The
observer is on by default for every agent, so this only happens when it was
deliberately turned off.

The first-seen acknowledgment subcommands (`acknowledge-agent` /
`unacknowledge-agent`) were **removed in 1.7.0** along with the
`acknowledged` / `new` / `shadow` classification they served. Retired ADR
response-action / policy-pack / zone-promotion CLI surfaces are gone with
INC-11/INC-13 (1.7.0); do not expect `response-action` or `policy-pack`
subcommands.

## CI/CD Integration and Workflow Controls
EDAMAME Posture offers multiple levels of security controls for CI/CD environments, allowing for gradual adoption and integration:

### 1. Local-Only Assessment
Using the `check-policy` approach, you can define and enforce security policies locally without any external connectivity or domain registration:

```
edamame_posture check-policy 2.0 "encrypted disk disabled,critical vulnerability" "SOC-2"
```

This approach is ideal for:
- Initial CI/CD security integration (quick wins early on)
- Air-gapped or highly restricted build environments
- Teams wanting full local control over security policies

### 2. Domain-Based Policy Management
Using `check-policy-for-domain`, you can centrally define policies in EDAMAME Hub while still enforcing them locally during builds (no constant cloud connection required):

```
edamame_posture check-policy-for-domain example.com standard_policy
```

This approach provides:
- **Centralized Policy Definition**: Define and manage policies organization-wide via EDAMAME Hub.
- **Consistent Enforcement**: Ensure all pipelines adhere to the same standards.
- **Offline Enforcement**: No need for continuous internet connectivity during the build to enforce the policy.

### 3. Full Access Control Integration
For maximum protection, use the background continuous monitoring with conditional access control via the `start` command:

```
edamame_posture start \
  --user <USER> \
  --domain <DOMAIN> \
  --pin <PIN> \
  --device-id "<DEVICE_ID>" \
  --network-scan \
  --packet-capture \
  --whitelist <WHITELIST_NAME> \
  --fail-on-whitelist \
  --fail-on-blacklist \
  --cancel-on-violation
```

(In practice, `--device-id`, `--network-scan`, `--packet-capture`, and `--whitelist` should be provided as needed for your setup. Additional flags such as `--fail-on-findings` or `--include-local-traffic` can further tailor behaviour.) This provides the most comprehensive CI/CD security controls:
- Real-time posture monitoring throughout the pipeline execution
- Dynamic access controls (e.g., block secrets/code access) based on current security posture
- Continuous conformance reporting to EDAMAME Hub (if connected)

### 4. Disconnected Background Mode
For environments where connecting to a domain or central service isn't possible or desired, you can run the background monitor in disconnected mode:

```
edamame_posture background-start-disconnected [--network-scan] [--packet-capture] [--whitelist <NAME>] [--fail-on-whitelist] [--fail-on-blacklist] [--fail-on-findings] [--include-local-traffic] [--cancel-on-violation] [--llm-api-key <KEY>] [--agentic-mode MODE] [--agentic-provider PROVIDER] [--agentic-interval SECONDS] [--agent-kill-switch-policy MODE] [--agent-kill-switch-attacks MODE] [--name-lookup WHO] [--no-usage-statistics] [--no-crash-reports]
```

This enables all the monitoring and whitelist enforcement capabilities locally without requiring a registered domain:
- Fully local, real-time monitoring and network traffic capture (enable with `--packet-capture`)
- Whitelist enforcement without any external connectivity
- Security assistant support with EDAMAME Portal LLM (`--agentic-provider edamame` + `EDAMAME_LLM_API_KEY` env) or BYOLLM
- Ideal for sensitive environments or isolated runners where external communication is not allowed

Since 2.4.3 this command and the daemon it starts open no connection to EDAMAME's services:
- No Hub account is used. An account an earlier start saved is left as it is, for the next connected start, and an enrollment or a connection asked of this daemon is refused.
- No usage event and no error report is sent, and no service is asked for this computer's public address or location.
- No published model or list is downloaded: the daemon uses the whitelists, the blacklists and the detection models of its version, or the last ones an earlier connected start downloaded. Update `edamame_posture` to renew them.
- The breach check of an e-mail address gets no answer in this mode.

What still leaves the computer is what you asked for:
- The AI provider, when you name one. EDAMAME's Portal is one of them: it is reached with `--agentic-provider edamame`, or with a Portal key and no provider name.
- Slack or Telegram, when you set their tokens.
- With `--packet-capture`, reverse DNS lookups of the addresses seen, at public DNS services: `--name-lookup system` asks this computer's own DNS servers instead, and `--name-lookup none` asks nobody. With `--network-scan`, the discovery of the local network. On Windows, the download of Npcap when a capture needs it and it is not installed.
- On Linux, a check that needs a small program the distribution packages (`virt-what`) may install it with the package manager, from the distribution's repositories.

Other `edamame_posture` commands are programs of their own and connect as they need to.

The installed **service** without an account is another thing, although its log and its configuration file call it disconnected too. It reports to no Hub, but it still connects to EDAMAME's services: it downloads the published detection models, whitelists and blacklists, and it sends usage statistics and crash reports unless you [turn them off](#usage-statistics-and-crash-reports). `sudo edamame_posture get-privacy` shows what the running daemon shares. For a daemon that opens none of these connections, stop the service and use the command above.

## Preventing Supply Chain Attacks
EDAMAME Posture provides critical protection against supply chain attacks in CI/CD pipelines:

- **Network Egress Monitoring**: Continuously monitors all outbound connections from your CI/CD runners.
- **Whitelist Enforcement**: Only allows connections to approved endpoints, blocking malicious or unexpected outbound traffic.
- **Real-Time Anomaly Detection**: Flags suspicious network activity that could indicate a compromised build step.
- **Exit Code Integration**: Automatically fails builds (via non-zero exit codes) when security violations are detected.

Real-world example: When the popular GitHub Action tj-actions/changed-files was compromised (CVE-2025-30066), attackers modified it to exfiltrate CI secrets by making unauthorized network calls to gist.githubusercontent.com. EDAMAME Posture's network monitoring would have detected and blocked this exact attack pattern, preventing the compromise by:

1. Identifying the unexpected connection to gist.githubusercontent.com
2. Recognizing that this domain was not on the approved whitelist
3. Failing the pipeline with a non-zero exit code
4. Providing detailed logs pinpointing the unauthorized connection

This zero-trust approach to CI/CD networking effectively prevents malicious payloads from executing, protecting your repositories from credential theft and further compromise.

## CI/CD Integration Best Practices & Example Workflow
For optimal security in your CI/CD workflows, follow these best practices regardless of the platform or CI system:

### 1. Setup at Workflow Beginning
Always place EDAMAME Posture setup at the very start of your workflow, before any build, test, or deployment steps run:
- This ensures that security monitoring is active throughout the entire pipeline.
- All network activity (even in early steps) is captured, including any malicious connections that might occur during dependency installation or build.
- It establishes a security posture baseline before any untrusted code runs.

Example (GitHub Actions):
```yaml
- name: Setup EDAMAME Posture
  run: |
    # Quick install using our installer script
    curl --proto '=https' --tlsv1.2 -sSf https://raw.githubusercontent.com/edamametechnologies/edamame_posture/main/install.sh | sh

    # Start background monitoring in disconnected mode (with LAN scanning + capture enabled)
    sudo edamame_posture background-start-disconnected --network-scan --packet-capture --whitelist github_ubuntu

# Or install and auto-configure with EDAMAME Portal LLM (recommended)
- name: Setup EDAMAME Posture with AI (Cloud LLM)
  run: |
    curl --proto '=https' --tlsv1.2 -sSf https://raw.githubusercontent.com/edamametechnologies/edamame_posture/main/install.sh | sh -s -- \
      --user ${{ vars.EDAMAME_USER }} \
      --domain ${{ vars.EDAMAME_DOMAIN }} \
      --pin ${{ secrets.EDAMAME_PIN }} \
      --agentic-mode auto \
      --agentic-provider edamame \
      --agentic-interval 600
    env:
      EDAMAME_LLM_API_KEY: ${{ secrets.EDAMAME_LLM_API_KEY }}

# Or with Bring Your Own LLM (e.g., Claude)
- name: Setup EDAMAME Posture with AI (BYOLLM)
  run: |
    curl --proto '=https' --tlsv1.2 -sSf https://raw.githubusercontent.com/edamametechnologies/edamame_posture/main/install.sh | sh -s -- \
      --user ${{ vars.EDAMAME_USER }} \
      --domain ${{ vars.EDAMAME_DOMAIN }} \
      --pin ${{ secrets.EDAMAME_PIN }} \
      --claude-api-key ${{ secrets.ANTHROPIC_API_KEY }} \
      --agentic-mode auto \
      --agentic-interval 600
```

Example (GitLab CI):
```yaml
setup_security:
  stage: setup
  script:
    - curl --proto '=https' --tlsv1.2 -sSf https://raw.githubusercontent.com/edamametechnologies/edamame_posture/main/install.sh | sh
    - sudo edamame_posture background-start-disconnected --network-scan --packet-capture --whitelist github_ubuntu
```

Important: In the above examples, `--network-scan` enables LAN discovery and `--packet-capture` starts traffic capture/whitelist enforcement. Omitting either flag limits network visibility.

### 2. Perform Initial Assessment and Remediation
Right after setup, assess the runner's security posture and optionally remediate any issues. This catches obvious problems early:
- Display the current security posture score for visibility.
- Automatically remediate common issues to harden the environment before proceeding.

Example (GitHub Actions):
```yaml
- name: Check and Remediate Security Posture
  run: |
    # Display current security posture score
    sudo edamame_posture score

    # Optional: Automatically remediate security issues
    sudo edamame_posture remediate
```

Example (GitLab CI):
```yaml
check_remediate:
  stage: verify
  script:
    - sudo edamame_posture score
    - sudo edamame_posture remediate
```

### 3. Enforce Security Policies
Apply security policy checks as a gate in your pipeline. If the environment doesn't meet your policy, fail fast:
- Use a local policy check to enforce minimum scores or specific threat conditions.
- (If using EDAMAME Hub) Optionally check against a centralized domain policy.

Example (GitHub Actions):
```yaml
- name: Enforce Security Policy
  run: |
    # Local policy check (fails if not compliant)
    sudo edamame_posture check-policy 2.0 "encrypted disk disabled,critical vulnerability" "SOC-2"

    # Or, if using EDAMAME Hub for team policy:
    # sudo edamame_posture check-policy-for-domain example.com standard_policy
```

Example (GitLab CI):
```yaml
enforce_policy:
  stage: verify
  script:
    - sudo edamame_posture check-policy 2.0 "encrypted disk disabled,critical vulnerability" "SOC-2"
  allow_failure: false  # Do not allow this job to fail without failing pipeline
```

(In GitLab, `allow_failure: false` ensures the pipeline fails if the policy check job fails.)

### 4. Verify Network Conformance
After build and tests, verify that no unauthorized network connections occurred by examining the captured sessions against the whitelist, and optionally checking for anomalous or blacklisted traffic:

```bash
# Fail the workflow if any network traffic violated the whitelist
# Also fail if any blacklisted connections are detected (default behaviour)
sudo edamame_posture get-sessions --fail-on-whitelist --fail-on-blacklist

# To also fail when anomalous connections (machine learning detection) are observed
sudo edamame_posture get-sessions --fail-on-whitelist --fail-on-blacklist --fail-on-anomalous

# To check only whitelist conformance and ignore blacklist/anomaly signals
sudo edamame_posture get-sessions --fail-on-whitelist
```

Example (GitHub Actions):
```yaml
- name: Verify Network Conformance
  run: |
    # Fail the workflow if any network traffic violated the whitelist
    # or if any blacklisted connections are detected
    sudo edamame_posture get-sessions --fail-on-whitelist --fail-on-blacklist
    
    # Optionally check for anomalous connections too
    # edamame_posture get-sessions --fail-on-whitelist --fail-on-blacklist --fail-on-anomalous
```

Example (GitLab CI):
```yaml
verify_network:
  stage: cleanup
  script:
    # Exits non-zero if whitelist was violated or blacklisted traffic detected
    - sudo edamame_posture get-sessions
```

By following this pattern, you maintain a zero-trust security posture for all your CI/CD pipelines, effectively preventing supply chain attacks like the one described in CVE-2025-30066.

## Jenkins Pipeline Integration
For Jenkins users, EDAMAME Posture can be integrated into a scripted pipeline. Below is an example Jenkinsfile snippet that incorporates all the steps above:

```groovy
pipeline {
    agent any

    stages {
        stage('Setup Security') {
            steps {
                sh '''
                # Quick install EDAMAME Posture
                curl --proto '=https' --tlsv1.2 -sSf https://raw.githubusercontent.com/edamametechnologies/edamame_posture/main/install.sh | sh

                # Start background monitoring (disconnected mode with LAN scanning)
                sudo edamame_posture background-start-disconnected --network-scan --packet-capture --whitelist github_ubuntu

                # Initial posture assessment and optional remediation
                sudo edamame_posture score
                sudo edamame_posture remediate

                # Enforce security policy (local example)
                sudo edamame_posture check-policy 2.0 "encrypted disk disabled,critical vulnerability" "SOC-2"
                '''
            }
        }

        stage('Build') {
            steps {
                sh 'echo "Building the application..."'
                // ... build steps ...
            }
        }

        stage('Test') {
            steps {
                sh 'echo "Running tests..."'
                // ... test steps ...
            }
        }

        stage('Verify Security') {
            steps {
                script {
                    // Check network whitelist conformance
                    def exitCode = sh(script: 'edamame_posture get-sessions', returnStatus: true)
                    if (exitCode != 0) {
                        error "Network conformance check failed! Unauthorized network traffic detected."
                    }
                }
            }
        }

        stage('Deploy') {
            when {
                branch 'master'
            }
            steps {
                sh 'echo "Deploying application..."'
                // ... deployment steps ...
            }
        }
    }
}
```

In this Jenkins pipeline:
- **Setup Security**: Downloads the CLI, starts monitoring, performs a score check and remediate, and runs a policy check, failing the stage if any of these commands exit non-zero.
- **Build/Test**: Runs your normal build and test steps.
- **Verify Security**: After tests, uses get-sessions to ensure no unauthorized connections occurred. If any did, the pipeline is failed.
- **Deploy**: Only runs if on the master branch and if all prior stages (including security checks) passed.

## Installation
You can install EDAMAME Posture CLI on Linux, macOS, or Windows. Choose the method that fits your environment:

### Quick Install (Linux) - Recommended

For the fastest installation on Linux, use our universal installer script:

#### Basic Installation
```bash
curl --proto '=https' --tlsv1.2 -sSf https://raw.githubusercontent.com/edamametechnologies/edamame_posture/main/install.sh | sh
```

#### Install and Configure Service
```bash
curl --proto '=https' --tlsv1.2 -sSf https://raw.githubusercontent.com/edamametechnologies/edamame_posture/main/install.sh | sh -s -- \
  --user myuser \
  --domain example.com \
  --pin 123456
```

> The installer automatically enables and starts the service (systemd on Debian/Ubuntu, OpenRC on Alpine) as soon as configuration parameters are provided—no extra flag required.

> **How it installs:**  
> - Linux: prefers APK on Alpine and APT on Debian/Ubuntu-family distros, falling back to the correct GNU/MUSL binary when unavailable. On other distributions (Fedora, RHEL, openSUSE, Arch) it installs the static program, without a service.  
> - macOS: installs the notarized `.pkg`, which lays down an app-like bundle with an embedded ES provisioning profile and exposes `/usr/local/bin/edamame_posture`; falls back to Homebrew cask, then bare binary.  
> - Windows: tries Chocolatey first, otherwise downloads the standalone `.exe`.  
> See [`INSTALL.md`](INSTALL.md) for the full decision tree, supported flags (e.g., `--state-file`, `--debug-build`), and service-management details.

#### Install with AI Assistant (Claude)
```bash
curl --proto '=https' --tlsv1.2 -sSf https://raw.githubusercontent.com/edamametechnologies/edamame_posture/main/install.sh | sh -s -- \
  --user myuser \
  --domain example.com \
  --pin 123456 \
  --claude-api-key sk-ant-... \
  --agentic-mode auto \
  --agentic-interval 600 \
  --slack-bot-token xoxb-... \
  --slack-actions-channel C01234567
```

#### Install with AI Assistant (Ollama - Local/Privacy)
```bash
curl --proto '=https' --tlsv1.2 -sSf https://raw.githubusercontent.com/edamametechnologies/edamame_posture/main/install.sh | sh -s -- \
  --user myuser \
  --domain example.com \
  --pin 123456 \
  --ollama-base-url http://localhost:11434 \
  --agentic-mode auto \
  --agentic-interval 600
```

**Available Options:**
- `--user USER` - EDAMAME user
- `--domain DOMAIN` - EDAMAME domain
- `--pin PIN` - EDAMAME pin (visible in the process list; prefer `EDAMAME_PIN` or `--pin-file`)
- `--pin-file PATH` - read the EDAMAME pin from a file (keep it `0600`)
- `--llm-api-key KEY` - LLM API key for AI assistant (all providers: edamame, claude, openai)
- `--claude-api-key KEY` - Claude API key (for Bring Your Own LLM)
- `--openai-api-key KEY` - OpenAI API key (for Bring Your Own LLM)
- `--ollama-base-url URL` - Ollama base URL (for local LLM)
- `--agentic-mode MODE` - AI mode: auto, analyze, off, or disabled
- `--llm-model MODEL` - model override for claude/openai/ollama (or `EDAMAME_LLM_MODEL`)
- `--llm-base-url URL` - Ollama URL, or an alternative claude/openai endpoint (or `EDAMAME_LLM_BASE_URL`)
- `--agentic-interval SECONDS` - Processing interval
- `--slack-bot-token TOKEN` - Slack bot token
- `--slack-actions-channel ID` - Slack actions channel
- `--slack-escalations-channel ID` - Slack escalations channel
- `--start-lanscan` - Launch the service with `--network-scan`
- `--start-capture` - Launch the service with `--packet-capture`

Services installed via this script are automatically started and enabled for boot (systemd on Debian/Ubuntu, OpenRC on Alpine) whenever configuration parameters are supplied.

**What it does:**
-Automatically detects your Linux distribution
-Adds the appropriate EDAMAME repository (APT for Debian/Ubuntu, APK for Alpine)
-Imports signing keys securely
-Installs edamame-posture via package manager
-**Configures service with provided parameters**
-**Starts and enables the service automatically (systemd on Debian/Ubuntu, OpenRC on Alpine)**
-Verifies successful installation

**Supported distributions**: Alpine, Debian, Ubuntu, Raspbian (Raspberry Pi OS), Linux Mint, Pop!_OS, elementary OS, Zorin OS, and other Debian/Ubuntu derivatives

**What you get:**
- Package manager integration for easy updates
- Systemd service pre-configured with your settings
- AI Assistant ready to use (if configured)
- Command-line tool available system-wide
- Built-in helper functionality (no separate installation needed)

### Linux (Debian/Ubuntu/Raspbian)

#### APT Repository Method (Recommended)

> **Raspberry Pi Users**: EDAMAME Posture fully supports Raspberry Pi OS (formerly Raspbian) on all Raspberry Pi models. Use the APT repository method below or the quick install script.
The easiest way to install on Debian-based distributions is via our APT repository (this ensures you get updates automatically):

1. **Add the EDAMAME GPG Key**: Download the repository signing key and display its fingerprint:
   ```bash
   wget -O edamame.key https://edamame.s3.eu-west-1.amazonaws.com/repo/public.key
   gpg --show-keys --with-fingerprint edamame.key
   ```
   The fingerprint must be `D1C5 8B47 675E 4867 92DA  FBAE 42A2 002B 57F1 A203`. Do not continue if it is different. Then install the key:
   ```bash
   gpg --dearmor < edamame.key | sudo tee /usr/share/keyrings/edamame.gpg > /dev/null
   ```

2. **Add the Repository**: Add EDAMAME's APT repository to your sources list:
   ```bash
   echo "deb [arch=amd64 signed-by=/usr/share/keyrings/edamame.gpg] https://edamame.s3.eu-west-1.amazonaws.com/repo stable main" | sudo tee /etc/apt/sources.list.d/edamame.list
   ```
   Note: Replace `arch=amd64` with your system architecture if needed (e.g., `arm64`, `i386`).

3. **Install EDAMAME Posture**:
   ```bash
   sudo apt update
   sudo apt install edamame-posture
   /usr/bin/edamame_posture --help
   ```

4. **Optional: Install EDAMAME Security GRPC GUI**  
   For a user-friendly graphical interface and enhanced control:
   ```bash
   sudo apt install edamame-security
   /usr/lib/edamame-security/edamame_security &
   ```
   The edamame-security package provides:
   - Rich graphical interface for controlling edamame-posture
   - Real-time monitoring and alerts through notifications
   - Easy configuration management
   - GRPC-based bidirectional communication with edamame-posture allowing for hybrid CLI/GUI operation
   - Integration with the system tray
   - Follows FreeDesktop standards for integration with the system

5. **Optional: Install EDAMAME Security GRPC CLI**
   ```bash
   sudo apt install edamame-cli
   /usr/bin/edamame_cli --help
   ```
   The edamame-cli is aimed at advanced users who want to integrate edamame-posture in their own scripts or workflows. It provides:
   - GRPC client for edamame-posture
  - Allows local RPC control of edamame-posture for automation (for example, driving checks/remediations from scripts). This is not “remote admin control” via EDAMAME Hub.

#### Alpine APK Repository Method
For Alpine Linux users, install via the APK repository:

1. **Add the EDAMAME Repository**: Import the signing key, checked against its SHA-256, and add EDAMAME's APK repository:
   ```bash
   # One command: each step runs only if the one before it succeeded, so a public
   # key whose SHA-256 is not the expected one stops it before the key is installed
   # and before the repository is added. The repository line is added only when
   # /etc/apk/repositories does not hold it yet: running the command again adds
   # nothing.
   wget -O edamame.rsa.pub "https://edamame.s3.eu-west-1.amazonaws.com/repo/alpine/v3.15/main/$(apk --print-arch)/edamame.rsa.pub" &&
       echo "32bb30b9b83d56a84d65155c7e04095da4a554ec451627dcdd789ac4ede89d7c  edamame.rsa.pub" | sha256sum -c - &&
       sudo cp edamame.rsa.pub /etc/apk/keys/ &&
       { grep -qxF "https://edamame.s3.eu-west-1.amazonaws.com/repo/alpine/v3.15/main" /etc/apk/repositories ||
           echo "https://edamame.s3.eu-west-1.amazonaws.com/repo/alpine/v3.15/main" | sudo tee -a /etc/apk/repositories; }
   ```
   Do not continue to the next step if the key is reported as not matching: nothing was installed or added.

2. **Install EDAMAME Posture**:
   ```bash
   sudo apk update
   sudo apk add edamame-posture
   /usr/bin/edamame_posture --help
   ```

#### Debian Package Installation
If you prefer not to add a repository, you can install the Debian package manually:

1. **Download** the Debian package for your platform:
   - **x86_64 (64-bit):** [edamame-posture_2.4.2-1_amd64.deb](https://github.com/edamametechnologies/edamame_posture_cli/releases/download/v2.4.2/edamame-posture_2.4.2-1_amd64.deb)
   - **i686 (32-bit):** [edamame-posture_2.4.2-1_i386.deb](https://github.com/edamametechnologies/edamame_posture_cli/releases/download/v2.4.2/edamame-posture_2.4.2-1_i386.deb)
   - **aarch64 (ARM 64-bit):** [edamame-posture_2.4.2-1_arm64.deb](https://github.com/edamametechnologies/edamame_posture_cli/releases/download/v2.4.2/edamame-posture_2.4.2-1_arm64.deb)
     - For Raspberry Pi 3/4/5 running 64-bit OS
   - **armv7 (ARM 32-bit):** [edamame-posture_2.4.2-1_armhf.deb](https://github.com/edamametechnologies/edamame_posture_cli/releases/download/v2.4.2/edamame-posture_2.4.2-1_armhf.deb)
     - For Raspberry Pi 2/3/4/Zero 2 running 32-bit OS (Raspberry Pi OS)

   > **Note**: These Debian packages have been tested on Linux Mint 20 and newer, Ubuntu 20.04 and newer, and Raspberry Pi OS (Raspbian).

2. **Install** the package using either method:
   ```bash
   sudo apt install ./edamame-posture_2.4.2-1_amd64.deb
   # or
   sudo dpkg -i edamame-posture_2.4.2-1_amd64.deb
   ```

3. **Configure** the service by editing the configuration file:
   ```bash
   sudo nano /etc/edamame_posture.conf
   ```

   **Basic Configuration** (Connected Mode):
   ```yaml
   edamame_user: "your_username"
   edamame_domain: "your.domain.com"
   edamame_pin: "your_pin"
   start_lanscan: "true"    # optional: pass --network-scan to the daemon
   start_capture: "false"   # optional: pass --packet-capture to the daemon
   ```

   **AI Assistant Configuration** (Optional):
   ```yaml
   # Enable AI Assistant
   agentic_mode: "auto"  # "analyze", "off" (turn the Assistant and both
                         # detection engines off at every start) or
                         # "disabled" (leave them as last set; the default)
   agentic_provider: "edamame"  # edamame, claude, openai, ollama, bedrock or mistral

   # Option 1: EDAMAME Portal LLM (recommended - create key at portal.edamame.tech)
   llm_api_key: "edm_live_..."
   
   # Option 2: Bring Your Own LLM (choose ONE)
   claude_api_key: "sk-ant-..."     # Anthropic Claude
   openai_api_key: "sk-proj-..."   # OpenAI GPT
   ollama_base_url: "http://localhost:11434"  # Ollama (local)
   bedrock_api_key: "ABSK..."      # Amazon Bedrock API key (needs llm_region and llm_model)
   mistral_api_key: "..."          # Mistral AI API key (2.3.4)

   # Optional overrides for claude / openai / ollama / mistral (2.0.2)
   llm_model: ""      # model name; empty = the provider default (required for bedrock)
   llm_base_url: ""   # alternative claude/openai endpoint (gateway, proxy)
   llm_region: ""     # bedrock: the AWS region the API key was created in

   # Fail the service on active attack pattern findings (optional)
   fail_on_findings: "false"
   
   # Slack Notifications (optional)
   slack_bot_token: "xoxb-..."
   slack_actions_channel: "C01234567"
   slack_escalations_channel: "C07654321"
   
   # Processing interval (seconds)
   agentic_interval: "600"  # Check every 10 minutes
   ```

   **Disconnected Mode** (No Hub connection):
   Leave `edamame_user`, `edamame_domain`, and `edamame_pin` empty. The service starts without a Hub account. It still downloads the published detection models and lists, and sends usage statistics and crash reports unless you turn them off with `usage_statistics: "off"` and `crash_reports: "off"`; for a daemon that opens no connection to EDAMAME's services, stop the service and use `background-start-disconnected` (see [Disconnected Background Mode](#4-disconnected-background-mode)).

   Keys missing from the file read as their defaults: the package creates the
   file from its template (`/usr/share/edamame_posture/edamame_posture.conf`)
   only when it is missing, and an upgrade never touches an existing one, so
   keys added by a later release (`llm_model`, `llm_base_url`, `bedrock_api_key`,
   `llm_region`, `mistral_api_key`) are simply
   absent until you add them. Since 2.0.3 the file is not a dpkg conffile, so
   an upgrade never stops at dpkg's configuration-file question (up to 2.0.2
   it was, and `apt-get -y` or unattended-upgrades stopped there whenever the
   packaged file changed). `apt-get purge` removes it, with what the service
   keeps in root's home (`/root/.edamame`: the Hub credentials, the LLM key,
   the settings and the history); `apt-get remove` keeps both. The service wrapper
   hands the PIN to the daemon in `EDAMAME_PIN`, never on its command line.

4. **Start** the service:
   ```bash
   sudo systemctl start edamame_posture.service
   # or if you installed the deb package, the service has been automatically started and you need to restart it:
   sudo systemctl restart edamame_posture.service
   ```

5. **Verify** the service status:
   ```bash
   sudo systemctl status edamame_posture.service
   ```

#### Manual Linux Binary Installation
For other Linux distributions or portable installation:

1. **Download Binary**: From the Releases page, download the binary for your architecture. The `gnu` ones need `libpcap.so.0.8`, the name Debian and Ubuntu give the library; on Fedora, RHEL, openSUSE, Arch and Alpine take a `musl` one, which needs no library:
   - **x86_64 (64-bit)**: [edamame_posture-2.4.2-x86_64-unknown-linux-gnu](https://github.com/edamametechnologies/edamame_posture_cli/releases/download/v2.4.2/edamame_posture-2.4.2-x86_64-unknown-linux-gnu)
   - **i686 (32-bit)**: [edamame_posture-2.4.2-i686-unknown-linux-gnu](https://github.com/edamametechnologies/edamame_posture_cli/releases/download/v2.4.2/edamame_posture-2.4.2-i686-unknown-linux-gnu)
   - **aarch64 (ARM 64-bit)**: [edamame_posture-2.4.2-aarch64-unknown-linux-gnu](https://github.com/edamametechnologies/edamame_posture_cli/releases/download/v2.4.2/edamame_posture-2.4.2-aarch64-unknown-linux-gnu)
   - **armv7 (ARM 32-bit)**: [edamame_posture-2.4.2-armv7-unknown-linux-gnueabihf](https://github.com/edamametechnologies/edamame_posture_cli/releases/download/v2.4.2/edamame_posture-2.4.2-armv7-unknown-linux-gnueabihf)
   - **x86_64 (64-bit), static (musl)**: [edamame_posture-2.4.2-x86_64-unknown-linux-musl](https://github.com/edamametechnologies/edamame_posture_cli/releases/download/v2.4.2/edamame_posture-2.4.2-x86_64-unknown-linux-musl)
   - **aarch64 (ARM 64-bit), static (musl)**: [edamame_posture-2.4.2-aarch64-unknown-linux-musl](https://github.com/edamametechnologies/edamame_posture_cli/releases/download/v2.4.2/edamame_posture-2.4.2-aarch64-unknown-linux-musl)

2. **Install Binary**: Extract if needed and place the edamame_posture binary into a directory in your PATH (such as `/usr/local/bin`). For example:
```bash
chmod +x edamame_posture-2.4.2-x86_64-unknown-linux-gnu
sudo mv edamame_posture-2.4.2-x86_64-unknown-linux-gnu /usr/local/bin/edamame_posture
```

### macOS

#### PKG Installation (Recommended)
The recommended way to install on macOS is via the signed and notarized `.pkg`, which includes the Endpoint Security provisioning profile required for full functionality:

```bash
# Via Homebrew cask (installs the .pkg automatically)
# Fully-qualified name self-trusts the EDAMAME tap (Homebrew 6.0.0 Tap Trust)
brew install --cask edamametechnologies/tap/edamame-posture

# Verify installation
edamame_posture --help
```

Or download the `.pkg` directly from the [releases page](https://github.com/edamametechnologies/edamame_posture_cli/releases):
```bash
sudo installer -pkg edamame-posture-macos-VERSION.pkg -target /
```

To update to the latest version:
```bash
brew update
brew upgrade --cask edamametechnologies/tap/edamame-posture
```

#### No raw macOS binary
From 2.0.3 there is no raw macOS binary to download: EDAMAME Posture runs on macOS only from its PKG. The binary carries the Endpoint Security entitlement, which macOS honours only with the provisioning profile embedded in the PKG's app bundle; run bare it is killed at launch (SIGKILL, exit 137). The debug build is published as a PKG too (`edamame-posture-macos-VERSION-debug.pkg`), and the installer script installs the PKG (the debug PKG with `--debug-build`) even with `--force-binary`.

### Windows

#### Chocolatey Installation (Recommended)
The easiest way to install on Windows is via Chocolatey:

```powershell
# Install EDAMAME Posture
choco install edamame-posture

# Verify installation
edamame_posture get-core-version
```

To update to the latest version:
```powershell
choco upgrade edamame-posture
```

**Note**: You still need to install [Npcap](https://npcap.com/#download) separately for traffic capture functionality.

#### Windows Manual Binary Installation
For a manual installation on Windows:

1. **Download** the Windows binary:
   - [edamame_posture-2.4.2-x86_64-pc-windows-msvc.exe](https://github.com/edamametechnologies/edamame_posture_cli/releases/download/v2.4.2/edamame_posture-2.4.2-x86_64-pc-windows-msvc.exe)

2. **Install Npcap** (Required for traffic capture feature):
   - Install [Npcap](https://npcap.com/#download), the packet capture library from the Nmap team

3. **Add to PATH** (Optional but recommended):
   - Rename the downloaded file to `edamame_posture.exe`
   - Move it to a permanent location (e.g., `C:\Program Files\EDAMAME\`)
   - Add that location to your system PATH

4. **Run** a quick command to verify installation:
   ```cmd
   edamame_posture get-core-version
   ```
Note: Some commands require administrator privileges. Right-click on Command Prompt and select "Run as administrator" when needed or install Git Bash and use the provided sudo in an Administrator elevated terminal.

### Fleet Deployment (MDM)

To roll EDAMAME Posture out to many machines, use your MDM as the delivery channel: [auto_provisioning](https://github.com/edamametechnologies/auto_provisioning) has install scripts, configuration profiles and guides (Intune, ConfigMgr, Jamf, Kandji, Mosyle, Workspace ONE, Ansible) that install the standard release binaries and packages with the Hub enrollment and LLM settings preconfigured, and verify downloads against the release's signed `SHA256SUMS`. The MDM only delivers and configures EDAMAME; EDAMAME itself never takes control of the device.

## Usage
Once installed, EDAMAME Posture is invoked via the `edamame_posture` command. Most commands will require administrator (root) privileges to run effectively. You can use `--help` on any subcommand to get more details.

### Common Commands
- **score**: Evaluate the current system security posture and output a score along with a summary of detected issues. This is a read-only check; it does not change system state. Use this regularly to gauge your security status.
- **remediate**: Automatically fix common security issues that have been detected. This may enable OS security features, adjust configurations, or apply patches as feasible. Always review what remediations are performed (the tool will log them) – it addresses issues that have known safe fixes.
- **dismiss-device** `<IP_ADDRESS>` / **dismiss-device-port** `<IP_ADDRESS>` `<PORT>`: Mark an entire device (or a single port) as intentionally allowed. These commands add the relevant dismiss rules so future network scans treat the traffic as expected—ideal when you intentionally allow a service but still want posture reporting for everything else.
- **dismiss-session** `<SESSION_UID>` / **dismiss-session-process** `<SESSION_UID>`: Silence a specific network session or every future session spawned by the same process. Use these commands after reviewing agentic/Slack summaries to acknowledge expected but noisy connections.
- **background-divergence-dismiss** `<FINDING_KEY>` / **background-divergence-undismiss** `<FINDING_KEY>`: Dismiss or restore divergence evidence by finding key. Use when Slack/Telegram alerts indicate a divergence finding; the finding key is shown in the notification. Since core 1.9.1 a dismissal is a `Finding`-scope dismissal rule (`agentic_dismiss_with_scope`) and a restore removes that rule; evidence quieted by a broader rule is left alone and named, so it is restored explicitly with `background-agentic-remove-dismissal-rule <RULE_ID>`.
- **background-attack-pattern-adjudication-mode** / **vulnerability-adjudication-mode** `<auto|llm|advisory|deterministic>`: Set how the detector publishes without the LLM adjudicator (withhold, deterministic fallback, or never consult it); persisted. **background-divergence-adjudication-mode** / **divergence-adjudication-mode** `<auto|llm|deterministic>` does the same for the divergence engine.
- **background-attack-pattern-status** / **vulnerability-status** `[--fail-on-findings [--since <RFC3339>]]`: Display runtime attack pattern detector status. Use `--fail-on-findings` in CI/CD to return a non-zero exit code when active runtime vulnerability findings exist; `--since` limits that to findings first seen at or after the given time (a CI job's start), see below. The gate consumes `active_alertable_findings` (HIGH/CRITICAL severity only) so LOW-severity ambient findings (e.g. CI bootstrappers running from `/tmp/`, build scripts writing benign `.log` artifacts) stay visible in the dashboard without by themselves failing the run. Older daemons that predate this counter fall back to the raw `active_findings` total. The gate does not require an LLM, but an LLM is recommended for CI/security use because adjudication and suppression reduce noise and improve alert text.
- **background-attack-pattern-dismiss** `<FINDING_KEY>` / **background-attack-pattern-undismiss** `<FINDING_KEY>`: Dismiss or restore vulnerability findings by finding key. Same rule semantics as the divergence pair since core 1.9.1: dismiss creates a `Finding`-scope rule, undismiss removes it, and a broader covering rule is named rather than removed.
- **check-policy** `<min_score>` `"<threat_ids>"` `"[tag_prefixes]"`: Check whether the system meets a specified security policy. You provide a minimum score threshold, a comma-separated list of critical threat IDs to ensure are not present (or have specific states), and optional tag prefixes for compliance frameworks. This command exits with code 0 if the policy is met, or non-zero if not met (making it perfect for CI gating).
- **check-policy-for-domain** `<domain>` `<policy_name>`: Similar to check-policy, but retrieves the policy requirements from EDAMAME Hub for the given domain and policy name. This allows centralized policies to be enforced on the local machine. Requires that the machine is enrolled (or at least has a policy cached) for that domain.
- **start** `--user <USER>` `--domain <DOMAIN>` `--pin <PIN>` | `--pin-file <PATH>` | `EDAMAME_PIN` `[--device-id <ID>]` `[--network-scan]` `[--packet-capture]` `[--whitelist <NAME>]` `[--fail-on-whitelist]` `[--fail-on-blacklist]` `[--fail-on-findings]` `[--include-local-traffic]` `[--cancel-on-violation]` `[--llm-api-key <KEY>]` `[--agentic-mode <MODE>]` `[--agentic-provider <PROVIDER>]` `[--agentic-interval <SECONDS>]` `[--agent-kill-switch-policy <MODE>]` `[--agent-kill-switch-attacks <MODE>]` `[--name-lookup <WHO>]` `[--no-usage-statistics]` `[--no-crash-reports]`: Start continuous monitoring and conditional access control. Typically run as a background service or daemon. You must supply your Hub user/email, domain, and one-time PIN (from Hub) to register the device session. Optional flags enable LAN scanning, packet capture, whitelist enforcement, live vulnerability-finding enforcement, local traffic inclusion, AI Assistant automation (with EDAMAME Portal LLM via `--llm-api-key` or BYOLLM), pipeline cancellation on violations, and the agent kill switch (`off`, `warn` or `enforce` for each trigger, see [Agent Kill Switch](#5-agent-kill-switch)). This will keep running until stopped and enforce policy/network rules in real-time (e.g., locking down access if posture degrades or active vulnerability findings appear).
- **background-start-disconnected** `[--network-scan]` `[--packet-capture]` `[--whitelist <NAME>]` `[--fail-on-whitelist]` `[--fail-on-blacklist]` `[--fail-on-findings]` `[--include-local-traffic]` `[--cancel-on-violation]` `[--llm-api-key KEY]` `[--agentic-mode MODE]` `[--agentic-provider PROVIDER]` `[--agentic-interval SECONDS]` `[--agent-kill-switch-policy MODE]` `[--agent-kill-switch-attacks MODE]` `[--name-lookup WHO]` `[--no-usage-statistics]` `[--no-crash-reports]`: Start the background monitoring in a local-only mode: no connection to EDAMAME's services (Hub, usage events, error reports, downloads of models and lists), only to the AI provider and the messaging you set (2.4.3; see [Disconnected Background Mode](#4-disconnected-background-mode)). Combine `--network-scan` for LAN discovery with `--packet-capture` when you need traffic capture + whitelist enforcement. `--fail-on-whitelist` does not need `--whitelist` (2.3.5): the live check reads the whitelist the daemon has loaded, including one set later. Optional flags enable whitelist/blacklist/vulnerability-finding enforcement with failure conditions, local traffic inclusion, pipeline cancellation on violations, AI Assistant mode (`auto`/`analyze`/`off`/`disabled`), provider selection (`edamame`, `claude`, `openai`, `ollama`, `bedrock`, `mistral`, `none`), and processing interval. For AI, set the `EDAMAME_LLM_API_KEY` environment variable, or name a file that holds the key with `--llm-api-key-file` (2.4.3; see [The API key in a file](#the-api-key-in-a-file)); `--llm-api-key` works too. This is useful for CI runners or standalone usage where you want monitoring without cloud integration. This process runs until killed; typically you'd run it in a screen/tmux or as a service.
- **get-sessions** `--fail-on-whitelist` `--fail-on-blacklist` `--fail-on-anomalous` `[--since <RFC3339>]` `--zeek-format` `--include-local-traffic`: Report network sessions from the background process. Use the `--fail-on-*` flags to cause a non-zero exit code when violations are detected, optionally format output as Zeek, and include local traffic if desired. Returns exit code 0 when no fatal violations are detected. `--fail-on-whitelist` checks the whitelist active in the daemon: with none active there is nothing to check, and an active whitelist whose capture is not running exits 2 (its conformance cannot be certified). With any `--fail-on-*` flag the command first asks the daemon for a capture pass (up to 30 s); a daemon that cannot run one adds a line on stderr and the checks read the sessions of its last pass. `--fail-on-anomalous` passes while the anomaly model still warms up and says so on stderr. `--fail-on-blacklist` and `--fail-on-anomalous` read the sessions the daemon holds, including those it saw before the capture stopped, and exit 1 when there is one; with none held, they exit 2 when the capture is not running or the daemon does not answer their check: such sessions cannot be ruled out. When the checks disagree, a violation wins: exit 1 when any check found a violation, else 2 when any check could not be certified. `--since <RFC3339>` (with a `--fail-on-*` flag) scopes the checks to one CI job: only the sessions last active at or after that time fail them; older sessions are printed as warnings, and a session without a readable last activity counts. A `--since` that is not an RFC 3339 date-time, or is in the future, exits 3.
- **flodbadd**: Perform a quick scan of the local network (LAN) to identify other devices on your subnet. This can reveal potential rogue devices or just provide situational awareness. It lists IP addresses and basic host info for devices it can detect.
- **request-signature**: Generate a security posture signature for the current device state. The output is a cryptographic signature (token) that represents the current posture (including all threat checks and scores). This signature can be stored or embedded (for example, in a Git commit message) as proof of posture at a point in time.
- **get-last-report-signature**: If the background process (start or background-start-disconnected) is running, this command fetches the most recently generated posture signature from that background monitor. This is useful to avoid generating a new one if one was already produced at the end of a build or a scheduled interval.
- **request-report**: Generate a full security report of the current system. This might output a file (e.g., PDF or JSON) containing the detailed posture assessment, including all findings and the signature. The report is signed so it can be verified later. Use this when you need to provide evidence of compliance or for auditing purposes.
- **create-custom-whitelists**: Outputs the current active whitelist definitions in JSON format to stdout. You can redirect this to a file to use as a base for a custom whitelist. This is often run at the end of a "learning mode" pipeline to capture allowed endpoints observed.
- **set-custom-whitelists** `"<json_string>"`: Loads a custom whitelist from a JSON string (or file content). Use this to apply a tailored whitelist (perhaps one created and edited from create-custom-whitelists) before running get-sessions. In practice, you might store a whitelist file in your repo and then do: `edamame_posture set-custom-whitelists "$(cat whitelist.json)"` to load it. The custom whitelist will override the default for the remainder of the session. *Requires admin privileges*. The JSON is checked first: a malformed JSON, an unknown field, no whitelist named `custom_whitelist`, or an `extends` parent the JSON does not define is refused with a non-zero exit code, and the active whitelist stays.
- **set-custom-whitelists-from-file** `<file_path>`: Loads a custom whitelist directly from a JSON file. This is more convenient than the string version when you have whitelist configuration files: `edamame_posture set-custom-whitelists-from-file whitelist.json`. Same checks and exit codes as set-custom-whitelists.
- **set-whitelist** `<WHITELIST_NAME>`: Enforces a named whitelist (`github_ubuntu`, `github_macos`, `github_windows`, `github`, `builder`, `edamame`, or `custom_whitelist` once one is loaded) in the background process; an empty name turns whitelist checks off. *Requires admin privileges*. An unknown name exits 3 and lists the names that exist; the daemon then enforces it as an empty list, so every egress session is non-conforming.
- **evaluate-custom-whitelists-from-file** `<file_path>` `[--since <RFC3339>]` `[--json]`: Checks the egress sessions the background process observed against the custom whitelist in a file, not the one the daemon has loaded, so a CI job is checked against its own reviewed list. `--since` keeps the sessions active at or after that time (for example the job's start on a runner that outlives jobs). Prints each session outside the whitelist and why (or the JSON result with `--json`). Exit codes: `0` all sessions conform, `1` some do not, `2` nothing could be checked (capture not running, daemon error), `3` the file does not load.
- **augment-custom-whitelists-from-file** `<file_path>` `[--since <RFC3339>]`: Prints, as JSON, the custom whitelist in the file plus an entry for every observed egress session outside it (`whitelist`, `added`, `evaluated`, `non_conforming`). The file is the base, never the daemon's live whitelist. Exit codes: `2` nothing could be observed, `3` the file does not load.
- **set-custom-blacklists-from-file** `<file_path>`: Loads a custom blacklist directly from a JSON file, similar to the whitelist file command.
- **merge-custom-whitelists-from-files** `<file1>` `<file2>`: Merges two whitelist JSON files into one consolidated whitelist, outputting the result to stdout. This is useful for combining base whitelists with environment-specific additions.
- **compare-custom-whitelists** `<whitelist_json_1>` `<whitelist_json_2>`: Compares two whitelist JSON strings and outputs the percentage of the second whitelist's entries that allow something the first one's do not. Exits 3 when a whitelist does not parse, and 2 when the comparison fails for another reason (nothing is printed as a percentage then). Useful for reviewing how much a whitelist changed.
- **compare-custom-whitelists-from-files** `<file1>` `<file2>`: Compares two whitelist JSON files the same way. Exits 3 when a file does not parse, and 2 when the comparison fails for another reason.
- **get-anomalous-sessions** `[ZEEK_FORMAT]`: Display only anomalous network connections detected by the NBAD system. Returns non-zero exit code if anomalous sessions are found.
- **get-blacklisted-sessions** `[ZEEK_FORMAT]`: Display only blacklisted network connections. Returns non-zero exit code if blacklisted sessions are found.

### All Available Commands
For completeness, here is a list of EDAMAME Posture CLI subcommands with detailed information:

- **score** (alias for **get-score**) – Assess and output the security posture score and summary of issues. *Requires admin privileges*.
- **remediate** (alias for **remediate-all-threats**) – Apply recommended fixes to improve security posture (skips remote login and local firewall by default). *Requires admin privileges*.
- **remediate-all-threats-force** – Apply all fixes including those that could lock you out of the system (use with caution). *Requires admin privileges*.
- **remediate-threat** `<THREAT_ID>` – Remediate a specific threat by its threat ID. *Requires admin privileges*. Returns non-zero exit code if remediation fails.
- **dismiss-device** `<IP_ADDRESS>` – Dismiss every observed port on a device. Useful when you intentionally allow traffic from a host but still want other network violations to surface. *Requires admin privileges*.
- **dismiss-device-port** `<IP_ADDRESS>` `<PORT>` – Dismiss a single device port instead of the entire host. *Requires admin privileges*.
- **dismiss-session** `<SESSION_UID>` – Dismiss a specific session UID (as shown in `get-sessions` or agentic reports) so future runs treat it as expected. *Requires admin privileges*.
- **dismiss-session-process** `<SESSION_UID>` – Dismiss all future sessions spawned by the process behind the given session UID. *Requires admin privileges*.
- **rollback-threat** `<THREAT_ID>` – Roll back remediation for a specific threat by its threat ID. *Requires admin privileges*. Returns non-zero exit code if invalid parameters.
- **list-threats** – List all threat names available in the system. *Requires admin privileges*.
- **get-threat-info** `<THREAT_ID>` – Get detailed information about a specific threat. *Requires admin privileges*.
- **flodbadd** – Scan local network for connected devices. *Requires admin privileges*.
- **capture** `[SECONDS]` `[WHITELIST_NAME]` `[ZEEK_FORMAT]` `[LOCAL_TRAFFIC]` – Capture network traffic for a specified duration. *Requires admin privileges*.
- **check-policy** `<MINIMUM_SCORE>` `"<THREAT_IDS>"` `"[TAG_PREFIXES]"` – Local policy compliance check. *Requires admin privileges*. Returns non-zero exit code if policy not met.
- **check-policy-for-domain** `<DOMAIN>` `<POLICY_NAME>` – Policy check against a Hub-defined domain policy. *Requires admin privileges*. Returns non-zero exit code if policy not met.
- **check-policy-for-domain-with-signature** `"<SIGNATURE>"` `<DOMAIN>` `<POLICY_NAME>` – Verify a stored posture signature against a domain policy (for historical verification).
- **start** (alias for **background-start**) `--user <USER>` `--domain <DOMAIN>` `--pin <PIN>` | `--pin-file <PATH>` | `EDAMAME_PIN` `[--device-id <ID>]` `[--network-scan]` `[--packet-capture]` `[--whitelist <NAME>]` `[--fail-on-whitelist]` `[--fail-on-blacklist]` `[--fail-on-findings]` `[--include-local-traffic]` `[--cancel-on-violation]` `[--llm-api-key <KEY>]` `[--agentic-mode <MODE>]` `[--agentic-provider <PROVIDER>]` `[--agentic-interval <SECONDS>]` `[--agent-kill-switch-policy <MODE>]` `[--agent-kill-switch-attacks <MODE>]` `[--name-lookup <WHO>]` `[--no-usage-statistics]` `[--no-crash-reports]` – Start continuous monitoring and Hub integration as a background daemon. *Requires admin privileges*.
- **foreground-start** – Start continuous monitoring in the foreground (used by systemd services). Accepts the same flags as `background-start` for device labeling, network configuration, and AI assistant behavior. *Requires admin privileges*.
- **background-start-disconnected** `[--network-scan]` `[--packet-capture]` `[--whitelist <NAME>]` `[--fail-on-whitelist]` `[--fail-on-blacklist]` `[--fail-on-findings]` `[--include-local-traffic]` `[--cancel-on-violation]` `[--llm-api-key <KEY>]` `[--agentic-mode MODE]` `[--agentic-provider PROVIDER]` `[--agentic-interval SECONDS]` `[--agent-kill-switch-policy MODE]` `[--agent-kill-switch-attacks MODE]` `[--name-lookup WHO]` `[--no-usage-statistics]` `[--no-crash-reports]` – Start continuous monitoring in offline mode, without a connection to EDAMAME's services. *Requires admin privileges*.
- **stop** (alias for **background-stop**) – Stop a running background monitoring process.
- **status** (alias for **background-status**) – Check the status of the background monitoring process.
- **agent-kill-switch-status** (alias for **background-agent-kill-switch-status**) – Print the agent kill switch's status from the background process as JSON: the modes as set and in force, the agents the AI policy names, the last stops. Exits 0; non-zero when no background process answers. See [Agent Kill Switch](#5-agent-kill-switch).
- **get-privacy** (alias for **background-get-privacy**) – Show what the running daemon shares: usage statistics, crash reports, and which details of the AI checks go to EDAMAME Hub, with who decided it. Exits non-zero when no background process answers. See [Usage Statistics and Crash Reports](#usage-statistics-and-crash-reports) and [What is Shared with the Hub about AI Agents](#what-is-shared-with-the-hub-about-ai-agents).
- **agent-quarantine-release-all** – Make every program the agent kill switch quarantined runnable again, and on Windows start again the background services that ended with a stopped agent. Requires admin privileges (an ordinary account releases only what a daemon it runs itself quarantined, and the command then exits non-zero); needs no background process. Exits non-zero when a program is left. See [Quarantine](#quarantine).
- **logs** (alias for **background-logs**) – Display logs from the background process.
- **get-sessions** (alias for **background-get-sessions**) `--fail-on-whitelist` `--fail-on-blacklist` `--fail-on-anomalous` `[--since <RFC3339>]` – Report network sessions and optionally fail the command when violations are detected. Combine with `--zeek-format` or `--include-local-traffic` to adjust output. Returns exit code 0 when no fatal violations are detected, 1 when any selected fail-on condition is met (blacklisted or anomalous sessions the daemon saw before the capture stopped count), 2 when no condition is met and a selected check cannot be certified (`--fail-on-whitelist` with a whitelist active while the capture is not running; `--fail-on-blacklist` or `--fail-on-anomalous` with no such session held while the capture is not running, or when the daemon does not answer their check; a session list the daemon does not answer also exits 2), 3 when `--since` is not an RFC 3339 date-time or is in the future. With `--since`, only the sessions last active at or after it fail a check; older ones are printed as warnings. While the anomaly model still warms up, `--fail-on-anomalous` with no anomalous session held exits 0 and says on stderr that no session was judged yet. With any `--fail-on-*` flag the daemon runs a capture pass first (up to 30 s); when it cannot, one line on stderr says so and the exit code does not change.
- **get-exceptions** (alias for **background-get-exceptions**) `[ZEEK_FORMAT]` `[LOCAL_TRAFFIC]` – Report network sessions that don't conform to whitelist rules. Exits 0 whatever it finds (use `get-sessions --fail-on-whitelist` as a gate). With the packet capture not running it checks nothing, prints no session and says so on stderr: an empty output then does not mean every session conforms.
- **get-background-score** (alias for **background-score**) – Get the current security score from the background process.
- **create-custom-whitelists** (alias for **background-create-custom-whitelists**) – Output template or current whitelist JSON.
- **set-custom-whitelists** (alias for **background-set-custom-whitelists**) `"<WHITELIST_JSON>"` – Load custom whitelist rules from input JSON. *Requires admin privileges*. A whitelist the daemon refuses exits non-zero and the active whitelist stays.
- **set-custom-whitelists-from-file** (alias for **background-set-custom-whitelists-from-file**) `<WHITELIST_FILE>` – Load custom whitelist rules from a JSON file. *Requires admin privileges*.
- **create-and-set-custom-whitelists** (alias for **background-create-and-set-custom-whitelists**) – Create custom whitelists from current sessions and apply them in one step. *Requires admin privileges*.
- **set-whitelist** (alias for **background-set-whitelist**) `<WHITELIST_NAME>` – Enforce a named whitelist; an empty name turns whitelist checks off. *Requires admin privileges*. An unknown name exits 3.
- **evaluate-custom-whitelists-from-file** (alias for **background-evaluate-custom-whitelists-from-file**) `<WHITELIST_FILE>` `[--since <RFC3339>]` `[--json]` – Check the observed egress sessions against the custom whitelist in a file. Exit 0: all conform; 1: some do not; 2: nothing could be checked; 3: the file does not load.
- **augment-custom-whitelists-from-file** (alias for **background-augment-custom-whitelists-from-file**) `<WHITELIST_FILE>` `[--since <RFC3339>]` – Print the file's whitelist plus an entry for every observed egress session outside it, as JSON.
- **set-custom-blacklists** (alias for **background-set-custom-blacklists**) `"<BLACKLIST_JSON>"` – Load custom blacklist rules from input JSON.
- **set-custom-blacklists-from-file** (alias for **background-set-custom-blacklists-from-file**) `<BLACKLIST_FILE>` – Load custom blacklist rules from a JSON file.
- **get-anomalous-sessions** (alias for **background-get-anomalous-sessions**) `[ZEEK_FORMAT]` – Display only anomalous network connections detected by the NBAD system. Returns non-zero exit code if anomalous sessions are found.
- **get-blacklisted-sessions** (alias for **background-get-blacklisted-sessions**) `[ZEEK_FORMAT]` – Display only blacklisted network connections. Returns non-zero exit code if blacklisted sessions are found.
- **get-blacklists** (alias for **background-get-blacklists**) – Get the current blacklists from the background process.
- **get-whitelists** (alias for **background-get-whitelists**) – Get the current whitelists from the background process.
- **get-whitelist-name** (alias for **background-get-whitelist-name**) – Get the name of the current active whitelist from the background process.
- **mcp-generate-psk** – Generate a cryptographically secure 32-character PSK for MCP server authentication.
- **mcp-start** `[PORT]` `[PSK]` `[--all-interfaces]` – Start MCP server for external AI clients (e.g., Claude Desktop). Port defaults to 3000. If PSK not provided, one is auto-generated. By default, binds to localhost only; use `--all-interfaces` to listen on all network interfaces.
- **mcp-stop** – Stop the running MCP server.
- **mcp-status** – Check MCP server status (running/stopped, port, URL).
- **background-divergence-dismiss** (alias **divergence-dismiss**) `<FINDING_KEY>` – Dismiss divergence evidence by finding key. Communicates with the running daemon. Use when Slack/Telegram alerts indicate a divergence finding; the finding key is shown in the notification.
- **background-divergence-undismiss** (alias **divergence-undismiss**) `<FINDING_KEY>` – Restore previously dismissed divergence evidence.
- **background-divergence-reset-suppressions** (alias **divergence-reset-suppressions**) – Reset all divergence suppressions.
- **background-attack-pattern-adjudication-mode** (alias **vulnerability-adjudication-mode**) `<auto|llm|advisory|deterministic>` – Set how the attack pattern detector publishes without the LLM adjudicator. Persisted with the daemon's agentic config.
- **background-divergence-adjudication-mode** (alias **divergence-adjudication-mode**) `<auto|llm|deterministic>` – Set whether the divergence engine consults the LLM.
- **background-attack-pattern-status** (alias **vulnerability-status**) `[--fail-on-findings [--since <RFC3339>]]` – Display runtime attack pattern detector status. With `--fail-on-findings`, returns non-zero when `active_alertable_findings` (HIGH/CRITICAL severity, non-dismissed) is greater than zero, making it suitable as a CI/CD stop-on-vulnerability gate. LOW-severity findings (ambient lineage from CI bootstrappers, benign temp `.log`/`.txt` writes, etc.) still appear in `active_findings` for dashboard visibility but do not by themselves trip the gate. Older daemons that predate the alertable counter fall back to `active_findings`. `--since <RFC3339>` scopes the gate to one CI job: on a persistent runner the daemon and its finding history outlive the job, so only findings first seen at or after that time (each finding's `first_detected`, reported since 2.0.3) fail it, and older active findings are printed as warnings with their first-seen time; nothing is dismissed, and a finding without a first-seen time counts. The daemon's live gate (`--fail-on-findings --cancel-on-violation`) applies the same rule from the job's setup time when it inherited `EDAMAME_POSTURE_SETUP_TIME` (edamame_posture_action exports it), otherwise from the daemon's own start. No LLM is required for raw findings, but LLM configuration is recommended for adjudication, suppression, and clearer alerts.
- **background-attack-pattern-dismiss** (alias **vulnerability-dismiss**) `<FINDING_KEY>` – Dismiss vulnerability finding by finding key.
- **background-attack-pattern-undismiss** (alias **vulnerability-undismiss**) `<FINDING_KEY>` – Restore previously dismissed vulnerability finding.
- **background-attack-pattern-reset-suppressions** (alias **vulnerability-reset-suppressions**) – Reset all vulnerability suppressions.
- **background-attack-pattern-finding-details** (alias **attack-pattern-finding-details**) `<FINDING_KEY>` – Print one finding as JSON with the detector input it was graded from, whichever detector pass raised it; credentials in command lines are redacted. Exits 3 when the daemon holds no finding with this key.
- **request-signature** – Generate a cryptographic signature of current posture. *Requires admin privileges*.
- **get-last-report-signature** (alias for **background-last-report-signature**) – Retrieve the last posture signature from the background service.
- **request-report** `<EMAIL>` `<SIGNATURE>` – Generate a full security report. Returns non-zero exit code for invalid signature parameter.
- **get-core-info** – Retrieve core system information.
- **get-device-info** – Retrieve detailed device information. *Requires admin privileges*.
- **get-system-info** – Get system information. *Requires admin privileges*.
- **get-core-version** – Get the core version of EDAMAME Posture.
- **get-tag-prefixes** – Retrieve threat model tag prefixes. *Requires admin privileges*.
- **augment-custom-whitelists** – Augment the current custom whitelist locally using current whitelist exceptions. Outputs JSON to stdout. *Requires admin privileges*.
- **merge-custom-whitelists** `<WHITELIST_JSON_1>` `<WHITELIST_JSON_2>` – Merge two custom whitelist JSON strings into one consolidated whitelist.
- **merge-custom-whitelists-from-files** `<WHITELIST_FILE_1>` `<WHITELIST_FILE_2>` – Merge two custom whitelist JSON files into one consolidated whitelist.
- **compare-custom-whitelists** `<WHITELIST_JSON_1>` `<WHITELIST_JSON_2>` – Compare two custom whitelist JSON strings and output percentage difference. Exits 3 when a whitelist does not parse, and 2 when the comparison fails for another reason.
- **compare-custom-whitelists-from-files** `<WHITELIST_FILE_1>` `<WHITELIST_FILE_2>` – Compare two custom whitelist JSON files and output percentage difference. Exits 3 when a file does not parse, and 2 when the comparison fails for another reason.
- **request-pin** `<USER>` `<DOMAIN>` – Request a PIN for domain connection. Returns non-zero exit code for invalid parameters.
- **wait-for-connection** (alias for **background-wait-for-connection**) `[TIMEOUT]` – Wait for connection of the background process with optional timeout. Exits 4 at the timeout, and 3 at once, with the Hub's reason, when the Hub refuses the report for a reason that does not pass by itself.
- **completion** `<SHELL>` – Generate shell completion scripts for various shells (bash, zsh, fish, etc.).
- **help** – Show general help or help for a specific subcommand (e.g., `edamame_posture check-policy --help`).

Each command may have additional options and flags; run `edamame_posture <command> --help` for detailed usage information on that command. Commands marked with *Requires admin privileges* need to be run with elevated permissions (sudo on Linux/macOS, Run as Administrator on Windows).

## AI Assistant for Automated Security Management

EDAMAME Posture includes a **Security assistant** that provides automated remediation for posture checks, runtime monitoring, and findings. The AI assistant can automatically process security todos using LLM (Large Language Model) analysis, reducing manual security work while maintaining safety.

### Background Daemon Integration (Recommended)

The AI Assistant runs continuously as part of the background daemon, automatically processing security todos at regular intervals.

#### Starting with AI Assistant

```bash
# Basic syntax
edamame_posture start \
  --user <USER> \
  --domain <DOMAIN> \
  --pin <PIN> \
  [--device-id <DEVICE_ID>] \
  [--network-scan] \
  [--packet-capture] \
  [--whitelist <NAME>] \
  [--fail-on-whitelist] \
  [--fail-on-blacklist] \
  [--fail-on-findings] \
  [--include-local-traffic] \
  [--cancel-on-violation] \
  [--agentic-mode MODE] \
  [--agentic-provider PROVIDER] \
  [--agentic-interval SECONDS] \
  [--agent-kill-switch-policy MODE] \
  [--agent-kill-switch-attacks MODE] \
  [--name-lookup WHO] \
  [--no-usage-statistics] \
  [--no-crash-reports]
```

**Agentic Parameters:**
- `AGENTIC_MODE`: `auto`, `analyze`, or `disabled` (default: `disabled`)
- `AGENTIC_PROVIDER`: `edamame`, `claude`, `openai`, `ollama`, `bedrock`, `mistral`, or `none`
- `AGENTIC_INTERVAL`: Interval in seconds between processing runs (default: `3600`)
- `--agent-kill-switch-policy` / `--agent-kill-switch-attacks` `MODE`: `off`, `warn` or `enforce`, and for the policy trigger also `quarantine` (not given: the stored setting is left as it is). See [Agent Kill Switch](#5-agent-kill-switch)

**Network Parameters:**
- `--name-lookup` `WHO`: `public`, `system` or `none` (not given: the stored setting is left as it is). See [Who Names the Network Addresses](#who-names-the-network-addresses)

**Privacy Parameters:**
- `--no-usage-statistics`, `--no-crash-reports`: send EDAMAME no usage statistics, or no crash report (both are sent by default). See [Usage Statistics and Crash Reports](#usage-statistics-and-crash-reports)

**Note:** CLI/daemon context supports `auto` (execute) and `analyze` (analyze & recommend without execution) in addition to `disabled`. The `semi` and `manual` modes still require interactive confirmation and remain exclusive to the GUI app (edamame_security).

#### Example: Automatic Mode with Claude

```bash
# Configure LLM via environment variable
export EDAMAME_LLM_API_KEY=sk-ant-...

# Start daemon with AI Assistant
edamame_posture start \
  --user myuser \
  --domain example.com \
  --pin 123456 \
  --network-scan \
  --packet-capture \
  --agentic-mode auto \
  --agentic-provider claude \
  --cancel-on-violation \
  --agentic-interval 300

# The AI will:
# - Monitor security todos continuously
# - Process them automatically every 5 minutes
# - Auto-resolve safe/low-risk items immediately
# - Escalate high-risk or complex items for manual review (logged in background-logs)
```

#### Example: Analyze Mode (Recommendations Only)

```bash
# Configure LLM via environment variable
export EDAMAME_LLM_API_KEY=sk-ant-...

# Start daemon in analyze mode
edamame_posture start \
  --user myuser \
  --domain example.com \
  --pin 123456 \
  --network-scan \
  --packet-capture \
  --agentic-mode analyze \
  --agentic-provider claude \
  --cancel-on-violation \
  --agentic-interval 600

# The AI will:
# - Review todos using the LLM every 10 minutes
# - Record decisions as "requires confirmation" without executing
# - Post the same Slack summaries as auto mode (actions + escalations)
# - Leave execution to a later manual approval step
```

#### Example: Slack Notifications

```bash
# Configure LLM via environment variable
export EDAMAME_LLM_API_KEY=sk-ant-...

# Configure Slack bot and channels (use channel IDs such as C01234567)
export EDAMAME_AGENTIC_SLACK_BOT_TOKEN="xoxb-your-slack-bot-token"
export EDAMAME_AGENTIC_SLACK_ACTIONS_CHANNEL="C01234567"
export EDAMAME_AGENTIC_SLACK_ESCALATIONS_CHANNEL="C07654321"  # Optional

# Start daemon
edamame_posture start \
  --user myuser \
  --domain example.com \
  --pin 123456 \
  --network-scan \
  --packet-capture \
  --agentic-mode auto \
  --agentic-provider claude \
  --cancel-on-violation \
  --agentic-interval 300

# The AI will:
# - Monitor security todos continuously
# - Process them automatically every 5 minutes
# - Auto-resolve safe/low-risk items immediately
# - Escalate high-risk or complex items for manual review (logged in background-logs)
# - Post summaries to your Slack channels (actions + escalations)
```

> Tip: If you only want alerts on failures, omit `EDAMAME_AGENTIC_SLACK_ACTIONS_CHANNEL` and set `EDAMAME_AGENTIC_SLACK_ESCALATIONS_CHANNEL` only.

#### Example: Local Privacy Mode with Ollama

```bash
# Setup Ollama (one-time)
brew install ollama
ollama serve &
ollama pull llama4

# Start with local LLM (no API calls, zero cost)
edamame_posture start \
  --user myuser \
  --domain example.com \
  --pin 123456 \
  --network-scan \
  --packet-capture \
  --agentic-mode auto \
  --agentic-provider ollama \
  --cancel-on-violation \
  --agentic-interval 300
```

### AI Assistant Modes

| Mode | Behavior | Best For |
|------|----------|----------|
| **auto** ⭐ | Automatically processes and resolves safe/low-risk todos; escalates high-risk items | CI/CD pipelines, development workstations, automated security management |
| **analyze** | Gathers LLM recommendations without executing changes; every decision is recorded as "requires confirmation" and posted to the actions Slack channel | Review workflows where humans approve actions, compliance-driven environments |
| **disabled** | No AI processing; all security items require manual review | When you want complete manual control |

**Note:** The GUI app (edamame_security) supports additional modes (`semi` and `manual`) that allow for user review before execution. These are not available in the CLI/daemon as there's no interactive UI for confirmation.

### LLM Provider Options

#### Claude (Anthropic) - Recommended ⭐
```bash
export EDAMAME_LLM_API_KEY=sk-ant-...
# Default model for background: claude-4-5-haiku (fast/cheap)
# Cost: ~$0.01 per run = ~$2.30/day with 5min interval
```

#### OpenAI
```bash
export EDAMAME_LLM_API_KEY=sk-proj-...
# Default model for background: gpt-6.1-terra
```

#### Amazon Bedrock
```bash
# A Bedrock API key (AWS console > Amazon Bedrock > API keys) works in the
# region it was created in; AWS_BEARER_TOKEN_BEDROCK is read when
# EDAMAME_LLM_API_KEY is not set, and AWS_REGION when EDAMAME_LLM_REGION is not.
export EDAMAME_LLM_API_KEY=ABSK...
export EDAMAME_LLM_REGION=eu-west-1
# The model: an inference profile or model id the key can call. Without it the
# daemon refuses to start the assistant and logs the models the key can call.
# At start the daemon calls the model once and logs Bedrock's reason if it
# refuses it (a model the key cannot call, an account not yet enabled for it).
export EDAMAME_LLM_MODEL=eu.anthropic.claude-sonnet-5-5
# Optional: one of the model's reasoning levels (default: the model's own)
export EDAMAME_LLM_REASONING_EFFORT=low
# Cost: billed by AWS to your account
```

#### Mistral AI
```bash
# A Mistral API key (console.mistral.ai > API keys); EDAMAME 2.3.4 and later.
# MISTRAL_API_KEY is read when EDAMAME_LLM_API_KEY is not set. The key goes to
# Mistral's API only: EDAMAME_LLM_BASE_URL is ignored.
export EDAMAME_LLM_API_KEY=your-mistral-api-key
# Optional: the model, by its id or one of its aliases (default:
# mistral-medium-latest). The daemon checks the key by listing the models it
# can call with tools; a model the list does not have is used as given. At
# start the daemon calls the model once and logs Mistral's reason if it
# refuses it.
export EDAMAME_LLM_MODEL=mistral-small-latest
# Optional: high, for a model that reasons (default: the model's own)
export EDAMAME_LLM_REASONING_EFFORT=high
# Cost: billed by Mistral to your account
```

#### Ollama (Local) - Privacy First
```bash
brew install ollama && ollama pull llama4
# No API key needed, runs locally
# Cost: $0 (requires local resources)
```

#### None - Rule-Based
```bash
# No LLM, conservative rule-based decisions
# Escalates most items for manual review
# Cost: $0
```

### Configuration Details

The AI Assistant configuration is passed to the background daemon through environment variables:

**Environment Variables:**
- `EDAMAME_LLM_API_KEY` - Your LLM API key (required for Claude/OpenAI/Bedrock/Mistral, not needed for Ollama)
- `EDAMAME_LLM_API_KEY_FILE` - A file that holds the LLM API key on its first line, read by the daemon itself (2.4.3). Also available as `--llm-api-key-file PATH`; see [The API key in a file](#the-api-key-in-a-file)
- `EDAMAME_LLM_MODEL` - Override default model (optional; required for Bedrock)
  - Default for Claude: `claude-4-5-haiku`
  - Default for OpenAI: `gpt-6.1-terra`
  - Default for Ollama: `llama4`
  - Bedrock: no default, the models depend on your account and region
  - Default for Mistral: `mistral-medium-latest`, or `mistral-large-latest` when your key's model list no longer has it
- `EDAMAME_LLM_BASE_URL` - Ollama base URL (optional, default: `http://localhost:11434`)
- `EDAMAME_LLM_REGION` - AWS region of the Bedrock API key (required for Bedrock; `AWS_REGION` / `AWS_DEFAULT_REGION` are read when unset)
- `EDAMAME_LLM_REASONING_EFFORT` - Reasoning level of the Bedrock or Mistral model (optional, default: the model's own)
- `EDAMAME_AGENTIC_SLACK_BOT_TOKEN` - Slack bot token used for direct notifications (required for Slack integration)
- `EDAMAME_AGENTIC_SLACK_ACTIONS_CHANNEL` - Slack channel ID for routine summaries (optional)
- `EDAMAME_AGENTIC_SLACK_ESCALATIONS_CHANNEL` - Slack channel ID for escalations/alerts (optional)
- `EDAMAME_TELEGRAM_BOT_TOKEN` - Telegram bot token for direct EDAMAME notifications (agentic + divergence) (optional)
- `EDAMAME_TELEGRAM_CHAT_ID` - Telegram chat ID for direct EDAMAME notifications (agentic + divergence) (optional)
- `EDAMAME_EXPORT_TO_PORTAL` - Export agentic action history to EDAMAME Portal (optional, default: false). Also available as `--export-to-portal` CLI flag.
- `EDAMAME_EXPORT_AI_FAILURE_DETAILS`, `EDAMAME_EXPORT_AI_DETAILS` - Which details of the AI checks are shared with EDAMAME Hub (optional, default: none). Also available as `--export-ai-failure-details` and `--export-ai-details`; see [What is Shared with the Hub about AI Agents](#what-is-shared-with-the-hub-about-ai-agents).
- `EDAMAME_USAGE_STATISTICS`, `EDAMAME_CRASH_REPORTS` - `off`: send EDAMAME no usage statistics, or no crash report (optional, default: on). They hold for every `edamame_posture` command. Also available as `--no-usage-statistics` and `--no-crash-reports` on the start commands; see [Usage Statistics and Crash Reports](#usage-statistics-and-crash-reports).

**How it works:**
1. Set environment variables in the shell before starting the daemon
2. The daemon process inherits these environment variables
3. The daemon reads the env vars and configures the LLM provider via `agentic_set_llm_config`
4. Config is stored in CoreManager state (in-memory, not persisted to disk)

If you deploy through the OpenClaw Lima provisioner (`lima/openclaw/setup/provision.sh`
in the internal `self_hosted` repository), these `EDAMAME_*`
notification variables are written to `/etc/edamame_llm.env` and injected into
the `edamame_posture` systemd service. OpenClaw's `ALERT_TO` and
`ALERT_CHANNEL` are separate defaults for the OpenClaw `send_alert` path.

**Security Notes:**
- API keys are stored in the daemon's environment and memory during runtime
- Keys are never written to disk or log files
- For production deployments, keep the key out of the environment with a file or a systemd credential, as below
- When the daemon stops, all credentials are cleared from memory

#### The API key in a file

With `EDAMAME_LLM_API_KEY_FILE` (or `--llm-api-key-file PATH`) the daemon reads
the key from the first line of a file (2.4.3), and only the path is in its
environment. `EDAMAME_LLM_API_KEY` keeps working; when both are set, the file
is what is read.

Only the daemon's account may have access to the file: on Linux and macOS it is
a file of that account (root) with mode `600` or `400`, on Windows one that the
Administrators or SYSTEM own and that nobody else can read. A start with any
other file, a link, or a file without a key ends with an error (exit code 3)
that names the file and never its content.

```bash
sudo install -m 600 /dev/null /etc/edamame_llm.key
sudoedit /etc/edamame_llm.key   # the key, on the first line
sudo edamame_posture background-start-disconnected --packet-capture \
  --agentic-mode analyze --agentic-provider edamame --llm-api-key-file /etc/edamame_llm.key
```

In a systemd unit of your own, a credential does the same:

```ini
[Service]
LoadCredential=llm-key:/etc/edamame_llm.key
Environment=EDAMAME_LLM_API_KEY_FILE=%d/llm-key
```



### Slack Notifications

The AI Assistant now posts updates directly to Slack using the `chat.postMessage` API—no custom webhooks required.

**Environment variables**
- `EDAMAME_AGENTIC_SLACK_BOT_TOKEN` *(required)* – Slack bot token that starts with `xoxb-`. Create a Slack app, grant it `chat:write` (and optionally `chat:write.public`), install it in your workspace, and copy the bot token.
- `EDAMAME_AGENTIC_SLACK_ACTIONS_CHANNEL` *(optional)* – Channel ID for routine summaries (actions + pending reviews). Leave empty to disable daily chatter.
- `EDAMAME_AGENTIC_SLACK_ESCALATIONS_CHANNEL` *(optional)* – Channel ID for escalations/alerts. If omitted, escalations are sent to the actions channel when one is configured.

Each Slack card now includes the exact `edamame_posture` command needed to reproduce or acknowledge the action (for example, `dismiss-session-process` for a noisy process or `remediate-threat` for a targeted fix). Copy/paste it into any terminal with the CLI installed to apply the same remediation the agent suggested.

> Channel IDs look like `C01234567`. In Slack, open the channel → *Channel details* → *More* → *Copy channel ID*.

**Setup example**

```bash
export EDAMAME_AGENTIC_SLACK_BOT_TOKEN="xoxb-your-slack-bot-token"
export EDAMAME_AGENTIC_SLACK_ACTIONS_CHANNEL="C01234567"
export EDAMAME_AGENTIC_SLACK_ESCALATIONS_CHANNEL="C07654321"  # Optional

edamame_posture start --user myuser --domain example.com --pin 123456 --network-scan --packet-capture --agentic-mode auto --agentic-provider claude --agentic-interval 300
```

Messages include the same rich markdown payload used previously for webhooks, so Slack renders emojis, headings, and summaries automatically. Escalation alerts are only sent when items require attention.

**Validation & troubleshooting**

```bash
edamame_posture logs | grep -i "Slack"
```

- Make sure the bot has been invited to each target channel (`/invite @YourBot`).
- Confirm the bot token has the `chat:write` scope and is not expired.
- If nothing arrives, double-check that you're using channel IDs (not names) and that the daemon was restarted after exporting the variables.
- Use `curl -X POST https://slack.com/api/chat.postMessage` with your token to verify connectivity if needed.

Once the Slack integration is configured you can use Slack workflows or connectors to forward notifications to PagerDuty, email, or ticketing systems if desired.

### Monitoring AI Activity

```bash
# View AI Assistant activity
sudo edamame_posture background-logs | grep "AI Assistant"

# Expected output:
# [INFO] AI Assistant enabled: mode=auto, provider=Some("claude"), interval=300s
# [INFO] AI Assistant configured: claude / claude-4-5-haiku
# [INFO] AI Assistant: Processed 5 todos - 4 auto-resolved, 1 escalated, 0 failed
```

### Systemd Integration

#### Using the Debian/Ubuntu/Alpine Package (Recommended)

If you installed via APT or APK, the service is already configured and enabled on boot (systemctl enable on Debian/Ubuntu, rc-update add default on Alpine). Simply edit `/etc/edamame_posture.conf`:

```bash
sudo nano /etc/edamame_posture.conf
```

```yaml
# Basic configuration
edamame_user: "myuser"
edamame_domain: "example.com"
edamame_pin: "123456"
start_lanscan: "true"
start_capture: "false"

# AI Assistant configuration
agentic_mode: "auto"
claude_api_key: "sk-ant-..."
slack_bot_token: "xoxb-..."
slack_actions_channel: "C01234567"
slack_escalations_channel: "C07654321"
agentic_interval: "600"
```

Then restart the service:

**Debian/Ubuntu:**
```bash
sudo systemctl restart edamame_posture
```

**Alpine:**
```bash
sudo rc-service edamame_posture restart
```

#### Manual Systemd Service

For custom installations, create a systemd service:

```ini
# /etc/systemd/system/edamame-posture.service

[Unit]
Description=EDAMAME Security Posture with AI Assistant
After=network.target

[Service]
Type=forking
Environment="EDAMAME_LLM_API_KEY=sk-ant-..."
Environment="EDAMAME_AGENTIC_SLACK_BOT_TOKEN=xoxb-your-bot-token"
Environment="EDAMAME_AGENTIC_SLACK_ACTIONS_CHANNEL=C01234567"
# Optional escalation-only channel (omit to reuse the actions channel)
Environment="EDAMAME_AGENTIC_SLACK_ESCALATIONS_CHANNEL=C07654321"
ExecStart=/usr/local/bin/edamame_posture start --user myuser --domain example.com --pin 123456 --network-scan --packet-capture --agentic-mode auto --agentic-provider claude --agentic-interval 600
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
```

### Cost Analysis

For 24/7 background operation:

| Interval | Runs/Day | Claude Haiku | OpenAI mini | Ollama |
|----------|----------|--------------|-------------|--------|
| 5 min    | 288      | ~$2.88/day   | ~$2.30/day  | $0     |
| 10 min   | 144      | ~$1.44/day   | ~$1.15/day  | $0     |
| 30 min   | 48       | ~$0.48/day   | ~$0.38/day  | $0     |

**Recommended**: Auto mode with 300-600s interval for balance of responsiveness and cost.

### Handling Escalated Items

When the AI escalates a todo (too risky or complex):
1. **Remains in advisor** - Still visible in app/CLI
2. **Logged for visibility** - Shows in background logs
3. **Manual review needed** - Handle when convenient

**Review via CLI:**
```bash
# Check what AI escalated
sudo edamame_posture background-logs | grep "escalated"

# Review current todos
sudo edamame_posture background-score

# Manually remediate if needed
edamame_posture remediate-threat "threat-name"
```

**Review via App:**
- Open edamame_app → Security tab → History → See escalated items with AI reasoning

## MCP Server for External AI Assistants

EDAMAME Posture can start an **MCP (Model Context Protocol) server** that allows external AI assistants like Claude Desktop to access EDAMAME's security automation tools remotely.

### What is MCP?

MCP (Model Context Protocol) is an open standard from Anthropic that enables AI assistants to interact with external tools and services. By enabling the MCP server in EDAMAME, you can:

- Ask Claude Desktop to analyze your security posture
- Automate security fixes through conversational AI
- Access EDAMAME's documented MCP security surface via natural language
- Process security todos with AI reasoning

### MCP Server Commands

#### Generate PSK (Authentication Key)

```bash
edamame_posture mcp-generate-psk

# Output:
# RJgYkzfteQGu0JIS4DWDl9cH8+ENeI0M
# # Save this PSK securely - it's required for MCP client authentication
```

Generates a cryptographically secure 32-character Pre-Shared Key (PSK) for authenticating MCP clients.

#### Start MCP Server

```bash
# With auto-generated PSK:
edamame_posture mcp-start

# With custom port:
edamame_posture mcp-start 3000

# With specific PSK:
edamame_posture mcp-start 3000 "your-32-char-psk-here"

# Listen on all network interfaces (for remote AI clients):
edamame_posture mcp-start 3000 "your-32-char-psk-here" --all-interfaces

# Output:
# MCP server started successfully
#    Port: 3000
#    URL: http://127.0.0.1:3000/mcp/
#    PSK: RJgYkzfteQGu...
# 
# Claude Desktop config:
# {
#   "mcpServers": {
#     "edamame": {
#       "command": "npx",
#       "args": [
#         "mcp-remote",
#         "http://127.0.0.1:3000/mcp",
#         "--header",
#         "Authorization: Bearer RJgYkzfteQGu..."
#       ]
#     }
#   }
# }
```

Starts the MCP server on specified port (default: 3000). If no PSK is provided, one is generated automatically and displayed.

**Security Note**: By default, the server binds to localhost (127.0.0.1) only and is not accessible from the network. Use the `--all-interfaces` flag to bind to all network interfaces (0.0.0.0), which allows remote AI clients to connect but requires proper network security measures.

#### Stop MCP Server

```bash
edamame_posture mcp-stop

# Output:
# MCP server stopped
```

Stops the running MCP server.

#### Check Server Status

```bash
edamame_posture mcp-status

# Output when running:
# MCP server is running
#    Port: 3000
#    URL: http://127.0.0.1:3000/mcp/

# Output when stopped:
# MCP server is not running
```

Displays the current status of the MCP server.

### Available MCP Tools

The MCP surface includes posture and score inspection, network and identity
telemetry, read-only observer findings, and bounded advisor workflows. The
authoritative tool list and input schemas are maintained in the public
[EDAMAME Core MCP reference](https://github.com/edamametechnologies/edamame_core_api/blob/main/MCP.md).

Observer-independence deliberately excludes operations that weaken monitoring or
reverse prior actions. All four are operator-only RPC actions:

- LAN auto-scan changes: `set_auto_scan`
- Breach-monitoring removals: `remove_pwned_email`
- Single advisor undo: `agentic_undo_action`
- Undo all advisor actions: `agentic_undo_all_actions`

### Claude Desktop Integration

1. **Start MCP Server:**
   ```bash
   # Generate and save PSK
   PSK=$(edamame_posture mcp-generate-psk | head -1)
   echo "PSK: $PSK" > ~/.edamame_mcp_psk
   
   # Start server
   edamame_posture mcp-start 3000 "$PSK"
   ```

2. **Configure Claude Desktop:**
   
   Edit `~/Library/Application Support/Claude/claude_desktop_config.json`:
   ```json
   {
     "mcpServers": {
       "edamame": {
         "command": "npx",
         "args": [
           "mcp-remote",
           "http://127.0.0.1:3000/mcp",
           "--header",
           "Authorization: Bearer <your-psk-here>"
         ]
       }
     }
   }
   ```

3. **Restart Claude Desktop**

4. **Ask Claude:**
   ```
   "Check my security posture and fix any safe issues"
   
   Claude will:
   - Call advisor.get_todos to see security items
   - Call agentic.process_todos to automatically handle safe items
   - Report: "Fixed 8 items, 2 need your review"
   ```

### MCP Use Cases

**Headless Server Mode:**
```bash
# Start daemon + MCP server
edamame_posture start --user user --domain domain.com --pin 123456 &
edamame_posture mcp-start 3000 "$PSK"

# Now remote AI can manage security via MCP
```

**CI/CD Automation:**
```bash
#!/bin/bash
# Generate PSK from environment
PSK="${MCP_PSK:-$(edamame_posture mcp-generate-psk | head -1)}"

# Start MCP server
edamame_posture mcp-start 3000 "$PSK"

# Run Python/Node MCP client for automated security checks
python3 ./security/mcp_client.py --psk "$PSK"

# Stop server
edamame_posture mcp-stop
```

**Security Note**: MCP server uses HTTP on localhost with PSK authentication. This is secure for local-only access (same security model as Jupyter Notebook, VS Code Server, Docker API). The server is NOT accessible from the network.

## Exit Codes and CI/CD Pipelines
EDAMAME Posture is designed to integrate seamlessly with CI/CD pipelines by using standardized exit codes that can control workflow execution. This allows for security-driven pipeline decisions without complex scripting.

### Key Commands and Exit Codes
The following commands are particularly useful in CI/CD because their exit code signals the pipeline what to do:

- **get-sessions** with `--fail-on-*` flags: Returns 0 if every selected check certified that no violation occurred, 1 if a violation occurred (unauthorized, blacklisted or anomalous network activity), and 2 if a selected check could not certify (the packet capture is not running, or the daemon did not answer). `--since <RFC3339>` limits the checks to the sessions active since a job's start.
- **check-policy**: Returns 0 if the local policy requirements are met, or 1 if the requirements are not met (policy check failed).
- **check-policy-for-domain**: Returns 0 if the domain policy requirements (fetched from EDAMAME Hub) are met, or 1 if not met.

These predictable exit codes mean you can directly use these commands in scripts to fail a job when needed (as shown in the examples above).

### CI/CD Integration Example
Below is a mini workflow snippet (GitHub Actions style) illustrating how these exit codes might be used:

```yaml
jobs:
  security-check:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout code
        uses: actions/checkout@v4

      - name: Install EDAMAME Posture
        run: |
          curl --proto '=https' --tlsv1.2 -sSf https://raw.githubusercontent.com/edamametechnologies/edamame_posture/main/install.sh | sh

      - name: Start background monitor in disconnected mode
        run: sudo edamame_posture background-start-disconnected --network-scan --packet-capture --whitelist github_ubuntu

      - name: Run build steps
        run: |
          # (Your build commands here)
          npm install
          npm test

      - name: Verify network conformance
        run: |
          # Fail if network traffic violated the whitelist
          sudo edamame_posture get-sessions

      - name: Enforce security policy
        run: |
          # Fail if security posture requirements aren't met
          sudo edamame_posture check-policy 2.0 "encrypted disk disabled,critical vulnerability" "SOC-2"
```

In this example, if either the network conformance step or the policy enforcement step finds an issue, the respective command will exit with a non-zero code, causing the workflow to fail. This way, you don't need additional logic to check outputs — the CLI's exit codes handle it. By leveraging these exit codes, you can create pipelines that automatically enforce security policies and network rules without custom scripting or conditional logic.

## Whitelist System

### Overview
The EDAMAME Posture whitelist system provides a flexible and powerful way to control network access, using a hierarchical whitelist structure with clear matching priorities. Understanding how to create and apply whitelists is key to using EDAMAME's network monitoring effectively.

### Whitelist Structure
Whitelists are defined in JSON and can inherit from one another for convenience. The structure is roughly:

```rust
// Main whitelist container
struct Whitelists {
    date: String,                    // Creation/update date
    signature: Option<String>,       // Optional cryptographic signature of the whitelist
    whitelists: Map<String, WhitelistInfo> // Named whitelist collection
}

// Individual whitelist definition
struct WhitelistInfo {
    name: String,                     // Unique identifier
    extends: Option<Vec<String>>,     // Parent whitelist names to inherit from
    endpoints: Vec<WhitelistEndpoint> // List of allowed endpoints
}

// Network endpoint specification
struct WhitelistEndpoint {
    domain: Option<String>,     // Domain name (supports wildcards)
    ip: Option<String>,         // IP address or CIDR range
    port: Option<u16>,          // Port number
    protocol: Option<String>,   // Protocol (TCP, UDP, etc.)
    as_number: Option<u32>,     // Autonomous System number
    as_country: Option<String>, // Country code of the AS
    as_owner: Option<String>,   // AS owner/organization name
    process: Option<String>,    // Process name initiating the connection
    description: Option<String> // Human-readable description of the entry
}

> **Note:** `process` is optional and primarily useful for handcrafted rules. Automatically generated or augmented custom whitelists intentionally leave this field empty because process names and usernames on CI runners change frequently and would otherwise cause noisy diffs.
```

### Whitelist Building and Inheritance

#### Basic Whitelist Setup
A simple whitelist JSON looks like:

```json
{
  "date": "October 24th 2023",
  "whitelists": [
    {
      "name": "basic_services",
      "endpoints": [
        {
          "domain": "api.example.com",
          "port": 443,
          "protocol": "TCP",
          "description": "Example API server"
        }
      ]
    }
  ]
}
```

This defines one whitelist named "basic_services" allowing TCP connections to api.example.com:443.

#### Inheritance System
Whitelists can inherit from others using the extends field, creating a hierarchy. For example:

```json
{
  "whitelists": [
    {
      "name": "base_services",
      "endpoints": [
        { "domain": "api.example.com", "port": 443, "protocol": "TCP" }
      ]
    },
    {
      "name": "extended_services",
      "extends": ["base_services"],
      "endpoints": [
        { "domain": "cdn.example.com", "port": 443, "protocol": "TCP" }
      ]
    }
  ]
}
```

Here, extended_services includes everything in base_services plus its own endpoints. Inheritance allows you to build whitelists in layers (base corporate services, extended project-specific services, etc.). When a whitelist extends another:
- **Endpoint Aggregation**: All endpoints from the parent whitelist(s) are included in the child.
- **Multiple Inheritance**: A whitelist can extend multiple parent whitelists.
- **Circular Reference Protection**: The system detects and prevents infinite loops in inheritance (no endless recursion).

When retrieving endpoints from a whitelist, the logic ensures all inherited endpoints are included exactly once. Pseudo-code for collecting all endpoints might look like:

```pseudo
function get_all_endpoints(whitelist_name, visited=set()):
    if whitelist_name in visited:
        return []
    visited.add(whitelist_name)

    info = whitelists[whitelist_name]
    endpoints = clone(info.endpoints)

    if info.extends exists:
        for parent in info.extends:
            endpoints += get_all_endpoints(parent, visited)

    return endpoints
```

### Matching Algorithm
The whitelist enforcement logic follows a specific order when determining if a network connection should be allowed:

#### 1. Fundamental Match Criteria
These criteria are checked first; if they don't pass, the entry is not considered a match:
- **Protocol**: If specified in the whitelist entry, it must match the connection's protocol (case-insensitive, e.g., "TCP" matches "tcp").
- **Port**: If specified, it must exactly match the connection's port.
- **Process**: If specified, the process name initiating the connection must match (case-insensitive).

If any specified fundamental criterion does not match, that whitelist entry is skipped (NO_MATCH for that entry).

#### 2. Hierarchical Match Order
If fundamental criteria pass for an entry, the system then evaluates domain, IP, and AS information in a strict priority order:
- **Domain Matching**: If a domain is specified in the whitelist entry and the connection's domain matches it, this entry is considered a match immediately.
- **IP Matching**: If no domain is specified or the domain didn't match, and an IP or CIDR is specified, check if the connection's IP matches. If yes, it's a match.
- **AS (Autonomous System) Info**: If neither domain nor IP matched (or were specified), and the whitelist entry includes AS number/country/owner criteria, evaluate those. All specified AS criteria must match the connection's attributes to count as a match.

Additionally, if a domain or IP was specified in the entry but the connection didn't match either, the entry is considered a failed match and AS info is not checked for that entry (since domain/IP are higher priority and didn't match). In summary, for each connection and each whitelist entry, the logic is:

```pseudo
if protocol/port/process don't match -> skip entry (no match)
if domain is specified:
    if connection.host matches domain (including wildcard logic) -> MATCH
    else -> if domain was specified and didn't match, this entry cannot match (skip)
if ip is specified:
    if connection.ip matches ip (or within CIDR) -> MATCH
    else -> if ip was specified and didn't match, skip (unless domain was also specified, which we handled above)
if AS info is specified (and we haven't matched yet):
    if any AS field specified does not match connection's AS info -> skip (no match)
if all specified fields match -> MATCH
```

If any whitelist entry yields a MATCH, the connection is allowed. If no entries match, the connection is unauthorized.

### Domain Wildcard Matching
The whitelist supports wildcards in domain entries in three forms:
- **Prefix wildcards (*.example.com)**: Matches any subdomain of example.com but not the root example.com itself. For example, *.example.com matches sub.example.com or a.b.example.com, but not example.com.
- **Suffix wildcards (example.*)**: Matches any top-level domain for the prefix. For example, example.* matches example.com, example.org, example.co.uk, etc., but would not match www.example.com (since that has a subdomain) or myexample.com (prefix must exactly be "example").
- **Middle wildcards (api.*.example.com)**: Matches one subdomain component in the middle. For example, api.*.example.com matches api.v1.example.com or api.staging.example.com, but not api.example.com (no segment in the middle) or v1.api.example.com (the "api" is not the first segment in that case).

These wildcard patterns allow flexible domain specification in whitelists.

### IP Address Matching
IP entries can be exact or CIDR ranges:
- An exact IP (e.g., 192.168.1.10) matches only that address.
- A CIDR range (e.g., 192.168.1.0/24) matches any address in that subnet (for /24, it matches 192.168.1.*). Both IPv4 and IPv6 CIDR notations are supported (e.g., 2001:db8::/32 for IPv6).

If the connection's IP falls within the CIDR or matches exactly, it's considered a match for that whitelist entry.

### AS Information Matching
Autonomous System criteria allow whitelisting by who owns the IP/network:
- **AS Number (as_number)**: If specified, the connection's ASN (as identified by EDAMAME's intelligence) must exactly match.
- **AS Country (as_country)**: If specified, the two-letter country code of the connection's ASN registration must match (e.g., "US" for United States).
- **AS Owner (as_owner)**: If specified, the organization name of the ASN must match (case-insensitive contains, typically).

All specified AS sub-criteria in an entry must match for the entry to count as a match on AS info.

### Matching Process in Detail
The overall process to determine if a connection is allowed:
1. **Collect Applicable Whitelist Entries**: Determine which whitelist(s) are in effect (e.g., the whitelist name you provided to background-start-disconnected or by default, the environment's platform whitelist). Gather all endpoints from those whitelists (including inherited entries).
2. **Empty Check**: If the effective whitelist has no endpoints, then no connection can match. In such a case, EDAMAME will treat everything as disallowed (and typically warn that the whitelist is empty).
3. **Iterate Connections vs Endpoints**: For each network connection observed, compare it against each whitelist endpoint entry using the criteria above. If any entry yields a match, the connection is allowed; otherwise it's not.
4. **Result**: If a connection is found that does not match any whitelist entry, get-sessions will consider the whitelist conformance failed and return a non-zero exit code (and indicate which connection was unauthorized in the output).

Pseudocode:
```pseudo
function is_session_allowed(session, whitelist_name):
    endpoints = get_all_endpoints(whitelist_name)
    if endpoints is empty:
        return (false, "Whitelist contains no endpoints")

    for endpoint in endpoints:
        if endpoint_matches(session, endpoint):  // apply rules as above
            return (true, null)  // allowed
    return (false, "No matching endpoint found")
```

### Best Practices for Whitelists
- **Start Specific**: Begin with specific rules where possible (domain and port, rather than broad IP ranges). Use domain names over IPs for services that have stable domains.
- **Use Inheritance**: Factor common allowed endpoints into base whitelists. For example, have a base whitelist for "common developer services" that can be extended by more specific ones per project or pipeline. This avoids duplication and makes maintenance easier.
- **Document Endpoints**: Provide a description for each endpoint entry to clarify why it's allowed. This helps during reviews and audits of your whitelist. Also document the purpose of each custom whitelist (e.g., in the JSON or README).
- **Regular Maintenance**: Update whitelists as services change. Remove endpoints that are no longer needed or have become unsafe. Periodically review inherited chains to ensure they still make sense.
- **Security Considerations**: Favor domain-based rules (they are easier to understand and audit) over raw IPs, unless necessary. Use the process field to lock down especially sensitive connections (e.g., ensure only a specific process can talk to a database). Always apply the principle of least privilege—only allow what is required.

### Building Comprehensive Whitelist Baselines for Supply Chain Attack Detection

The most effective way to use EDAMAME's whitelist system is to build a comprehensive baseline through multiple build iterations, then use it to detect unauthorized network activity that could indicate supply chain attacks.

#### Phase 1: Learning Mode - Build Your Baseline

1. **Start with Clean Builds**: Begin with fresh CI/CD runners to capture only necessary network connections. Generated entries purposely omit the originating process/user metadata so the whitelist remains stable even when runner process names change between jobs:

```bash
# GitHub Actions / CI environment
sudo edamame_posture background-start-disconnected --network-scan --packet-capture --whitelist github_ubuntu

# Your build process here - let it run normally
npm install
npm run build
npm test

# After build completes, create initial whitelist
sudo edamame_posture create-custom-whitelists > baseline_whitelist_v1.json
```

2. **Iterate and Augment**: Run multiple builds with different configurations to capture all legitimate variations:

```bash
# Build 2: Different environment or test suite
sudo edamame_posture set-custom-whitelists-from-file baseline_whitelist_v1.json
# ... run build ...

# Augment with any new legitimate connections discovered
sudo edamame_posture augment-custom-whitelists > additional_endpoints_v2.json
edamame_posture merge-custom-whitelists-from-files baseline_whitelist_v1.json additional_endpoints_v2.json > baseline_whitelist_v2.json
```

3. **Comprehensive Coverage**: Repeat for different scenarios:
   - Different dependency versions
   - Different build targets (debug vs release)
   - Different test suites
   - Weekend vs weekday builds (different CDN routing)

```bash
# Build 3: Another scenario
sudo edamame_posture set-custom-whitelists-from-file baseline_whitelist_v2.json
# ... run build ...
sudo edamame_posture augment-custom-whitelists > additional_endpoints_v3.json
edamame_posture merge-custom-whitelists-from-files baseline_whitelist_v2.json additional_endpoints_v3.json > baseline_whitelist_v3.json

# Continue until you have comprehensive coverage
```

#### Phase 2: Production Enforcement - Detect Violations

Once you have a stable baseline (typically after 5-10 diverse build runs), switch to enforcement mode:

```bash
# Apply your finalized baseline
sudo edamame_posture set-custom-whitelists-from-file baseline_whitelist_final.json

# Run your build normally
npm install
npm run build
npm test

# Check for violations - this will exit non-zero if unauthorized connections occurred
sudo edamame_posture get-sessions
```

#### Supply Chain Attack Detection

This approach effectively detects supply chain attacks like CVE-2025-30066 (tj-actions/changed-files compromise):

**Example Attack Detection**:
```bash
# Your baseline includes normal package registry connections:
# - registry.npmjs.org:443
# - github.com:443  
# - your-company-cdn.com:443

# But during a compromised build, you see:
$ edamame_posture get-sessions
# ERROR: Non-conforming connection detected!
# Connection: 10.0.0.100:45678 -> gist.githubusercontent.com:443 (node)
# Reason: No matching endpoint found in whitelist 'custom_whitelist'

# This immediately alerts you to unauthorized data exfiltration
```

#### Automation and CI/CD Integration

**Learning Phase Automation**:
```yaml
# .github/workflows/build-whitelist.yml
- name: Learning Mode Build
  run: |
    sudo edamame_posture background-start-disconnected --network-scan --packet-capture --whitelist github_ubuntu
    npm install && npm run build && npm test
    
- name: Update Baseline Whitelist  
  run: |
    # Download existing baseline
    curl -H "Authorization: token ${{ secrets.GITHUB_TOKEN }}" \
         -o current_baseline.json \
         https://api.github.com/repos/owner/repo/contents/security/baseline_whitelist.json
    
    # Create augmented version
    sudo edamame_posture augment-custom-whitelists > new_endpoints.json
    edamame_posture merge-custom-whitelists-from-files current_baseline.json new_endpoints.json > updated_baseline.json
    
    # Commit back to repository
    # (implementation depends on your preferred method)
```

**Production Enforcement**:
```yaml
# Regular CI/CD workflow
- name: Security Enforcement
  run: |
    sudo edamame_posture background-start-disconnected --network-scan --packet-capture --whitelist github_ubuntu
    sudo edamame_posture set-custom-whitelists-from-file security/baseline_whitelist.json
    
- name: Build Application
  run: |
    npm install
    npm run build
    npm test
    
- name: Verify No Unauthorized Network Activity
  run: |
    # This fails the build if any unauthorized connections occurred
    sudo edamame_posture get-sessions
```

#### Automated Baseline Building with GitHub Actions (Auto-Whitelist Mode)

The EDAMAME Posture GitHub Action's **auto-whitelist mode** builds a whitelist for each runner pool, OS and architecture across workflow runs, stores it as a workflow artifact, and then enforces it. The [action's README](https://github.com/edamametechnologies/edamame_posture_action#automated-whitelist-lifecycle-auto-whitelist-mode) describes it in full; in short:

- **Mode decided at setup**: each run starts learning or enforcing, as the whitelist's saved state says.
- **Learning runs**: the job's egress traffic is checked against the whitelist file the job downloaded, and what is outside it is learned (`augment-custom-whitelists-from-file --since <job start>`). A learning run that saw nothing outside the whitelist counts toward stability.
- **Enforcing runs**: after `auto_whitelist_stability_consecutive_runs` stable learning runs in a row (default 3), a job that contacts an endpoint outside the whitelist fails (`evaluate-custom-whitelists-from-file --since <job start>`), and the endpoint is not learned. `promote_exceptions: true` adds and lists it instead of failing.
- **A whitelist that does not settle**: after `auto_whitelist_max_iterations` learning runs (default 25) without settling, the whitelist keeps learning and each run warns with what the last runs added (`auto_whitelist_unsettled: learn`, the default); with `auto_whitelist_unsettled: enforce` it is enforced as it stands instead.
- **Verdict**: each run records its result in `auto_whitelist_verdict.json`, in the artifact and the job summary.

**Example GitHub Actions Workflow**:

```yaml
name: Build with Auto-Whitelist

on: [push]

jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Setup EDAMAME with Auto-Whitelist
        uses: edamametechnologies/edamame_posture_action@v1
        with:
          disconnected_mode: true
          network_scan: true
          packet_capture: true
          auto_whitelist: true
          auto_whitelist_artifact_name: my-project-whitelist
          # auto_whitelist_stability_consecutive_runs: "3"
          # auto_whitelist_max_iterations: "25"
          # auto_whitelist_unsettled: "learn"       # or "enforce" it as it stands then

      - name: Build and Test
        run: |
          npm install
          npm run build
          npm test

      - name: Check and learn the auto-whitelist
        if: always()
        uses: edamametechnologies/edamame_posture_action@v1
        with:
          dump_sessions_log: true
```

The same commands work outside GitHub Actions: keep the whitelist file, record the job's start time, then run `edamame_posture evaluate-custom-whitelists-from-file whitelist.json --since <start>` to enforce it, or `augment-custom-whitelists-from-file` to learn from the job.

#### Best Practices for Baseline Management

1. **Version Control Your Baselines**: Store whitelist JSON files in your repository under version control
2. **Environment-Specific Baselines**: Maintain separate baselines for different environments (staging vs production)
3. **Regular Updates**: Review and update baselines when you intentionally add new dependencies
4. **Security Review Process**: Require security team approval for baseline changes
5. **Monitoring and Alerting**: Set up alerts for any whitelist violations in production builds
6. **Use Auto-Whitelist for New Projects**: Let automated mode build the initial baseline, then export to version control once stable

### Testing and Validation
To validate your whitelist configurations before enforcing them in production:
1. **Create a Test Whitelist**: Run `edamame_posture create-custom-whitelists > test_whitelist.json` after a typical build to capture all observed endpoints in that environment. Edit this JSON to remove anything that shouldn't be allowed generally.
2. **Apply and Test**: Apply the edited whitelist: `edamame_posture set-custom-whitelists-from-file test_whitelist.json`. Then run a typical workflow (or just get-sessions if the background was running) to see if any connection gets blocked.
3. **Monitor Results**: Review the output of get-sessions and logs:
   - If some expected connections were blocked, adjust the whitelist (add entries or correct patterns).
   - If extraneous endpoints are allowed that shouldn't be, tighten the whitelist (remove or make patterns stricter).
   - Verify that inheritance is working as expected (test scenarios for each extended whitelist if using multiple).

### Troubleshooting
Common issues and their solutions in managing whitelists:
- **Connection Blocked (but should be allowed)**:
  - Check that the protocol and port in the whitelist entry match the actual connection. A mismatch (e.g., whitelisting TCP 443 but the connection was on TCP 80 or UDP) will cause a block.
  - Verify the domain pattern. Perhaps a wildcard didn't match as expected (e.g., forgetting that *.example.com doesn't cover example.com itself).
  - Confirm the process name (if used) is correct. The process initiating the connection might have a different name or there may be multiple processes (ensure you allow all necessary ones).
- **Inheritance Issues**:
  - Make sure any parent whitelist names in extends actually exist and are spelled correctly.
  - Check for circular inheritance (WhA extends WhB, and WhB extends WhA). The system should prevent it, but if you see missing rules, review the chain.
  - If a child whitelist isn't getting parent rules, confirm you loaded the full JSON with all whitelists (the set-custom-whitelists should contain both parent and child in one JSON structure).
- **Pattern Matching Problems**:
  - Test wildcard patterns individually. If a domain isn't matching, try a specific entry without wildcards to see if that works, then refine.
  - Ensure CIDR ranges are correct (e.g., /24 vs /16 depending on needed scope).
  - Check case sensitivity: domain and process matching is case-insensitive, but best practice is to use lowercase in the whitelist to avoid any issues.

### Reference
- **Supported Protocols**: By default, the whitelist supports common protocols (exact list may depend on platform): TCP, UDP, ICMP (Others as configured or as they appear; unknown protocol types will be treated cautiously.)
- **Special Values**:
  - `"*"` (asterisk) – Used as part of domain patterns (as described in wildcards above).
  - `"0.0.0.0/0"` – Represents all IPv4 addresses (be careful with this; essentially no IP restriction).
  - `"::/0"` – Represents all IPv6 addresses.
  
  Using these broad patterns effectively disables filtering on that dimension, so use them sparingly.
- **Environment Variables**:
  - `EDAMAME_WHITELIST_PATH` – If set, points to a custom whitelist JSON file path that the CLI should use instead of the built-in defaults. Useful for pointing the CLI to your own whitelist definitions on startup.
  - `EDAMAME_WHITELIST_LOG_LEVEL` – Controls the verbosity of whitelist-related logging. For example, setting this to DEBUG might cause the CLI to output each connection check and which rule allowed/blocked it, which can help in debugging whitelist issues.

### Embedded Whitelists

EDAMAME includes the following embedded whitelists that are ready to use for different environments and workflows:

#### Base Whitelists

- **`edamame`**: Core whitelist with essential EDAMAME functionality
  - IP-API connections for IP geolocation
  - Mixpanel analytics services
  - IPify service for IP address detection
  - EDAMAME backend services on AWS

#### Development Whitelists

- **`builder`**: Extends `edamame`, designed for development environments
  - NTP time synchronization
  - Package repositories (Dart/Flutter, Ruby)
  - Source code repositories (Chromium)
  - CDN services (Fastly, CloudFront)
  - Cloud platforms (AWS, Google Cloud)
  - DNS services (Google DNS over TLS/HTTPS)

#### GitHub Workflow Whitelists

- **`github`**: Extends `builder`, adds GitHub-specific endpoints
  - GitHub.com and related domains
  - GitHub Actions services
  - GitHub raw content access
  - Microsoft Azure services

##### OS-Specific GitHub Whitelists

- **`github_macos`**: Extends `github`, optimized for macOS GitHub workflows
  - Homebrew package manager
  - Apple services and domains
  - Apple DNS and certificate services
  - Apple push notification services

- **`github_ubuntu`**: Extends `github`, optimized for Linux GitHub workflows
  - Ubuntu repositories
  - Snapcraft services
  - Microsoft Azure cloud mirror

- **`github_windows`**: Extends `github`, template for Windows GitHub workflows
  - Currently empty, ready for Windows-specific endpoints

#### Whitelist Inheritance Example

```
edamame (base)
   ↑
builder (extends edamame)
   ↑
github (extends builder)
   ↑
github_macos/github_ubuntu/github_windows (extends github)
```

To use these embedded whitelists, specify the whitelist name when starting EDAMAME Posture:

```bash
# For a macOS GitHub workflow environment
edamame_posture start --user user --domain example.com --pin 123456 --network-scan --packet-capture --whitelist github_macos --fail-on-whitelist --fail-on-blacklist --cancel-on-violation

# For a basic development environment
edamame_posture start --user user --domain example.com --pin 123456 --network-scan --packet-capture --whitelist builder --fail-on-whitelist --fail-on-blacklist --cancel-on-violation
```

## Blacklist System

### Overview
The EDAMAME blacklist system provides a reliable method to block connections to known malicious IP addresses and ranges. Unlike whitelists which define allowed connections, blacklists specifically identify IPs that should be blocked regardless of other rules.

### Blacklist Structure
Blacklists are defined in a JSON format similar to whitelists but with a focus on IP ranges to block:

```json
{
  "date": "March 29 2025",
  "signature": "signature_string",
  "blacklists": [
    {
      "name": "malicious_ips",
      "description": "Known malicious IP ranges",
      "last_updated": "2025-03-29",
      "source_url": "https://example.com/blacklist-source",
      "ip_ranges": [
        "192.168.0.0/16",
        "10.0.0.0/8"
      ]
    }
  ]
}
```

### IP Matching Algorithm
The blacklist system uses a precise matching algorithm to determine if an IP address is blocked:

1. Parse the IP address being checked
2. For each blacklist being used:
   - Get all IP ranges defined in that blacklist
   - Check if the IP falls within any of those ranges
   - If a match is found, the IP is considered blacklisted

### IPv4 and IPv6 Support
The blacklist system supports both IPv4 and IPv6 addresses and ranges:
- IPv4 addresses (e.g., `192.168.1.1`)
- IPv4 CIDR ranges (e.g., `192.168.0.0/16`)
- IPv6 addresses (e.g., `2001:db8::1`)
- IPv6 CIDR ranges (e.g., `2001:db8::/32`)

### Blacklist Usage Status
Currently, blacklists are implemented in the EDAMAME system but are not yet tied to an enforcement action. Unlike whitelists, which can fail a pipeline when a non-conforming connection is detected, blacklists are currently used for informational and reporting purposes only.

When a connection's IP address matches an entry in a blacklist, EDAMAME adds a `blacklist:<name of the blacklist>` tag to the connection's criticality field. For example, if an IP matches a blacklist named "malicious_ips", the connection's criticality field will include `blacklist:malicious_ips`. This allows you to see blacklist matches in the session output:

```
[2025-03-30T18:53:01.988471+00:00] runner edamame_posture - TCP 192.168.64.23:54495 -> 35.186.241.51:443 (https) ASN15169 / GOOGLE / US (960 bytes sent, 5311 bytes received, duration: ongoing, whitelisted: Conforming, criticality: anomaly:normal,blacklist:malicious_ips)
```

The blacklist tag appears alongside other criticality fields like the anomaly detection classification.

Future versions will add options to exit with non-zero exit codes or block connections when blacklisted IPs are detected, similar to the whitelist enforcement mechanism.

## Network Behavior Anomaly Detection (NBAD)

### Overview
EDAMAME Posture includes a sophisticated Network Behavior Anomaly Detection (NBAD) system that automatically identifies unusual network connections without relying on predefined rules. This machine learning-based approach complements the whitelist and blacklist systems by detecting anomalous traffic patterns that might indicate security threats.

### How NBAD Works
The NBAD system uses an Isolation Forest algorithm, a machine learning technique specifically designed for anomaly detection. It works by:

1. Collecting data about network sessions (without storing sensitive content)
2. Extracting relevant features like process information, ports, traffic volume, etc.
3. Building a model of what "normal" traffic looks like
4. Scoring new connections based on how unusual they appear compared to the baseline

### Session Criticality Classification
Each network connection is assigned a criticality level based on its anomaly score:

- **Normal**: Connections that match typical patterns
- **Suspicious**: Connections that seem somewhat unusual but may be legitimate
- **Abnormal**: Connections that strongly deviate from normal patterns

### Example Output
When viewing session data with `get-sessions`, you'll see criticality information:

```
[2025-03-30T18:52:51.408970+00:00] root edamame_posture - TCP 192.168.64.23:54487 -> 185.199.111.153:443 (https) ASN54113 / FASTLY / US (615 bytes sent, 6273 bytes received, duration: 0s, whitelisted: Conforming, criticality: anomaly:normal)

[2025-03-30T18:53:01.988287+00:00] runner edamame_posture - TCP 192.168.64.23:54494 -> 3.5.72.133:443 (https) ASN16509 / AMAZON-02 / US (276 bytes sent, 0 bytes received, duration: ongoing, whitelisted: Conforming, criticality: anomaly:normal)

[2025-03-30T18:53:01.123500+00:00] root edamame_posture - TCP 192.168.64.23:49165 -> 140.82.114.21:443 (https) ASN36459 / GITHUB / US (29117 bytes sent, 0 bytes received, duration: ongoing, whitelisted: NonConforming: No matching endpoint found in whitelist 'github' for domain: None, ip: Some("140.82.114.21"), port: 443, protocol: TCP, ASN: Some(36459), Country: Some("US"), Owner: Some("GITHUB"), Process: Some("edamame_posture"), criticality: anomaly:normal)
```

### NBAD Status and Integration
Like blacklists, the NBAD system is currently implemented for informational purposes but is not yet tied to enforcement actions (such as failing a pipeline). It provides valuable insights alongside whitelist checks, helping you identify potentially suspicious behavior even within connections that conform to whitelist rules.

Future versions will provide options to establish policies based on anomaly detection results, allowing for automatic action when abnormal traffic is detected.

### Autonomous Learning
The NBAD system automatically adapts to the environment where it runs:

- It learns normal traffic patterns for your specific workflows
- No manual configuration of rules or thresholds is needed
- It becomes more accurate over time as it observes more traffic

## Historical Security Posture Verification
EDAMAME Posture provides powerful capabilities for historical verification of security posture through its signature system. This enables organizations to maintain an audit trail of device security compliance over time.

### Understanding Signatures and Historical Verification
The `check-policy-for-domain-with-signature` command allows for verification of historical security posture by examining a previously generated signature. Unlike real-time policy checks (which assess the current state), this command verifies the security posture that existed at the time the signature was created. Key benefits of the signature system:
- Create an immutable audit record of a device's security posture at a given point (e.g., at commit time, or before a release).
- Offline verification: You can later verify that record against a policy without needing the original device present.
- Pipeline integration: Allows embedding security posture checks into version control or release processes (e.g., a Git hook or CI job that validates the commit was made from a secure device).

### Signature Generation Methods
There are two primary ways to obtain posture signatures representing a device's state:

1. **On-Demand Signature Generation**: Manually generate a signature on the spot using:
```bash
sudo edamame_posture request-signature
```
This will output a signature string (typically a long base64 or hex token). You might store this or use it immediately (for example, in an environment variable or file).

2. **Retrieve Last Background Signature**: If the `edamame_posture start` background process is running (connected to a domain), it may periodically generate signatures (for example, on significant changes or on request). You can fetch the most recent one with:
```bash
sudo edamame_posture get-last-report-signature
```
This returns the last captured signature without generating a new one.

Both methods yield a signature that can later be tested against policies.

### Git Integration Workflow Example
A powerful use case is embedding these security signatures into your Git workflow to ensure code integrity:
1. At commit time, generate and include a signature in the commit message:
```bash
# Generate a security posture signature
SIGNATURE=$(sudo edamame_posture request-signature)

# Include the signature in your commit message
git commit -m "feat: implement new feature

EDAMAME-SIGNATURE: $SIGNATURE"
```
In the above, the commit message now contains a line with `EDAMAME-SIGNATURE: <signature>`. This ties that commit to the security state of the machine it was made on, at commit time.

2. At code review or before merging/deployment, verify the signature:
Suppose you have the commit hash (or in CI, you're on that commit). You can extract the signature and verify it:
```bash
# Extract signature from the commit message
COMMIT_SIGNATURE=$(git show -s --format=%B <commit-hash> | grep "EDAMAME-SIGNATURE:" | cut -d ' ' -f 2)

# Verify the signature meets the required policy
edamame_posture check-policy-for-domain-with-signature "$COMMIT_SIGNATURE" example.com production_policy
```
The `check-policy-for-domain-with-signature "<SIGNATURE>" <DOMAIN> <POLICY_NAME>` command takes the signature and checks what the posture was (per that signature) against the specified policy (for the given domain, e.g., your company's production policy). This returns 0 if the device that produced the signature was compliant with the policy, or non-zero if not.

This workflow ensures that code was committed from a device that met security requirements at the time of commit.

### CI/CD Implementation Example
You can automate the above verification in CI. For example, a GitHub Actions job could do:

```yaml
jobs:
  verify-security-signature:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout code
        uses: actions/checkout@v4
        with:
          fetch-depth: 0  # fetch full history to get commit messages

      - name: Install EDAMAME Posture
        run: |
          curl -LO https://github.com/edamametechnologies/edamame_posture_cli/releases/download/v2.4.2/edamame_posture-2.4.2-x86_64-unknown-linux-gnu
          chmod +x edamame_posture-2.4.2-x86_64-unknown-linux-gnu
          sudo mv edamame_posture-2.4.2-x86_64-unknown-linux-gnu /usr/local/bin/edamame_posture

      - name: Extract and verify signature from last commit
        run: |
          $commit = "${{ github.sha }}"
          # Extract signature from the commit message
          $sig = $(git show -s --format=%B $commit | Select-String "EDAMAME-SIGNATURE:" | ForEach-Object { $_.ToString().Split()[1] })
          if (-not $sig) {
            echo "No EDAMAME security signature found in commit message"
            exit 1
          }
          # Verify the signature against the policy
          edamame_posture check-policy-for-domain-with-signature "$sig" company.com production_policy
```

(The above uses PowerShell syntax in a GitHub Actions step for demonstration, assuming edamame_posture is installed on the runner.) If the commit's signature does not exist or does not meet the policy, the job will exit with error, blocking the merge or deployment.

### Signature Verification in Release Processes
Organizations can implement signature verification at various stages of the development lifecycle:
- **Pre-Merge Checks**: Require that any commit merged into protected branches (e.g., main) has a valid EDAMAME signature that passes policy. This can be enforced via CI on pull requests.
- **Release Approval**: During a release pipeline, confirm that the code being released was authored on compliant devices. For instance, before deploying to production, verify the signatures of all commits since last release.
- **Continuous Compliance**: Periodically (or continuously) audit historical posture by scanning repository history for EDAMAME signatures and validating them. This provides assurance that over time, all code came from secure environments.

Using these signatures and verification steps provides a comprehensive audit trail of security posture throughout your development and release process.

## Business Rules

To enable business rules functionality as seen in [EDAMAME Threat Models](https://github.com/edamametechnologies/), set the `EDAMAME_BUSINESS_RULES_CMD` environment variable according to your platform:

- **Linux**: Add to `/usr/lib/systemd/system/edamame_posture.service` in the [service] section:
  ```
  Environment=EDAMAME_BUSINESS_RULES_CMD="/path/to/your/script.sh"
  ```

- **Windows**: Set in user environment variables through System Properties > Environment Variables > User variables. Note that the script is expected to be a Powershell script.

- **macOS**: Add to `~/.zshenv` or `~/.bash_profile`:
  ```
  export EDAMAME_BUSINESS_RULES_CMD="/path/to/your/script.sh"
  ```

The app on macOS and Windows or edamame_posture service on Linux need to be restarted in order for the environment variable to be accounted for.

For Linux:
- For systemd to account for the updated service file:
  ```
  systemctl daemon-reload
  ```
- For edamame_posture to account for the environment variable:
  ```
  service edamame_posture restart
  ```

The script specified by `EDAMAME_BUSINESS_RULES_CMD` should:
1. Solely rely on user space operations
2. Return an empty string when all rules are respected
3. Return a non empty message when any of the rules are not respected - it's advised to provide a self explanatory message on the reasons why the rules are not respected. This information will be displayed when computing a score in the app or through edamame_posture.
4. Exit with status code 0 for success, non-zero for errors (this is for internal use only - errors will lead to the threat being handled as "unknown" by EDAMAME).

### Business Rules Visualization and Principles

The CLI and UX (tooltip in remediation pages) display the output of the script execution. This output is purely local and is never communicated to EDAMAME.

There is only one rule because the logic is that companies could abuse this functionality if given too much granularity, which would prevent deployment on any devices. The principle is to position the company's chosen script on each user's workstation. The user will have the responsibility to verify and accept or reject this script. We can imagine assistance for automatically populating the script later.

The script is pure user space and is executed as another check. You can set a policy in the [EDAMAME Hub](https://hub.edamame.tech) that requires this script and sends an email notification if the rule fails.

The user sees the check in the UX and can look at the script output to determine which element of the script generates output and thus causes the check to fail.

Example script:
```bash
#!/bin/bash
check1 || echo "check 1 hasn't passed"
check2 || echo "check 2 hasn't passed"
# ... more checks ...
```

## Requirements
Most EDAMAME Posture commands require administrator or root privileges to run properly. If a command needs elevated privileges and you run it without them, the tool will typically exit with an error prompting for elevation. System requirements:

- **Dependencies**: On Windows, the open-source helper service and packet capture driver (Npcap) might be needed for full functionality (as noted on the EDAMAME download page). On Linux, tcpdump or similar capabilities are bundled in the CLI for network capture (no separate install needed). On macOS, the tool may use built-in system extensions for network capture.
- **Permissions**: The user running EDAMAME Posture should have the rights to perform system changes (install software, change configs) for `remediate` to be fully effective.
- **DNS lookups during a capture**: While network capture runs, EDAMAME Posture asks three public DNS services for the host names of the addresses it sees in network sessions, local ones included: Google (`8.8.8.8`, `8.8.4.4`), then Cloudflare (`1.1.1.1`, `1.0.0.1`), then Quad9 (`9.9.9.9`, `149.112.112.112`), or their IPv6 addresses. It does not use the resolver configured on the machine unless you choose so (below). Allow outbound DNS to these services to see names instead of bare addresses; when they cannot be reached, the capture goes on and the sessions show no name from these lookups.

### Who Names the Network Addresses

The TLS handshakes and the DNS answers a capture sees name most of the addresses in network sessions, and nobody is asked for those. From EDAMAME Posture 2.4.3, `--name-lookup` chooses who is asked for the names of the others:

| Value | Who is asked |
|-------|--------------|
| `public` | The three public DNS services above. The default |
| `system` | The DNS servers this computer is set to use, and no other. While they cannot be read nobody is asked: the public services never stand in. A name such a server gives is not checked against the name's own addresses |
| `none` | Nobody. An address that no TLS handshake or DNS answer named has no name |

```bash
sudo -E edamame_posture background-start-disconnected --packet-capture --name-lookup system
```

- Every start command takes the flag. As a service, set `name_lookup` in the service configuration, or give `--name-lookup` to `install.sh`.
- The setting is stored: a start without the flag leaves it as it was set last. To go back, pass `public`. A start whose choice cannot be applied, for instance because the organization holds the setting (`NameLookup` in a managed configuration), ends with exit code 3 and starts nothing.
- The daemon's log says who is asked. `edamame_cli rpc get_name_lookup` answers it for a running daemon, and `edamame_cli rpc set_name_lookup '["none"]'` changes it without a restart.
- An address without a name is harder to judge: expect more alerts to check, some of them graded lower than with the name, and an entry that names a host (in a custom whitelist, or in what an agent is expected or forbidden to reach) does not match it. Every attack recorded for our release tests still raises an alert without any name. A custom whitelist learned with `public` may have to be learned again after a change to `none`.
- The local network scan (`--network-scan`) asks the devices of your own network for their names, and this setting does not change it.

### eBPF Process Attribution (Linux)

On Linux, EDAMAME Posture uses eBPF (extended Berkeley Packet Filter) for high-performance Layer 7 process attribution during network capture. This provides accurate mapping of network connections to the processes that initiated them.

**Benefits:**
- **Near-zero overhead** - Runs directly in kernel space
- **Real-time visibility** - Captures process info at connection time
- **Accurate attribution** - Maps connections to PIDs, process names, and paths

**Requirements:**
- Linux kernel 5.8 or later (an older kernel falls back to netstat-based resolution)
- BTF (BPF Type Format) support in kernel
- Root privileges or `CAP_SYS_ADMIN` + `CAP_BPF`

**Platform Support:**

| Environment | eBPF Status | Notes |
|-------------|-------------|-------|
| Native Linux (Ubuntu 20.04+) | Full support | Best performance |
| Native Linux (Alpine 3.18+) | Full support | musl libc compatible |
| GitHub Actions (ubuntu-latest) | Full support | Works out of the box |
| Docker containers | Limited | Requires `--privileged` or specific caps |
| macOS / Windows | Not available | Falls back to netstat-based resolution |

**Automatic Fallback:**

When eBPF is unavailable (non-Linux platforms, containers without privileges, older kernels), EDAMAME Posture automatically falls back to traditional netstat-based process resolution. This ensures network capture and L7 attribution work across all platforms, with eBPF providing enhanced performance where available.

**CI/CD Integration:**

In GitHub Actions, eBPF works automatically on native Ubuntu runners. For container-based jobs, add capabilities:

```yaml
container:
  image: ubuntu:24.04
  options: --cap-add=SYS_ADMIN --cap-add=BPF --cap-add=NET_ADMIN
  volumes:
    - /sys/kernel/tracing:/sys/kernel/tracing:ro
```

The volume lets the daemon see programs start. Without it, connections are still captured, but programs in the container are named after the thread that connected (`MainThread` for Node.js) and the `kernel_process_events` line of the monitoring coverage reads `unmeasured`.

If steps run as another user than the daemon, add `--cap-add=SYS_PTRACE` so the daemon can see the files their processes hold open. It lets root in the container inspect and control every process in it.

For detailed eBPF documentation including architecture, troubleshooting, and testing, see [flodbadd/EBPF.md](https://github.com/edamametechnologies/flodbadd/blob/main/EBPF.md).

## Error Handling
EDAMAME Posture CLI is designed to provide clear error messages and codes for common issues:

- If you enter an invalid command or subcommand, the CLI will display a usage summary or help message for the relevant section.
- If a required argument is missing for a subcommand, an error will indicate which parameter is needed and show the proper usage syntax.
- In case of runtime errors (e.g., failure to connect to EDAMAME Hub, inability to write to a log or output file, etc.), the tool will return a non-zero exit code and print a descriptive error message to STDERR.
- Remediation actions that fail will indicate the failure (for example, "Failed to enable firewall: <system error>"). The CLI will continue with other actions where possible, and at the end may return an error code indicating partial failure.

On macOS/Linux, daemon logs are written to `/var/log/edamame/edamame_posture_{pid}.YYYY-MM-DD` (daily rotation, 7-day retention). On Windows, logs are written beside the executable. Use `-v` for verbose stdout output or `edamame_posture background-logs` to read the in-memory ring buffer.

## Release-time Performance and Attack Pattern Detection Reporting

A single cross-platform workflow,
[`.github/workflows/tests.yml`](.github/workflows/tests.yml), regenerates the
per-release reports by exercising `edamame_posture` on GitHub-managed Linux,
macOS, and Windows runners. It triggers on `workflow_dispatch` and on pushes
to `dev`/`main` (paths-filtered to `src/`, `Cargo.toml`, `Cargo.lock`),
publishes its reports as workflow artifacts (not committed back to the
repository), and the release orchestrator (`edamame_app/release_all.sh`)
verifies in Phase 0 that its latest run on `main` is green; it does NOT
trigger it.

The workflow runs three suites against a single per-platform build (signed
and notarized on macOS) shared via GitHub Actions artifacts:

- **Functional tests** (jobs `test-native` / `test-container`) -- eBPF
  diagnostics, cargo unit tests, standalone command coverage, integration
  suites, and LLM provider tests on the full Linux/macOS/Windows matrix
  (containers always rebuild internally because of libc differences).

- **Performance** (job `perf`) -- runs six scenarios (idle, hub-connected
  idle, packet capture, LAN scan, LLM processing, all features) for five
  minutes each, samples the daemon with `psutil`, and publishes
  resource-usage tables with cross-platform CPU normalization derived from a
  SHA-256 + BLAKE3 calibration benchmark.
  - Report artifact: `performance-report` (contains `PERFORMANCE.md` + raw per-platform results)
  - Harness: [`tests/perf/`](tests/perf/) (`calibrate.py`, `sampler.py`, `run_scenario.sh`, `generate_report.py`)

- **Attack pattern detection** (job `security`) -- runs nine attack scenarios
  from [`tests/security/triggers/`](tests/security/triggers/)
  against a live daemon and verifies detector output via `edamame_cli` RPCs.
  - Report artifact: `security-report` (contains `VULNDETECTION.md` + raw per-platform results)
  - Harness: [`tests/security/`](tests/security/) (`run_cve_detection.sh`, `generate_report.py`)

- **LLM adjudication eval** (job `llm-eval`) -- runs the 14 labelled
  adjudication scenarios of `edamame_core/src/agentic/vulnerability_eval.rs`
  against the production Portal with the gate's `EDAMAME_LLM_API_KEY`, through
  the same `CoreCommunications` path the daemon uses, on the `edamame_core`
  revision this checkout's `Cargo.lock` pins. Blocking since 2026-09-14
  (G-47): a verdict outside the expected class, a missing per-finding verdict,
  or a Portal call that fails twice fails the gate. Runs once on the
  `ubuntu-x64` image; the LLM is platform-independent.

- **Agent monitoring E2E** (workflow `agent_monitoring_e2e.yml`) -- installs real
  agents (Claude Code, Codex, OpenClaw), drives them, and asserts EDAMAME's
  host-side transcript observer produces behavioral models and divergence
  verdicts for the agents it discovers.
  - Harness: [`tests/e2e/`](tests/e2e/) (`run_fleet_monitoring.py`, `supported_agents.py`, `E2E_TESTS.md`)

`workflow_dispatch` exposes `run_tests` / `run_perf` / `run_security`
booleans, a `platforms` filter, and a `build_from_source` toggle so a single
manual run can target a subset of suites or platforms, or exercise the
last-released `edamame_posture` binary instead of building from source
(the legacy released-binary behaviour of the standalone security
workflow). All failures are
reported to the shared Slack channel (same pattern as the rest of the
suite) and fail the job when any platform regresses so the release gate
blocks on them.

## EDAMAME Ecosystem
EDAMAME Posture is part of a broader ecosystem of tools and services provided by EDAMAME Technologies:

- **EDAMAME Core**: The core implementation used by all EDAMAME components (closed source). See **[EDAMAME Core API](https://github.com/edamametechnologies/edamame_core_api)** for public API documentation
- **[EDAMAME Core API](https://github.com/edamametechnologies/edamame_core_api)**: Public API documentation for EDAMAME Core -- architecture, 150+ RPC methods, event system, gRPC and MCP interfaces
- **[EDAMAME Security](https://github.com/edamametechnologies/edamame_security)**: Desktop/mobile security application with full UI and enhanced capabilities (closed source)
- **[EDAMAME Foundation](https://github.com/edamametechnologies/edamame_foundation)**: Foundation library providing security assessment functionality
- **[EDAMAME Posture](https://github.com/edamametechnologies/edamame_posture)**: CLI tool for security posture assessment and remediation
- **[EDAMAME Helper](https://github.com/edamametechnologies/edamame_helper)**: Helper application for executing privileged security checks
- **[EDAMAME CLI](https://github.com/edamametechnologies/edamame_cli)**: Interface to EDAMAME core services
- **[GitHub Action](https://github.com/edamametechnologies/edamame_posture_action)**: CI/CD integration to enforce posture and network controls
- **[GitLab Action](https://gitlab.com/edamametechnologies/edamame_posture_action)**: CI/CD integration to enforce posture and network controls
- **[Threat Models](https://github.com/edamametechnologies/threatmodels)**: Threat model definitions used throughout the system
- **[EDAMAME Hub](https://hub.edamame.tech)**: Web portal for centralized management when using these components in team environments

By using EDAMAME Posture CLI in combination with other ecosystem components, you can scale from individual developer security up to organization-wide endpoint posture management -- including CI/CD pipelines and AI agent infrastructure -- all while maintaining developer autonomy and privacy. See [AI agent security](https://www.edamame.tech/agents) for the full picture on securing AI agents.

## License
The source code of EDAMAME Posture is licensed under the [Apache License 2.0](LICENSE). The distributed binaries also contain the EDAMAME core, which is distributed under [EDAMAME's terms](https://www.edamame.tech/terms-of-service/terms-of-service).

## Author
EDAMAME Technologies
