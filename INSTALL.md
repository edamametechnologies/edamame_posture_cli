## EDAMAME Posture Installer Guide

This document explains how `install.sh` provisions EDAMAME Posture across platforms, what flags are available, and how the GitHub Action consumes the installer output.

---

### Table of Contents
1. [Prerequisites](#prerequisites)
2. [Installer Flags](#installer-flags)
3. [Installation Flow by Platform](#installation-flow-by-platform)
   - [Linux](#linux)
   - [macOS](#macos)
   - [Windows](#windows)
4. [Binary Fallback Details](#binary-fallback-details)
5. [Service Configuration & Verification](#service-configuration--verification)
6. [Daemon Management Decision Tree](#daemon-management-decision-tree)
7. [GitHub Action Integration](#github-action-integration)
8. [Troubleshooting](#troubleshooting)

---

### Prerequisites
- Any platform: `curl` or `wget` to download the script.
- Linux/macOS: ability to run commands with root privileges (`sudo`, `doas`, or root shell). The installer will attempt to install `sudo` automatically on Alpine/Debian systems when possible.
- Windows (PowerShell or GitHub Actions Bash shell): direct binary download from GitHub releases (Chocolatey is used only as a fallback).

Run the installer:
```bash
curl --proto '=https' --tlsv1.2 -sSf https://raw.githubusercontent.com/edamametechnologies/edamame_posture_cli/main/install.sh | sh -s -- [FLAGS]
```

---

### Installer Flags

#### Connection & Device Configuration
| Flag | Description |
|------|-------------|
| `--user <user>` | EDAMAME Hub username (triggers service/daemon auto-start when provided with domain/pin). |
| `--domain <domain>` | EDAMAME Hub domain. |
| `--pin <pin>` | EDAMAME Hub PIN. Visible in the process list: prefer `EDAMAME_PIN` or `--pin-file`. |
| `--pin-file <path>` | Read the Hub PIN from the first line of a file (warns unless owner-only). |
| `--device-id <id>` | Device identifier for Hub tracking (e.g., `ci-runner-123`). Passed to daemon on start. |

#### Network Monitoring & Enforcement
| Flag | Description |
|------|-------------|
| `--start-lanscan` | Pass `--network-scan` to daemon (enables LAN device discovery). |
| `--start-capture` | Pass `--packet-capture` to daemon (enables traffic capture). |
| `--whitelist <name>` | Whitelist name to use (e.g., `github_ubuntu`). Passed to daemon on start. |
| `--fail-on-whitelist` | Pass `--fail-on-whitelist` to daemon (exit non-zero on whitelist violations). |
| `--fail-on-blacklist` | Pass `--fail-on-blacklist` to daemon (exit non-zero on blacklisted IPs). |
| `--fail-on-findings` | Pass `--fail-on-findings` to daemon (exit non-zero on active vulnerability findings). |
| `--cancel-on-violation` | Pass `--cancel-on-violation` to daemon (attempt pipeline cancellation on violations). |
| `--include-local-traffic` | Pass `--include-local-traffic` to daemon (include local traffic in capture). |

#### AI Assistant Configuration
| Flag | Description |
|------|-------------|
| `--claude-api-key <key>` | Claude API key for AI assistant. |
| `--openai-api-key <key>` | OpenAI API key for AI assistant. |
| `--ollama-base-url <url>` | Ollama base URL (default: `http://localhost:11434`). |
| `--agentic-mode <mode>` | AI mode: `auto`, `analyze`, `off` (turn the Assistant and both detection engines off), or `disabled` (leave them as last set; default). |
| `--llm-model <model>` | Model for claude/openai/ollama/bedrock/mistral (also `EDAMAME_LLM_MODEL`); written to `llm_model`. Required with `--agentic-provider bedrock`. Optional with `--agentic-provider mistral` (EDAMAME 2.3.4 and later), whose key (`--llm-api-key` or `EDAMAME_LLM_API_KEY`) goes to `mistral_api_key`; without it the daemon uses `mistral-medium-latest`. |
| `--llm-region <region>` | AWS region of the Bedrock API key (also `EDAMAME_LLM_REGION`); written to `llm_region`. Required with `--agentic-provider bedrock`, whose key (`--llm-api-key` or `EDAMAME_LLM_API_KEY`) goes to `bedrock_api_key`. |
| `--agentic-interval <seconds>` | AI processing interval in seconds (default: `3600`). |
| `--slack-bot-token <token>` | Slack bot token for notifications. |
| `--slack-actions-channel <id>` | Slack channel ID for routine actions. |
| `--slack-escalations-channel <id>` | Slack channel ID for escalations. |

#### Agent Kill Switch (EDAMAME Posture 2.4.1 and later)
| Flag | Description |
|------|-------------|
| `--agent-kill-switch-policy <mode>` | `off`, `warn`, `enforce` or `quarantine`: stop an AI agent's own processes when the organization's AI policy fails on the device and a cause names the agent (`warn` only reports; `quarantine`, from 2.4.2, also makes the agent's own programs non-runnable). Passed to the daemon on start and written to `agent_kill_switch_policy`. Not given: the stored setting is left as it is. |
| `--agent-kill-switch-attacks <mode>` | `off`, `warn` or `enforce`: stop the AI agent a confirmed Critical attack pattern finding is attributed to (`warn` only reports). Passed to the daemon on start and written to `agent_kill_switch_attacks`. Not given: the stored setting is left as it is. |

Any other mode is refused before anything is installed. Both are off by default. When the installer is to start the daemon itself and the installed `edamame_posture` is older than 2.4.1, which does not have the options, it starts nothing and says so; with `quarantine` and a version older than 2.4.2 it configures nothing either. See the README, [Agent Kill Switch](README.md#5-agent-kill-switch).

#### AI Details Shared with the Hub (EDAMAME Posture 2.4.3 and later)
| Flag | Description |
|------|-------------|
| `--export-ai-details <categories>` | Which details of the AI checks a connected daemon shares with EDAMAME Hub: a comma-separated list of `agents`, `mcp`, `programs`, `folders`, `secrets`, `findings`. Passed to the daemon on start and written to `export_ai_details`. Not given: the current setting is left as it is (nothing is shared on a new install). `none` removes the setting. |

A name that is no category is refused before anything is installed. When the installer is to start the daemon itself and the installed `edamame_posture` is older than 2.4.3, it starts nothing and says so. See the README, [What is Shared with the Hub about AI Agents](README.md#what-is-shared-with-the-hub-about-ai-agents).

#### Usage Statistics and Crash Reports (EDAMAME Posture 2.4.3 and later)
| Flag | Description |
|------|-------------|
| `--no-usage-statistics` | Send EDAMAME no usage statistics. Passed to the daemon on start and written to `usage_statistics`. The same as `--usage-statistics off`; `--usage-statistics on` sets it back. |
| `--no-crash-reports` | Send EDAMAME no crash report. Passed to the daemon on start and written to `crash_reports`. The same as `--crash-reports off`; `--crash-reports on` sets it back. |

Not given: the service keeps its current setting, so an upgrade turns nothing back on (both are sent on a new install). Where the installer starts the daemon without a service (macOS, Windows, binary installs), nothing is stored: give the options each time. What is off is off for the `edamame_posture` commands the installer runs itself too, and `EDAMAME_USAGE_STATISTICS=off` and `EDAMAME_CRASH_REPORTS=off` in its environment do the same. Another value is refused before anything is installed. When the installer is to start the daemon itself and the installed `edamame_posture` is older than 2.4.3, it starts nothing and says so. See the README, [Usage Statistics and Crash Reports](README.md#usage-statistics-and-crash-reports).

#### Installation Control
| Flag | Description |
|------|-------------|
| `--install-dir <path>` | Destination for binary installs (defaults to `/usr/local/bin` on Linux/macOS, `$HOME` on Windows). |
| `--state-file <path>` | Writes installation metadata (used by GitHub Actions to track install state). |
| `--force-binary` | Skip package managers, use direct binary download. On macOS: install the PKG (never Homebrew); macOS has no usable raw binary. |
| `--debug-build` | Download debug artifacts instead of release builds (implies `--force-binary`). On macOS: the debug PKG (`edamame-posture-macos-<version>-debug.pkg`). |
| `--version X.Y.Z` | Install this release, by its tag, even one not published yet (a prerelease: the release pipeline tests a version before it publishes it). Linux: the APT (`edamame-posture=X.Y.Z-1`) or APK (`edamame-posture=X.Y.Z-r1`) package; when the repository does not hold it yet (the repositories receive a version only once it is published), that release's own `.deb` or `.apk`, checked against its `SHA256SUMS` (apk also checks its signature); else that release's binary; macOS: its PKG; Windows: its binary (never Homebrew or Chocolatey, which serve their own version). An installed copy of another version is replaced, no other release stands in when that one cannot be installed, and the installed binary must report the version. Without it the installer takes the latest published release (on Linux, the version the APT or APK repository holds: since 2.4.0 a repository receives a version only once its release is published, so this is the latest published release, or the one before it while the repository catches up). |

---

### Usage Examples

#### Basic Installation with Credentials
```bash
curl --proto '=https' --tlsv1.2 -sSf https://raw.githubusercontent.com/edamametechnologies/edamame_posture_cli/main/install.sh | sh -s -- \
  --user myuser \
  --domain example.com \
  --pin 123456
```

#### CI/CD Installation with Network Monitoring
```bash
curl --proto '=https' --tlsv1.2 -sSf https://raw.githubusercontent.com/edamametechnologies/edamame_posture_cli/main/install.sh | sh -s -- \
  --user $EDAMAME_USER \
  --domain $EDAMAME_DOMAIN \
  --pin $EDAMAME_PIN \
  --device-id "ci-runner-${GITHUB_RUN_ID}" \
  --start-lanscan \
  --start-capture \
  --whitelist github_ubuntu \
  --fail-on-whitelist \
  --fail-on-blacklist \
  --cancel-on-violation
```

#### AI Assistant with Full Monitoring
```bash
curl --proto '=https' --tlsv1.2 -sSf https://raw.githubusercontent.com/edamametechnologies/edamame_posture_cli/main/install.sh | sh -s -- \
  --user myuser \
  --domain example.com \
  --pin 123456 \
  --claude-api-key sk-ant-... \
  --agentic-mode auto \
  --agentic-interval 600 \
  --slack-bot-token xoxb-... \
  --slack-actions-channel C01234567 \
  --start-lanscan \
  --start-capture \
  --whitelist builder \
  --fail-on-whitelist \
  --fail-on-findings
```

#### Disconnected Mode (No Hub Connection)
```bash
curl --proto '=https' --tlsv1.2 -sSf https://raw.githubusercontent.com/edamametechnologies/edamame_posture_cli/main/install.sh | sh -s -- \
  --start-lanscan \
  --start-capture \
  --whitelist github_ubuntu
```

Note: When credentials (`--user`, `--domain`, `--pin`) are omitted, the installer skips service configuration and the user can manually start the daemon with `edamame_posture background-start-disconnected`.

---

### Installation Flow by Platform

#### High-Level Flow Chart

```
┌─────────────────────────────────────────────────────────────────────┐
│                    INSTALLER START                                   │
└─────────────────────────────────────────────────────────────────────┘
                                │
                                ▼
┌─────────────────────────────────────────────────────────────────────┐
│              1. CHECK EXISTING INSTALLATION                          │
│  ┌─────────────────────────────────────────────────────────────┐    │
│  │ • Locate binary via `command -v edamame_posture`            │    │
│  │ • Check default install dir ($HOME on Windows)              │    │
│  └─────────────────────────────────────────────────────────────┘    │
└─────────────────────────────────────────────────────────────────────┘
                                │
              Binary found?     │
           ┌────────────────────┼────────────────────┐
           │ NO                 │                    │ YES
           ▼                    │                    ▼
┌──────────────────────┐        │      ┌──────────────────────────────┐
│ SKIP_INSTALLATION=   │        │      │  2. VERSION/SHA CHECK        │
│   false              │        │      │  ┌────────────────────────┐  │
│ Proceed to install   │        │      │  │ Package: check upgrade │  │
└──────────────────────┘        │      │  │ Binary: compare SHA256 │  │
           │                    │      │  └────────────────────────┘  │
           │                    │      └──────────────────────────────┘
           │                    │                    │
           │                    │       Up to date?  │
           │                    │      ┌─────────────┼─────────────┐
           │                    │      │ NO          │             │ YES
           │                    │      ▼             │             ▼
           │                    │  ┌─────────────┐   │   ┌─────────────────────┐
           │                    │  │ Update      │   │   │ 3. CREDENTIAL CHECK │
           │                    │  │ needed      │   │   │ (if provided)       │
           │                    │  └─────────────┘   │   └─────────────────────┘
           │                    │      │             │             │
           │                    │      │             │   ┌─────────┼─────────┐
           │                    │      │             │   │ Daemon  │         │
           │                    │      │             │   │ status  │         │
           │                    │      │             │   │ check   │         │
           │                    │      │             │   └─────────┴─────────┘
           │                    │      │             │         │
           │                    │      │             │    ┌────┼────┐
           │                    │      │             │    │    │    │
           │                    │      │             │ SUCCESS FAIL
           │                    │      │             │    │    │
           │                    │      │             │    ▼    ▼
           │                    │      │             │  ┌──────────────────┐
           │                    │      │             │  │ Parse status or  │
           │                    │      │             │  │ check config     │
           │                    │      │             │  │ (Linux only)     │
           │                    │      │             │  └──────────────────┘
           │                    │      │             │         │
           ▼                    ▼      ▼             ▼         ▼
┌─────────────────────────────────────────────────────────────────────┐
│                    4. DETERMINE ACTION                               │
│  ┌─────────────────────────────────────────────────────────────┐    │
│  │ SKIP_INSTALLATION: true/false                               │    │
│  │ SKIP_CONFIGURATION: true/false                              │    │
│  │ SHOULD_START_DAEMON: true/false                             │    │
│  └─────────────────────────────────────────────────────────────┘    │
└─────────────────────────────────────────────────────────────────────┘
                                │
                                ▼
┌─────────────────────────────────────────────────────────────────────┐
│              5. PLATFORM-SPECIFIC INSTALLATION                       │
│  ┌───────────────┐  ┌───────────────┐  ┌───────────────┐           │
│  │ Linux         │  │ macOS         │  │ Windows       │           │
│  │ APT/APK/Binary│  │ PKG/Brew/Bin  │  │ Choco/Binary  │           │
│  └───────────────┘  └───────────────┘  └───────────────┘           │
└─────────────────────────────────────────────────────────────────────┘
                                │
                                ▼
┌─────────────────────────────────────────────────────────────────────┐
│              6. SERVICE/DAEMON MANAGEMENT                            │
│  ┌───────────────────────────────────────────────────────────────┐  │
│  │ Linux: configure_service() → systemd/OpenRC                   │  │
│  │ macOS/Windows: Manual daemon start via background process     │  │
│  └───────────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────────┘
                                │
                                ▼
┌─────────────────────────────────────────────────────────────────────┐
│                    INSTALLER COMPLETE                                │
│  • Write state file (if --state-file provided)                      │
│  • Display Quick Start commands                                      │
│  • Show daemon status                                                │
└─────────────────────────────────────────────────────────────────────┘
```

#### Pre-Installation Check (All Platforms)
**Before any package manager operations**, the installer performs an intelligent check:

1. **Locate existing binary** via `command -v edamame_posture`
   - On Windows, also checks default install directory (`$HOME/edamame_posture.exe`)
   - If not found → proceed with installation

2. **Version/SHA verification**
   - **Package installations** (APT/APK/Homebrew cask/Choco): Check if upgrade is available
     - APT: `apt list --upgradable | grep edamame-posture`
     - APK: `apk version edamame-posture | grep "<"`
     - Homebrew cask: `brew outdated --cask edamame-posture`
     - Chocolatey: `choco outdated edamame-posture`
   - **Binary installations**: Fetch latest release SHA from GitHub API and compare with existing binary
   - If outdated → proceed with upgrade/update
   - If up-to-date → proceed to credential check

3. **Credential verification** (only if credentials provided via `--user`/`--domain`/`--pin`)
   - Call `edamame_posture status` and parse output
   - Extract: Connected user, Connected domain, Device ID, Connection status
   - **Decision matrix:**

| Status Check | Credentials Match | Platform | Action |
|--------------|-------------------|----------|--------|
| Success | Yes | Any | SKIP EVERYTHING |
| Success | No | Linux | Reconfigure service |
| Success | No | Windows/macOS | Start daemon with new credentials |
| Failed (transport error) | N/A | Linux | Check config file, reconfigure if needed |
| Failed (transport error) | N/A | Windows/macOS | **Start daemon** (daemon not running) |

This early check ensures:
- Idempotent behavior (running twice with same params does nothing on second run)
- Minimal operations (no unnecessary APT/APK/Homebrew/Choco calls)
- Fast execution (2-3 seconds vs 10-15 seconds for redundant operations)
- Smart updates (automatic upgrades when new versions available)
- **Daemon auto-start on Windows/macOS when not running**

#### Linux
1. **Privilege detection**  
   - If running as root, continue.  
   - Otherwise, try `sudo`, `doas`, or automatically install `sudo` (`apk add sudo` / `apt-get install sudo`) using `su` when available.

2. **Distribution-based package installs** (only if pre-check determines installation needed)
   - **Alpine**: add EDAMAME APK repo/key → `apk add edamame-posture` or `apk upgrade edamame-posture`.  
   - **Debian/Ubuntu & derivatives**: add EDAMAME APT repo/key → `apt-get install edamame-posture` or `apt-get upgrade edamame-posture`.  
   - Services are enabled and started automatically (systemd/OpenRC).

3. **Fallbacks**  
   - For unsupported distros or if package installation fails/`--force-binary`, download the correct release binary (GNU vs MUSL: see [Binary Fallback Details](#binary-fallback-details)) and drop it into `--install-dir`.

4. **Service configuration**
   - Creates/updates `/etc/edamame_posture.conf` with all provided parameters
   - Enables and starts systemd/OpenRC service
   - If systemd/OpenRC unavailable (containers), falls back to manual daemon start

#### macOS
macOS runs EDAMAME Posture only from its PKG: the binary carries the Endpoint Security entitlement, which macOS honours only with the provisioning profile embedded in the PKG's app bundle, and kills a bare copy at launch (exit 137). The raw macOS binaries are not published from 2.0.3.

1. **Pre-check** (see above): If existing installation is up-to-date with matching credentials → skip everything. Without the Homebrew cask, the installed PKG's receipt (`pkgutil --pkg-info com.edamametechnologies.edamame-posture`) is compared with the latest release; a binary that is not the PKG's (a raw copy from an older installer) is replaced by the PKG.
2. Try downloading the notarized, stapled `.pkg` from the GitHub release and installing it via `sudo installer -pkg`. The `.pkg` installs `edamame_posture` as an app-like bundle with `Contents/embedded.provisionprofile`, then exposes `/usr/local/bin/edamame_posture` as a symlink into that bundle so the Endpoint Security entitlement remains authorized at runtime. When the latest release has no `.pkg` yet, the previous release's stands in (when the GitHub API named it).
3. If no `.pkg` can be installed, fall back to the Homebrew cask (`edamametechnologies/tap`), which installs the same `.pkg`.
4. `--force-binary` installs the `.pkg` and never Homebrew; `--debug-build` installs the debug `.pkg`. If nothing can be installed, the installer stops with the reason: there is no binary fallback on macOS.
5. **Daemon management**: No system service; daemon started as background process when credentials provided

#### Windows
1. **Pre-check** (see above): If an existing binary matches the latest release SHA → skip everything
2. Download the `x86_64-pc-windows-msvc(.exe)` binary directly from GitHub releases to `--install-dir`
3. If the direct download fails, fall back to Chocolatey (`choco install edamame-posture`)
4. **Daemon management**: No system service; daemon started as background process when credentials provided

> **Why direct binary over Chocolatey?** The Chocolatey community feed always
> lags behind GitHub releases due to its package moderation/review process.
> Direct binary download ensures users and CI pipelines get the latest version
> immediately.

> **When the package channels move.** A release is assembled and tested as a
> GitHub prerelease, and only a published release reaches the APT `stable`
> suite, the Alpine repository, the Homebrew cask and Chocolatey: the release
> pipeline publishes the files it tested there once the release is published
> (`publish_channels.yml`), never a rebuild. Until then `apt`, `apk`, `brew` and
> `choco` keep serving the previous release.

---

### Binary Fallback Details
- The installer inspects architecture and GLIBC (`getconf GNU_LIBC_VERSION`) to select the correct artifact:
  - `x86_64-unknown-linux-gnu` (default) vs `x86_64-unknown-linux-musl` when GLIBC < 2.29 or running on Alpine.
  - The GNU program needs `libpcap.so.0.8`, the name Debian gives the library. On a distribution the installer does not install it on (Fedora, RHEL, openSUSE, Arch), and where it is not there already, the static `x86_64-unknown-linux-musl` or `aarch64-unknown-linux-musl` program is installed.
  - `aarch64`, `armv7`, and `i686` variants are also supported.
- Debug builds pull versioned assets (`edamame_posture-<version>-<triple>-debug`) of the latest release too.

#### Binary Version/SHA Verification
- **Where the expected SHA256 comes from**: the release's `SHA256SUMS` (a release asset since 2.0.2, read from its public download URL like the binary, so the org IP allow list and the API rate limit do not apply), and the digest GitHub computes for every asset (from the releases API). When both are read they must agree.
- **Pre-installation SHA check**:
  - Before any download, the installer reads the expected SHA256 of the latest release's binary
  - Computes SHA256 of the existing binary (if present)
  - If SHAs match → **reuses existing binary**, skips download entirely
  - If SHAs differ or binary doesn't exist → proceeds with download (when no expected SHA can be read, an existing binary is kept and the version check skipped: nothing is downloaded)
- **Post-download SHA verification** (binaries and the macOS PKG), fail closed:
  - The download must match the SHA256 its release publishes; a mismatch, or `SHA256SUMS` and GitHub disagreeing, aborts with an error and deletes the download
  - When the release publishes a checksum that cannot be read (for example `SHA256SUMS` does not list a just-uploaded asset yet and the API refuses the call), the install stops too and says what could not be read; on Windows the Chocolatey fallback is tried instead, and on macOS Homebrew (unless `--force-binary` / `--debug-build` asked for the PKG)
  - Only a release that publishes no checksum at all (no `SHA256SUMS`, no GitHub digest) installs unverified, with a warning
  - If verification succeeds → compares with existing binary one more time
  - Only replaces existing binary if they differ

- Version resolution: the GitHub releases API (which also names the previous release), then the `releases/latest` redirect of github.com. Only published releases count: the API lists drafts and prereleases too, newest first (a version stays a prerelease while the release pipeline tests it), and the installer reads past them. There is no fallback version: when neither answers, a binary install stops and names what did not answer; run it again later, pin a release with `--version X.Y.Z`, or install one by hand from the releases page. Package-manager installs (APT, APK, Homebrew, Chocolatey) do not need the version and proceed.
- `--version X.Y.Z` reads that release alone (`/releases/tags/vX.Y.Z`), a prerelease included, and installs its assets with the same verification; it never looks up the latest release and has no previous release to fall back to.
- Download resolution order (non-debug builds): the latest release's binary → the previous release's (when the API named it, e.g. while the latest release is still uploading its assets). If neither downloads, the install stops with the URLs it tried; Windows first retries through Chocolatey.
- An existing binary is kept, its version check skipped, when the latest release cannot be determined.

---

### Service Configuration & Verification

#### Configuration File Structure
Package installs create `/etc/edamame_posture.conf` which supports all daemon parameters:

**Connection Settings:**
- `edamame_user`: Hub username
- `edamame_domain`: Hub domain
- `edamame_pin`: Hub PIN
- `edamame_device_id`: Device identifier (optional)

**Network Monitoring:**
- `start_lanscan`: "true" → pass `--network-scan`
- `start_capture`: "true" → pass `--packet-capture`
- `whitelist_name`: Whitelist to use (e.g., "github_ubuntu")
- `fail_on_whitelist`: "true" → pass `--fail-on-whitelist`
- `fail_on_blacklist`: "true" → pass `--fail-on-blacklist`
- `fail_on_findings`: "true" → pass `--fail-on-findings`
- `cancel_on_violation`: "true" → pass `--cancel-on-violation`
- `include_local_traffic`: "true" → pass `--include-local-traffic`

**AI Assistant:**
- `agentic_mode`: "auto", "analyze", "off", or "disabled"
- `llm_model`, `llm_base_url` (2.0.2): model and alternative endpoint for the BYO providers; absent keys (a conf kept across a package upgrade) mean the provider defaults. They belong to the provider they were set for: since 2.3.4 a re-run of `install.sh` that names another `--agentic-provider` clears them unless it gives `--llm-model` / `--llm-base-url` again (a run that names no provider, or `none`, keeps them; `llm_region` is read for Bedrock only and is kept)
- `claude_api_key`: Claude API key
- `openai_api_key`: OpenAI API key
- `ollama_base_url`: Ollama base URL
- `bedrock_api_key`, `llm_region` (2.2.4): Amazon Bedrock API key and the AWS region it was created in; with `llm_model`, the three are required for `agentic_provider: "bedrock"`
- `mistral_api_key` (2.3.4): Mistral AI API key, the only key `agentic_provider: "mistral"` requires; `llm_model` is optional (empty: `mistral-medium-latest`) and `llm_base_url` does not apply
- `agentic_interval`: Processing interval in seconds
- `slack_bot_token`: Slack bot token
- `slack_actions_channel`: Slack actions channel ID
- `slack_escalations_channel`: Slack escalations channel ID

**Agent Kill Switch (2.4.1):**
- `agent_kill_switch_policy`: "off", "warn", "enforce" or "quarantine" (2.4.2) → pass `--agent-kill-switch-policy`
- `agent_kill_switch_attacks`: "off", "warn" or "enforce" → pass `--agent-kill-switch-attacks`

An empty or absent key passes nothing: the daemon keeps the setting it has stored (off on a new install). Any other value is refused when the service starts, with the modes the key takes. `install.sh` writes the two keys to the file once a mode is set, and a re-run without the options keeps them as they are; until then it writes neither, and the file is what it wrote before 2.4.1. See the README, [Agent Kill Switch](README.md#5-agent-kill-switch).

**AI details shared with the Hub (2.4.3):**
- `export_ai_details`: a comma-separated list of "agents", "mcp", "programs", "folders", "secrets", "findings" → pass `--export-ai-details`

An empty or absent key passes nothing. A name that is no category is refused when the service starts. `install.sh` writes the key once the option is given, and a re-run without it keeps it as it is.

**Usage statistics and crash reports (2.4.3):**
- `usage_statistics`: "on" or "off" → "off" passes `--no-usage-statistics`
- `crash_reports`: "on" or "off" → "off" passes `--no-crash-reports`

An empty or absent key, or "on", passes nothing: both are sent unless they were turned off elsewhere. Any other value is refused when the service starts. `install.sh` writes the two keys once one of the options is given, and a re-run without them keeps them as they are. In a file written by an earlier version, add the two lines yourself and restart the service.

All parameters passed to `install.sh` via flags are written to this file, and the daemon script reads them to construct the appropriate `edamame_posture` command.

#### Service Management
- Package installs include init scripts:
  - **systemd** (`/lib/systemd/system/edamame_posture.service`)
  - **OpenRC** (`/etc/init.d/edamame_posture`)
- When credentials/network flags are supplied, the installer renders `edamame_posture.conf`, ensures it is `chmod 600`, and intelligently manages the service:
  - **First install**: Starts the service with the provided configuration
  - **Subsequent runs**: Checks if the service is already running with matching credentials before restarting
    - **Primary check**: Queries `edamame_posture status` and parses the output to extract:
      - Connected user
      - Connected domain
      - Connection status (is connected: true/false)
      - Device ID (informational; see soft-match below)
    - **Fallback check**: If status query fails (service not running/responding), reads `/etc/edamame_posture.conf` directly and parses:
      - `edamame_user: "..."`
      - `edamame_domain: "..."`
      - This ensures credential verification even when service is temporarily stopped
    - **Skips restart** if user + domain match and the daemon is connected
    - **Device-id soft-match**: a differing `--device-id` alone does **not** restart
      the service when user/domain already match. Shared multi-worker hosts run
      one `edamame_posture.service`; concurrent CI jobs each pass a unique
      `edamame_id` (`github.run_id` plus a timestamp suffix from the action).
      Restarting for that mismatch alone thrashs sibling jobs (Hub device
      identity steal, org IP allow-list flap, SIGTERM on in-flight builds).
      The running device ID is kept for the lifetime of the connected unit.
    - **Restarts service** if:
      - Service is running with a different user or domain
      - Service is not connected with current credentials
      - Network flags (`start_lanscan` / `start_capture`) need a config update
      - Service is not running (starts it with provided credentials)
      - Cannot verify credentials through either method (warns and reconfigures as safety measure)
  - This two-tier verification (runtime status + config file fallback) ensures robust idempotency across all service states
- Use `start_lanscan: "true"` to have the service launch with `--network-scan`, and `start_capture: "true"` for `--packet-capture`; you can also set these automatically during installation via `--start-lanscan` and `--start-capture`.
- When systemd isn't available (e.g., minimal containers where PID 1 isn't `systemd`), the installer skips enable/restart steps and prints a warning. You can still launch the daemon manually via `sudo edamame_posture start ...` or rely on the GitHub Action to start it in the foreground.
- Post-install verification:
  - Prints CLI version/location (using either `$PATH` or the fallback binary path).
  - Displays Quick Start commands.
  - Shows systemd/OpenRC status if available.

#### Native service on macOS, Windows and raw Linux binaries (EDAMAME >= 2.0.2)

The PKG, Homebrew, Chocolatey and raw binaries install no service by
themselves. `install-service` registers one that starts at boot and restarts
on failure, reading the same configuration format as `/etc/edamame_posture.conf`:

| Platform | Command (admin) | Service | Configuration |
|---|---|---|---|
| macOS | `sudo edamame_posture install-service` | LaunchDaemon `com.edamametechnologies.edamame-posture` | `/Library/Application Support/EDAMAME/EDAMAME-Posture/edamame_posture.conf` |
| Windows | `edamame_posture install-service` | service `edamame_posture` (LocalSystem, automatic, restart on failure); binary copied to `%ProgramFiles%\EDAMAME\Posture` | `%ProgramData%\EDAMAME\Posture\edamame_posture.conf` (SYSTEM + Administrators only) |
| Linux (raw binary, systemd) | `sudo edamame_posture install-service` | `/etc/systemd/system/edamame_posture.service` | `/etc/edamame_posture.conf` |

- A missing configuration is created from the packaged template (disconnected,
  AI assistant disabled). Disconnected here means that the service reports to no
  Hub: it still downloads the published detection models and lists, and sends
  usage statistics and crash reports, unless `usage_statistics` and
  `crash_reports` are "off". `edamame_posture
  background-start-disconnected` is the daemon that does none of it. Edit the
  configuration, then restart the service
  (`sudo launchctl kickstart -k system/com.edamametechnologies.edamame-posture`,
  `Restart-Service edamame_posture`, `sudo systemctl restart edamame_posture`).
- The service runs `edamame_posture service-run --conf <path>`: the PIN and
  API keys are read from the configuration file by the service itself and never
  appear on a command line. The PIN can also come from a file named by
  `edamame_pin_file` in the configuration, or from `EDAMAME_PIN` in the service
  environment. Besides the keys of the Linux file, it reads `llm_model`,
  `llm_base_url` (API base URL, or the Ollama URL), `bedrock_api_key` with
  `llm_region` (Amazon Bedrock), and `mistral_api_key` (Mistral AI). On macOS/Linux the service refuses a configuration that is not
  owned by root or is writable by other users, and refuses to register a binary
  that a non-root user could replace. On Windows it refuses a configuration, and
  `install-service` a folder in `%ProgramData%\EDAMAME`, that SYSTEM or the
  Administrators do not own or that is a link; the message gives the path and
  the `icacls` commands that repair it, and a service that already runs is left
  running.
- `--conf <path>` selects another configuration, `--no-start` registers without
  starting. `uninstall-service [--purge]` removes the service (and the
  configuration with `--purge`).
- Upgrades: the macOS PKG and the Chocolatey package restart / refresh an
  installed service. On Linux, the APT/APK packages keep their own unit and
  `install-service` refuses to replace it.
- Stop any daemon started with `edamame_posture start` before installing the
  service: both would serve the same local RPC endpoint.
- The service answers the administrators of the computer only: on macOS and
  Linux run its commands with `sudo`, or as a member of the `admin` (macOS),
  `sudo` or `wheel` group; on Windows from a window opened with "Run as
  administrator". Another account can read the version and the score (README,
  "Who May Command the Daemon").
- Service start errors (bad configuration) are logged to
  `edamame_posture_service.log` in the service's working directory
  (`/Library/Application Support/EDAMAME/EDAMAME-Posture`,
  `%ProgramData%\EDAMAME\Posture`, `/var/lib/edamame_posture`); on macOS the
  service's stdout/stderr go to `/var/log/edamame_posture_service.log`.

---

### Daemon Management Decision Tree

The installer uses a sophisticated decision tree to determine when and how to start the daemon:

```
┌─────────────────────────────────────────────────────────────────────┐
│                 DAEMON START DECISION                                │
└─────────────────────────────────────────────────────────────────────┘
                                │
                                ▼
                    ┌───────────────────────┐
                    │ Credentials provided? │
                    │ (--user/--domain/--pin)│
                    └───────────────────────┘
                           │
              ┌────────────┼────────────┐
              │ NO         │            │ YES
              ▼            │            ▼
    ┌──────────────────┐   │   ┌──────────────────────────┐
    │ Network flags?   │   │   │ SKIP_CONFIGURATION set? │
    │ (lanscan/capture)│   │   │ (from pre-check)         │
    └──────────────────┘   │   └──────────────────────────┘
           │               │              │
      ┌────┼────┐          │         ┌────┼────┐
      │NO  │    │YES       │         │ NO │    │ YES
      ▼    │    ▼          │         ▼    │    ▼
   ┌─────┐ │ ┌──────────┐  │   ┌───────┐  │  ┌─────────────────────┐
   │DONE │ │ │Disconnect│  │   │Config │  │  │ SHOULD_START_DAEMON │
   │(no  │ │ │mode      │  │   │service│  │  │ already set?        │
   │start│ │ │daemon    │  │   │(Linux)│  │  └─────────────────────┘
   └─────┘ │ └──────────┘  │   └───────┘  │         │
           │               │              │    ┌────┼────┐
           │               │              │    │ NO │    │ YES
           │               │              │    ▼    │    ▼
           │               │              │  ┌────┐ │  ┌───────────┐
           │               │              │  │Skip│ │  │ START     │
           │               │              │  │    │ │  │ DAEMON    │
           │               │              │  └────┘ │  └───────────┘
           │               │              │         │
           └───────────────┴──────────────┴─────────┘
```

#### Key Variables

| Variable | Purpose | Set When |
|----------|---------|----------|
| `SKIP_INSTALLATION` | Skip package manager operations | Binary exists and is up-to-date |
| `SKIP_CONFIGURATION` | Skip `configure_service()` | Linux: credentials match; Windows/macOS: always (no config file) |
| `SHOULD_START_DAEMON` | Force manual daemon start | See table below |

#### When SHOULD_START_DAEMON is Set to True

| Scenario | Platform | Reason |
|----------|----------|--------|
| Status check failed (daemon not running) | Windows/macOS | No service manager, must start manually |
| Credentials mismatch | Windows/macOS | Need to restart with new credentials |
| Service start failed (OpenRC/systemd) | Linux | Fallback to manual start |
| Binary installation (no package) | Any | No service file installed |
| PKG/Homebrew/Chocolatey installation | macOS/Windows | No service file with these package managers |

#### Daemon Start Process

When `SHOULD_START_DAEMON=true`:

1. **Stop existing daemon** (if any)
   - Windows: `taskkill //F //IM edamame_posture.exe`
   - Linux/macOS: `edamame_posture stop` then `pkill -f edamame_posture`

2. **Export AI configuration** (if agentic mode enabled)
   - `EDAMAME_LLM_API_KEY`
   - `EDAMAME_LLM_BASE_URL` (for Ollama), `EDAMAME_LLM_MODEL`
   - Slack tokens and channels
   - `EDAMAME_PIN` in connected mode: the PIN is never on the daemon's command line

3. **Build command based on mode**
   - **Connected mode**: `edamame_posture start --user ... --domain ...` (PIN in `EDAMAME_PIN`)
   - **Disconnected mode**: `edamame_posture background-start-disconnected`

4. **Add network flags**
   - `--network-scan` if `--start-lanscan`
   - `--packet-capture` if `--start-capture`
   - `--whitelist <name>` if `--whitelist`
   - Enforcement flags (`--fail-on-*`, `--cancel-on-violation`)

5. **Start in background**
   - Uses `nohup` if available
   - Redirects output to `/dev/null`
   - Uses `sudo` if needed (Linux/macOS)

6. **Wait and verify**
   - Sleep 5 seconds
   - Call `edamame_posture status` to verify startup

---

### GitHub Action Integration
The composite Action delegates ALL configuration to `install.sh`, passing action inputs as installer flags:

**Parameter Mapping:**
```bash
# Action inputs → install.sh flags
edamame_user → --user
edamame_domain → --domain  
edamame_pin → EDAMAME_PIN (environment; never on the daemon's command line)
edamame_id → --device-id (with timestamp suffix)
network_scan → --start-lanscan
packet_capture → --start-capture
whitelist → --whitelist
check_whitelist → --fail-on-whitelist
check_blacklist → --fail-on-blacklist
vulnerability_detection + exit_on_vulnerability_findings → --fail-on-findings
cancel_on_violation → --cancel-on-violation
include_local_traffic → --include-local-traffic
agent_kill_switch_policy → --agent-kill-switch-policy (only when set)
agent_kill_switch_attacks → --agent-kill-switch-attacks (only when set)
export_ai_details → --export-ai-details (only when set)
usage_statistics → --usage-statistics (only when set)
crash_reports → --crash-reports (only when set)
```

**Workflow:**
1. Action calls `install.sh` with all parameters
2. `install.sh` handles:
   - Installation/upgrade (if needed)
   - Service/daemon configuration
   - Service/daemon start (with all parameters)
3. Action waits for connection (if credentials provided)
4. Work proceeds (build, test, etc.)

**State File Output:**
The installer emits state via `--state-file`:

```
binary_path=/usr/bin/edamame_posture
install_method=apt
installed_via_package_manager=true
binary_already_present=false
platform=linux
```

- Subsequent steps read `binary_path` to set `EDAMAME_POSTURE_CMD` (with `sudo` on POSIX)
- An optional "Inspect service status" step runs `systemctl status` / `rc-service status` when available
- The daemon is already running with all action-specified parameters (started by `install.sh`)

---

### Troubleshooting

#### Common Issues

##### "transport error" / "target machine actively refused it" (Windows)
**Symptom:** Status check fails with connection refused error.

**Cause:** The daemon is not running. This can happen when:
- First-time installation on a machine
- Daemon was stopped manually
- Previous installer run didn't start the daemon

**Solution:** The installer now automatically detects this condition and starts the daemon when credentials are provided. If you see this error in logs followed by "Will start daemon" or "Daemon not responding... will start daemon", the installer will handle it.

##### Credentials not matching (CI/CD)
**Symptom:** Installer reports "Existing installation has different credentials" but doesn't update.

**Cause:** On Windows/macOS, there's no config file to update (unlike Linux with `/etc/edamame_posture.conf`).

**Solution:** The installer will stop the existing daemon and start a new one with the provided credentials.

##### "Cannot get status from existing installation"
**Symptom:** Status check fails but binary exists.

**Cause:** Daemon is not running or not responding to RPC calls.

**Platform-specific behavior:**
- **Linux:** Checks `/etc/edamame_posture.conf` for credentials; reconfigures and restarts service if needed
- **Windows/macOS:** Sets `SHOULD_START_DAEMON=true` to start the daemon manually

##### Daemon not starting (Linux containers)
**Symptom:** "systemd is not available" warning.

**Cause:** Running in a container without systemd (PID 1 is not `systemd`).

**Solution:** The installer falls back to manual daemon start or you can run:
```bash
sudo edamame_posture start --user USER --domain DOMAIN --pin PIN [other flags]
```

##### Binary SHA mismatch
**Symptom:** "Binary SHA differs from latest release" message.

**Cause:** Existing binary is from an older version.

**Solution:** This is normal behavior - the installer will update the binary automatically.

#### Debug Information

The installer outputs detailed decision information:

```
[INFO] Daemon start decision:
[INFO]   Credentials provided: yes
[INFO]   SKIP_CONFIGURATION: true
[INFO]   INSTALLED_VIA_PACKAGE_MANAGER: false
[INFO]   INSTALL_METHOD: existing
[INFO]   SHOULD_START_DAEMON (current): true
[INFO]   Decision: Binary installation - will start daemon
[INFO]   SHOULD_START_DAEMON: true
```

Use this output to understand why the installer made specific decisions.

#### Manual Daemon Commands

If automatic daemon management fails, you can start the daemon manually:

**Connected mode:**
```bash
# Linux/macOS
sudo edamame_posture start --user USER --domain DOMAIN --pin PIN --device-id DEVICE_ID

# Windows (PowerShell as Admin)
.\edamame_posture.exe start --user USER --domain DOMAIN --pin PIN --device-id DEVICE_ID
```

**Disconnected mode:**
```bash
# Linux/macOS
sudo edamame_posture background-start-disconnected --network-scan --packet-capture

# Windows
.\edamame_posture.exe background-start-disconnected --network-scan --packet-capture
```

**Check status:**
```bash
edamame_posture status
```

**Stop daemon:**
```bash
# Linux/macOS
sudo edamame_posture stop

# Windows
.\edamame_posture.exe stop
# or
taskkill /F /IM edamame_posture.exe
```

---

Use this doc as the canonical reference when debugging installer behavior or extending it with new distribution-specific paths.
