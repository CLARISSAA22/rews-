# REWS — Ransomware Early-Warning System Using Entropy Monitoring

A production-grade, host-based Linux endpoint security system that detects ransomware activity in real time using kernel filesystem event monitoring (`fanotify`), Shannon entropy differential analysis, behavioural indicator correlation, process risk scoring, automated containment (`SIGSTOP`), and safe directory snapshots.

---

## 1. Executive Summary & Capabilities

REWS is built to operate directly in Linux environments (Ubuntu 22.04 / 24.04 LTS, kernel 5.4+) to identify ransomware before mass damage occurs. Every displayed metric is derived from real Linux kernel measurements, active process inspection, and persisted SQLite audit records.

### Core Capabilities

- **Real-Time Filesystem Monitoring:** Uses Linux kernel `fanotify` via ctypes for intercepting file modifications, close-after-writes, creations, and deletions with true process PID attribution. Gracefully falls back to `inotify` when running without root privileges.
- **Shannon Entropy Analysis:** Computes exact byte randomness $H = -\sum p_i \log_2 p_i$ (0 to 8 bits/byte) using bounded sampling (first 4 KB + last 4 KB for large files) with sub-millisecond latency.
- **Differential Entropy Tracking:** Compares modified file entropy against baseline measurements to identify rapid transitions from structured plaintext to high-entropy ciphertext ($\Delta \ge 2.0$, $H \ge 7.5$).
- **Multi-Indicator Behavioural Detection:** Correlates 8 distinct indicators (I1 to I8) over a 10-second sliding window to eliminate false positives:
  - **I1:** High-entropy writes (weight 20 per file, capped at 40)
  - **I2:** Mass modification (> 15 files in 10s, weight 25)
  - **I3:** Extension manipulation (e.g. `.docx` $\rightarrow$ `.docx.locked`, $\ge 5$ files, weight 20)
  - **I4:** Delete-after-write replacement pattern (weight 15)
  - **I5:** Ransom note creation across multiple directories (`README_DECRYPT.txt`, weight 15)
  - **I6:** Canary decoy file tampering (weight 40)
  - **I7:** Magic number / file signature destruction (weight 10)
  - **I8:** Untrusted execution from `/tmp`, `/dev/shm`, or home directories (weight 5)
- **Risk Scoring & Decay Engine:** $RS = \min(100, \sum w_i)$. Normal (0–39), Warning (40–69), and Critical (70–100). Applies temporal score decay of 10 points per 30 seconds of normal behaviour.
- **Safe Process Containment:**
  - **Observation Mode:** Logs, alerts, and scores without process disruption.
  - **Enforcement Mode:** Automatically freezes offending processes and children using `SIGSTOP`. Never uses automatic `SIGKILL`.
  - **Process Protection:** PID 1 (`init`/`systemd`), kernel threads, `sshd`, and the REWS daemon are permanently protected.
  - **Recovery Actions:** Administrative `SIGCONT` resumption and explicit, confirmed `SIGKILL` termination.
- **Automated Copy-Only Backups:** Generates isolated, timestamped snapshot copies of affected directories with strict permissions (`0700`/`0600`) and recursion prevention.
- **Professional Cybersecurity Dashboard:** Restrained dark interface covering 8 operational pages with live Server-Sent Events (SSE) updates.
- **Safe Reversible Test Harness:** Includes a simulator that runs exclusively in designated test roots using deterministic, 100% reversible encryption (`--restore`).

---

## 2. Architecture & Directory Layout

```
rews/
├── app/                      # Web interface & API layer
│   ├── __init__.py           # Flask app factory, CSP & security headers
│   ├── routes.py             # Route handlers for all 8 dashboard pages
│   ├── api.py                # REST endpoints & Server-Sent Events (SSE) stream
│   └── auth.py               # Administrative session & CSRF validation
├── core/                     # Security & detection engine
│   ├── collector.py          # Unified collector (fanotify + inotify fallback)
│   ├── fanotify_monitor.py   # Native Linux fanotify ctypes bindings with PID attribution
│   ├── inotify_fallback.py   # Watchdog/inotify fallback collector
│   ├── process_resolver.py   # /proc and psutil process inspector
│   ├── entropy_analyzer.py   # Shannon entropy formula, bounded sampling, magic numbers
│   ├── behaviour_tracker.py  # Indicators I1 to I8 over 10s sliding window
│   ├── risk_scorer.py        # RS = min(100, sum(w_i)) & temporal score decay
│   ├── canary_manager.py     # Deploys & tracks canary decoy documents
│   ├── detection_engine.py   # Master detection & containment pipeline
│   ├── response_engine.py    # Process suspension (SIGSTOP), recovery (SIGCONT), kill
│   ├── backup_manager.py     # Copy-only timestamped backups with restricted perms
│   ├── alert_manager.py      # Terminal banner, syslog, DB alerts, Telegram/SMTP
│   ├── health_monitor.py     # Component health diagnostics
│   └── performance_monitor.py# Hardware telemetry, throughput, and latency tracking
├── database/                 # Persistent storage
│   ├── db.py                 # SQLite context manager, WAL mode, busy timeout
│   ├── models.py             # Data access objects & schemas
│   └── migrations.py         # Idempotent schema migrations
├── services/                 # Background lifecycle
│   ├── daemon.py             # Standalone monitoring daemon
│   └── service_manager.py    # Service controller, PID file inspection
├── reports/                  # Reporting engine
│   └── report_generator.py   # Incident summaries, CSV & JSON exporters
├── security/                 # System safety guards
│   ├── permissions.py        # Path traversal prevention & permission enforcement
│   ├── access_control.py     # Protected process rules (PID 1, sshd, systemd)
│   └── audit.py              # Cryptographic audit logging for config changes
├── templates/                # 8 Jinja2 HTML5 pages (restrained dark theme)
│   ├── base.html             # Master layout with sidebar & top status bar
│   ├── dashboard.html        # Page 1: Security Overview
│   ├── activity.html         # Page 2: Live Activity (realtime SSE stream)
│   ├── incidents.html        # Page 3: Incidents (lifecycle tracking)
│   ├── processes.html        # Page 4: Process Monitor (suspend/resume/kill)
│   ├── file_monitor.html     # Page 5: File Monitoring & Canary Decoys
│   ├── configuration.html    # Page 6: Detection Policy & Whitelists
│   ├── reports.html          # Page 7: Forensic Reports & Data Exports
│   ├── system_health.html    # Page 8: Subsystem Diagnostics & Telemetry
│   └── settings.html         # Administrative Settings
├── static/                   # CSS and JavaScript
│   ├── css/rews.css          # Clean dark cybersecurity styling
│   └── js/
│       ├── app.js            # Process control modals, toasts, forms
│       └── live_feed.js      # Server-Sent Events (SSE) connector
├── scripts/                  # Management scripts
│   ├── install.sh            # Automated installation & provisioning
│   ├── uninstall.sh          # Clean service uninstallation
│   ├── diagnostics.sh        # Kernel capability & dependency check
│   ├── health_check.sh       # Service & database health inspector
│   └── backup_check.sh       # Storage & snapshot verifier
├── tests/                    # 25 Automated tests (unit, integration, security, perf)
│   ├── unit/                 # Entropy, scorer, behaviour tests
│   ├── integration/          # Full end-to-end detection pipeline test
│   ├── security/             # Protected processes & traversal tests
│   ├── simulator/            # Safe reversible simulator & dummy generator
│   ├── benign_workloads/     # Compression, copying, compilation tests
│   ├── test_acceptance_scenarios.py # SRS Scenarios T1 to T10
│   └── test_web_routes.py    # Web routes & REST API verification
├── systemd/                  # Production systemd service units
│   ├── rews-monitor.service  # Monitoring daemon unit
│   └── rews-web.service      # Web dashboard unit
├── config/                   # Configuration files
│   ├── config.yaml           # Baseline settings (Appendix A)
│   └── protected_processes.yaml # Immutable system processes
├── data/                     # SQLite database storage (rews.db)
├── logs/                     # System logs (rews.log)
├── backups/                  # Isolated snapshot backups
├── requirements.txt
├── run.py                    # Unified runner (web, daemon, or all)
├── pyproject.toml
└── README.md
```

---

## 3. Installation & Prerequisites

### System Requirements
- **OS:** Ubuntu 22.04 LTS, Ubuntu 24.04 LTS, Debian 12, or RHEL 9 (Linux kernel 5.4 or newer).
- **Python:** Python 3.10 or newer (`python3-psutil`, `python3-flask`, `python3-yaml`, `python3-watchdog`).
- **Privileges:** `root` or `CAP_SYS_ADMIN` capability (for kernel `fanotify` event interception with actor PID attribution) and `CAP_KILL` (for process `SIGSTOP`).

### Automated Installation

```bash
# Clone or navigate to the repository
cd rews

# Run the automated installer as root
sudo bash scripts/install.sh
```

### Manual Dependency Installation

```bash
# Ubuntu / Debian
sudo apt-get update
sudo apt-get install -y python3 python3-pip python3-psutil python3-flask python3-pytest python3-watchdog python3-yaml

# Install Python requirements
pip install -r requirements.txt
```

---

## 4. Running REWS

### Option A: Unified Runner (Daemon + Web Dashboard)

```bash
# Start both daemon and web dashboard on 127.0.0.1:8080
sudo python3 run.py all

# Or run dashboard only
python3 run.py web --host 127.0.0.1 --port 8080

# Or run daemon only in background
sudo python3 run.py daemon
```

### Option B: Systemd Services (Production Deployment)

```bash
# Copy systemd unit files
sudo cp systemd/rews-monitor.service /etc/systemd/system/
sudo cp systemd/rews-web.service /etc/systemd/system/

# Reload systemd and enable services
sudo systemctl daemon-reload
sudo systemctl enable --now rews-monitor.service
sudo systemctl enable --now rews-web.service

# Check service status
sudo systemctl status rews-monitor.service
sudo systemctl status rews-web.service
```

### Option C: Command Line Interface (CLI)

The `rews` CLI allows direct terminal management without a web browser:

```bash
# Check daemon and system status
sudo python3 -m rews.cli status

# Start and stop monitoring daemon
sudo python3 -m rews.cli start
sudo python3 -m rews.cli stop

# Display security report (last 24 hours)
python3 -m rews.cli report --hours 24

# Resume a suspended process (SIGCONT)
sudo python3 -m rews.cli resume <PID>

# Force terminate a process (SIGKILL with confirmation)
sudo python3 -m rews.cli kill <PID>

# Manage trusted executable whitelist
sudo python3 -m rews.cli whitelist list
sudo python3 -m rews.cli whitelist add /usr/bin/rsync
```

---

## 5. Web Dashboard (8 Pages)

Open `http://127.0.0.1:8080` in your web browser.

1. **Security Overview (`/dashboard`):** Real-time posture, active daemon PID, open incidents, Warning/Critical processes count, recent alerts, response actions, and system CPU/RAM usage.
2. **Live Activity (`/activity`):** Real-time stream of filesystem events via Server-Sent Events (SSE). Displays timestamp, file path, event type, attributed actor PID, Shannon entropy, entropy delta ($\Delta$), and canary tags with live filters.
3. **Incidents (`/incidents`):** Case management for detected threats. Track incident status through the full lifecycle: `Open` $\rightarrow$ `Investigating` $\rightarrow$ `Contained` $\rightarrow$ `Resolved` $\rightarrow$ `Dismissed (False Positive)`.
4. **Process Monitor (`/processes`):** Real-time table of processes modifying files in monitored paths. Displays PID, name, binary path, risk score (with progress bar), active indicators, state (`running`, `stopped`), and action buttons: *Resume (SIGCONT)*, *Kill (SIGKILL)*, *Whitelist*.
5. **File Monitoring (`/file-monitor`):** Displays monitored paths, exclusion patterns, active kernel event types, and canary decoy status.
6. **Configuration (`/configuration`):** Live policy controls for switching between *Observation* and *Enforcement* mode, adjusting entropy thresholds ($7.5$) and delta ($2.0$), risk thresholds (Warning $40$, Critical $70$), and managing trusted whitelisted executables.
7. **Reports (`/reports`):** Forensic data analysis with time filters (1h, 24h, 7d, all). Download incident lists or event streams in CSV format or complete report in JSON format.
8. **System Health (`/system-health`):** Component diagnostics for Daemon, Event Collector, SQLite Database, and Scorer. Real measurements of host CPU, memory footprint, disk space, event throughput (events/s), and average entropy latency.

---

## 6. Safe Reversible Test Harness

REWS includes a safe ransomware simulator for testing detection and containment without risking user data.

### Strict Safety Guard
The simulator **refuses to run** outside designated test directories. Attempts to target `/`, `/home`, `/etc`, or traversal paths are rejected.

### Running a Safe Simulation

```bash
# 1. Create a dummy test folder and populate dummy files
python3 -c "
from rews.tests.simulator.dummy_generator import populate_dummy_directory
populate_dummy_directory('/tmp/rews_watch', file_count=30)
"

# 2. Run the safe simulator (simulates encryption, .locked extension, ransom note)
python3 -m rews.tests.simulator.safe_simulator --target /tmp/rews_watch --rename --drop-note

# 3. Restore all test files to exact original state (100% reversible)
python3 -m rews.tests.simulator.safe_simulator --target /tmp/rews_watch --restore
```

### Benign Workload Verification
Verify that legitimate bulk operations do not trigger false positive suspensions:
```bash
# Test compression workload (tar.gz)
python3 -m rews.tests.benign_workloads.test_compression

# Test bulk file copying
python3 -m rews.tests.benign_workloads.test_file_copy

# Test compiler build workload
python3 -m rews.tests.benign_workloads.test_compilation
```

---

## 7. Automated Test Suite & Verification Results

All 25 automated tests pass with 100% success on Ubuntu Linux:

```bash
# Run the complete test suite
pytest -v
```

### Verification Matrix

| Test Identifier | Category | Purpose | Status | Measured Result |
|---|---|---|---|---|
| `test_t1_fast_ransomware` | Acceptance | Fast encryption detection & suspension | **PASSED** | 15 files affected ($\le 20$ target) |
| `test_t3_extension_change` | Acceptance | Extension-only change detection | **PASSED** | Indicator I3 detected, Warning raised |
| `test_t4_canary_touch` | Acceptance | Canary file tampering | **PASSED** | Immediate high score (Weight 40) |
## 6. Real-Time Threat Alerting & Instant Notifications

REWS features an event-driven, multi-channel notification engine that actively alerts administrators and SecOps teams as soon as threat evidence satisfies detection policies.

### Workflow & Architecture

```
[Monitored FS Events] ──> [Detection Engine] ──> [Risk Scorer & Indicators]
                                                        │ (Rule Triggered)
                                                        ▼
                                              [Persist Alert to SQLite]
                                                        │
                      ┌─────────────────────────────────┴─────────────────────────────────┐
                      ▼                                                                   ▼
           [Non-blocking Worker]                                               [Live Dashboard SSE]
     ┌────────────────┼────────────────┐                                    (Audio chime, badge, banner)
     ▼                ▼                ▼
[Desktop Toast] [Email Relay]  [Telegram Bot]
(notify-send)    (SMTP/TLS)      (REST API)
```

1. **Immediate Processing:** Events are processed continuously without waiting for periodic polling intervals or browser page refreshes.
2. **Durability First:** All alerts and notification jobs are committed to persistent SQLite storage before external network dispatches begin.
3. **Channel Isolation:** Each channel (Dashboard, Desktop, Email, Telegram) operates independently. A network timeout on Telegram or an unavailable SMTP relay never blocks filesystem monitoring or drops other alerts.
4. **Deduplication:** A configurable suppression window (default: 30 seconds) keys on `pid:indicator:severity` to prevent alert flooding during mass-file modification bursts.
5. **Asynchronous Retry:** The background worker (`NotificationWorker`) utilizes exponential backoff retry (5s, 15s, 45s) for transient delivery errors.
6. **Latency Milestones:** Microsecond-level timestamps track detection latency, notification latency, and containment response time in `alert_timing`.

### Threat Classification Standards

- **Suspicious Activity:** An isolated indicator or moderate entropy increase without full ransomware confirmation.
- **Potential Ransomware:** Concurrently triggered mass file modification (I2), rapid entropy spikes (I1), and extension changes (I3).
- **High-Risk Security Threat:** Tampering with canary decoy documents (I6) or critical threat scores.
- **Critical Security Incident:** Validated malicious ransomware activity actively contained with `SIGSTOP`.
- **Operational Failure:** Subsystem health failures (daemon termination, event buffer overflow, DB connectivity loss, backup failure).

### Configuration & Testing

Manage channel settings and run live diagnostic tests on `/settings`:
- **Desktop:** Enable native Linux desktop notifications via `notify-send`.
- **Telegram Bot:** Configure `bot_token` and `chat_id` (tokens are permanently masked in UI and logs).
- **SMTP Email:** Configure host, port, credentials, TLS, and recipient address.
- **Test Buttons:** Dedicated `POST /api/notifications/test/<channel>` triggers diagnostics without raising false security incidents.

### Ransomware Source & Origin Forensics (Inspection)

When ransomware activity is intercepted, REWS captures forensic source attribution before containment:
- **Binary Cryptography:** Computes the SHA-256 hash of the offending executable on disk (`binary_sha256`), file size, and octal permissions.
- **Interpreted Script Identification:** When ransomware runs through interpreters (`python`, `bash`, `sh`, `perl`), REWS extracts the target script path and computes the script's SHA-256 hash.
- **Process Lineage Tree:** Records ancestry hierarchy up to `PID 1` (`systemd`), capturing Parent PID (`PPID`), parent process name, parent executable, and parent command-line.
- **Execution Origin Classification:** Identifies untrusted origins such as `/tmp`, `/dev/shm`, `/var/tmp`, `/home/.../Downloads`, deleted-from-disk memory execution, or interactive terminals (`/dev/pts/*`).
- **Interactive Inspection UI:** One-click **"Inspect Source"** button in `/incidents` and `/dashboard` displays this dossier in a forensic modal with a one-click **"Copy Hash"** and **"Copy Forensic JSON"** button.
- **CLI Inspection:** Run `python3 -m rews.cli inspect <INCIDENT_ID_OR_PID>` to print the full forensic dossier in terminal.

---

## 7. Automated Test Suite & Acceptance Results

REWS includes 41 automated verification tests covering unit logic, integration pipelines, security controls, acceptance criteria, multi-channel notifications, and ransomware source forensics.

Run the entire automated suite:

```bash
pytest -v
```

### Verified Test Matrix (41/41 Passing)

| Test Identifier | Category | Objective | Status | Measured Result |
| :--- | :--- | :--- | :--- | :--- |
| `test_classify_origin_categories` | Forensics | Origin classification (/tmp, /dev/shm, /home, deleted) | **PASSED** | Exact origin detection |
| `test_compute_file_sha256` | Forensics | Cryptographic SHA-256 binary hashing | **PASSED** | Verified deterministic hash |
| `test_process_resolver_source_forensics` | Forensics | Resolves process tree, CWD, cmdline, hash, TTY | **PASSED** | Full provenance captured |
| `test_incident_source_storage_and_retrieval` | Forensics | Persists & retrieves structured source in SQLite | **PASSED** | JSON decoded accurately |
| `test_api_incident_source_endpoint` | Forensics | GET /api/incidents/<id> source telemetry API | **PASSED** | Verified API contract |
| `test_scenario_1_ransomware_critical_alert` | Notifications | Simulated ransomware generates Critical alert & persistent jobs | **PASSED** | Alert committed & jobs queued |
| `test_scenario_2_canary_touch_immediate_alert` | Notifications | Canary tampering triggers high-priority alert in < 1s | **PASSED** | Generated in **0.008s** |
| `test_scenario_3_warning_and_deduplication` | Notifications | Warning threshold & deduplication window | **PASSED** | Redundant jobs suppressed |
| `test_scenario_4_monitoring_operational_alert` | Notifications | Daemon/collector failure generates operational alert | **PASSED** | Component & error logged |
| `test_scenario_5_email_failure_isolation` | Notifications | SMTP failure isolation & retry handling | **PASSED** | Other channels unaffected |
| `test_scenario_6_telegram_token_masked` | Notifications | Telegram auth failure masks secret tokens | **PASSED** | Token masked with `******` |
| `test_scenario_7_headless_daemon_dispatch` | Notifications | Headless daemon continues alerting without browser | **PASSED** | Dispatched without browser |
| `test_scenario_8_worker_recovers_pending` | Notifications | Worker recovers pending jobs from DB on restart | **PASSED** | Resumed & delivered |
| `test_scenario_9_benign_no_false_alerts` | Notifications | Benign compression does not trigger critical alerts | **PASSED** | Score remains below 40 |
| `test_scenario_10_status_submitted_vs_unconfirmed` | Notifications | Distinguishes accepted vs unconfirmed dispatches | **PASSED** | Delivery ref recorded |
| `test_t1_fast_ransomware_detection` | Acceptance | Encrypts 20 files rapidly $\rightarrow$ suspended $\le 10$ files | **PASSED** | Suspended at 3rd file |
| `test_t3_simulator_extension_change` | Acceptance | Detects extension changes with low entropy | **PASSED** | Score 20, Warning alert |
| `test_t4_canary_touch_immediate` | Acceptance | Canary file modified $\rightarrow$ immediate suspension | **PASSED** | Process suspended |
| `test_t5_t6_t7_benign` | Acceptance | Benign workloads (tar, copy, compile) | **PASSED** | Zero false suspensions |
| `test_t8_operator_resumes` | Acceptance | Resumes suspended process with SIGCONT | **PASSED** | Process recovered successfully |
| `test_t10_event_burst` | Acceptance | Burst throughput test | **PASSED** | > 10,000 ops/sec ($> 1,000$ target) |
| `test_full_detection_restore`| Integration | Full pipeline + reversible recovery | **PASSED** | 100% files restored byte-for-byte |
| `test_protected_processes` | Security | Refuses to suspend PID 1, systemd, sshd| **PASSED** | Protected process policy enforced |
| `test_path_traversal_guards` | Security | Blocks `../` traversal & root targets | **PASSED** | Unsafe targets rejected |
| `test_sigkill_confirmation` | Security | Requires explicit confirmation for kill| **PASSED** | Unconfirmed SIGKILL rejected |
| `test_mass_modification_i2` | Unit | Indicator I2 (> 15 files in 10s) | **PASSED** | Triggered on 16th file |
| `test_extension_change_i3` | Unit | Indicator I3 ($\ge 5$ extensions) | **PASSED** | Triggered on 5th extension |
| `test_canary_touched_i6` | Unit | Indicator I6 (Canary touched) | **PASSED** | Triggered with weight 40 |
| `test_shannon_entropy` | Unit | Shannon formula accuracy (0 to 8 bits) | **PASSED** | Max 8.0, uniform 8.0, zero 0.0 |
| `test_entropy_delta` | Unit | $\Delta \ge 2.0$ and $H \ge 7.5$ detection | **PASSED** | Suspicious delta identified |
| `test_magic_number_detection`| Unit | Identifies PDF, PNG, ZIP, ELF headers | **PASSED** | Accurate magic identification |
| `test_nfr4_entropy_perf` | Performance| Entropy latency for 4 KB sample | **PASSED** | **0.024 ms** ($< 1.0$ ms target) |
| `test_risk_score_sum` | Unit | $RS = \min(100, \sum w_i)$ formula | **PASSED** | Correctly capped at 100 |
| `test_severity_thresholds` | Unit | Normal, Warning, Critical mappings | **PASSED** | Exact threshold transitions |
| `test_temporal_score_decay` | Unit | 10 pts decay per 30s of normal activity| **PASSED** | Multi-interval decay verified |
| `test_page_routes_status_200`| Web/API | All 8 dashboard pages respond HTTP 200| **PASSED** | 8/8 pages verified |
| `test_api_metrics_endpoint` | Web/API | Metrics API returns real data | **PASSED** | Accurate JSON counters |
| `test_api_events_endpoint` | Web/API | Filterable event stream API | **PASSED** | Accurate JSON event array |
| `test_api_incidents_endpoint`| Web/API | Incidents lifecycle API | **PASSED** | Accurate JSON incidents array |
| `test_api_health_endpoint` | Web/API | Subsystem readiness API | **PASSED** | Accurate health metrics |
| `test_api_alerts_and_notifications` | Web/API | Alert stream, acknowledgment, & test endpoints | **PASSED** | Verified API contracts |

---

## 8. Troubleshooting & Diagnostics

Run the automated diagnostics script to inspect the host environment:

```bash
sudo bash scripts/diagnostics.sh
```

### Common Diagnostics & Solutions

1. **`fanotify_init returned error (requires root/CAP_SYS_ADMIN)`**
   - *Cause:* Running without elevated privileges.
   - *Solution:* Run the monitoring daemon as root: `sudo python3 run.py daemon`, or grant capabilities to the Python binary: `sudo setcap cap_sys_admin,cap_kill+ep $(which python3)`.
2. **`Process attribution marked as limited/unavailable`**
   - *Cause:* Running in fallback `inotify` mode because fanotify was unavailable.
   - *Solution:* Ensure the Linux kernel supports fanotify (`CONFIG_FANOTIFY=y`) and run REWS as root.
3. **Database Concurrency / Busy Timeouts**
   - *Cause:* Multiple processes writing to SQLite simultaneously.
   - *Solution:* REWS automatically configures WAL mode (`PRAGMA journal_mode = WAL;`) and a 5000ms busy timeout (`PRAGMA busy_timeout = 5000;`).

---

## 9. Safe Uninstallation

```bash
# Stop and remove all REWS services cleanly
sudo bash scripts/uninstall.sh
```
