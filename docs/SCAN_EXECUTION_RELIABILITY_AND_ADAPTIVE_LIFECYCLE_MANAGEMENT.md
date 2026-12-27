# Scan Execution Reliability and Adaptive Lifecycle Management

> **Document Purpose:** Unified technical reference for **Chapter 5 (Implementation, Reliability Engineering & Lifecycle Governance)** of the YemenScan graduation project, documenting **Task 01** on branch `integrate/upstream-enrichment-phase733` (base checkpoint `07d5120`).

---

## 1. Previous State Before Development

Prior to Task 01, YemScan executed full sequential vulnerability scans (`Subfinder -> Naabu -> HTTPX -> Kiterunner -> Wapiti -> Nuclei -> Unify`) inside a single long-running Celery task (`yemenscan.tasks.full_scan_pipeline`) using:
- **Celery 5.7.0 / Kombu 5.7.0** backed by **Redis 7-alpine** (`redis:7-alpine`) with `--concurrency=2` on `yemenscan_prod-worker-1`.
- Global settings in `core/celery_app.py`: `task_acks_late=True`, `worker_prefetch_multiplier=1`, `task_time_limit=3600`, `task_soft_time_limit=3300`, and **no `broker_transport_options['visibility_timeout']`** (falling back to Kombu's Redis transport default of **3600 seconds / 1 hour**).
- Per-task dynamic timeouts in `core/tasks.py::_compute_dynamic_celery_limits()` escalating up to `soft_time_limit=21600` (6 hours) and `time_limit=23400` (6.5 hours) for `comprehensive` scans, while `scan_capability_matrix.json` listed `celery_soft_time_limit=12600` (3.5h) and `celery_time_limit=14400` (4h).
- Zero application-level execution leases, fencing tokens, attempt isolation directories, or cross-process cancellation/heartbeat mechanisms on `full_scan_pipeline`.

---

## 2. Discovered Problems

1. **Hourly Duplicate Task Redelivery & Concurrent Execution:** Long-running comprehensive scans exceeding 3600s were redelivered by Redis/Kombu (`redelivered=True`, `acknowledged=False`) to the idle second Celery concurrency slot while the original attempt was still running, creating two concurrent executors sharing the same `scan_id` and `task_id`.
2. **Stale Executor Result Interference & Finding Duplication:** Concurrent or redelivered attempts wrote directly to shared session files (`unified_vulnerabilities.json`, `scan_metadata.json`, `status.json`), and `core/db_service.py::ingest_vulnerabilities()` appended rows without replacing stale `VulnerabilityFindings` records or preserving `started_at`.
3. **Stale AI Report Serving:** Cached executive/technical AI reports stored prior to a subsequent or redelivered run continued to be returned (`cached=True`) even after underlying session vulnerabilities changed.
4. **Cross-Process Cancellation & Stalled Execution Blind Spots:** In-memory `_CANCELLED_SCANS` sets in `core/runner.py` lived per-process (Web API process vs. Celery Worker process), and external egress containers (`ys_ext_egress_*`) lacked scan/attempt labels for targeted orphan cleanup. Monitoring had no distinction between active slow progress vs. silent hung processes.
5. **Fixed 4-Hour Comprehensive Envelope vs. Workload Scaling:** `comprehensive` scaling used a single unbounded-slice Celery task capped arbitrarily, rather than bounded continuable slices tied safely below broker `visibility_timeout`.
6. **Stale Pre-Crash Unacked Revival Risk:** Restarting `worker` with stale entries left in Redis `unacked` / `celery` lists risked silently restarting completed, superseded, or user-stopped scans.
7. **Crashed-Scan Resume Deadlock:** `main.py::resume_scan_endpoint` returned `already_running` whenever `status.json` read `"running"`, even if the worker had crashed and no executor actually owned the scan.

---

## 3. Actual Diagnostic Evidence (Live Environment Forensic Inspection)

All forensic checks were executed read-only against the stopped-worker baseline (`yemenscan_prod-worker-1` in state `Exited (137)`):

- **Celery / Kombu / Redis Runtime:**
  - `web` container: `celery 5.7.0`, `kombu 5.7.0`, `redis 8.2.0`; Broker: `redis://redis:6379/0`.
- **Live Redis DB 0 State (Read-Only):**
  - `celery` list (`LLEN=1`): `yemenscan.tasks.enrich_cves` (`2bb84e16-d65a-4591-a812-0d005eb52f7c`) for `['CVE-2024-2961']`, `scan_20261210_152811_5dda61_skyway-trave.onrender.com`, `root_id=0f52a8c9-6b0e-4c0c-b2dd-6ead9f534094`.
  - `unacked` hash (`HLEN=3`, `ZCARD unacked_index=3`):
    1. `244abe8e-29c9-48d5-b5f9-740bf8ac84f6` (task `4c2cd54a-cd38-409a-9f2b-c181a11a1a67`): `full_scan_pipeline` for `scan_20261210_182314_8cc6ae_testhtml5.vulnweb.com`, `resume=False`, `timelimit=[23400, 21600]`. Disk `status.json` & PostgreSQL both show `status=running` at `phase1_discovery` (`progress=25`, `Naabu`).
    2. `db86a81f-97e1-46e0-bd0f-d8dfccaecad4` (task `edb55c9a-1ba2-4c7e-9dff-4bf2cbcf0ddc`): `full_scan_pipeline` for `scan_20261210_182653_5c21f4_skyway-trave.onrender.com`, `resume=False`, `timelimit=[23400, 21600]`. Superseded by user stop + resume.
    3. `afd19f86-94d1-4d72-944c-bbcba1c2d3ce` (task `29db7e52-6723-4c8a-918c-153b44dc066a`): `full_scan_pipeline` for `scan_20261210_182653_5c21f4_skyway-trave.onrender.com`, `resume=True`, `timelimit=[23400, 21600]`. Co-exists in `unacked` for the same `scan_id`; `status.json` shows `status=running, stage=stopped, progress=0`, while PostgreSQL shows `status=running, completed_at=18:30:53+00`.
- **Database vs. Filesystem Consistency Drift (`scan_20261210_152811_5dda61_skyway-trave.onrender.com`):**
  - PostgreSQL `vulnerability_findings` rows: **38** rows vs. canonical `unified_vulnerabilities.json`: **15** items (due to append-only `ingest_vulnerabilities()` across attempts).
  - Stale report artifact: `ai_report_executive.md` last modified at `7:52:34 PM`, whereas redelivered pipeline execution overwrote `waf_bypass.json`..`unified_vulnerabilities.json` from `9:02:39 PM` through `9:50:21 PM`.
  - Metadata overwrite: PostgreSQL `scan_sessions.started_at` overwritten to `2026-12-10 18:50:22+00` (`4s` before `completed_at`) inside `create_target_and_session()`.
  - Orphan container left exited: `ys_ext_egress_scan_20261210_152811_5dda61__dfb4c5` (`Exited (0)`).

---

## 4. Root Cause Analysis per Problem

| Problem | Root Cause in Codebase |
|---|---|
| Hourly Redelivery (`redelivered=True`) | Kombu Redis transport defaults `visibility_timeout` to **3600s**, whereas `_compute_dynamic_celery_limits()` dispatched tasks with `soft_time_limit <= 21600s` (6h). Any task running >3600s caused Kombu to assume unacknowledged loss and requeue the exact message into the worker's 2nd slot (`--concurrency=2`). |
| Concurrent Duplicate Executions | Absence of atomic application-level execution lock (`SET NX PX` + exclusive filesystem lease) and absence of idempotent admission checks in `celery_run_full_pipeline`. |
| DB vs File Finding Drift (38 vs 15) & `started_at` Overwrite | `db_service.create_target_and_session()` reset `started_at = now_utc` unconditionally; `db_service.ingest_vulnerabilities()` only appended rows; `ingest_scan_from_directory()` committed incrementally across steps without a single transaction or `replace_existing`. |
| Stale AI Report Served | `AIReports` DB & `ai_report_*.md` disk caches had no `published_attempt_id` provenance check. |
| Cross-Process Cancellation Miss | `mark_scan_cancelled()` updated in-memory `_CANCELLED_SCANS` only inside Web's Python process; `celery` Worker had no shared `.cancel_requested` file/Redis cancel channel, and `external_egress_controller.py` lacked Docker labels for targeted cleanup. |
| Resume Deadlock After Crash | `main.py::resume_scan_endpoint()` blocked if `status.json["status"] == "running"`, even when the worker was dead with no active lease. |

---

## 5. Engineering Alternatives Evaluated

1. **Disabling `task_acks_late` or setting `concurrency=1`:**
   - *Rejected:* Destroys crash redelivery durability (`acks_late=False` drops active scans on SIGKILL) and cuts worker concurrency arbitrarily without solving split-brain during multi-worker scaling or stale redeliveries.
2. **Setting `visibility_timeout` to a huge arbitrary constant (e.g., 7 days) alone:**
   - *Rejected:* Violates distributed recovery semantics—if a worker crashes genuinely, unacked tasks stay invisible for days, and Redis/Celery alone still never guarantee *exactly-once* execution.
3. **Full re-architecture into microservice DAG / temporal engine:**
   - *Rejected:* High blast radius, breaks existing synchronous/fallback/unit-test contracts, and exceeds Task 01 boundaries.
4. **Chosen Hybrid Solution — Bounded Task Slices + Coordinated Broker Visibility + Fenced Application Leases + Atomic Publication:**
   - Sets broker `visibility_timeout = 28800` (8h) while enforcing `slice_hard_limit <= visibility_timeout - 1800` (safety margin >= 30m) and supporting workload-scaled **adaptive continuable slices** (`ScanSliceBudgetExceeded`) so total multi-slice execution can exceed 4 hours dynamically for large targets without ever breaching Kombu's visibility window on any single slice.
   - Layers an independent atomic application lease (`Redis SET NX PX` + Lua CAS + `O_CREAT|O_EXCL` filesystem mirror), monotonic fencing tokens, verified stage checkpoints, and staged atomic multi-store publication.

---

## 6. Architecture Before and After

### Before
```mermaid
flowchart LR
    API["FastAPI Dispatch"] -->|"Single 6h Task (no task_id manifest)"| Redis["Redis (visibility_timeout=3600s default)"]
    Redis -->|"Delivered t=0"| W1["Worker Slot 1: Run Attempt 1"]
    Redis -->|"Redelivered t=3600s (unacked)"| W2["Worker Slot 2: Concurrent Attempt 2"]
    W1 -->|"Direct overwrite + append DB"| Shared["scans/<id>/ & PostgreSQL (38 vs 15 drift)"]
    W2 -->|"Direct overwrite + append DB"| Shared
```

### After
```mermaid
flowchart TB
    API["FastAPI Dispatch"] -->|"1. Compute Adaptive Slice Budget <= vis - 1800\n2. Record expected_task_id + dispatch_epoch"| Manifest["execution_manifest.json"]
    API --> Redis["Redis Broker (visibility_timeout=28800s)"]
    Redis --> Worker["Celery Worker: celery_run_full_pipeline"]
    Worker --> Gate["evaluate_task_admission()\n(Superseded / Completed / Cancelled / Stale-Redelivery Gate)"]
    Gate -->|Admitted| Lease["ScanExecutionLease (Redis SET NX PX + Lua CAS + FS O_CREAT|O_EXCL)\n& Monotonic Fencing Token"]
    Lease --> HB["LeaseHeartbeatManager\n(Renew + Progress/Stall Watchdog + Fail-Closed Outage)"]
    HB --> Pipe["run_full_pipeline() + Verified SHA-256 Stage Checkpoints"]
    Pipe -->|"Slice soft limit reached"| Slice["ScanSliceBudgetExceeded -> Checkpoint & Dispatch Next Slice (resume=True)"]
    Pipe -->|"Completed"| Pub["AttemptResultPublisher (Staging -> Atomic JSON Swap -> Single-TX DB Replace -> Committed -> status.json)"]
```

---

## 7. Modified and Added Files

| File | Role & Justification |
|---|---|
| `core/scan_lifecycle.py` *(new)* | Core lifecycle engine: `ExecutionIdentity`, `ExecutionManifestStore`, `ScanExecutionLease`, `LeaseHeartbeatManager`, `evaluate_task_admission`, `compute_adaptive_lifecycle_budget`, `AttemptResultPublisher`, `reconcile_interrupted_publication`, and `inspect_pending_and_unacked_tasks`. |
| `core/celery_app.py` | Configures `CELERY_VISIBILITY_TIMEOUT=28800`, `broker_transport_options`, `task_reject_on_worker_lost=True`, `broker_connection_retry_on_startup=True`, and `worker_cancel_long_running_tasks_on_connection_loss=False` while retaining `task_acks_late=True` and `worker_prefetch_multiplier=1`. |
| `core/runner.py` | Adds thread-local attempt context, cross-process `.cancel_requested` file + Redis cancel channel, Docker ephemeral/scan/attempt labels, permanent-container prefix protection, `cleanup_scan_containers()`, and container watchdog health pulsing. |
| `core/external_egress_controller.py` | Labels spawned `ys_ext_egress_*` containers with `yemenscan.managed=true`, `yemenscan.ephemeral=true`, `yemenscan.scan_id`, and active `yemenscan.attempt_id` for zero-collateral cleanup. |
| `core/session.py` | Adds `fencing_token` enforcement & extra terminal protections in `update_status()`, manifest cancellation audit in `stop_scan_session()`, and active-lease check in `resume_scan_session()`. |
| `core/db_service.py` | Converts `ingest_scan_from_directory()` into a single-transaction atomic unit with fencing checks, preserves existing `ScanSessions.started_at`, adds `replace_existing=True` for `VulnerabilityFindings` (eliminating duplicate rows), and preserves `timed_out`/`interrupted` states. |
| `core/stage3_vulnerabilities.py` | Uses `atomic_write_json(..., fsync=True)` for `unified_vulnerabilities.json` (1-call change without touching vuln logic). |
| `main.py` | Revokes active `expected_task_id` on stop; allows `resume_scan_endpoint` recovery when `"running"` session has no live lease; binds AI report DB/disk caches to `published_attempt_id`. |
| `core/pipeline.py` | Integrates stage boundary health checks, verified SHA-256 stage checkpoints, `ScanSliceBudgetExceeded` checkpoint handoff, `OwnershipLostError` no-overwrite abort, `ScanStalledError`/`SoftTimeLimitExceeded` `"timed_out"` handling, honest `"partial"` classification when prior tool succeeded, and `AttemptResultPublisher`. |
| `core/execution_engine.py` | Computes honest Stage 3 status (`completed`/`partial`/`failed`) instead of hardcoded `"completed"`, and cleans scan containers on cancellation while keeping standalone runners untouched. |
| `core/tasks.py` | Integrates `evaluate_task_admission`, lease acquisition/heartbeat, bounded slice continuation dispatch, fenced DB ingestion on full pipeline and stage tasks, without changing standalone tool engine semantics. |
| `tests/test_scan_execution_reliability.py` *(new)* | Automated verification suite covering `REL-01` through `REL-26`. |

---

## 8. Duplicate Execution Prevention & Execution Ownership

1. **Four-Tier Identity Model:** Every run tracks `scan_id` (logical session), `task_id` (Celery UUID generated at dispatch), `attempt_id` (`att_<token>_<rand8>`), `fencing_token` (strictly monotonic counter in `execution_manifest.json`), and `owner` (`host:pid:tid`).
2. **Idempotent Admission Gate (`evaluate_task_admission`):** Before acquiring a lease or invoking tools, `celery_run_full_pipeline` rejects superseded `task_id`s, already-completed scans (`completed`/`blocked_no_targets`), stopped/cancelled scans, actively-locked scans, and untracked stale pre-upgrade redeliveries.
3. **Atomic Lease Acquisition (`ScanExecutionLease`):** Uses Redis `SET yemenscan:scan:lease:{scan_id} <payload> NX PX <ttl_ms>` coupled with an exclusive OS-level filesystem lock (`O_CREAT | O_EXCL` on `.execution_lease.json`).
4. **Compare-and-Set Renewal & Release:** Lua scripts `_LUA_RENEW_LEASE` and `_LUA_RELEASE_LEASE` verify payload equality (`GET == expected_payload`) before extending or deleting Redis keys, guaranteeing Executor B can never accidentally release or extend Executor A's lease.
5. **Fencing Enforcement Everywhere:** Both `update_status()` (`status.json`) and `ingest_scan_from_directory()` / `AttemptResultPublisher` reject any writer carrying `fencing_token < current_fencing_token` with `OwnershipLostError`.

---

## 9. Adaptive Timeout and Lifecycle Management

- `compute_adaptive_lifecycle_budget()` inspects real workload artifacts (`subdomains.txt`, `ports.txt`, `active_urls.txt`, `api_endpoints.json`) and completed checkpoints (`execution_manifest.json`).
- **Removed Fixed 4h Ceiling:** Large multi-origin/high-endpoint workloads scale `total_adaptive_ceiling` dynamically up to `DEFAULT_ABSOLUTE_MAX_WALL` (`43200s` / 12h env-configurable), executed across bounded slices (`max_continuations=4` default).
- **Strict Broker Safety Invariant:** Every single Celery task slice enforces `slice_hard_limit <= visibility_timeout - 1800` and `slice_soft_limit < slice_hard_limit`.
- **Progress vs. Stall Watchdog (`LeaseHeartbeatManager`):** Container stdout/stderr lines and volume mutations pulse `record_activity()`, distinguishing healthy slow runs (`progressing`) from hung silent processes (`stalled` -> triggers `on_abort` container kill & `ScanStalledError` -> `timed_out`).
- **Fail-Closed Redis Outage Handling:** Brief single-blip connection glitches within `min(ttl * 0.7, max(1.0, ttl - 0.5))` log a warning without spuriously killing work; sustained Redis loss past grace fails closed (`ownership_lost=True`, invokes `on_abort`).

---

## 10. Checkpoint, Atomic Data Integrity, Cancellation & Recovery

- **Verified Checkpoints:** Completed stages record file sizes and SHA-256 digests into `execution_manifest.json`. `partial`, `timed_out`, or `failed` runs never create reusable completion checkpoints. On resume, JSON integrity and SHA-256 checksums are verified before skipping any stage.
- **Attempt Staging & Multi-Store Publication:** `AttemptResultPublisher` writes outputs inside `scans/<scan_id>/attempts/<attempt_id>/`, generates `publication_bundle.json` with SHA-256 digests, atomically promotes canonical JSON files, verifies ownership again, runs single-transaction DB ingestion (replacing prior `VulnerabilityFindings` rows for `scan_id`), marks `publication_state="committed"`, and only THEN writes the terminal status into `status.json`. Mid-crash states (`publishing_files` / `publishing_db`) are repaired or marked failed via `reconcile_interrupted_publication()`.
- **AI Report Cache Integrity:** `generate_ai_report()` stamps and checks `published_attempt_id` across `AIReports.report_metadata` and `ai_report_<type>.json`, automatically invalidating stale caches when a newer attempt publishes updated findings.
- **Cross-Process Cancellation & Scoped Cleanup:** `stop_scan_session()` triggers Redis + `.cancel_requested` markers, revokes `expected_task_id` best-effort, and removes ONLY Docker containers matching `label=yemenscan.managed=true`, `label=yemenscan.ephemeral=true`, `label=yemenscan.scan_id=<scan_id>` while explicitly excluding permanent infrastructure container prefixes (`yemenscan_prod-`, `juice-shop`, `yemenscan-lab-egress-controller`).

---

## 11. Test Results (Observed)

| Test Suite | Scope & Isolation | Passed | Failed | Notes |
|---|---|---:|---:|---|
| `tests/test_scan_execution_reliability.py` | All 26 `REL-01`..`REL-26` (Redis DB 15, isolated temp `SCANS_DIR`, isolated SQLite DB) | **26** | **0** | Execution time: `46.77s` |
| `tests/test_async_independent_scan.py` | Independent standalone tool dispatch & execution | **13** | **0** | No regression |
| `tests/test_zero_target_guard.py` | Zero-target partial / blocked handling | **2** | **0** | No regression |
| `tests/test_resume_scan.py` | Resume state, artifacts, UI check, endpoint | **3** | **1** | Pre-existing failure in `test_resume_endpoint`: HTTP 403 Deny-by-Default unowned legacy session (`core/dependencies.py`, untouched) |
| `tests/test_nuclei_wapiti_integration.py` (`-k "sequential or resume or safe"`) | Safe profile, sequential ordering, integration | **19** | **0** | `27` deselected by filter (`7.88s`) |
| `tests/test_unified_target_validation.py` (`-k "lab or scope or ssrf"`) | Scope, SSRF, Docker network isolation | **37** | **1** | `30` deselected (`16.56s`); pre-existing `NameError: egress_proxy_url` in untouched teammate file `core/nuclei_standalone.py:850` |

---

## 12. Before vs. After Comparison

| Dimension | Before Task 01 | After Task 01 |
|---|---|---|
| Visibility Timeout vs. Task Limit | Default `3600s` < `21600s` (caused hourly redelivery) | `28800s` configured; every slice strictly `<= visibility_timeout - 1800` |
| Concurrent Scan Execution | Two concurrent slots ran the same `scan_id` | Prevented atomically via `evaluate_task_admission` + Redis/FS `ScanExecutionLease` |
| Comprehensive Wall Ceiling | Fixed single task <= 4h / 6h hardcoded cap | Adaptive multi-slice continuation scaled by live workload up to safety ceiling |
| Hung vs. Slow Process | Time-based kill only; no stall watchdog | Activity-driven `LeaseHeartbeatManager` distinguishes `progressing` vs. `stalled` |
| DB vs. Files Consistency | 38 DB rows vs. 15 JSON rows; `started_at` overwritten | Single-TX atomic ingestion, `replace_existing=True`, `started_at` preserved |
| AI Report Coherence | Stale cached markdown returned after re-runs | Automatically invalidated unless `published_attempt_id` matches |
| Orphan Egress Cleanup & Cancel | In-process cancel flag only; unlabeled `ys_ext_egress_*` | Cross-process markers + task revoke + strict label-scoped container cleanup |

---

## 13. Safe Recovery Plan for Existing Pre-Upgrade Pending/Unacked State (`DEF-10`, Deferred)

- **Untouched Production Baseline:** All 4 pre-existing Redis DB 0 items (`1` queued `enrich_cves`, `3` `unacked` `full_scan_pipeline` deliveries), `yemenscan_db` records (including the `38` historical findings for `scan_20261210_152811_5dda61_skyway-trave.onrender.com`: `9` distinct Nuclei rows + `29` Wapiti DAST rows representing `23` distinct `(affected_url, catalog_id)` observations), historical `scans/*` directories, and `Exited (137)` worker container remain completely unmodified for explicit operator approval.
- **Why Naive Historical File Overwrite Is Prohibited:** Disk `wapiti_findings.json` in `scan_20261210_152811_5dda61_skyway-trave.onrender.com` was overwritten as `[]` (`2 bytes`) during the duplicate delivery incident while PostgreSQL retained the `29` (`23` distinct) Wapiti rows. Re-ingesting `unified_vulnerabilities.json` (`15` items) with `replace_existing=True` blindly on that historical session would destroy historical Wapiti DB evidence. Historical remediation remains a manual operator-approved plan only.
- **Built-In Startup Protection:** Thanks to `evaluate_task_admission()` stale untracked redelivery protection (`REL-21`), even if the worker starts cleanly, stale redelivered `unacked` messages lacking an `execution_manifest.json` `expected_task_id` will automatically park cleanly as `interrupted` (`manual_recovery_required=True`) instead of triggering duplicate execution.

---

## 14. Remaining Limitations & Team Engineering Contributions

### Remaining Limitations
1. **No Cross-Store Two-Phase Commit (2PC) Across Filesystem & PostgreSQL:** YemScan uses staged attempt bundles (`attempts/<attempt_id>/`), SHA-256 verification, single-transaction PostgreSQL replacement, strict monotonic fencing, and idempotent `reconcile_interrupted_publication()` rather than distributed XA/2PC. If a process dies mid-publication, canonical disk files and PostgreSQL can diverge temporarily until `reconcile_interrupted_publication()` completes or marks failed; status exposure (`status.json` terminal state + `published_at`) is held until DB commit and `publication_state="committed"` finish.
2. **Intra-Tool Checkpoint Resume Granularity:** While YemScan checkpoints and verifies each completed pipeline stage (`subfinder`, `naabu`, `httpx`, `kiterunner`, `wapiti`, `nuclei`), upstream third-party binaries (`naabu`, `httpx`, `kiterunner`, `wapiti`, `nuclei`) do not natively expose deterministic mid-tool byte/cursor checkpoint serialization for arbitrary interruption recovery; recovery resumes cleanly at **stage granularity** without modifying internal tool logic.
3. **Host Worker Operational State & Pre-Existing Untouched Issues:** Production Celery worker (`yemenscan_prod-worker-1`) remains stopped awaiting explicit operator deployment approval; two pre-existing untouched baseline (`07d5120`) failures remain in `test_resume_scan.py::test_resume_endpoint` (`403` legacy unowned session) and `core/nuclei_standalone.py:850` (`NameError: egress_proxy_url`).

### Team Engineering Contributions (Scope of Task 01)
1. Designed and implemented an end-to-end **Fenced Lease-First & Admission Architecture** (`core/scan_lifecycle.py`) tolerating Celery/Redis at-least-once redelivery without split-brain corruption.
2. Eliminated Kombu/Redis visibility timeout starvation via **Bounded Adaptive Slice Continuation** synchronized strictly below broker timeout + queue-wait headroom.
3. Solved **Cross-Store Atomicity Drift** between filesystem JSON evidence, PostgreSQL findings/sessions, and cached AI reports via attempt staging, SHA-256 verification, single-transaction `replace_existing` ingestion, and provenance-bound report invalidation.
4. Engineered **Cross-Process Cancellation & Label-Isolated Container Reclamation** across Docker-outside-of-Docker (DooD) tool containers and dynamic external egress controllers.

---

## 15. Corrective Acceptance Audit & Proven Defects (`DEF-01` – `DEF-10`)

Following the initial Task 01 implementation, an independent Final Verification and Acceptance Audit ran 8 adversarial live probes (`PROBE_A`–`PROBE_H`) against real PostgreSQL (`yemenscan_test_db`) and Redis DB 15, producing verdict `ACCEPTANCE BLOCKED` until the following concrete defects were fixed:

| Defect ID | Severity | Root Cause Established During Audit | Corrective Implementation Applied |
|---|---|---|---|
| **DEF-01** (`PROBE_A`) | Critical | `celery_run_full_pipeline` and `_run_stage_with_lease` called `allocate_attempt()` **before** `lease.acquire()`, allowing a losing competitor to bump `current_fencing_token` and clear `active_attempt_id`, killing the live winner on its next renewal. Also `_MANIFEST_LOCK` was process-local `threading.RLock()`. | Added `acquire_owned_attempt()` + `ScanExecutionLease.update_identity()` so exclusive lease acquisition precedes attempt/fencing allocation; losing racers never touch `execution_manifest.json`. Replaced `_MANIFEST_LOCK` with reentrant OS file lock `_interprocess_manifest_lock()` (`msvcrt` / `fcntl`) and added durable monotonic Redis Lua + manifest/DB/status floor (`_LUA_ADVANCE_FENCING_TOKEN`). |
| **DEF-02** (`PROBE_B`) | Critical | `AttemptResultPublisher.publish_atomic()` invoked `ingest_scan_from_directory()` **before** `pipeline.py` updated `status.json`, causing PostgreSQL `ScanSessions.status` to commit `"running"` / `"phase3_vulnerabilities"` while `status.json` had `"completed"` and `published_at=None`. | Added explicit `override_final_status`, `override_stage`, `override_progress`, and `published_at` parameters to `ingest_scan_from_directory()`, invoked by `AttemptResultPublisher` and populated back into `status.json`. |
| **DEF-03** (`PROBE_C`) | Critical | `run_full_pipeline()` caught `ScanCancelledException` and generic `Exception`, returning `None`, while `celery_run_full_pipeline` ignored return state and marked attempt `"completed"` / returned `{"status": "success"}`. | `run_full_pipeline()` now returns structured outcome dicts (`completed`, `partial`, `failed`, `stopped`, `blocked_no_targets`) preserving backward compatibility, and `celery_run_full_pipeline` / `_execute_full_scan_fallback` honor real outcomes across Celery return, manifest, `status.json`, and PostgreSQL. |
| **DEF-04** (`PROBE_D`) | Critical | `evaluate_task_admission()` skipped cancellation checks whenever `resume=True`, `stop_scan_session()` did not supersede `expected_task_id`, and `run_full_pipeline()` unconditionally cleared cancellation when `resume=True`. | Added `cancellation_epoch` / `resume_epoch` tracking in `ExecutionManifestStore`. `stop_scan_session()` bumps `cancellation_epoch` and supersedes `expected_task_id` (`main.py` captures `superseded_task_id` for `control.revoke`). `evaluate_task_admission()` rejects any cancelled scan regardless of `resume=True` until `resume_scan_session()` records explicit authorization and `dispatch_scan_pipeline()` issues a fresh `expected_task_id`. |
| **DEF-05** (`PROBE_E`) | Critical | `reconcile_interrupted_publication()` did not pass `final_status` into `ingest_scan_from_directory()`, never updated `status.json`, and lacked active-lease/fencing rejection for stale bundles. | `reconcile_interrupted_publication()` verifies no conflicting active lease + monotonic token vs manifest and PostgreSQL, promotes verified artifacts, commits PostgreSQL with `override_final_status`, and atomically updates manifest + `status.json`. Stale bundles are marked `"aborted_stale"` without overwriting newer state. |
| **DEF-06** (`PROBE_G`) | Critical | `_CANCELLED_SCANS` remained stale in Worker memory after cross-process resume cleared `.cancel_requested` and Redis cancel key; `_get_cancel_redis_client()` leaked a fresh client per poll. | Pooled singleton `_CANCEL_REDIS_CLIENT` in `core/runner.py`. `_is_cross_process_cancelled()` reconciles `.cancel_requested`, Redis, manifest `cancellation_epoch`, and `status.json` with fail-safe Redis outage fallback and evicts stale `_CANCELLED_SCANS` entries only when authoritative shared sources confirm resume. |
| **DEF-07** | High | `unify_and_save_vulnerabilities()` and `package_session_evidence_and_metadata()` wrote canonical files and raw evidence before `AttemptResultPublisher` checked ownership; cancellation cleanup omitted `attempt_id`. | Under active `attempt_context`, `unify_and_save_vulnerabilities(..., write_canonical=False, update_session_status=False)` and staging defer canonical promotion exclusively to fenced `AttemptResultPublisher.publish_atomic()`. Container cleanup inside attempt handlers strictly scopes by `attempt_id=att_id`. |
| **DEF-08** (`PROBE_H`) | High | Continuation path incremented `dispatch_epoch` twice, released lease before enqueuing continuation, fell back synchronously inside Celery worker on Redis failure, inflated pre-discovery `origins_eff`, clamped `stall_timeout_seconds` at 1800s, and treated repeated error lines as progress. | `dispatch_scan_pipeline(..., pre_recorded_task_id=..., allow_in_process_fallback=False)` records dispatch once (`dispatch_epoch += 1`), enqueues continuation **while lease is held**, marks `interrupted` + `manual_recovery_required` on broker failure without synchronous fallback, supports `handoff_wait` if child arrives early, uses modest pre-discovery estimates refreshed after Phase 2, removes 1800s stall clamp, handles `SoftTimeLimitExceeded` slice handoff cleanly, and distinguishes output progress, healthy silent liveness, and repeated identical error spam in both `_communicate_with_idle_watchdog()` and `LeaseHeartbeatManager`. |
| **DEF-09** | High | Distributed `ScanExecutionLease` silently fell back to filesystem-only locking when Redis was unreachable, risking split-brain across workers or when Redis recovered. | Enforced explicit mode separation (`local_only=True` only via explicit flag/env vs `distributed` default). Distributed mode **fails closed** on Redis acquire error/unavailability, permanently latches `_ownership_lost=True` past outage grace, and prevents mode mixing on `.execution_lease.json`. |
| **DEF-10** | Governance | Historical data conflict in `scan_20261210_152811_5dda61` (`38` PostgreSQL findings = `9` Nuclei + `23` distinct Wapiti vs overwritten disk files). | Protected completely untouched; recovery kept strictly as an operator-approved future action. |

---

## 16. Celery 5.7.0 / Kombu 5.7.0 Scheduling & Visibility Analysis

1. **`-Ofair` Scheduling Policy:** In Celery >= 4.0 (including verified `celery 5.7.0` / `kombu 5.7.0`), `-Ofair` is the **default** prefork scheduling mode. Adding `-Ofair` alone does **not** prevent unacked task redelivery or prefetch starvation.
2. **Actual Governing Controls Verified in `core/celery_app.py`:**
   - `worker_prefetch_multiplier=1` + `task_acks_late=True` + `task_reject_on_worker_lost=True` + `worker_cancel_long_running_tasks_on_connection_loss=False`.
   - `broker_transport_options['visibility_timeout'] = 28800` (8h), strictly exceeding `slice_hard_limit <= vis_to - (VISIBILITY_SAFETY_MARGIN + queue_wait_headroom)` (default `1800 + 1800 = 3600s` headroom below 8h, accounting for both slice execution and queue wait before worker pickup).
   - Multi-slice continuations reset the broker delivery window cleanly per slice via new `task_id` dispatch, while `evaluate_task_admission()` + `ScanExecutionLease` provide application-level idempotency regardless of at-least-once broker redeliveries.

---

## 17. Before vs. After Probe Verification Matrix (`PROBE_A` – `PROBE_H`)

All 8 probes plus 6 additional concurrency/failure/Celery worker integration tests are permanently automated in `tests/test_scan_execution_reliability_integration.py` (backed by real PostgreSQL `yemenscan_test_db`, Redis DB 15, OS `multiprocessing`, real child subprocesses, and two live Celery 5.7.0 `--pool=solo` worker subprocesses).

| Probe | Before Corrective Round (Audit Verdict: BLOCKED) | After Corrective Round (Verified on PostgreSQL `yemenscan_test_db` + Redis DB 15) |
|---|---|---|
| **PROBE_A** (`DEF-01`) | Loser B bumped `current_fencing_token` to 2 and cleared `active_attempt_id`; Winner A failed renewal (`fencing_token_superseded`). | **PASSED:** Winner A retains lease and renews cleanly; `current_fencing_token == 1`, `active_attempt_id == winner`, loser never mutates manifest. |
| **PROBE_B** (`DEF-02`) | PostgreSQL `ScanSessions.status` stuck at `"running"` (`current_stage="phase3_vulnerabilities"`), `published_at=None`. | **PASSED:** PostgreSQL commits `status="completed"`, `current_stage="completed"`, `progress=100`, `completed_at != None`, `published_at` populated identically to `status.json`. |
| **PROBE_C** (`DEF-03`) | Cancelled/failed `run_full_pipeline` returned `None`; Celery marked attempt `"completed"` / `"success"`. | **PASSED:** Cancelled -> `stopped`/`cancelled`; error at start -> `failed`; Stage 1 partial -> `partial` consistently across Celery return value, manifest, PostgreSQL, and `status.json`. |
| **PROBE_D** (`DEF-04`) | Stale task carrying `resume=True` passed `evaluate_task_admission` (`allowed=True`) after `stop_scan_session()`. | **PASSED:** Old/delayed `resume=True` rejected (`scan_cancelled`); only explicit `resume_scan_session()` + newly dispatched `expected_task_id` admitted. |
| **PROBE_E** (`DEF-05`) | `reconcile_interrupted_publication` left disk & PostgreSQL `"running"`. | **PASSED:** Recovery from `publishing_files` (pre-DB) and `publishing_db` (post-DB) updates PostgreSQL + manifest (`committed`) + `status.json` (`partial`/`completed`); stale bundles return `aborted_stale`. |
| **PROBE_F** (`DEF-07`) | Stale writer could race direct files before publication & stale AI cache lacked ingestion check. | **PASSED:** Stale token rejected across `AttemptResultPublisher`, canonical files, `ingest_scan_from_directory`, and disk AI report ingestion (`AIReports == 0`). |
| **PROBE_G** (`DEF-06`) | Worker's `_CANCELLED_SCANS` remained `True` after external resume cleared markers. | **PASSED:** Worker `_CANCELLED_SCANS` heals automatically when authoritative shared state is cleared, `_get_cancel_redis_client()` returns pooled singleton, Redis outage fails safely. |
| **PROBE_H** (`DEF-08`) | `dispatch_epoch` jumped `1 -> 3`, lease released before enqueue, sync fallback risked inside worker, pre-discovery inflated. | **PASSED:** Single `dispatch_epoch` increment (`1 -> 2`), enqueue while lease held, `handoff_wait` on early arrival, broker outage parks cleanly as `interrupted` without in-process fallback, `SoftTimeLimitExceeded` handoff & adaptive scaling verified. |

---

## 18. Final Post-Correction Test & Regression Results

| Suite | Environment | Passed | Failed | Notes |
|---|---|---:|---:|---|
| `tests/test_scan_execution_reliability_integration.py` *(new permanent)* | Real PostgreSQL `yemenscan_test_db` + Redis DB 15 + 4 OS processes + child subprocesses + 2 live Celery 5.7.0 workers | **14** | **0** | Execution time: `44.96s` |
| `tests/test_scan_execution_reliability.py` (`REL-01`..`REL-26`) | Isolated SQLite + Redis DB 15 | **26** | **0** | Execution time: `29.24s` |
| `tests/test_async_independent_scan.py` + `tests/test_zero_target_guard.py` | Isolated test environment | **15** | **0** | Combined with `REL-01..26` -> `41 passed in 33.17s` |
| `tests/test_nuclei_wapiti_integration.py -k "sequential or resume or safe"` | PostgreSQL `yemenscan_test_db` | **19** | **0** | `27` deselected (`7.93s`) |
| `tests/test_unified_target_validation.py -k "lab or scope or ssrf"` | PostgreSQL `yemenscan_test_db` | **37** | **1** | Pre-existing `07d5120` failure in `core/nuclei_standalone.py:850` (`egress_proxy_url`), untouched out-of-scope file |
| `tests/test_resume_scan.py` | PostgreSQL `yemenscan_test_db` | **3** | **1** | Pre-existing `07d5120` failure in `test_resume_endpoint` (`403` unowned legacy session), untouched out-of-scope auth behavior |

---

## 19. Chapter 5 Thesis Evidence Summary

For academic documentation in Chapter 5 (*Implementation & Verification*):
1. **Concurrency & Mutual Exclusion:** Proven by 2 live Celery 5.7.0 workers receiving identical `task_id` duplicate deliveries against Redis DB 15 + PostgreSQL `yemenscan_test_db` (strictly `1` attempt executed, `1` finding persisted, `1` duplicate cleanly skipped) plus 4 concurrent `spawn` OS processes (`16/16` unique monotonic fencing tokens without file corruption).
2. **Fail-Closed Fault Tolerance:** Proven under simulated Redis acquisition outage, mid-run Redis disconnect past grace (latched ownership loss across recovery), Redis fencing-key deletion recovery via manifest/DB durable floor, and broker outage during continuation handoff (clean `interrupted` state with zero unintended in-process execution).
3. **Crash Consistency Guarantees:** Proven via deterministic fault injection between file promotion, PostgreSQL transaction commit, and manifest commitment (`reconcile_interrupted_publication` restores exact parity across stores while rejecting stale tokens).
4. **Adaptive Watchdog Precision:** Proven via real OS child processes distinguishing healthy silent execution (succeeds), hung silent timeout (aborts at `silent_grace_timeout`), and repeated identical error-line spam (aborts at `no_progress_timeout` with `error_spam_detected=True`).
