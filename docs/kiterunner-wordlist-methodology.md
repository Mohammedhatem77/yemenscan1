# Kiterunner Wordlists & Build Provenance Methodology (YemScan)

## 1. Dual-Wordlist Architecture

YemScan separates API discovery inputs into two purpose-built Kitebuilder corpora:

| Wordlist | Schema Count | Unique Ops (`Method + Path`) | Unique Paths | Scan Mode | Rationale |
|---|---:|---:|---:|---|---|
| `routes-small.kite` | 2,083 | 33,134 | 32,659 | Two-Phase (`scan`) | Broad legacy/framework route universe. Full-scan (`35,895` reqs) exhausts budgets on healthy targets (`>183s` timeout at `36%`), whereas Two-Phase executes ~`2,090–2,387` requests cleanly. |
| `yemscan-modern-rest.kite` (compiled from `wordlists/yemscan-modern-rest.json`) | 39 | 106 | 99 | Focused Full-Scan (`--kitebuilder-full-scan`) | High-signal modern REST, OpenAPI/Swagger, GraphQL, Kubernetes/Actuator health, OAuth2/OIDC, and versioned (`/api/v1`, `/api/v2`, `/rest`) endpoints (`117` requests including Preflight, `~10s`). |

### Overlap Analysis
- Internal duplicates in `wordlists/yemscan-modern-rest.json`: **0** (`106` unique `Method + Path` operations across `99` unique paths).
- Intersection with `routes-small.kite`: **`39` operations** (`44` paths) overlap; **`67` operations (`63.2%`)** are net-new modern patterns (including `/livez`, `/readyz`, `/actuator/*`, `/openapi.json`, `/swagger-ui/`, `/api-docs/`, `/redoc`, `/graphql`, `/graphiql`, `/api/graphql`, `/api/v1/*`, `/api/v2/*`, `/rest/*`).
- Keeping both files separate guarantees `yemscan-modern-rest.kite` scans every operation unconditionally (`--kitebuilder-full-scan` in `117` requests) without paying `35,895` full-scan cost on `routes-small.kite`.

## 2. General-Purpose Design & Independence

1. **Sources & Taxonomy:** Paths in `wordlists/yemscan-modern-rest.json` are clean-room open-source entries (`Apache-2.0` / project-native) organized across 39 functional KSUID groups (`0yy500000000000000000000001`–`039`): cloud health/readiness probes, Spring Boot Actuator, OpenAPI v2/v3 UI and spec endpoints, GraphQL/GraphiQL, OIDC/OAuth2 `.well-known` and token flows, and standard e-commerce/SaaS REST resources (`/users`, `/products`, `/items`, `/orders`, `/cart`, `/basket`, `/payments`, `/invoices`, `/feedback`, `/reviews`, `/settings`, `/config`, `/admin`).
2. **Ground Truth Independence:** `wordlists/yemscan-modern-rest.json` contains **0** bespoke OWASP Juice Shop identifiers (`Feedbacks`, `Quantitys`, `Recycles`, `Complaints`, `SecurityQuestions`, `BasketItems`, `application-version`, `whoami`, `captcha`). Common REST nouns (`/rest/users`, `/rest/products`, `/rest/orders`, `/rest/user/login`, `/rest/products/search`) are retained strictly as generic REST conventions rather than lab-specific rules.
3. **Why `kr brute` Is Excluded as Default:** `kr brute` executes single-method (`GET`) path concatenation only, missing schema-driven `POST`/`PUT`/`DELETE` APIs (`POST /api/v1/orders`, `POST /graphql`, `POST /api/auth/login`).
4. **Known Capability Boundaries:** `kr v1.0.2` does not perform browser JavaScript execution, live DOM crawling, WebSocket fuzzing, or dynamic OpenAPI spec parsing at scan time; non-standard custom prefixes (e.g., `/rpc/v2/dispatch`) are out of static wordlist reach unless paired with upstream crawler/spec extractors.

## 3. Deterministic Build & Rollback

- **Patch:** `patches/kiterunner-v1.0.2-yemscan6.patch` adds deterministic Go map-key sorting in `pkg/proute/kitebuilder.go` (`FromKitebuilderAPI` & `objectCrumbFromSchema`) on top of all V5 runtime patches (`remove-default-x-forwarded-for`, `headless-prompt-elimination`, `yemscan3-wildcard-validator-fixes`, `yemscan4-phase2-depth-and-original-evidence`, `yemscan5-quarantine-diversity-and-build-provenance`).
- **Build Docker Image:**
  ```sh
  docker build --no-cache -t yemscan/kiterunner:v1.0.2-yemscan6 -f Dockerfile.kiterunner .
  ```
- **Verify Image Provenance & Wordlist Hashes:**
  ```sh
  docker run --rm --network none yemscan/kiterunner:v1.0.2-yemscan6 version
  docker run --rm --network none --entrypoint sh yemscan/kiterunner:v1.0.2-yemscan6 -c "cat /opt/kiterunner/build_manifest.json && sha256sum /usr/local/bin/kr /opt/kiterunner/*.kite"
  ```
- **Explicit Rollback:**
  Set `YEMENSCAN_KITERUNNER_IMAGE=yemscan/kiterunner:v1.0.2-yemscan5-candidate` (or `v1.0.2-yemscan2`) in Compose/environment and recreate `web` and `worker` without deleting historical images.

## 4. Complete Asset Coverage & Execution Configuration

- **No Silent Asset Truncation:** Previously, targets exceeding 10 hosts were silently capped via `pruned_sorted[:10]` (`asm_host_cap_top_10_applied`). Now `YEMENSCAN_KR_MAX_ELIGIBLE_TARGETS` defaults to `0` (all eligible deduplicated in-scope web origins are scheduled). Explicit operator limits (`> 0`) still set `target_cap_applied=true` and `asset_coverage_status="capped"`.
- **Resource-Bounded Batch Scheduling:** When eligible targets exceed `YEMENSCAN_KR_ASSET_BATCH_SIZE` (default `20`, max `20`), targets split sequentially into `/data/kiterunner_input_b{idx}.txt` batches (preserving `/data/kiterunner_input.txt` when `<= batch_size` targets or as the full manifest), keeping `-x 5 -j 20` bounded per container. Completed batch findings are preserved even if a later batch hits `YEMENSCAN_KR_TOTAL_BUDGET_SECONDS` (default `3600`), cancellation, or failure, with `remaining_unscanned_assets` documented and `coverage_complete=false`.
- **Automatic Progressive Execution Strategy (`strategy_mode="auto_progressive"`):** Without requiring manual env changes before each scan, `run_kiterunner_or_api_probing` executes in sequence: (1) Primary Two-Phase Scan on `routes-small.kite` across all eligible batches; (2) Companion Full-Scan on `yemscan-modern-rest.kite` for non-quarantined healthy targets; and (3) telemetry- and budget-gated `primary_full_scan_extension` (`--kitebuilder-full-scan`) only on verified images when primary transport telemetry is completely clean (`failed_preflight=False`, `connection_errors=0`, `timeout_warnings=0`, `failed_requests=0`, non-quarantined), remaining budget meets `YEMENSCAN_KR_EXT_MIN_BUDGET_SECONDS` (`120s`), and measured throughput (`executed_requests / elapsed_seconds`) projects full-scan completion within `min(YEMENSCAN_KR_EXT_MAX_BATCH_SECONDS, usable_budget * YEMENSCAN_KR_EXT_SAFETY_FACTOR)`. Setting `YEMENSCAN_KR_PRIMARY_FULL_SCAN=true` overrides this to explicit single-pass full scan (`strategy_mode="explicit_primary_full_scan"`).
- **Upstream Non-Incremental Reality & Overlap Accounting:** Upstream Kiterunner `v1.0.2` provides no route-level resume or exclusion flag (`native_incremental_resume_supported=false` in `coverage_extension`). When `primary_full_scan_extension` runs after Two-Phase, it necessarily re-probes the Phase 1/2 subset; `execution_accounting.estimated_overlap_operations` and `execution_accounting.unique_planned_operations_estimate` explicitly separate re-probed operations from unique coverage (`base_coverage_complete` vs `extended_coverage_complete`).
- **Strict Stage-Wide Budget & Retry Enforcement:** `_StageBudgetTracker` enforces `YEMENSCAN_KR_TOTAL_BUDGET_SECONDS` (default `3600s`) with `YEMENSCAN_KR_BUDGET_RESERVE_SECONDS` (default `15s`, capped at 25% for small budgets) across all passes, single or multi-batch runs, and retries via `run_docker_tool(..., enforce_timeout=True, total_budget_seconds=...)` — removing the previous `30s` floor clamping. Retries are skipped (`retries_skipped_for_budget`) when remaining budget is exhausted.
- **Independent Batch Fault Isolation & Quarantine Propagation:** `_classify_kiterunner_batch_failure` isolates batch-local faults (`batch_timed_out`, `batch_preflight_failed`, `batch_connection_error`, `batch_nonzero_exit`) so healthy sibling batches continue and preserve partial findings, while aborting immediately on global failures (`scan_cancelled`, `docker_daemon_unavailable`, `docker_image_or_mount_error`, `network_isolation_or_scope_failure`, `docker_permission_denied`, `image_verification_failed`). Per-origin quarantine matches (`_extract_quarantined_origins`) exclude quarantined targets across Companion and Extension passes (failing closed on the batch if quarantine attribution is ambiguous).
- **Rollback Options:** Disable automatic extension with `YEMENSCAN_KR_AUTO_FULL_SCAN_EXTENSION=false`, restore explicit opt-in with `YEMENSCAN_KR_PRIMARY_FULL_SCAN=true`, or revert code via `git checkout backup-before-kr-auto-strategy-20261209`.
