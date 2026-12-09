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
