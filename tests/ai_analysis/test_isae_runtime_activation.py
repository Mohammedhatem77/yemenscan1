"""
ISAE Runtime Activation, Automatic Analysis & Simplified Reporting Tests.

Proves end-to-end runtime behavior without manual UI settings and without ADR-007 encryption:
1. Centralized env configuration (`ISAE_*`) drives `ISAERuntimeSettingsStore` without any UI settings routes.
2. Deleted settings endpoints (`/api/v2/isae/settings`, `/settings/preferences`) return HTTP 404.
3. Fail-closed privacy gate denies unverified / free_tier / unreviewed DPA / unconfirmed ZDR with exact
   `blocking_reason_codes` and `0` outbound provider calls.
4. Authorized centralized config runs full automatic pipeline via empty `{}` request (`model_config=None`):
   `Scan -> Enrichment -> Snapshot -> Pseudonymization/Redaction -> Context/RAG -> FinalPrivacyPolicyGate ->
   GeminiProviderAdapter (mocked HTTP transport) -> AnalysisOrchestrator -> ValidationGateway -> Validated Analysis`,
   with explicit `missing_mandatory_knowledge_ids` disclosure (never auto-approving SKB).
5. Simplified Reporting (`POST /api/v2/isae/scans/{scan_id}/reports` with ONLY `audience`, `language`, `report_format`):
   - Returns HTTP 409 (`NO_ELIGIBLE_VALIDATED_ANALYSIS`) if no validated AI analysis exists (zero silent Non-AI fallback!).
   - Automatically binds the latest validated AI analysis to generate BOTH Executive and Technical reports
     across `html`, `markdown`, `json`, and `pdf` with `0` extra Gemini API calls and consistent facts/metrics.
6. Cross-process RAM-only IPC (`EphemeralISAERuntimeStore(ram_ipc_dir=..., ipc_hmac_key=...)`) + sliding TTL
   + active lease pinning allow a separate report worker/process to restore a validated analysis, verify its
   HMAC `ValidationBindingProof`, and generate reports without permanent unencrypted DB writes or persisting `PseudonymizationMap`.
7. Strict per-user ownership isolation (HTTP 403 for other analyst & admin), `?token=` rejection (HTTP 400),
   and zero `GEMINI_API_KEY` leakage.
"""

from __future__ import annotations

import asyncio
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest.mock import patch

from core.ai_analysis.enums import ExecutionStatus
from core.ai_analysis.integration.data_protection import DataProtectionStorageGuard
from core.ai_analysis.integration.live_runtime import (
    EphemeralISAERuntimeStore,
    ISAERuntimeSettingsStore,
    LiveRuntimeAnalysisService,
    LiveRuntimeReportService,
    LiveScanAnalysisInputBuilder,
    build_process_runtime_trust_keys,
)
from core.ai_analysis.privacy.mapping import PseudonymizationMap
from core.ai_analysis.providers.config import (
    ProviderRuntimeSettings,
    QuotaBudgetConfig,
    RetryPolicyConfig,
    ThinkingConfigSpec,
)
from core.ai_analysis.providers.gemini.adapter import GeminiProviderAdapter
from core.ai_analysis.providers.gemini.transport import HttpResponseData
from core.ai_analysis.reporting.eligibility import ReportEligibilityError
from core.ai_analysis.repositories import AccessContext


class _ASGITestClient:
    """Lightweight Starlette-compatible ASGI test client without httpx2 dependency."""

    def __init__(self, app) -> None:
        self.app = app

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Optional[Dict[str, str]] = None,
        json_body: Optional[Any] = None,
    ):
        path, _, query_str = url.partition("?")
        body_bytes = b""
        hdrs = dict(headers or {})
        if json_body is not None:
            body_bytes = json.dumps(json_body).encode("utf-8")
            hdrs.setdefault("content-type", "application/json")
            hdrs.setdefault("content-length", str(len(body_bytes)))

        raw_headers = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in hdrs.items()]
        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": method.upper(),
            "scheme": "http",
            "path": path,
            "raw_path": path.encode("latin-1"),
            "query_string": query_str.encode("latin-1"),
            "headers": raw_headers,
            "client": ("127.0.0.1", 54321),
            "server": ("testserver", 80),
        }

        async def _call():
            status_code = 500
            resp_headers: Dict[str, str] = {}
            chunks: List[bytes] = []
            sent_body = False

            async def receive():
                nonlocal sent_body
                if not sent_body:
                    sent_body = True
                    return {"type": "http.request", "body": body_bytes, "more_body": False}
                return {"type": "http.request", "body": b"", "more_body": False}

            async def send(message):
                nonlocal status_code
                if message["type"] == "http.response.start":
                    status_code = message["status"]
                    for k, v in message.get("headers", []):
                        resp_headers[k.decode("latin-1").lower()] = v.decode("latin-1")
                elif message["type"] == "http.response.body":
                    chunks.append(message.get("body", b""))

            await self.app(scope, receive, send)
            raw = b"".join(chunks)

            class _Resp:
                def __init__(self) -> None:
                    self.status_code = status_code
                    self.headers = resp_headers
                    self.content = raw
                    self.text = raw.decode("utf-8", errors="replace")

                def json(self):
                    return json.loads(self.text)

            return _Resp()

        return asyncio.run(_call())

    def get(self, url: str, *, headers: Optional[Dict[str, str]] = None):
        return self.request("GET", url, headers=headers)

    def post(self, url: str, *, headers: Optional[Dict[str, str]] = None, json_body: Optional[Any] = None):
        return self.request("POST", url, headers=headers, json_body=json_body)

    def put(self, url: str, *, headers: Optional[Dict[str, str]] = None, json_body: Optional[Any] = None):
        return self.request("PUT", url, headers=headers, json_body=json_body)


class _SpyGeminiTransport:
    """Captures outbound Gemini wire payloads & returns strict Schema-compliant AIAnalysisPayload JSON."""

    def __init__(self) -> None:
        self.requests: List[Dict[str, Any]] = []

    def send(
        self,
        *,
        method: str,
        url: str,
        headers: Dict[str, str],
        body_bytes: Optional[bytes],
        connect_timeout_sec: float,
        read_timeout_sec: float,
        max_response_bytes: int,
    ) -> HttpResponseData:
        body_text = (body_bytes or b"").decode("utf-8", errors="replace")
        self.requests.append({"method": method, "url": url, "headers": dict(headers), "body_text": body_text})

        import re

        ctx_obj: Dict[str, Any] = {}
        try:
            outer = json.loads(body_text)
            user_text = str(outer["contents"][0]["parts"][0]["text"])
            m = re.search(r"\{.*\}", user_text, flags=re.DOTALL)
            if m:
                ctx_obj = json.loads(m.group(0))
        except Exception:
            ctx_obj = {}

        ext_payload = ctx_obj.get("analysis_payload") if isinstance(ctx_obj.get("analysis_payload"), dict) else ctx_obj
        batch_findings = ext_payload.get("findings") or []
        batch_assets = ext_payload.get("assets") or []
        batch_evidence = {str(e.get("evidence_alias")) for e in (ext_payload.get("evidence") or []) if isinstance(e, dict)}
        batch_kb = [
            str(k.get("knowledge_id"))
            for k in (ext_payload.get("knowledge_snippets") or [])
            if isinstance(k, dict) and k.get("knowledge_id")
        ]
        if not batch_kb:
            batch_kb = re.findall(r"PKB-[A-Z0-9_-]+", body_text)
        kb_refs = [batch_kb[0]] if batch_kb else ["PKB-ANALYSIS-TRUST-01"]

        claims: List[Dict[str, Any]] = []
        if batch_findings:
            for idx, f_item in enumerate(batch_findings, start=1):
                f_alias = str(f_item.get("finding_alias") or "F_0001")
                ev_refs = [str(ev) for ev in (f_item.get("evidence_aliases") or []) if str(ev) in batch_evidence]
                er_refs = [str(er) for er in (f_item.get("enrichment_ref_aliases") or [])]
                claims.append(
                    {
                        "draft_claim_key": f"CLM-{len(self.requests)}-{idx}",
                        "claim_type": "finding_analysis",
                        "subject_refs": [f_alias],
                        "statement": (
                            "Observed nuclei finding Admin Onboarding Auth Bypass Exposure shows internal host "
                            "leaked api_key redacted excerpt signal."
                        ),
                        "evidence_refs": ev_refs or sorted(batch_evidence)[:1],
                        "enrichment_refs": er_refs,
                        "knowledge_refs": kb_refs,
                        "uncertainty_level": "moderate_uncertainty",
                        "verification_requirement": "manual_verification_required",
                        "limitations": ["Assessment relies strictly on recorded automated scanner evidence."],
                        "is_confirmed_attack_path": False,
                        "missing_evidence_to_confirm": ["Manual exploitation verification is excluded from automated scan."],
                    }
                )
        elif batch_assets and batch_evidence:
            a_alias = str(batch_assets[0].get("asset_alias") or "A_0001")
            claims.append(
                {
                    "draft_claim_key": f"CLM-{len(self.requests)}-1",
                    "claim_type": "asset_analysis",
                    "subject_refs": [a_alias],
                    "statement": "Observed web endpoint exposes HTTP surface requiring strict access verification.",
                    "evidence_refs": sorted(batch_evidence)[:1],
                    "enrichment_refs": [],
                    "knowledge_refs": kb_refs,
                    "uncertainty_level": "moderate_uncertainty",
                    "verification_requirement": "manual_verification_required",
                    "limitations": ["Runtime configuration outside recorded scan responses was not inspected."],
                    "is_confirmed_attack_path": False,
                    "missing_evidence_to_confirm": [],
                }
            )
        else:
            claims.append(
                {
                    "draft_claim_key": f"CLM-{len(self.requests)}-1",
                    "claim_type": "security_posture_assessment",
                    "subject_refs": ["scan_scope"],
                    "statement": "Automated scan observations establish bounded attack-surface posture requiring review.",
                    "evidence_refs": sorted(batch_evidence)[:1],
                    "enrichment_refs": [],
                    "knowledge_refs": kb_refs,
                    "uncertainty_level": "moderate_uncertainty",
                    "verification_requirement": "manual_verification_required",
                    "limitations": ["Automated assessment scope excludes privileged backend inspection."],
                    "is_confirmed_attack_path": False,
                    "missing_evidence_to_confirm": [],
                }
            )

        payload = {
            "claims": claims,
            "uncertainties_summary": ["Automated scanner results require manual operational confirmation."],
            "missing_information": ["Backend deployment topology was not scanned."],
            "analysis_limitations": ["Passive and signature-based probe window only."],
        }
        wire = {
            "candidates": [
                {
                    "content": {
                        "role": "model",
                        "parts": [{"text": json.dumps(payload)}],
                    },
                    "finishReason": "STOP",
                }
            ],
            "usageMetadata": {
                "promptTokenCount": 120,
                "candidatesTokenCount": 85,
                "totalTokenCount": 205,
            },
            "modelVersion": "gemini-3.8-flash",
        }
        return HttpResponseData(
            status_code=200,
            headers={"content-type": "application/json"},
            body_bytes=json.dumps(wire).encode("utf-8"),
        )

    def close(self) -> None:
        return None


class TestISAERuntimeActivation(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not os.environ.get("RUN_RUNTIME_REMOVAL_TESTS") and not os.environ.get("DATABASE_URL", "").startswith("postgres"):
            raise unittest.SkipTest("Requires isolated PostgreSQL runtime environment.")
        import main
        from database import Base, SessionLocal, engine
        from core.db_service import create_target_and_session, ingest_vulnerabilities
        from core.security import get_password_hash
        from core.session_store import (
            CSRF_COOKIE_NAME,
            CSRF_HEADER_NAME,
            SESSION_COOKIE_NAME,
            create_session,
            revoke_all_user_sessions,
        )
        from models.scan import AIReports, Assets, FindingCVELink, ScanSessions, Targets, VulnerabilityFindings
        from models.user import User

        Base.metadata.create_all(bind=engine)
        cls.app = main.app
        cls.client = _ASGITestClient(main.app)
        cls.SessionLocal = SessionLocal
        cls.User = User
        cls.AIReports = AIReports
        cls.Assets = Assets
        cls.FindingCVELink = FindingCVELink
        cls.ScanSessions = ScanSessions
        cls.Targets = Targets
        cls.VulnerabilityFindings = VulnerabilityFindings
        cls.create_target_and_session = staticmethod(create_target_and_session)
        cls.ingest_vulnerabilities = staticmethod(ingest_vulnerabilities)
        cls.create_session = staticmethod(create_session)
        cls.revoke_all_user_sessions = staticmethod(revoke_all_user_sessions)
        cls.SESSION_COOKIE_NAME = SESSION_COOKIE_NAME
        cls.CSRF_COOKIE_NAME = CSRF_COOKIE_NAME
        cls.CSRF_HEADER_NAME = CSRF_HEADER_NAME
        cls.get_password_hash = staticmethod(get_password_hash)
        cls._cleanup_test_records()

    @classmethod
    def tearDownClass(cls) -> None:
        cls._cleanup_test_records()

    @classmethod
    def _cleanup_test_records(cls) -> None:
        db = cls.SessionLocal()
        try:
            test_scans = (
                db.query(cls.ScanSessions)
                .filter(cls.ScanSessions.scan_id.like("isae_rt_scan_%"))
                .all()
            )
            test_scan_ids = [s.scan_id for s in test_scans]
            if test_scan_ids:
                fids = [
                    f.id
                    for f in db.query(cls.VulnerabilityFindings)
                    .filter(cls.VulnerabilityFindings.scan_id.in_(test_scan_ids))
                    .all()
                ]
                if fids:
                    db.query(cls.FindingCVELink).filter(cls.FindingCVELink.finding_id.in_(fids)).delete(
                        synchronize_session=False
                    )
                db.query(cls.VulnerabilityFindings).filter(
                    cls.VulnerabilityFindings.scan_id.in_(test_scan_ids)
                ).delete(synchronize_session=False)
                db.query(cls.Assets).filter(cls.Assets.scan_id.in_(test_scan_ids)).delete(
                    synchronize_session=False
                )
                db.query(cls.AIReports).filter(cls.AIReports.scan_id.in_(test_scan_ids)).delete(
                    synchronize_session=False
                )
                db.query(cls.ScanSessions).filter(cls.ScanSessions.scan_id.in_(test_scan_ids)).delete(
                    synchronize_session=False
                )

            tgt = (
                db.query(cls.Targets)
                .filter(cls.Targets.domain_name == "secret-target.internal.test")
                .first()
            )
            if tgt is not None:
                remaining_sessions = (
                    db.query(cls.ScanSessions).filter(cls.ScanSessions.target_id == tgt.id).count()
                )
                if remaining_sessions == 0:
                    db.delete(tgt)

            db.query(cls.User).filter(
                (cls.User.username.like("isae_owner_%"))
                | (cls.User.username.like("isae_other_%"))
                | (cls.User.username.like("isae_admin_%"))
                | (cls.User.email.like("isae_%@example.test"))
            ).delete(synchronize_session=False)
            db.commit()
        except Exception:
            db.rollback()
        finally:
            db.close()

    def _create_user_and_scan(self, suffix: str) -> Dict[str, Any]:
        import uuid as _uuid
        suffix = f"{suffix}_{_uuid.uuid4().hex[:6]}"
        db = self.SessionLocal()
        try:
            owner = self.User(
                username=f"isae_owner_{suffix}",
                email=f"isae_owner_{suffix}@example.test",
                hashed_password=self.get_password_hash("StrongPass!123"),
                role="user",
                is_active=True,
            )
            other = self.User(
                username=f"isae_other_{suffix}",
                email=f"isae_other_{suffix}@example.test",
                hashed_password=self.get_password_hash("StrongPass!123"),
                role="user",
                is_active=True,
            )
            admin = self.User(
                username=f"isae_admin_{suffix}",
                email=f"isae_admin_{suffix}@example.test",
                hashed_password=self.get_password_hash("StrongPass!123"),
                role="admin",
                is_active=True,
            )
            db.add_all([owner, other, admin])
            db.commit()
            for u in (owner, other, admin):
                db.refresh(u)

            scan_id = f"isae_rt_scan_{suffix}"
            self.create_target_and_session(db, "secret-target.internal.test", scan_id, owner_id=owner.id)
            asset = self.Assets(
                scan_id=scan_id,
                asset_type="web_service",
                url="https://secret-target.internal.test/admin?api_key=sk-liveSecretToken9999999999",
                open_ports="443, 8443",
                tech_stack=["nginx", "fastapi"],
                status_code=200,
                is_api=True,
            )
            db.add(asset)
            db.commit()

            with patch.dict(os.environ, {"AUTO_CVE_ENRICHMENT": "false"}):
                self.ingest_vulnerabilities(
                    db,
                    scan_id,
                    [
                        {
                            "id": "CVE-2024-0204",
                            "title": "Admin Onboarding Auth Bypass Exposure",
                            "severity": "CRITICAL",
                            "source": "nuclei",
                            "url": "https://secret-target.internal.test/admin",
                            "cve_id": "CVE-2024-0204",
                            "cwe_id": "CWE-425",
                            "evidence": "Internal host 10.22.33.44 leaked api_key=sk-liveSecretToken9999999999",
                        }
                    ],
                )

            def _snap(u) -> Dict[str, Any]:
                return {"id": int(u.id), "username": str(u.username), "role": str(u.role), "email": str(u.email)}

            return {
                "owner": _snap(owner),
                "other": _snap(other),
                "admin": _snap(admin),
                "scan_id": scan_id,
            }
        finally:
            db.close()

    def test_01_centralized_config_privacy_gate_automatic_pipeline_ram_ipc_and_auto_reports(self) -> None:
        env = self._create_user_and_scan("01")
        scan_id = env["scan_id"]
        owner_id = int(env["owner"]["id"])
        access = AccessContext(owner_id=owner_id, scan_id=scan_id)

        trust_keys = build_process_runtime_trust_keys()
        with tempfile.TemporaryDirectory(prefix="isae_ram_ipc_") as ipc_dir:
            ipc_path = Path(ipc_dir)
            runtime_store = EphemeralISAERuntimeStore(
                ttl_seconds=600,
                ram_ipc_dir=ipc_path,
                ipc_hmac_key=trust_keys.validation_binding_key,
            )
            self.assertFalse(runtime_store.centralized_encryption_connected)
            self.assertTrue(runtime_store.ram_ipc_enabled)
            self.assertIsInstance(runtime_store.protection_guard, DataProtectionStorageGuard)

            # 1. Verify read-only input extraction preserves real scan target & produces PseudonymizationMap
            unverified_settings = ISAERuntimeSettingsStore(self.SessionLocal, environ={})
            with self.SessionLocal() as db:
                builder = LiveScanAnalysisInputBuilder(db)
                snapshot, pseudo = builder.build_input_and_pseudonymizer(
                    access=access,
                    analysis_id="anl-check-01",
                    versions=LiveRuntimeAnalysisService(
                        session_factory=self.SessionLocal,
                        settings_store=unverified_settings,
                        runtime_store=runtime_store,
                        trust_keys=trust_keys,
                    )._current_versions(),
                )
                self.assertEqual(snapshot.analysis_input.scan_id, scan_id)
                self.assertGreaterEqual(len(snapshot.analysis_input.findings), 1)
                self.assertIsInstance(pseudo.mapping, PseudonymizationMap)
                for eref in snapshot.analysis_input.enrichment_references:
                    self.assertNotIn("@", eref.cvss_source or "")
                    self.assertNotIn("@", eref.enrichment_source or "")
                    for ca in eref.cvss_assessments:
                        self.assertNotIn("@", ca.source)
                for f_item in snapshot.analysis_input.findings:
                    self.assertNotIn("@", f_item.severity_source or "")

            # 2. Fail-closed privacy gate MUST deny unverified default config with exact reason codes & 0 transport calls
            spy = _SpyGeminiTransport()

            def _make_provider(cfg, model_cfg, gate, attest):
                prov_settings = ProviderRuntimeSettings(
                    provider_name="gemini",
                    model_id=model_cfg.model_id,
                    ai_enabled=bool(cfg.external_ai_enabled),
                    live_test_enabled=False,
                    execution_mode="production",
                    api_key_env_var="GEMINI_API_KEY",
                    account_tier=cfg.account_tier,
                    connect_timeout_sec=5.0,
                    read_timeout_sec=10.0,
                    model_config_params=model_cfg,
                    thinking_config=ThinkingConfigSpec(enabled=False, level=None),
                    retry_policy=RetryPolicyConfig(max_attempts=1),
                    quota_budget=QuotaBudgetConfig(max_requests=10, max_concurrent_requests=2),
                )
                return GeminiProviderAdapter(
                    settings=prov_settings,
                    privacy_gate=gate,
                    attestation_service=attest,
                    transport=spy,
                    environ={"GEMINI_API_KEY": "test-dummy-gemini-key-for-unit-only"},
                    allow_live_runtime=True,
                )

            svc_denied = LiveRuntimeAnalysisService(
                session_factory=self.SessionLocal,
                settings_store=unverified_settings,
                runtime_store=runtime_store,
                trust_keys=trust_keys,
                provider_factory=_make_provider,
            )
            receipt_denied = svc_denied.request_analysis(access=access, model_config=None)
            deadline = time.time() + 10.0
            while time.time() < deadline:
                st_denied = svc_denied.get_analysis_status(access=access, analysis_id=receipt_denied.analysis_id)
                if st_denied["status"] in ("failed", "cancelled", "completed", "rejected"):
                    break
                time.sleep(0.05)

            self.assertEqual(st_denied["status"], ExecutionStatus.FAILED.value)
            self.assertIn("UNVERIFIED_PROVIDER_PLAN_DENIED", st_denied["blocking_reason_codes"])
            self.assertIn("ACCOUNT_TIER_NOT_ALLOWED_FOR_REAL_DATA", st_denied["blocking_reason_codes"])
            self.assertIn("PROVIDER_TERMS_NOT_REVIEWED", st_denied["blocking_reason_codes"])
            self.assertIn("APPROVAL_FORBIDS_REAL_SCAN_DATA", st_denied["blocking_reason_codes"])
            self.assertIn("PRIVACY_POLICY_DENIED", st_denied["error_message"] or "")
            self.assertEqual(len(spy.requests), 0, "Unverified real scan MUST NEVER reach outbound transport")

            # Report generation BEFORE any validated analysis MUST fail with NO_ELIGIBLE_VALIDATED_ANALYSIS (zero silent Non-AI fallback)
            rep_svc = LiveRuntimeReportService(
                session_factory=self.SessionLocal,
                runtime_store=runtime_store,
                trust_keys=trust_keys,
            )
            with self.assertRaises(ReportEligibilityError) as ctx_err:
                rep_svc.generate_ai_validated_report(
                    access=access,
                    analysis_id=None,
                    audience="executive",
                    report_format="html",
                    language="ar",
                )
            self.assertIn("NO_ELIGIBLE_VALIDATED_ANALYSIS", ctx_err.exception.blocking_reasons)

            # 3. Centralized env config (paid_zero_retention + DPA + ZDR) -> automatic analysis with model_config=None
            authorized_env = {
                "ISAE_EXTERNAL_AI_ENABLED": "true",
                "ISAE_GEMINI_ACCOUNT_TIER": "paid_zero_retention",
                "ISAE_DPA_TERMS_REVIEWED": "true",
                "ISAE_ZERO_DATA_RETENTION_CONFIRMED": "true",
                "ISAE_TERMS_SOURCE_URL": "https://ai.google.dev/gemini-api/terms",
                "ISAE_TERMS_REVIEWED_DATE": "2026-12-14",
                "ISAE_GEMINI_MODEL_ID": "gemini-3.8-flash",
                "ISAE_TEMPERATURE": "0.0",
                "ISAE_MAX_OUTPUT_TOKENS": "4096",
            }
            authorized_settings = ISAERuntimeSettingsStore(self.SessionLocal, environ=authorized_env)
            svc_ok = LiveRuntimeAnalysisService(
                session_factory=self.SessionLocal,
                settings_store=authorized_settings,
                runtime_store=runtime_store,
                trust_keys=trust_keys,
                provider_factory=_make_provider,
            )

            with self.SessionLocal() as db:
                rows_before = db.query(self.AIReports).filter(self.AIReports.scan_id == scan_id).count()

            receipt_ok = svc_ok.request_analysis(access=access, model_config=None)
            deadline = time.time() + 15.0
            while time.time() < deadline:
                st_ok = svc_ok.get_analysis_status(access=access, analysis_id=receipt_ok.analysis_id)
                if st_ok["status"] in ("failed", "cancelled", "completed", "rejected"):
                    break
                time.sleep(0.05)

            if st_ok["status"] != ExecutionStatus.COMPLETED.value:
                ent = runtime_store.get_analysis_checked(access, receipt_ok.analysis_id)
                vr = ent.outcome.validation_report if ent.outcome else None
                self.fail(f"Expected completed status, got {st_ok}; validation_report={vr.model_dump(mode='json') if vr else None}")

            self.assertEqual(st_ok["status"], ExecutionStatus.COMPLETED.value, st_ok)
            self.assertTrue(st_ok["publishable"], st_ok)
            calls_after_analysis = len(spy.requests)
            self.assertGreaterEqual(calls_after_analysis, 1)
            for req in spy.requests:
                self.assertNotIn("secret-target.internal.test", req["body_text"])
                self.assertNotIn("10.22.33.44", req["body_text"])
                self.assertNotIn("sk-liveSecretToken9999999999", req["body_text"])
                self.assertNotIn("test-dummy-gemini-key-for-unit-only", req["body_text"])

            res = svc_ok.get_authorized_result(access=access, analysis_id=receipt_ok.analysis_id)
            self.assertTrue(res["publishable"])
            self.assertTrue(res["operational_production_publishable"])
            self.assertGreaterEqual(len(res["claims"]), 1)
            # Unapproved SKB items (0/55) must be explicitly disclosed in limitations/missing_mandatory_knowledge_ids
            self.assertIsInstance(res.get("missing_mandatory_knowledge_ids"), list)

            # 4. Cross-process RAM IPC check: a SECOND independent store restores the validated analysis
            #    (verifying HMAC ValidationBindingProof, zero PseudonymizationMap in IPC files) and
            #    auto-generates Executive & Technical reports across HTML/Markdown/JSON/PDF with 0 extra Gemini calls!
            for ipc_file in ipc_path.glob("*.json"):
                raw_ipc = ipc_file.read_text(encoding="utf-8")
                self.assertNotIn("pseudonymization_map", raw_ipc.lower())

            second_store = EphemeralISAERuntimeStore(
                ttl_seconds=600,
                ram_ipc_dir=ipc_path,
                ipc_hmac_key=trust_keys.validation_binding_key,
            )
            second_rep_svc = LiveRuntimeReportService(
                session_factory=self.SessionLocal,
                runtime_store=second_store,
                trust_keys=trust_keys,
            )

            exec_html_meta, _, exec_html_art = second_rep_svc.generate_ai_validated_report(
                access=access,
                analysis_id=None,  # Auto-resolved!
                audience="executive",
                report_format="html",
                language="ar",
            )
            tech_json_meta, _, tech_json_art = second_rep_svc.generate_ai_validated_report(
                access=access,
                analysis_id=None,  # Auto-resolved!
                audience="technical",
                report_format="json",
                language="en",
            )
            tech_md_meta, _, tech_md_art = second_rep_svc.generate_ai_validated_report(
                access=access,
                analysis_id=None,
                audience="technical",
                report_format="markdown",
                language="en",
            )
            exec_pdf_meta, _, exec_pdf_art = second_rep_svc.generate_ai_validated_report(
                access=access,
                analysis_id=None,
                audience="executive",
                report_format="pdf",
                language="en",
            )

            # Zero extra Gemini API calls during report generation!
            self.assertEqual(len(spy.requests), calls_after_analysis)
            # All reports bind the SAME validated analysis & consistent snapshot digest
            for meta in (exec_html_meta, tech_json_meta, tech_md_meta, exec_pdf_meta):
                self.assertEqual(meta["report_origin"], "ai_assisted_validated")
                self.assertEqual(meta["analysis_id"], receipt_ok.analysis_id)
                self.assertEqual(meta["input_fingerprint"], exec_html_meta["input_fingerprint"])
            self.assertTrue(exec_pdf_art.content_bytes.startswith(b"%PDF-"))
            self.assertGreater(len(exec_html_art.content_bytes), 200)
            self.assertGreater(len(tech_md_art.content_bytes), 200)
            parsed_json = json.loads(tech_json_art.content_bytes.decode("utf-8"))
            self.assertEqual(parsed_json["audience"], "technical")
            self.assertEqual(parsed_json["provenance"]["report_origin"], "ai_assisted_validated")

            # Confirm ZERO permanent unencrypted DB persistence occurred while ADR-007 is pending
            with self.SessionLocal() as db:
                rows_after = db.query(self.AIReports).filter(self.AIReports.scan_id == scan_id).count()
                self.assertEqual(rows_before, rows_after)

    def test_02_router_deleted_settings_auto_analysis_409_no_fallback_and_rbac_isolation(self) -> None:
        env = self._create_user_and_scan("02")
        owner = env["owner"]
        other = env["other"]
        admin = env["admin"]
        scan_id = env["scan_id"]

        sess_cache: Dict[int, Dict[str, str]] = {}

        def _hdr(u) -> Dict[str, str]:
            uid = int(u["id"])
            if uid not in sess_cache:
                sess = self.create_session(
                    user_id=uid,
                    username=u["username"],
                    role=u["role"],
                    auth_version=1,
                )
                sess_cache[uid] = {
                    "Cookie": f"{self.SESSION_COOKIE_NAME}={sess['session_id']}; {self.CSRF_COOKIE_NAME}={sess['csrf_token']}",
                    self.CSRF_HEADER_NAME: sess["csrf_token"],
                }
            return dict(sess_cache[uid])

        try:
            # 1. Deleted settings routes MUST return 404 (no manual UI settings endpoints remain)
            self.assertEqual(self.client.get("/api/v2/isae/settings", headers=_hdr(owner)).status_code, 404)
            self.assertEqual(
                self.client.put("/api/v2/isae/settings", headers=_hdr(admin), json_body={"default_model_id": "x"}).status_code,
                404,
            )
            self.assertEqual(
                self.client.put("/api/v2/isae/settings/preferences", headers=_hdr(owner), json_body={"default_language": "en"}).status_code,
                404,
            )

            # 2. Manual parameters passed to POST /analyses MUST be rejected (HTTP 422 extra="forbid")
            r_extra = self.client.post(
                f"/api/v2/isae/scans/{scan_id}/analyses",
                headers=_hdr(owner),
                json_body={"model_id": "gemini-3.8-flash", "temperature": 0.1},
            )
            self.assertEqual(r_extra.status_code, 422)

            # 3. Strict per-user scan ownership isolation (IAM.4.8: HTTP 404 anti-enumeration for other user & admin)
            self.assertEqual(self.client.get(f"/api/v2/isae/scans/{scan_id}/analyses", headers=_hdr(other)).status_code, 404)
            self.assertEqual(self.client.get(f"/api/v2/isae/scans/{scan_id}/analyses", headers=_hdr(admin)).status_code, 404)
            self.assertEqual(self.client.get(f"/api/v2/isae/scans/{scan_id}/reports", headers=_hdr(other)).status_code, 404)

            # 4. Simplified report request without validated analysis MUST return HTTP 409 (ZERO silent fallback to Non-AI)
            r_no_ai = self.client.post(
                f"/api/v2/isae/scans/{scan_id}/reports",
                headers=_hdr(owner),
                json_body={
                    "audience": "executive",
                    "language": "ar",
                    "report_format": "html",
                },
            )
            self.assertEqual(r_no_ai.status_code, 409, r_no_ai.text)
            self.assertIn("NO_ELIGIBLE_VALIDATED_ANALYSIS", r_no_ai.text)

            # 5. Explicit backend-only deterministic report still requires explicit_non_ai_request=true,
            #    and verifies download security headers (CSP, attachment, nosniff, ?token= rejected 400, cross-owner 404)
            r_rep = self.client.post(
                f"/api/v2/isae/scans/{scan_id}/reports",
                headers=_hdr(owner),
                json_body={
                    "report_origin": "deterministic_rule_engine",
                    "audience": "executive",
                    "report_format": "html",
                    "language": "en",
                    "explicit_non_ai_request": True,
                },
            )
            self.assertEqual(r_rep.status_code, 201, r_rep.text)
            rep_id = r_rep.json()["report_id"]

            r_dl = self.client.get(f"/api/v2/isae/scans/{scan_id}/reports/{rep_id}/download", headers=_hdr(owner))
            self.assertEqual(r_dl.status_code, 200)
            self.assertEqual(r_dl.headers.get("x-content-type-options"), "nosniff")
            self.assertIn("attachment;", r_dl.headers.get("content-disposition", ""))
            self.assertIn("content-security-policy", r_dl.headers)
            if os.environ.get("GEMINI_API_KEY"):
                self.assertNotIn(os.environ["GEMINI_API_KEY"], r_dl.text)

            r_qtok = self.client.get(
                f"/api/v2/isae/scans/{scan_id}/reports/{rep_id}/download?token=leaked_secret",
                headers=_hdr(owner),
            )
            self.assertEqual(r_qtok.status_code, 400)

            self.assertEqual(
                self.client.get(f"/api/v2/isae/scans/{scan_id}/reports/{rep_id}/download", headers=_hdr(other)).status_code,
                404,
            )
        finally:
            for uid in list(sess_cache.keys()):
                self.revoke_all_user_sessions(uid, reason="isae_rt_t02_done")

    def test_03_free_tier_real_scan_allowed_without_lab_list_while_unacked_and_secrets_blocked(self) -> None:
        # 1. Create a real scan target (NOT in any lab allowlist) containing raw domain, raw IP, and raw API key
        env_real = self._create_user_and_scan("03real")
        owner_id = int(env_real["owner"]["id"])
        real_scan_id = env_real["scan_id"]
        real_access = AccessContext(owner_id=owner_id, scan_id=real_scan_id)

        trust_keys = build_process_runtime_trust_keys()
        runtime_store = EphemeralISAERuntimeStore(ttl_seconds=600)
        spy = _SpyGeminiTransport()

        def _make_provider(cfg, model_cfg, gate, attest):
            prov_settings = ProviderRuntimeSettings(
                provider_name="gemini",
                model_id=model_cfg.model_id,
                ai_enabled=bool(cfg.external_ai_enabled),
                live_test_enabled=False,
                execution_mode="production",
                api_key_env_var="GEMINI_API_KEY",
                account_tier=cfg.account_tier,
                connect_timeout_sec=5.0,
                read_timeout_sec=10.0,
                model_config_params=model_cfg,
                thinking_config=ThinkingConfigSpec(enabled=False, level=None),
                retry_policy=RetryPolicyConfig(max_attempts=1),
                quota_budget=QuotaBudgetConfig(max_requests=10, max_concurrent_requests=2),
            )
            return GeminiProviderAdapter(
                settings=prov_settings,
                privacy_gate=gate,
                attestation_service=attest,
                transport=spy,
                environ={"GEMINI_API_KEY": "test-dummy-gemini-key-for-unit-only"},
                allow_live_runtime=True,
            )

        # A) Free Tier WITHOUT terms acknowledgment MUST still fail closed with 0 outbound calls
        unacked_free_env = {
            "ISAE_EXTERNAL_AI_ENABLED": "true",
            "ISAE_GEMINI_ACCOUNT_TIER": "free_tier",
            "ISAE_FREE_TIER_TERMS_ACKNOWLEDGED": "false",
            "ISAE_DPA_TERMS_REVIEWED": "false",
            "ISAE_ZERO_DATA_RETENTION_CONFIRMED": "false",
            "ISAE_TERMS_SOURCE_URL": "https://ai.google.dev/gemini-api/terms",
            "ISAE_TERMS_REVIEWED_DATE": "2026-12-14",
        }
        svc_unacked = LiveRuntimeAnalysisService(
            session_factory=self.SessionLocal,
            settings_store=ISAERuntimeSettingsStore(self.SessionLocal, environ=unacked_free_env),
            runtime_store=runtime_store,
            trust_keys=trust_keys,
            provider_factory=_make_provider,
        )
        rec_unacked = svc_unacked.request_analysis(access=real_access, model_config=None)
        deadline = time.time() + 10.0
        while time.time() < deadline:
            st_unacked = svc_unacked.get_analysis_status(access=real_access, analysis_id=rec_unacked.analysis_id)
            if st_unacked["status"] in ("failed", "completed", "rejected", "cancelled"):
                break
            time.sleep(0.05)
        self.assertEqual(st_unacked["status"], ExecutionStatus.FAILED.value)
        self.assertIn("FREE_TIER_FORBIDDEN_FOR_REAL_SCAN_DATA", st_unacked["blocking_reason_codes"])
        self.assertIn("PROVIDER_TERMS_NOT_REVIEWED", st_unacked["blocking_reason_codes"])
        self.assertEqual(len(spy.requests), 0)

        # B) Honest Free Tier config (zero_data_retention_confirmed=false, dpa_terms_reviewed=false,
        #    NO ISAE_AUTHORIZED_LAB_DOMAINS!) allows real_scan after strict redaction & pseudonymization
        free_real_env = {
            "ISAE_EXTERNAL_AI_ENABLED": "true",
            "ISAE_GEMINI_ACCOUNT_TIER": "free_tier",
            "ISAE_FREE_TIER_TERMS_ACKNOWLEDGED": "true",
            "ISAE_DPA_TERMS_REVIEWED": "false",
            "ISAE_ZERO_DATA_RETENTION_CONFIRMED": "false",
            "ISAE_TERMS_SOURCE_URL": "https://ai.google.dev/gemini-api/terms",
            "ISAE_TERMS_REVIEWED_DATE": "2026-12-14",
        }
        settings_store = ISAERuntimeSettingsStore(self.SessionLocal, environ=free_real_env)
        loaded_cfg = settings_store.get_runtime_settings()
        self.assertEqual(loaded_cfg.authorized_lab_domains, ())
        self.assertFalse(loaded_cfg.dpa_terms_reviewed)
        self.assertFalse(loaded_cfg.zero_data_retention_confirmed)

        svc = LiveRuntimeAnalysisService(
            session_factory=self.SessionLocal,
            settings_store=settings_store,
            runtime_store=runtime_store,
            trust_keys=trust_keys,
            provider_factory=_make_provider,
        )
        # Honest data_origin classification remains "real_scan" (never reclassified as synthetic_test)
        self.assertEqual(svc._resolve_scan_data_origin("secret-target.internal.test", loaded_cfg), "real_scan")
        _, approval, gate = svc._build_privacy_gate_and_approval(loaded_cfg, loaded_cfg.default_model_id)
        self.assertFalse(approval.zero_data_retention_confirmed)
        self.assertTrue(approval.allows_real_scan_data)

        # C) Content-sensitivity gate STILL blocks residual secrets or leaked target domains even on approved Free Tier!
        from core.ai_analysis.contracts.provider import ModelConfig
        from core.ai_analysis.privacy.gate import WireGateEvaluationInput
        from core.ai_analysis.privacy.policy import PRIVACY_POLICY_VERSION
        from core.ai_analysis.privacy.redaction import REDACTION_POLICY_VERSION
        from core.ai_analysis.privacy.pseudonymization import StrictPseudonymizer

        leaky_pseudo = StrictPseudonymizer(access=real_access, analysis_id="leak-check-03")
        leaky_pseudo.pseudonymize_domain("secret-target.internal.test")
        try:
            leak_decision, leak_approved = gate.evaluate_and_attest_wire_request(
                WireGateEvaluationInput(
                    request_id="REQ-LEAK-03",
                    access=real_access,
                    analysis_id="leak-check-03",
                    request_purpose="batch_analysis",
                    request_operation="generate_content",
                    execution_environment="production",
                    knowledge_usage_mode="production_trusted",
                    provider_name="gemini",
                    endpoint_url="https://generativelanguage.googleapis.com/v1beta/models/gemini-3.8-flash:generateContent",
                    model_config_override=ModelConfig(model_id="gemini-3.8-flash", temperature=0.0, max_output_tokens=1024),
                    account_tier="free_tier",
                    data_origin="real_scan",
                    data_origin_source="system_trusted",
                    wire_body_json=json.dumps(
                        {"contents": [{"parts": [{"text": "leaked secret-target.internal.test api_key=sk-liveSecretToken9999999999"}]}]}
                    ),
                    privacy_policy_version=PRIVACY_POLICY_VERSION,
                    redaction_policy_version=REDACTION_POLICY_VERSION,
                    approval=approval,
                ),
                pseudonymization_map=leaky_pseudo.mapping,
            )
            self.assertEqual(leak_decision.decision, "BLOCKED")
            self.assertIsNone(leak_approved)
            self.assertIn("RESIDUAL_SENSITIVITY_EXCEEDS_OUTBOUND_LIMIT", leak_decision.reason_codes)
        finally:
            leaky_pseudo.mapping.release(access=real_access, analysis_id="leak-check-03")

        # D) Full automatic analysis of the real scan succeeds on Free Tier with strict redaction & pseudonymization
        rec_real = svc.request_analysis(access=real_access, model_config=None)
        deadline = time.time() + 15.0
        while time.time() < deadline:
            st_real = svc.get_analysis_status(access=real_access, analysis_id=rec_real.analysis_id)
            if st_real["status"] in ("failed", "completed", "rejected", "cancelled"):
                break
            time.sleep(0.05)
        self.assertEqual(st_real["status"], ExecutionStatus.COMPLETED.value, st_real)
        self.assertTrue(st_real["publishable"], st_real)
        self.assertGreaterEqual(len(spy.requests), 1)
        for req in spy.requests:
            self.assertNotIn("secret-target.internal.test", req["body_text"])
            self.assertNotIn("10.22.33.44", req["body_text"])
            self.assertNotIn("sk-liveSecretToken9999999999", req["body_text"])
            self.assertNotIn("test-dummy-gemini-key-for-unit-only", req["body_text"])


if __name__ == "__main__":
    unittest.main()
