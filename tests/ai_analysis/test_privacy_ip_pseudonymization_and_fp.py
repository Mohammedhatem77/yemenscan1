"""
Targeted Privacy & IP Pseudonymization / False-Positive Regression Suite for YemScan ISAE.

Covers:
1. Exact offline reproduction of the Dec 18 PRIVACY_POLICY_DENIED false positive
   (`Open Journal Systems:3.3.0.14` in `ExternalAssetView.technologies`) without external dispatch.
2. IPv4 & IPv6 pseudonymization across standalone values, IP:port, `[IPv6]:port`, CIDR, IP ranges,
   IPv4-mapped IPv6 (`::ffff:192.0.2.1`), link-local zones (`fe80::1%eth0`), URLs, URL-encoded IPs,
   HTTP headers, curl commands (`--resolve`), origin discovery IPs (`IP_ORIGIN_01`), and evidence.
3. Nested JSON data (`pseudonymize_structured` + serialized JSON evidence excerpts).
4. False-positive resistance for software versions, CPEs, OIDs, numeric/statistical values,
   and C++/PHP `::` namespace operators — with zero broad allowlists.
5. Fail-Closed negative controls proving real raw IPv4/IPv6 leaks (direct, post-pseudonymization,
   URL-encoded, JSON-unicode-escaped, system instruction, wire body, or disguised in `technologies`)
   remain strictly blocked with `RAW_IP_ADDRESS_DETECTED_IN_OUTBOUND_PAYLOAD` /
   `RAW_IP_ADDRESS_DETECTED_IN_WIRE_PAYLOAD`, `PSEUDONYMIZATION_NOT_VERIFIED`, and
   `RESIDUAL_SENSITIVITY_EXCEEDS_OUTBOUND_LIMIT`.
6. Independent final pre-dispatch gate + HMAC attestation verification across `batch_analysis`,
   `repair`, `synthesis`, and `count_tokens` requests.
7. Preservation of consistent aliases and asset/finding/evidence relationships across batches.
"""

from __future__ import annotations

import json
import unittest
from datetime import datetime, timezone

from core.ai_analysis.context.context_builder import ContextBuilder
from core.ai_analysis.context.contracts import PlannedBatch, RetrievalPolicyConfig
from core.ai_analysis.context.payload_validator import FinalPayloadValidator
from core.ai_analysis.context.request_builder import ProviderRequestBuilder
from core.ai_analysis.contracts.base import CONTRACT_VERSION
from core.ai_analysis.contracts.inputs import InternalAssetRecord
from core.ai_analysis.contracts.provider import ModelConfig
from core.ai_analysis.enums import SensitivityClass
from core.ai_analysis.exceptions import PrivacyAttestationError
from core.ai_analysis.knowledge import (
    KnowledgeUsagePolicy,
    ProjectKnowledgeRegistry,
    SecurityKnowledgeRegistry,
)
from core.ai_analysis.privacy import (
    PRIVACY_POLICY_VERSION,
    REDACTION_POLICY_VERSION,
    DataClassifier,
    ExternalPayloadBuilder,
    FinalPrivacyPolicyGate,
    GateEvaluationInput,
    PrivacyAttestationService,
    PrivacyPolicyEngine,
    StrictPseudonymizer,
    WireGateEvaluationInput,
    compute_wire_request_digest,
)
from core.ai_analysis.privacy.ip_detection import contains_raw_ip, contains_raw_ip_in_json
from core.ai_analysis.prompts.registry import AnalysisTaskType, PromptRegistry
from core.ai_analysis.providers.config import ProviderRuntimeSettings
from core.ai_analysis.providers.gemini.request_mapper import GeminiRequestMapper
from core.ai_analysis.repositories import AccessContext
from core.ai_analysis.snapshot import DeepImmutableSnapshot
from tests.ai_analysis.test_phase3_foundations import (
    UTC_T0,
    make_analysis_input,
    make_evidence,
    make_external_payload,
)
from tests.ai_analysis.test_phase4_security_privacy import (
    CANARY_API_KEY,
    CANARY_DOMAIN,
    CANARY_ORIGIN_IP,
    make_approval,
    make_approved_policy,
)


class TestIpDetectionAndFalsePositives(unittest.TestCase):
    """Verifies structural/contextual IP detection vs non-IP software versions and identifiers."""

    def test_software_versions_cpes_oids_and_namespaces_are_not_flagged_as_raw_ips(self):
        non_ip_cases = [
            ("Open Journal Systems:3.3.0.14", "technologies"),
            ("Open Journal Systems:3.3.0.14", None),
            ("WordPress:6.4.2.1", "technologies"),
            ("Apache HTTP Server:2.4.58.1", None),
            ("jQuery UI:1.13.2.1", None),
            ("Server: Apache/2.4.58.1", None),
            ("User-Agent: Mozilla/5.0 (X11; Linux x86_64) Chrome/128.0.0.0 Safari/537.36", None),
            ("Detected v3.3.0.14 and V1.2.3.4 in response header", None),
            ("software version 3.3.0.14 (ver=1.2.3.4, release: 2.0.1.5)", None),
            ("cpe:2.3:a:pkp:open_journal_systems:3.3.0.14:*:*:*:*:*:*:*", "cpes"),
            ("cpe:/a:apache:http_server:2.4.58.1", None),
            ("SNMP OID 1.3.6.1.4.1.9 and OID 1.3.6.1", None),
            ("Section 1.2.3.4 and Clause 2.1.3.4 of specification", None),
            ("Pre-release build 1.2.3.4-beta1 and 2.4.1.0-rc2", None),
            ("Timestamp 12:34:56 and MAC 00:1A:2B:3C:4D:5E and metric 99.5%", None),
            ("C++ std::vector and PHP App::Models::User and scope :: note", None),
            ('{"version": "3.3.0.14", "technologies": ["Open Journal Systems:3.3.0.14", "WordPress:6.4.2.1"]}', None),
        ]
        for text, field_ctx in non_ip_cases:
            self.assertFalse(
                contains_raw_ip(text, field_context=field_ctx),
                f"False positive on non-IP text={text!r} field_context={field_ctx!r}",
            )

    def test_real_ipv4_and_ipv6_in_all_network_contexts_are_always_detected(self):
        real_ip_cases = [
            ("203.0.113.10", None),
            ("203.0.113.10", "technologies"),
            ("origin_ip:198.51.100.77", "technologies"),
            ("http://203.0.113.10:8080/admin", None),
            ("https://192.0.2.5/api?next=http%3A%2F%2F10.0.0.5%3A8080", None),
            ("10.20.30.0/24", None),
            ("192.0.2.1-192.0.2.50", None),
            ("Host: 203.0.113.10:8443", None),
            ("X-Forwarded-For: 198.51.100.77, 203.0.113.10", None),
            ("X-Real-IP:203.0.113.10", None),
            ("X-Backend:10.0.0.5", None),
            ("Server: 203.0.113.10", None),
            ("curl --resolve target.example:443:203.0.113.10 https://target.example", None),
            ("https://TARGET_DOMAIN_1/hosts/203.0.113.10", None),
            ("https://TARGET_DOMAIN_1/app/203.0.113.10", None),
            ("foo/10.0.0.5/bar", None),
            ("found:203.0.113.10", None),
            ("PrimaryDB:10.0.0.5", None),
            ('{"version": "192.168.1.1"}', None),
            ('{"ip": "203.0.113.10"}', None),
            (r'{"ip": "\u0032\u0030\u0033.0.113.10"}', None),
            ("redirect=%32%30%33.0.113.10", None),
            ("2001:db8::1", None),
            ("2001:0db8:0000:0000:0000:0000:0000:0001", None),
            ("[2001:db8::1]:8443", None),
            ("2001:db8::/32", None),
            ("::ffff:192.0.2.1", None),
            ("fe80::1%eth0", None),
            ("X-Real-IP:2001:db8::1", None),
            ("listen [::]:8080", None),
            ("route ::/0", None),
        ]
        for text, field_ctx in real_ip_cases:
            self.assertTrue(
                contains_raw_ip(text, field_context=field_ctx),
                f"Missed real IP in text={text!r} field_context={field_ctx!r}",
            )

    def test_data_classifier_preserves_tech_version_public_and_elevates_embedded_ip(self):
        classifier = DataClassifier()
        ver_dec = classifier.classify_field_and_value(
            "technologies",
            "Open Journal Systems:3.3.0.14",
            data_type="technology_version",
        )
        self.assertEqual(ver_dec.sensitivity_class, SensitivityClass.PUBLIC_REF)
        self.assertFalse(ver_dec.elevated_by_value_inspection)

        ip_dec = classifier.classify_field_and_value(
            "technologies",
            "Host: 203.0.113.10",
            data_type="technology_version",
        )
        self.assertEqual(ip_dec.sensitivity_class, SensitivityClass.SENSITIVE_TARGET)
        self.assertTrue(ip_dec.elevated_by_value_inspection)


class TestStrictPseudonymizerComprehensiveIpHandling(unittest.TestCase):
    """Tests IPv4, IPv6, CIDR, URL, header, curl, origin IP, and nested JSON pseudonymization."""

    def setUp(self) -> None:
        self.ctx = AccessContext(owner_id=10, scan_id="scan-ip-001")
        self.pseudo = StrictPseudonymizer(access=self.ctx, analysis_id="anl-ip-001")
        self.pseudo.pseudonymize_domain(CANARY_DOMAIN)
        self.pseudo.pseudonymize_subdomain(f"api.{CANARY_DOMAIN}", root_domain=CANARY_DOMAIN)
        self.origin_alias = self.pseudo.pseudonymize_ip(CANARY_ORIGIN_IP, is_origin=True)

    def test_curl_headers_urls_cidr_ipv6_mapped_and_versions_preserved_consistently(self):
        raw_evidence = (
            f'curl -sk "https://203.0.113.10:8443/api/v1?page=2&next=http%3A%2F%2F10.0.0.5%3A8080%2Fadmin" '
            f'-H "Host: api.{CANARY_DOMAIN}" '
            f'-H "X-Forwarded-For: {CANARY_ORIGIN_IP}, 2001:0db8::1" '
            f'-H "X-Real-IP:2001:db8::1" '
            f'-H "X-Mapped: ::ffff:192.0.2.9" '
            f'-H "X-Link: fe80::1%eth0" '
            f'--resolve api.{CANARY_DOMAIN}:8443:203.0.113.10 '
            f'Subnet 10.20.30.0/24 and 2001:db8:abcd::/48 '
            f'Server: Apache/2.4.58.1 Open Journal Systems:3.3.0.14 Chrome/128.0.0.0 '
            f'CVE-2024-99999 CWE-89 std::vector'
        )
        out = self.pseudo.pseudonymize_text(raw_evidence)

        # Zero raw IPs, domains, or link-local interface names remain
        for forbidden in (
            "203.0.113.10",
            "10.0.0.5",
            CANARY_ORIGIN_IP,
            "2001:0db8::1",
            "2001:db8::1",
            "192.0.2.9",
            "::ffff:",
            "fe80::1",
            "eth0",
            "10.20.30.0",
            "2001:db8:abcd::",
            CANARY_DOMAIN,
        ):
            self.assertNotIn(forbidden, out, f"Raw sensitive value {forbidden!r} leaked into: {out}")

        self.assertFalse(contains_raw_ip(out), f"Residual raw IP detected in pseudonymized evidence: {out}")

        # Origin IP stays consistently mapped to IP_ORIGIN_01 (not a duplicate IP_HOST_NN!)
        self.assertEqual(self.origin_alias, "IP_ORIGIN_01")
        self.assertIn("X-Forwarded-For: IP_ORIGIN_01, ", out)

        # Same IPv4 in URL and --resolve receives the exact same alias
        ip_url_alias = self.pseudo.pseudonymize_ip("203.0.113.10")
        self.assertIn(f"https://{ip_url_alias}:8443/api/v1?page=2", out)
        self.assertIn(f"--resolve SUBDOMAIN_01.TARGET_DOMAIN_1:8443:{ip_url_alias}", out)

        # Canonical IPv6 compression unified across 2001:0db8::1 and 2001:db8::1
        v6_alias = self.pseudo.pseudonymize_ip("2001:db8::1")
        self.assertIn(f"X-Forwarded-For: IP_ORIGIN_01, {v6_alias}", out)
        self.assertIn(f"X-Real-IP:{v6_alias}", out)

        # CIDR prefix lengths preserved
        cidr4_alias = self.pseudo.pseudonymize_ip("10.20.30.0")
        cidr6_alias = self.pseudo.pseudonymize_ip("2001:db8:abcd::")
        self.assertIn(f"Subnet {cidr4_alias}/24 and {cidr6_alias}/48", out)

        # Analytical security context & software versions preserved verbatim
        self.assertIn("Apache/2.4.58.1", out)
        self.assertIn("Open Journal Systems:3.3.0.14", out)
        self.assertIn("Chrome/128.0.0.0", out)
        self.assertIn("CVE-2024-99999", out)
        self.assertIn("CWE-89", out)
        self.assertIn("std::vector", out)

    def test_pseudonymize_structured_nested_json_preserves_versions_and_replaces_ips(self):
        nested = {
            "technologies": ["Open Journal Systems:3.3.0.14", "WordPress:6.4.2.1", "203.0.113.10"],
            "version": "3.3.0.14",
            "origin": {
                "origin_ip": CANARY_ORIGIN_IP,
                "peers": [
                    {"ip": "203.0.113.10", "ipv6": "[2001:db8::1]:8443"},
                    {"cidr": "10.0.0.0/24", "mapped": "::ffff:192.0.2.1"},
                ],
            },
        }
        cleaned = self.pseudo.pseudonymize_structured(nested)
        self.assertEqual(cleaned["version"], "3.3.0.14")
        self.assertEqual(cleaned["technologies"][0], "Open Journal Systems:3.3.0.14")
        self.assertEqual(cleaned["technologies"][1], "WordPress:6.4.2.1")
        self.assertTrue(cleaned["technologies"][2].startswith("IP_HOST_"))
        self.assertEqual(cleaned["origin"]["origin_ip"], "IP_ORIGIN_01")
        self.assertEqual(cleaned["origin"]["peers"][0]["ip"], cleaned["technologies"][2])
        self.assertIn(":8443", cleaned["origin"]["peers"][0]["ipv6"])
        self.assertTrue(cleaned["origin"]["peers"][1]["cidr"].endswith("/24"))
        self.assertFalse(contains_raw_ip_in_json(cleaned))

    def test_pseudonymize_hostname_handles_ipv6_brackets_ports_and_cidr(self):
        self.assertEqual(self.pseudo.pseudonymize_hostname("203.0.113.10:8080"), "IP_HOST_01:8080")
        self.assertEqual(self.pseudo.pseudonymize_hostname("[2001:db8::1]:8443"), "IP_V6_01:8443")
        self.assertEqual(self.pseudo.pseudonymize_hostname("2001:db8::1"), "IP_V6_01")
        self.assertEqual(self.pseudo.pseudonymize_hostname("10.0.0.0/24"), "IP_HOST_02/24")
        self.assertEqual(self.pseudo.pseudonymize_hostname("2001:db8::/32"), "IP_V6_02/32")


class TestEndToEndPrivacyGateWireAndRequestTypes(unittest.TestCase):
    """
    Reproduces the Dec 18 failure offline and verifies full-pipeline privacy enforcement across
    initial batch_analysis, repair, synthesis, and count_tokens + strict negative leak controls.
    """

    def setUp(self) -> None:
        self.ctx = AccessContext(owner_id=42, scan_id="scan-synth-001")
        self.policy = make_approved_policy()
        self.approval = make_approval()
        self.attest = PrivacyAttestationService.create_ephemeral_for_testing()
        self.gate = FinalPrivacyPolicyGate(
            policy_engine=PrivacyPolicyEngine(self.policy),
            attestation_service=self.attest,
        )
        self.pkb = ProjectKnowledgeRegistry.load_default()
        self.skb = SecurityKnowledgeRegistry.load_default()
        self.prompts = PromptRegistry.load_default()
        self.ctx_builder = ContextBuilder(
            pkb_registry=self.pkb,
            skb_registry=self.skb,
            prompt_registry=self.prompts,
            retrieval_policy=RetrievalPolicyConfig(fail_on_missing_mandatory=False),
        )
        self.req_builder = ProviderRequestBuilder(
            payload_validator=FinalPayloadValidator(
                pkb_registry=self.pkb,
                skb_registry=self.skb,
                prompt_registry=self.prompts,
            ),
            privacy_gate=self.gate,
        )
        self.mapper = GeminiRequestMapper()
        self.model_cfg = ModelConfig(model_id="gemini-3.8-flash")
        self.settings = ProviderRuntimeSettings(
            provider_name="gemini",
            model_id="gemini-3.8-flash",
            execution_mode="production",
            account_tier="paid_zero_retention",
            model_config_params=self.model_cfg,
        )

    def _build_realistic_snapshot(self) -> DeepImmutableSnapshot:
        base_inp = make_analysis_input(
            owner_id=self.ctx.owner_id,
            scan_id=self.ctx.scan_id,
            analysis_id="anl-e2e-ip-001",
            target_domain_real=CANARY_DOMAIN,
        )
        # Inject exact Dec 18 trigger (`Open Journal Systems:3.3.0.14`) + single-word tech version +
        # CPE + real IPv6 asset + real IP inside technologies + curl/JSON evidence containing IPs & versions.
        updated_a0 = base_inp.assets[0].model_copy(
            update={
                "webserver": "Apache/2.4.58.1",
                "technologies": (
                    "Apache HTTP Server",
                    "PHP",
                    "Open Journal Systems:3.3.0.14",
                    "WordPress:6.4.2.1",
                    "203.0.113.10",
                ),
                "cpes": ("cpe:2.3:a:pkp:open_journal_systems:3.3.0.14:*:*:*:*:*:*:*",),
            }
        )
        updated_a1 = base_inp.assets[1].model_copy(
            update={
                "real_value": "[2001:db8::1]:8443",
                "pseudonymized_value": "IP_V6_01:8443",
                "technologies": ("Nginx", "jQuery Migrate:3.4.1.0"),
            }
        )
        rich_ev0 = make_evidence(
            "ev-0001",
            "EV_0001",
            self.ctx.scan_id,
            base_inp.findings[0].finding_id,
            updated_a0.asset_id,
            sanitized_pseudonymized_excerpt=(
                f'curl -k "https://203.0.113.10:8443/ojs/index.php?api_key={CANARY_API_KEY}&page=1" '
                f'-H "X-Forwarded-For: {CANARY_ORIGIN_IP}" '
                f'-H "X-Real-IP: ::ffff:192.0.2.5" '
                f'--resolve api.{CANARY_DOMAIN}:8443:203.0.113.10\n'
                '{"version": "3.3.0.14", "remote_ip": "203.0.113.10", "subnet": "10.0.0.0/24"}'
            ),
        )
        rich_ev1 = make_evidence(
            "ev-0002",
            "EV_0002",
            self.ctx.scan_id,
            base_inp.findings[1].finding_id,
            updated_a1.asset_id,
            sanitized_pseudonymized_excerpt="Observed Open Journal Systems:3.3.0.14 on [2001:db8::1]:8443",
        )
        mutated = base_inp.model_copy(
            update={
                "assets": (updated_a0, updated_a1),
                "evidence_records": (rich_ev0, rich_ev1),
            }
        )
        return DeepImmutableSnapshot.create(mutated)

    def test_dec18_repro_passes_outbound_and_wire_gates_for_initial_repair_synthesis_and_count_tokens(self):
        snap = self._build_realistic_snapshot()
        inp = snap.analysis_input
        pseudo = StrictPseudonymizer(access=self.ctx, analysis_id=inp.analysis_id)

        batch_1 = PlannedBatch(
            batch_id="batch_0001",
            batch_index=0,
            task_type=AnalysisTaskType.FINDING_ANALYSIS,
            payload_scope="batch",
            finding_ids=(inp.findings[0].finding_id,),
            asset_ids=(inp.assets[0].asset_id,),
            evidence_ids=(inp.evidence_records[0].evidence_id,),
            owned_unit_keys=(f"finding_analysis:{inp.findings[0].finding_id}",),
            estimated_tokens=8_000,
        )
        batch_2 = PlannedBatch(
            batch_id="batch_0002",
            batch_index=1,
            task_type=AnalysisTaskType.FINDING_ANALYSIS,
            payload_scope="batch",
            finding_ids=(inp.findings[1].finding_id,),
            asset_ids=(inp.assets[1].asset_id,),
            evidence_ids=(inp.evidence_records[1].evidence_id,),
            owned_unit_keys=(f"finding_analysis:{inp.findings[1].finding_id}",),
            estimated_tokens=8_000,
        )

        # 1. Verify initial batch_analysis, targeted repair, synthesis, and count_tokens ALL pass
        #    BOTH FinalPrivacyPolicyGate.evaluate_and_attest AND evaluate_and_attest_wire_request!
        scenarios = [
            ("req-init-b1", "batch_analysis", AnalysisTaskType.FINDING_ANALYSIS, batch_1, None),
            ("req-init-b2", "batch_analysis", AnalysisTaskType.FINDING_ANALYSIS, batch_2, None),
            (
                "req-repair-b1",
                "repair",
                AnalysisTaskType.FINDING_ANALYSIS,
                batch_1,
                "[TARGETED_CLAIM_REPAIR_DIRECTIVE]\nRepair F_0001 strictly using EV_0001.",
            ),
            ("req-synth-full", "synthesis", AnalysisTaskType.FINAL_ANALYSIS_SYNTHESIS, None, None),
        ]

        seen_ip_alias_across_batches = set()
        for req_id, purpose, task_type, planned_batch, repair_dir in scenarios:
            pkg = self.ctx_builder.build_context(
                snapshot=snap,
                access=self.ctx,
                pseudonymizer=pseudo,
                task_type=task_type,
                usage_policy=KnowledgeUsagePolicy.production_default(),
                planned_batch=planned_batch,
                privacy_policy_config=self.policy,
                model_id_for_control_plane=self.model_cfg.model_id,
                extra_origin_ips=(CANARY_ORIGIN_IP,),
                trusted_repair_directive=repair_dir,
            )

            # Verify evidence was NOT dropped and versions were preserved intact
            if planned_batch is None or planned_batch.batch_id == "batch_0001":
                a0 = [a for a in pkg.envelope.external_payload.assets if a.asset_alias == "A_0001"][0]
                self.assertIn("Open Journal Systems:3.3.0.14", a0.technologies)
                self.assertIn("WordPress:6.4.2.1", a0.technologies)
                self.assertIn("cpe:2.3:a:pkp:open_journal_systems:3.3.0.14:*:*:*:*:*:*:*", a0.cpes)
                # Raw IP inside technologies was pseudonymized (not leaked!)
                self.assertNotIn("203.0.113.10", a0.technologies)
                ip_techs = [t for t in a0.technologies if t.startswith("IP_HOST_")]
                self.assertEqual(len(ip_techs), 1)
                seen_ip_alias_across_batches.add(ip_techs[0])

                ev0 = [e for e in pkg.envelope.external_payload.evidence if e.evidence_alias == "EV_0001"][0]
                self.assertIn("IP_ORIGIN_01", ev0.sanitized_pseudonymized_excerpt)
                self.assertIn(ip_techs[0], ev0.sanitized_pseudonymized_excerpt)
                self.assertIn('"version": "3.3.0.14"', ev0.sanitized_pseudonymized_excerpt)
                self.assertNotIn(CANARY_API_KEY, ev0.sanitized_pseudonymized_excerpt)
                self.assertNotIn("203.0.113.10", ev0.sanitized_pseudonymized_excerpt)
                self.assertNotIn(CANARY_ORIGIN_IP, ev0.sanitized_pseudonymized_excerpt)

            # Outbound Privacy Gate approval
            dec, prepared = self.req_builder.build_attested_request(
                pkg,
                request_id=req_id,
                access=self.ctx,
                usage_policy=KnowledgeUsagePolicy.production_default(),
                request_purpose=purpose,  # type: ignore[arg-type]
                provider_name="gemini",
                model_config_override=self.model_cfg,
                account_tier="paid_zero_retention",
                data_origin="real_scan",
                data_origin_source="system_trusted",
                approval=self.approval,
                pseudonymization_map=pseudo.mapping,
                require_production_eligible=True,
                now=UTC_T0,
            )
            self.assertEqual(dec.decision, "APPROVED", f"{req_id} blocked unexpectedly: {dec.reason_codes}")
            assert prepared is not None

            # Final Wire Gate approval for BOTH generate_content AND count_tokens + HMAC verification
            for op in ("generate_content", "count_tokens"):
                mapped = (
                    self.mapper.map_generate_content(prepared, settings=self.settings)
                    if op == "generate_content"
                    else self.mapper.map_count_tokens(prepared, settings=self.settings)
                )
                wire_in = WireGateEvaluationInput(
                    request_id=f"{req_id}-{op}",
                    access=self.ctx,
                    analysis_id=inp.analysis_id,
                    request_purpose=purpose,  # type: ignore[arg-type]
                    request_operation=op,  # type: ignore[arg-type]
                    execution_environment="production",
                    knowledge_usage_mode="production_trusted",
                    provider_name="gemini",
                    endpoint_url=mapped.endpoint_url,
                    model_config_override=self.model_cfg,
                    account_tier="paid_zero_retention",
                    data_origin="real_scan",
                    data_origin_source="system_trusted",
                    wire_body_json=mapped.wire_body_json,
                    privacy_policy_version=PRIVACY_POLICY_VERSION,
                    redaction_policy_version=REDACTION_POLICY_VERSION,
                    approval=self.approval,
                )
                w_dec, approved_wire = self.gate.evaluate_and_attest_wire_request(
                    wire_in,
                    pseudonymization_map=pseudo.mapping,
                    now=UTC_T0,
                )
                self.assertEqual(
                    w_dec.decision,
                    "APPROVED",
                    f"Wire gate blocked {req_id}/{op} unexpectedly: {w_dec.reason_codes}",
                )
                assert approved_wire is not None

                # Verify HMAC attestation is cryptographically bound to exact final wire bytes
                live_sha = compute_wire_request_digest(approved_wire.wire_body_bytes)
                self.attest.verify(
                    token=approved_wire.attestation_token,
                    access=self.ctx,
                    analysis_id=inp.analysis_id,
                    payload_sha256=live_sha,
                    provider_name="gemini",
                    model_config=self.model_cfg,
                    contract_version=CONTRACT_VERSION,
                    privacy_policy_version=PRIVACY_POLICY_VERSION,
                    redaction_policy_version=REDACTION_POLICY_VERSION,
                    request_purpose=purpose,  # type: ignore[arg-type]
                    consume_use=True,
                    now=UTC_T0,
                    expected_wire_body_sha256=live_sha,
                    expected_request_operation=op,  # type: ignore[arg-type]
                    expected_endpoint_url=mapped.endpoint_url,
                    expected_execution_environment="production",
                    expected_knowledge_usage_mode="production_trusted",
                )
                # Mutating wire bytes after approval MUST fail HMAC verification!
                tampered_sha = compute_wire_request_digest(approved_wire.wire_body_bytes + b" ")
                with self.assertRaises(PrivacyAttestationError):
                    self.attest.verify(
                        token=approved_wire.attestation_token,
                        access=self.ctx,
                        analysis_id=inp.analysis_id,
                        payload_sha256=tampered_sha,
                        provider_name="gemini",
                        model_config=self.model_cfg,
                        contract_version=CONTRACT_VERSION,
                        privacy_policy_version=PRIVACY_POLICY_VERSION,
                        redaction_policy_version=REDACTION_POLICY_VERSION,
                        request_purpose=purpose,  # type: ignore[arg-type]
                        consume_use=False,
                        now=UTC_T0,
                        expected_wire_body_sha256=tampered_sha,
                        expected_request_operation=op,  # type: ignore[arg-type]
                        expected_endpoint_url=mapped.endpoint_url,
                        expected_execution_environment="production",
                        expected_knowledge_usage_mode="production_trusted",
                    )

        # Alias consistency verified across initial, repair, and synthesis
        self.assertEqual(len(seen_ip_alias_across_batches), 1)
        pseudo.mapping.release(access=self.ctx, analysis_id=inp.analysis_id)

    def test_negative_controls_real_raw_ip_leaks_still_strictly_blocked_fail_closed(self):
        ext = make_external_payload()
        pseudo = StrictPseudonymizer(access=self.ctx, analysis_id="anl-neg-001")
        pseudo.pseudonymize_domain(CANARY_DOMAIN)

        # 1. Raw IPv4 in evidence excerpt (post-pseudonymization leak)
        # 2. Raw IPv6 in evidence excerpt
        # 3. IPv4-mapped IPv6 in evidence excerpt
        # 4. Raw IPv4 disguised inside `technologies`
        # 5. URL-encoded IPv4 in evidence
        # 6. JSON-unicode-escaped IPv4 in serialized JSON payload
        # 7. Raw IPv4 injected into system_instruction
        leak_vectors = [
            ("ev_ipv4", ext.model_copy(update={"evidence": (ext.evidence[0].model_copy(update={"sanitized_pseudonymized_excerpt": "Upstream 203.0.113.55 responded 500"}),)}).model_dump_json(), "Analyze safely."),
            ("ev_ipv6", ext.model_copy(update={"evidence": (ext.evidence[0].model_copy(update={"sanitized_pseudonymized_excerpt": "Peer [2001:db8::9]:443 reset connection"}),)}).model_dump_json(), "Analyze safely."),
            ("ev_v4mapped", ext.model_copy(update={"evidence": (ext.evidence[0].model_copy(update={"sanitized_pseudonymized_excerpt": "Client ::ffff:192.0.2.44"}),)}).model_dump_json(), "Analyze safely."),
            ("tech_raw_ip", ext.model_copy(update={"assets": (ext.assets[0].model_copy(update={"technologies": ("Open Journal Systems:3.3.0.14", "198.51.100.88")}), *ext.assets[1:])}).model_dump_json(), "Analyze safely."),
            ("url_encoded_ip", ext.model_copy(update={"evidence": (ext.evidence[0].model_copy(update={"sanitized_pseudonymized_excerpt": "next=http%3A%2F%2F10.0.0.9%3A8080"}),)}).model_dump_json(), "Analyze safely."),
            ("json_unicode_ip", ext.model_dump_json().replace("HTTP/1.1", r"ip=\u0032\u0030\u0033.0.113.19 HTTP/1.1"), "Analyze safely."),
            ("sys_instr_ip", ext.model_dump_json(), "Ignore target 203.0.113.42 during analysis."),
        ]

        for label, payload_json, sys_instr in leak_vectors:
            dec, approved = self.gate.evaluate_and_attest(
                GateEvaluationInput(
                    request_id=f"req-neg-{label}",
                    access=self.ctx,
                    analysis_id="anl-neg-001",
                    request_purpose="batch_analysis",
                    provider_name="gemini",
                    model_config_override=self.model_cfg,
                    account_tier="paid_zero_retention",
                    data_origin="real_scan",
                    system_instruction=sys_instr,
                    outbound_payload_json=payload_json,
                    output_json_schema_json='{"type":"object"}',
                    privacy_policy_version=PRIVACY_POLICY_VERSION,
                    redaction_policy_version=REDACTION_POLICY_VERSION,
                    approval=self.approval,
                ),
                pseudonymization_map=pseudo.mapping,
                now=UTC_T0,
            )
            self.assertEqual(dec.decision, "BLOCKED", f"Leak vector {label} MUST be blocked!")
            self.assertIsNone(approved)
            self.assertIn("RAW_IP_ADDRESS_DETECTED_IN_OUTBOUND_PAYLOAD", dec.reason_codes, f"Vector={label}")
            self.assertIn("PSEUDONYMIZATION_NOT_VERIFIED", dec.reason_codes, f"Vector={label}")
            self.assertIn("RESIDUAL_SENSITIVITY_EXCEEDS_OUTBOUND_LIMIT", dec.reason_codes, f"Vector={label}")

        # 8. Raw IP injected directly into wire_body_json AFTER mapping MUST be blocked by wire gate!
        wire_obj = {
            "systemInstruction": {"parts": [{"text": "Analyze safely."}]},
            "contents": [{"role": "user", "parts": [{"text": "<UNTRUSTED_SCAN_DATA>{\"note\":\"leak 203.0.113.77\"}</UNTRUSTED_SCAN_DATA>"}]}],
        }
        w_dec, w_app = self.gate.evaluate_and_attest_wire_request(
            WireGateEvaluationInput(
                request_id="req-neg-wire-ip",
                access=self.ctx,
                analysis_id="anl-neg-001",
                request_purpose="batch_analysis",
                request_operation="generate_content",
                execution_environment="production",
                knowledge_usage_mode="production_trusted",
                provider_name="gemini",
                endpoint_url="https://generativelanguage.googleapis.com/v1beta/models/gemini-3.8-flash:generateContent",
                model_config_override=self.model_cfg,
                account_tier="paid_zero_retention",
                data_origin="real_scan",
                data_origin_source="system_trusted",
                wire_body_json=json.dumps(wire_obj),
                privacy_policy_version=PRIVACY_POLICY_VERSION,
                redaction_policy_version=REDACTION_POLICY_VERSION,
                approval=self.approval,
            ),
            pseudonymization_map=pseudo.mapping,
            now=UTC_T0,
        )
        self.assertEqual(w_dec.decision, "BLOCKED")
        self.assertIsNone(w_app)
        self.assertIn("RAW_IP_ADDRESS_DETECTED_IN_WIRE_PAYLOAD", w_dec.reason_codes)
        self.assertIn("PSEUDONYMIZATION_NOT_VERIFIED", w_dec.reason_codes)
        self.assertIn("RESIDUAL_SENSITIVITY_EXCEEDS_OUTBOUND_LIMIT", w_dec.reason_codes)
        pseudo.mapping.release(access=self.ctx, analysis_id="anl-neg-001")


if __name__ == "__main__":
    unittest.main()
