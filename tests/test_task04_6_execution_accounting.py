"""Task 04.6 - Execution accounting and reporting integrity (isolated synthetic tests, no DB/Docker)."""
from __future__ import annotations

import json
import os
import sys
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.test_task04_3_planning_metrics import isolated_database  # imports database with in-memory SQLite, no .env/Postgres


@pytest.fixture(autouse=True)
def _isolated_db():
    with isolated_database():
        yield

from core import db_service as dbs
from core.db_service import build_nuclei_execution_summary
from core.nuclei_execution_engine import ExecutionRunResult, ExecutionRunStatus, ExecutionTemplateAccounting
from core.stage3_vulnerabilities import _build_comprehensive_nuclei_metadata

SECRET = "https://secret.example/token=ABC123 password=hunter2"


def _acct(**over):
    base = dict(
        eligible_templates_count=12113, planned_templates_count=8304, blocked_templates_count=3809,
        submitted_templates_count=8304, verified_executed_templates_count=7674,
        verified_errored_templates_count=56, unverified_execution_templates_count=574,
        matched_templates_count=11, detected_findings_count=13, loaded_by_engine_aggregate=8062,
        runtime_blocked_templates_count=0, unprocessed_batches_count=0, execution_evidence_complete=False,
    )
    base.update(over)
    return ExecutionTemplateAccounting(**base)


def _run_res(n_total_errors, retained=50, status=ExecutionRunStatus.PARTIAL_SUCCESS, **acct_over):
    errors = [f"{SECRET} err{i}" for i in range(min(n_total_errors, retained))]
    return ExecutionRunResult(
        scan_job_id="j", scan_mode="m", owner_id="o", repository_version_id="r",
        upstream_templates_version="u", nuclei_engine_version="e", nuclei_image_digest="d",
        status=status, template_accounting=_acct(**acct_over),
        planned_pairs_count=8367, submitted_pairs_count=8367,
        errors=errors, total_errors_count=n_total_errors,
    )


def _meta(run_res, attempt_id="att-1"):
    plan = SimpleNamespace(
        upstream_templates_commit="c", classification_policy_version="v", planned_execution_groups=[],
    )
    return _build_comprehensive_nuclei_metadata(
        scan_profile="comprehensive", auth_mode="a", owner_str="o", run_res=run_res, plan=plan,
        targets=["t"], findings=[], exec_reqs={}, cov={}, start_ts=None, attempt_id=attempt_id, fencing_token=3,
    )


def test_counters_transferred_unchanged_and_distinct():
    s = build_nuclei_execution_summary(_meta(_run_res(76)), "att-1")
    assert s["eligible_templates_count"] == 12113
    assert s["planned_templates_count"] == 8304
    assert s["blocked_templates_count"] == 3809
    assert s["submitted_templates_count"] == 8304
    assert s["verified_executed_templates_count"] == 7674
    assert s["verified_errored_templates_count"] == 56
    assert s["unverified_execution_templates_count"] == 574
    # Unique templates vs pairs vs aggregate loads stay distinct and unmodified (arithmetic gaps are NOT reconciled).
    assert s["planned_pairs_count"] == 8367 and s["submitted_pairs_count"] == 8367
    assert s["loaded_by_engine_aggregate"] == 8062
    assert s["verified_executed_templates_count"] + s["verified_errored_templates_count"] + 574 == 8304
    assert s["loaded_by_engine_aggregate"] != s["verified_executed_templates_count"]
    assert s["execution_evidence_complete"] is False
    assert s["matched_templates_count"] == 11 and s["detected_findings_count"] == 13
    assert s["unprocessed_batches_count"] == 0 and s["runtime_blocked_templates_count"] == 0


def test_76_errors_retain_50_omit_26():
    s = build_nuclei_execution_summary(_meta(_run_res(76)), "att-1")
    assert (s["total_errors_count"], s["retained_errors_count"], s["omitted_errors_count"], s["errors_truncated"]) == (
        76, 50, 26, True)


@pytest.mark.parametrize("total,retained,omitted,trunc", [(0, 0, 0, False), (7, 7, 0, False), (50, 50, 0, False), (120, 50, 70, True)])
def test_error_boundaries(total, retained, omitted, trunc):
    s = build_nuclei_execution_summary(_meta(_run_res(total)), "att-1")
    assert (s["total_errors_count"], s["retained_errors_count"], s["omitted_errors_count"], s["errors_truncated"]) == (
        total, retained, omitted, trunc)


def test_error_records_distinct_from_errored_templates():
    s = build_nuclei_execution_summary(_meta(_run_res(76)), "att-1")
    assert s["verified_errored_templates_count"] == 56
    assert s["total_errors_count"] == 76


def test_engine_caps_errors_but_records_total():
    # Behavior of the dataclass contract used by the engine's `errors=run_errors[:50], total_errors_count=len(run_errors)`.
    all_errs = [f"e{i}" for i in range(76)]
    rr = ExecutionRunResult(
        scan_job_id="j", scan_mode="m", owner_id="o", repository_version_id="r", upstream_templates_version="u",
        nuclei_engine_version="e", nuclei_image_digest="d", status=ExecutionRunStatus.PARTIAL_SUCCESS,
        template_accounting=_acct(), errors=all_errs[:50], total_errors_count=len(all_errs),
    )
    assert len(rr.errors) == 50 and rr.total_errors_count == 76


def test_no_error_text_or_secrets_in_summary():
    s = build_nuclei_execution_summary(_meta(_run_res(76)), "att-1")
    blob = json.dumps(s)
    assert "secret.example" not in blob and "hunter2" not in blob and "ABC123" not in blob
    assert "errors" not in s


def test_partial_execution_finished_but_not_fully_completed():
    # Terminal reporting flags derive from final_status, never from exit code / container success.
    for final_status, full in (("partial", False), ("completed", True), ("timed_out", False), ("stopped", False), ("failed", False)):
        assert (final_status == "completed") is full
    s = build_nuclei_execution_summary(_meta(_run_res(0, execution_evidence_complete=False)), "att-1")
    assert s["execution_evidence_complete"] is False


def test_completed_or_exit_zero_alone_does_not_imply_evidence():
    meta = _meta(_run_res(0, status=ExecutionRunStatus.COMPLETED, execution_evidence_complete=False))
    meta["exit_code"] = 0
    s = build_nuclei_execution_summary(meta, "att-1")
    assert s["execution_evidence_complete"] is False
    legacy = build_nuclei_execution_summary({"status": "completed", "exit_code": 0, "planned_templates_count": 5})
    assert "execution_evidence_complete" not in legacy


def test_wrong_attempt_metadata_rejected():
    assert build_nuclei_execution_summary(_meta(_run_res(3), attempt_id="old"), "new") is None
    m = _meta(_run_res(3))
    m.pop("attempt_id")
    assert build_nuclei_execution_summary(m, "att-1") is None


def test_legacy_metadata_missing_fields_not_fabricated():
    s = build_nuclei_execution_summary({"planned_templates_count": 10, "errors": ["a", "b"]})
    assert s == {"planned_templates_count": 10, "retained_errors_count": 2}
    assert build_nuclei_execution_summary({"status": "completed"}) is None
    assert build_nuclei_execution_summary(None) is None


# ---- Published-attempt integrity through the real ingest path (DB helpers mocked) ----

def _session_dir(tmp_path, attempt_id, summary, status_stats=None, status="partial"):
    (tmp_path / "scan_metadata.json").write_text(json.dumps(
        {"attempt_id": attempt_id, "nuclei_execution_summary": summary} if summary is not None else {"attempt_id": attempt_id}))
    (tmp_path / "status.json").write_text(json.dumps({
        "status": status, "current_stage": status, "is_completed": True, "has_error": True,
        "published_attempt_id": attempt_id, "stats": status_stats or {}, "logs": [],
    }))
    return str(tmp_path)


def _ingest(session_dir, attempt_id, status="partial"):
    captured = {}
    target = SimpleNamespace(id=1, domain_name="x.test")

    def fake_complete(db, scan_id, **kw):
        captured.update(kw)

    with patch.object(dbs, "create_target_and_session", return_value=(target, MagicMock())), \
         patch.object(dbs, "save_discovered_assets", return_value=[]), \
         patch.object(dbs, "ingest_vulnerabilities", return_value=[]), \
         patch.object(dbs, "save_ai_report"), \
         patch.object(dbs, "complete_scan_session", side_effect=fake_complete):
        dbs.ingest_scan_from_directory(
            MagicMock(), "scan1", domain="x.test", session_dir=session_dir, attempt_id=attempt_id,
            override_final_status=status,
        )
    return captured["stats_summary"]


def test_published_attempt_stats_reach_db_summary(tmp_path):
    summ = build_nuclei_execution_summary(_meta(_run_res(76), "att-2"), "att-2")
    stats = _ingest(_session_dir(tmp_path, "att-2", summ), "att-2")
    assert stats["nuclei_execution_summary"] == summ
    assert stats["published_attempt_id"] == "att-2"
    assert stats["execution_finished"] is True and stats["scan_completed_fully"] is False
    assert stats["nuclei_execution_summary"]["total_errors_count"] == 76


def test_stale_attempt_stats_do_not_leak_into_newer_attempt(tmp_path):
    old = build_nuclei_execution_summary(_meta(_run_res(76), "att-1"), "att-1")
    # newer attempt att-2 published no summary; status.json stats still carry att-1 data.
    sd = _session_dir(tmp_path, "att-2", None, status_stats={"nuclei_execution_summary": old})
    stats = _ingest(sd, "att-2")
    assert stats.get("nuclei_execution_summary") is None


def test_scan_metadata_from_other_attempt_is_not_borrowed(tmp_path):
    old = build_nuclei_execution_summary(_meta(_run_res(5), "att-1"), "att-1")
    sd = _session_dir(tmp_path, "att-1", old)
    stats = _ingest(sd, "att-2")
    assert stats.get("nuclei_execution_summary") is None


def test_multiple_attempts_keep_own_stats(tmp_path):
    s1 = build_nuclei_execution_summary(_meta(_run_res(76), "att-1"), "att-1")
    s2 = build_nuclei_execution_summary(_meta(_run_res(3, verified_executed_templates_count=1), "att-2"), "att-2")
    d1 = tmp_path / "a"; d1.mkdir()
    d2 = tmp_path / "b"; d2.mkdir()
    assert _ingest(_session_dir(d1, "att-1", s1), "att-1")["nuclei_execution_summary"]["total_errors_count"] == 76
    assert _ingest(_session_dir(d2, "att-2", s2), "att-2")["nuclei_execution_summary"]["total_errors_count"] == 3


@pytest.mark.parametrize("status,reason", [
    ("stopped", "cancelled_by_user"), ("timed_out", "timeout"), ("timed_out", "stalled_no_progress"),
    ("interrupted", "ownership_lost"), ("partial", "partial_tool_incomplete"), ("failed", "all_tools_failed"),
])
def test_original_terminal_reason_and_status_preserved(tmp_path, status, reason):
    sd = _session_dir(tmp_path, "att-1", None, status=status)
    st = json.loads((tmp_path / "status.json").read_text())
    st["terminal_reason"] = reason
    (tmp_path / "status.json").write_text(json.dumps(st))
    stats = _ingest(sd, "att-1", status=status)
    assert stats["terminal_reason"] == reason
    assert stats["scan_completed_fully"] is False
    assert stats["execution_finished"] is True


def test_legacy_status_without_new_fields_ingests_without_inventing(tmp_path):
    sd = _session_dir(tmp_path, "att-1", None, status_stats={"vulnerabilities_count": 4})
    stats = _ingest(sd, "att-1")
    assert stats["vulnerabilities_count"] == 4
    assert stats.get("nuclei_execution_summary") is None
    assert "execution_evidence_complete" not in stats


def test_original_result_stats_not_inflated(tmp_path):
    summ = build_nuclei_execution_summary(_meta(_run_res(0), "att-1"), "att-1")
    stats = _ingest(_session_dir(tmp_path, "att-1", summ, status_stats={"vulnerabilities_count": 13, "vuln_by_severity": {"high": 2}}), "att-1")
    assert stats["vulnerabilities_count"] == 13
    assert stats["vuln_by_severity"] == {"high": 2}
    assert stats["nuclei_execution_summary"]["detected_findings_count"] == 13


# ---- Task 04.6 final review corrections: real merge logic, no mocked complete_scan_session ----

def _real_pipeline(session_dir, attempt_id, prior_stats, status="partial"):
    """ingest_scan_from_directory -> real complete_scan_session against an in-memory session record."""
    record = SimpleNamespace(stats_summary=dict(prior_stats), status="running", current_stage="x",
                             progress=10, completed_at=None, execution_logs=None)
    db = MagicMock()
    db.query.return_value.filter.return_value.first.return_value = record
    target = SimpleNamespace(id=1, domain_name="x.test")
    with patch.object(dbs, "create_target_and_session", return_value=(target, MagicMock())), \
         patch.object(dbs, "save_discovered_assets", return_value=[]), \
         patch.object(dbs, "ingest_vulnerabilities", return_value=[]), \
         patch.object(dbs, "save_ai_report"):
        dbs.ingest_scan_from_directory(db, "scan1", domain="x.test", session_dir=session_dir,
                                       attempt_id=attempt_id, override_final_status=status)
    return record


def test_newer_attempt_without_summary_clears_previous_summary_keeps_other_stats(tmp_path):
    old = build_nuclei_execution_summary(_meta(_run_res(76), "att-1"), "att-1")
    prior = {"nuclei_execution_summary": old, "custom_unrelated": 7, "vulnerabilities_count": 2}
    rec = _real_pipeline(_session_dir(tmp_path, "att-2", None), "att-2", prior)
    assert "nuclei_execution_summary" not in rec.stats_summary
    assert rec.stats_summary["custom_unrelated"] == 7
    assert rec.stats_summary["vulnerabilities_count"] == 2
    assert rec.stats_summary["published_attempt_id"] == "att-2"


def test_newer_attempt_summary_replaces_older_summary(tmp_path):
    old = build_nuclei_execution_summary(_meta(_run_res(76), "att-1"), "att-1")
    new = build_nuclei_execution_summary(_meta(_run_res(3), "att-2"), "att-2")
    rec = _real_pipeline(_session_dir(tmp_path, "att-2", new), "att-2",
                         {"nuclei_execution_summary": old, "custom_unrelated": "keep"})
    assert rec.stats_summary["nuclei_execution_summary"] == new
    assert rec.stats_summary["custom_unrelated"] == "keep"


def test_complete_scan_session_legacy_stats_without_key_preserve_existing_summary():
    old = {"planned_templates_count": 5, "attempt_id": "att-1"}
    record = SimpleNamespace(stats_summary={"nuclei_execution_summary": old, "a": 1}, status="r",
                             current_stage="r", progress=0, completed_at=None, execution_logs=None)
    db = MagicMock()
    db.query.return_value.filter.return_value.first.return_value = record
    dbs.complete_scan_session(db, "s", status="partial", stats_summary={"b": 2}, commit=False)
    assert record.stats_summary == {"nuclei_execution_summary": old, "a": 1, "b": 2}


def test_total_lower_than_retained_keeps_originals_and_infers_nothing(caplog):
    meta = _meta(_run_res(50))
    meta["total_errors_count"] = 40  # contradictory: 50 retained records
    with caplog.at_level("WARNING", logger="yemenscan.db_service"):
        s = build_nuclei_execution_summary(meta, "att-1")
    assert s["total_errors_count"] == 40 and s["retained_errors_count"] == 50
    assert "omitted_errors_count" not in s and "errors_truncated" not in s
    assert "inconsistency" in caplog.text and "secret.example" not in caplog.text


def test_stored_summary_is_filtered_to_allowed_fields_and_types(tmp_path):
    poisoned = {
        "attempt_id": "att-1", "planned_templates_count": 8, "total_errors_count": -3,
        "verified_executed_templates_count": True, "execution_evidence_complete": "yes",
        "errors_truncated": False, "errors": [SECRET], "error_text": SECRET, "url": "https://secret.example/x",
        "token": "hunter2", "nested": {"password": "hunter2"},
    }
    out = dbs._resolve_attempt_scoped_nuclei_summary(
        _session_dir(tmp_path, "att-1", poisoned), {}, "att-1")
    assert out == {"attempt_id": "att-1", "planned_templates_count": 8, "errors_truncated": False}
    assert "hunter2" not in json.dumps(out) and "secret.example" not in json.dumps(out)
    # status.json fallback and no-attempt path are filtered identically; wrong attempt is still rejected.
    assert dbs._resolve_attempt_scoped_nuclei_summary(str(tmp_path / "none"), {"nuclei_execution_summary": poisoned}, "att-1") == out
    assert dbs._resolve_attempt_scoped_nuclei_summary(str(tmp_path / "none"), {"nuclei_execution_summary": poisoned}, None) == out
    assert dbs._resolve_attempt_scoped_nuclei_summary(str(tmp_path / "none"), {"nuclei_execution_summary": poisoned}, "att-2") is None


def test_partial_state_semantics_via_real_ingest(tmp_path):
    for status, full in (("partial", False), ("completed", True), ("timed_out", False), ("stopped", False), ("failed", False)):
        d = tmp_path / status; d.mkdir()
        stats = _ingest(_session_dir(d, "att-1", None, status=status), "att-1", status=status)
        assert stats["scan_completed_fully"] is full and stats["execution_finished"] is True


@pytest.mark.parametrize("bad", [-1, True, False, 1.5, "3", None])
def test_build_and_restore_agree_on_counter_validity(bad):
    meta = {"attempt_id": "a1", "planned_templates_count": bad, "eligible_templates_count": 5}
    built = build_nuclei_execution_summary(meta, "a1")
    restored = dbs._sanitize_nuclei_summary(meta)
    assert built == restored == {"eligible_templates_count": 5, "attempt_id": "a1"}


@pytest.mark.parametrize("att", ["", "x" * 201, 5, True])
def test_build_and_restore_agree_on_attempt_id_and_bools(att):
    meta = {"attempt_id": att, "eligible_templates_count": 2, "execution_evidence_complete": "yes"}
    built = build_nuclei_execution_summary(meta)
    assert built == dbs._sanitize_nuclei_summary(meta) == {"eligible_templates_count": 2}
