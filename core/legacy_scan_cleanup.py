"""
Safe Legacy Unowned Scan Cleanup & Ownership Repair Utility (IAM.2.2 & IAM.2.4).

Controls enforced:
1. Dry-run enumeration prior to any destructive action.
2. Aborts if any unowned scan is active in DB, active in Celery, or has a
   conflicting non-null owner_id in disk status metadata.
3. Deletes dependent records (`finding_cve_links`, `vulnerability_findings`,
   `assets`, `ai_reports`) and confined filesystem directories ONLY for
   confirmed unowned `scan_id`s inside a single DB transaction.
4. Strictly protects all user-owned scans (`owner_id IS NOT NULL`) and all
   shared reference tables (`users`, `vulnerability_catalog`, `cwe_definitions`,
   `cisa_kev_entries`, `enrichment_sync_metadata`, `template_repository_versions`,
   `nuclei_templates`, `system_settings`).
5. Deletes unowned `targets` (`owner_id IS NULL`) ONLY when zero remaining
   `scan_sessions` reference them.
6. Verifies post-deletion referential integrity and confirms deleted scans
   cannot reappear through `resolve_scan_owner`.
"""

from __future__ import annotations

import json
import os
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set
from urllib.parse import urlparse

from sqlalchemy import text
from sqlalchemy.orm import Session

from core.scan_access import resolve_scan_owner
from core.session import SCANS_DIR, validate_scan_id

ACTIVE_SCAN_STATUSES = frozenset({"running", "queued", "pending", "resuming", "scheduled"})
SHARED_REFERENCE_TABLES = (
    "users",
    "vulnerability_catalog",
    "cwe_definitions",
    "cisa_kev_entries",
    "enrichment_sync_metadata",
    "template_repository_versions",
    "nuclei_templates",
    "system_settings",
)


def _count_files(path: Path) -> int:
    total = 0
    for _, _, files in os.walk(path):
        total += len(files)
    return total


def _safe_child_dir(scans_dir: str, scan_id: str) -> Optional[Path]:
    try:
        clean_id = validate_scan_id(scan_id)
    except ValueError:
        return None
    base = Path(scans_dir).resolve()
    cand = base / clean_id
    if os.path.islink(cand) or not cand.is_dir():
        return None
    resolved = cand.resolve()
    try:
        rel = resolved.relative_to(base)
    except ValueError:
        return None
    if len(rel.parts) != 1:
        return None
    return resolved


def _read_disk_status(scans_dir: str, scan_id: str) -> Optional[Dict[str, Any]]:
    d = _safe_child_dir(scans_dir, scan_id)
    if d is None:
        return None
    sf = d / "status.json"
    if not sf.is_file():
        return None
    try:
        with open(sf, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _shared_table_counts(db: Session) -> Dict[str, int]:
    return {
        tbl: int(db.execute(text(f"SELECT COUNT(*) FROM {tbl}")).scalar_one())
        for tbl in SHARED_REFERENCE_TABLES
    }


def analyze_legacy_unowned_scans(
    db: Session,
    *,
    scans_dir: str = SCANS_DIR,
    active_task_scan_ids: Optional[Iterable[str]] = None,
) -> Dict[str, Any]:
    """Read-only Dry Run enumeration of unowned scans, dependents, targets, and files."""
    active_celery_set: Set[str] = {str(s) for s in (active_task_scan_ids or []) if s}

    unowned_rows = db.execute(
        text("SELECT id, scan_id, target_id, status, current_stage FROM scan_sessions WHERE owner_id IS NULL ORDER BY id")
    ).mappings().all()
    owned_rows = db.execute(
        text("SELECT id, scan_id, target_id, owner_id, status FROM scan_sessions WHERE owner_id IS NOT NULL ORDER BY id")
    ).mappings().all()

    unowned_ids: List[str] = [str(r["scan_id"]) for r in unowned_rows]
    unowned_set: Set[str] = set(unowned_ids)
    owned_set: Set[str] = {str(r["scan_id"]) for r in owned_rows}

    active_unowned: List[Dict[str, Any]] = []
    conflicting_disk_owners: List[Dict[str, Any]] = []
    unowned_dirs_found: List[str] = []
    unowned_files_found = 0

    for r in unowned_rows:
        sid = str(r["scan_id"])
        st_lower = str(r["status"] or "").lower()
        if st_lower in ACTIVE_SCAN_STATUSES or sid in active_celery_set:
            active_unowned.append({"scan_id": sid, "db_status": r["status"], "in_celery": sid in active_celery_set})
        disk_st = _read_disk_status(scans_dir, sid)
        if isinstance(disk_st, dict) and disk_st.get("owner_id") is not None:
            conflicting_disk_owners.append({"scan_id": sid, "disk_owner_id": disk_st.get("owner_id")})
        d = _safe_child_dir(scans_dir, sid)
        if d is not None:
            unowned_dirs_found.append(sid)
            unowned_files_found += _count_files(d)

    def _count_tbl(tbl: str, sids: List[str]) -> int:
        if not sids:
            return 0
        return int(
            db.execute(text(f"SELECT COUNT(*) FROM {tbl} WHERE scan_id = ANY(:sids)"), {"sids": sids}).scalar_one()
        )

    unowned_cve_links = 0
    if unowned_ids:
        unowned_cve_links = int(
            db.execute(
                text(
                    "SELECT COUNT(*) FROM finding_cve_links fcl "
                    "JOIN vulnerability_findings vf ON vf.id = fcl.finding_id "
                    "WHERE vf.scan_id = ANY(:sids)"
                ),
                {"sids": unowned_ids},
            ).scalar_one()
        )

    unowned_targets_total = int(
        db.execute(text("SELECT COUNT(*) FROM targets WHERE owner_id IS NULL")).scalar_one()
    )
    unowned_targets_referenced_by_owned = int(
        db.execute(
            text(
                "SELECT COUNT(DISTINCT t.id) FROM targets t "
                "JOIN scan_sessions s ON s.target_id = t.id "
                "WHERE t.owner_id IS NULL AND s.owner_id IS NOT NULL"
            )
        ).scalar_one()
    )
    unowned_targets_deletable = int(
        db.execute(
            text(
                "SELECT COUNT(*) FROM targets t "
                "WHERE t.owner_id IS NULL "
                "AND NOT EXISTS (SELECT 1 FROM scan_sessions s WHERE s.target_id = t.id AND s.owner_id IS NOT NULL)"
            )
        ).scalar_one()
    )

    disk_only_unowned_dirs: List[str] = []
    disk_only_unowned_files = 0
    disk_only_owned_dirs: List[str] = []
    scans_root = Path(scans_dir)
    if scans_root.is_dir():
        for child in sorted(scans_root.iterdir()):
            if not child.is_dir() or child.name.startswith("_"):
                continue
            if child.name in unowned_set or child.name in owned_set:
                continue
            disk_st = _read_disk_status(scans_dir, child.name)
            if isinstance(disk_st, dict) and disk_st.get("owner_id") is not None:
                disk_only_owned_dirs.append(child.name)
            else:
                disk_only_unowned_dirs.append(child.name)
                disk_only_unowned_files += _count_files(child)

    return {
        "confirmed_unowned_scan_ids": unowned_ids,
        "unowned_scan_sessions": len(unowned_ids),
        "owned_scan_sessions": len(owned_set),
        "active_unowned": active_unowned,
        "conflicting_disk_owners": conflicting_disk_owners,
        "unowned_dependents": {
            "finding_cve_links": unowned_cve_links,
            "vulnerability_findings": _count_tbl("vulnerability_findings", unowned_ids),
            "assets": _count_tbl("assets", unowned_ids),
            "ai_reports": _count_tbl("ai_reports", unowned_ids),
        },
        "owned_dependents": {
            "vulnerability_findings": _count_tbl("vulnerability_findings", list(owned_set)),
            "assets": _count_tbl("assets", list(owned_set)),
            "ai_reports": _count_tbl("ai_reports", list(owned_set)),
        },
        "unowned_targets_total": unowned_targets_total,
        "unowned_targets_referenced_by_owned": unowned_targets_referenced_by_owned,
        "unowned_targets_deletable": unowned_targets_deletable,
        "unowned_dirs_present": unowned_dirs_found,
        "unowned_files_present": unowned_files_found,
        "disk_only_unowned_dirs": disk_only_unowned_dirs,
        "disk_only_unowned_files": disk_only_unowned_files,
        "disk_only_owned_dirs": disk_only_owned_dirs,
        "shared_reference_tables": _shared_table_counts(db),
        "safe_to_delete": len(active_unowned) == 0 and len(conflicting_disk_owners) == 0,
    }


def backfill_owned_disk_standalone_scans(
    db: Session,
    *,
    scans_dir: str = SCANS_DIR,
) -> Dict[str, Any]:
    """
    Registers verified disk-only owned standalone sessions into PostgreSQL
    (only when `status.json.owner_id` references an existing `users.id`) so
    legitimate historical standalone scans remain accessible once PostgreSQL
    becomes the sole ownership authority.
    """
    from core.db_service import create_target_and_session
    from models.scan import ScanSessions
    from models.user import User

    existing_ids = {r[0] for r in db.query(ScanSessions.scan_id).all()}
    valid_user_ids = {int(r[0]) for r in db.query(User.id).all()}

    backfilled: List[str] = []
    skipped: List[Dict[str, Any]] = []
    scans_root = Path(scans_dir)
    if not scans_root.is_dir():
        return {"backfilled": backfilled, "skipped": skipped}

    for child in sorted(scans_root.iterdir()):
        if not child.is_dir() or child.name.startswith("_"):
            continue
        sid = child.name
        if sid in existing_ids:
            continue
        st = _read_disk_status(scans_dir, sid)
        if not isinstance(st, dict):
            continue
        raw_owner = st.get("owner_id")
        if raw_owner is None:
            continue
        try:
            owner_id = int(raw_owner)
        except (TypeError, ValueError):
            skipped.append({"scan_id": sid, "reason": "invalid_owner_id"})
            continue
        if owner_id not in valid_user_ids:
            skipped.append({"scan_id": sid, "reason": "owner_not_in_users"})
            continue

        raw_target = st.get("target") or st.get("target_domain") or "standalone-target"
        if isinstance(raw_target, list):
            target_str = str(raw_target[0]) if raw_target else "standalone-target"
        else:
            target_str = str(raw_target)
        dom = target_str.strip().lower()
        if "://" in dom:
            dom = urlparse(dom).netloc or dom
        dom = dom.split("/")[0].split(":")[0].rstrip(".") or "standalone-target"

        tool_name = st.get("tool")
        status_val = str(st.get("status") or "completed").lower()
        stage_val = str(st.get("current_stage") or status_val)
        exec_spec = {
            "mode": "standalone" if (st.get("session_type") == "standalone" or sid.startswith("standalone_")) else "sequential",
            "tool": tool_name,
            "target": st.get("target") or target_str,
            "options": st.get("options") if isinstance(st.get("options"), dict) else {},
        }
        stats_summary = dict(st.get("stats") or {}) if isinstance(st.get("stats"), dict) else {}
        stats_summary["_exec_spec"] = exec_spec

        _, sess = create_target_and_session(
            db,
            dom,
            sid,
            owner_id=owner_id,
            initial_status=status_val,
            current_stage=stage_val,
            stats_summary=stats_summary,
        )
        sess.progress = int(st.get("progress_percentage") or (100 if st.get("is_completed") else 0))
        if st.get("is_completed"):
            sess.completed_at = datetime.now(timezone.utc)
        db.commit()
        backfilled.append(sid)

    return {"backfilled": backfilled, "skipped": skipped}


def repair_cross_user_target_mismatches(db: Session) -> Dict[str, Any]:
    """
    Repairs any owned `scan_sessions` whose `target_id` points to a `targets` row
    belonging to another user (caused by the legacy global `domain_name` unique index).
    Must be run after dropping global uniqueness on `targets(domain_name)` and
    enforcing composite `(owner_id, domain_name)`.
    """
    from models.scan import ScanSessions, Targets

    mismatches = db.execute(
        text(
            "SELECT s.id AS session_pk, s.scan_id, s.owner_id AS scan_owner, "
            "       t.id AS old_target_id, t.domain_name, t.owner_id AS target_owner "
            "FROM scan_sessions s "
            "JOIN targets t ON t.id = s.target_id "
            "WHERE s.owner_id IS NOT NULL "
            "  AND (t.owner_id IS NULL OR t.owner_id <> s.owner_id) "
            "ORDER BY s.id"
        )
    ).mappings().all()

    repaired: List[Dict[str, Any]] = []
    now_utc = datetime.now(timezone.utc)
    for row in mismatches:
        scan_owner = int(row["scan_owner"])
        domain_name = str(row["domain_name"]).strip().lower()
        target = (
            db.query(Targets)
            .filter(Targets.owner_id == scan_owner, Targets.domain_name == domain_name)
            .first()
        )
        if target is None:
            target = Targets(
                domain_name=domain_name,
                owner_id=scan_owner,
                created_at=now_utc,
                last_scanned_at=now_utc,
            )
            db.add(target)
            db.flush()

        sess = db.query(ScanSessions).filter(ScanSessions.id == row["session_pk"]).first()
        if sess is not None:
            sess.target_id = target.id
            repaired.append({
                "scan_id": row["scan_id"],
                "scan_owner": scan_owner,
                "old_target_id": int(row["old_target_id"]),
                "new_target_id": int(target.id),
            })

    db.commit()
    return {"repaired_count": len(repaired), "repaired": repaired}


def execute_legacy_unowned_cleanup(
    db: Session,
    *,
    dry_run: bool = True,
    scans_dir: str = SCANS_DIR,
    active_task_scan_ids: Optional[Iterable[str]] = None,
) -> Dict[str, Any]:
    """
    Executes guarded deletion of legacy unowned scans (`owner_id IS NULL`) and
    their dependent rows, files, and unreferenced unowned targets.
    """
    pre = analyze_legacy_unowned_scans(
        db,
        scans_dir=scans_dir,
        active_task_scan_ids=active_task_scan_ids,
    )
    if dry_run:
        return {"dry_run": True, "pre_analysis": pre, "deleted": None}

    if not pre["safe_to_delete"]:
        raise RuntimeError(
            "LEGACY_CLEANUP_ABORTED: Active unowned scans or conflicting disk ownership detected."
        )

    confirmed_ids: List[str] = list(pre["confirmed_unowned_scan_ids"])
    deleted_counts: Dict[str, int] = {
        "finding_cve_links": 0,
        "vulnerability_findings": 0,
        "assets": 0,
        "ai_reports": 0,
        "scan_sessions": 0,
        "targets": 0,
        "disk_dirs_deleted": 0,
        "disk_files_deleted": 0,
    }

    try:
        if confirmed_ids:
            res_links = db.execute(
                text(
                    "DELETE FROM finding_cve_links "
                    "WHERE finding_id IN ("
                    "  SELECT id FROM vulnerability_findings WHERE scan_id = ANY(:sids)"
                    ")"
                ),
                {"sids": confirmed_ids},
            )
            deleted_counts["finding_cve_links"] = int(res_links.rowcount or 0)

            res_findings = db.execute(
                text("DELETE FROM vulnerability_findings WHERE scan_id = ANY(:sids)"),
                {"sids": confirmed_ids},
            )
            deleted_counts["vulnerability_findings"] = int(res_findings.rowcount or 0)

            res_assets = db.execute(
                text("DELETE FROM assets WHERE scan_id = ANY(:sids)"),
                {"sids": confirmed_ids},
            )
            deleted_counts["assets"] = int(res_assets.rowcount or 0)

            res_reports = db.execute(
                text("DELETE FROM ai_reports WHERE scan_id = ANY(:sids)"),
                {"sids": confirmed_ids},
            )
            deleted_counts["ai_reports"] = int(res_reports.rowcount or 0)

            res_sessions = db.execute(
                text("DELETE FROM scan_sessions WHERE owner_id IS NULL AND scan_id = ANY(:sids)"),
                {"sids": confirmed_ids},
            )
            deleted_counts["scan_sessions"] = int(res_sessions.rowcount or 0)

        # Delete unowned targets ONLY if no remaining scan_sessions reference them
        res_targets = db.execute(
            text(
                "DELETE FROM targets t "
                "WHERE t.owner_id IS NULL "
                "AND NOT EXISTS (SELECT 1 FROM scan_sessions s WHERE s.target_id = t.id)"
            )
        )
        deleted_counts["targets"] = int(res_targets.rowcount or 0)
        db.commit()
    except Exception:
        db.rollback()
        raise

    # Delete confined disk directories ONLY for confirmed unowned scan_ids (and disk-only unowned dirs)
    disk_targets_to_remove = sorted(set(pre["unowned_dirs_present"]) | set(pre["disk_only_unowned_dirs"]))
    for sid in disk_targets_to_remove:
        target_dir = _safe_child_dir(scans_dir, sid)
        if target_dir is not None and target_dir.is_dir():
            fcount = _count_files(target_dir)
            shutil.rmtree(target_dir)
            deleted_counts["disk_dirs_deleted"] += 1
            deleted_counts["disk_files_deleted"] += fcount

    post = verify_post_cleanup_integrity(
        db,
        deleted_scan_ids=confirmed_ids + list(pre["disk_only_unowned_dirs"]),
        pre_shared_counts=pre["shared_reference_tables"],
        scans_dir=scans_dir,
    )
    return {
        "dry_run": False,
        "pre_analysis": pre,
        "deleted": deleted_counts,
        "post_verification": post,
    }


def verify_post_cleanup_integrity(
    db: Session,
    *,
    deleted_scan_ids: Iterable[str],
    pre_shared_counts: Optional[Dict[str, int]] = None,
    scans_dir: str = SCANS_DIR,
) -> Dict[str, Any]:
    """Post-deletion verification of relational integrity, shared tables, and non-reappearance."""
    remaining_unowned_scans = int(
        db.execute(text("SELECT COUNT(*) FROM scan_sessions WHERE owner_id IS NULL")).scalar_one()
    )
    remaining_unowned_targets = int(
        db.execute(text("SELECT COUNT(*) FROM targets WHERE owner_id IS NULL")).scalar_one()
    )
    owned_scans = int(
        db.execute(text("SELECT COUNT(*) FROM scan_sessions WHERE owner_id IS NOT NULL")).scalar_one()
    )
    owned_assets = int(db.execute(text("SELECT COUNT(*) FROM assets")).scalar_one())
    owned_findings = int(db.execute(text("SELECT COUNT(*) FROM vulnerability_findings")).scalar_one())
    owned_ai_reports = int(db.execute(text("SELECT COUNT(*) FROM ai_reports")).scalar_one())

    orphan_assets = int(
        db.execute(
            text("SELECT COUNT(*) FROM assets a LEFT JOIN scan_sessions s ON s.scan_id = a.scan_id WHERE s.scan_id IS NULL")
        ).scalar_one()
    )
    orphan_findings = int(
        db.execute(
            text("SELECT COUNT(*) FROM vulnerability_findings vf LEFT JOIN scan_sessions s ON s.scan_id = vf.scan_id WHERE s.scan_id IS NULL")
        ).scalar_one()
    )
    orphan_ai_reports = int(
        db.execute(
            text("SELECT COUNT(*) FROM ai_reports ar LEFT JOIN scan_sessions s ON s.scan_id = ar.scan_id WHERE s.scan_id IS NULL")
        ).scalar_one()
    )
    cross_owner_target_mismatches = int(
        db.execute(
            text(
                "SELECT COUNT(*) FROM scan_sessions s JOIN targets t ON t.id = s.target_id "
                "WHERE s.owner_id IS NULL OR t.owner_id IS NULL OR s.owner_id <> t.owner_id"
            )
        ).scalar_one()
    )

    reappeared_via_resolver: List[str] = []
    remaining_deleted_dirs: List[str] = []
    for sid in deleted_scan_ids:
        exists, _ = resolve_scan_owner(db, sid)
        if exists:
            reappeared_via_resolver.append(sid)
        if _safe_child_dir(scans_dir, sid) is not None:
            remaining_deleted_dirs.append(sid)

    post_shared = _shared_table_counts(db)
    shared_unchanged = (pre_shared_counts == post_shared) if pre_shared_counts is not None else True

    return {
        "remaining_unowned_scan_sessions": remaining_unowned_scans,
        "remaining_unowned_targets": remaining_unowned_targets,
        "remaining_owned_scan_sessions": owned_scans,
        "remaining_assets": owned_assets,
        "remaining_findings": owned_findings,
        "remaining_ai_reports": owned_ai_reports,
        "orphan_assets": orphan_assets,
        "orphan_findings": orphan_findings,
        "orphan_ai_reports": orphan_ai_reports,
        "cross_owner_target_mismatches": cross_owner_target_mismatches,
        "reappeared_deleted_scans_count": len(reappeared_via_resolver),
        "remaining_deleted_dirs_count": len(remaining_deleted_dirs),
        "shared_reference_tables": post_shared,
        "shared_reference_tables_unchanged": shared_unchanged,
        "all_checks_passed": (
            remaining_unowned_scans == 0
            and remaining_unowned_targets == 0
            and orphan_assets == 0
            and orphan_findings == 0
            and orphan_ai_reports == 0
            and len(reappeared_via_resolver) == 0
            and len(remaining_deleted_dirs) == 0
            and shared_unchanged
        ),
    }
