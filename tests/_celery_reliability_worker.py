"""
Isolated Celery 5.7.0 worker module for Task 01 integration tests.

Strictly binds to Redis DB 15 (`redis://127.0.0.1:6379/15`) and the PostgreSQL
test database (`yemenscan_test_db` via DATABASE_URL). Executes synthetic lifecycle
tasks ONLY (never real security scanners, never Redis DB 0, never production DB).
"""

import os
import sys
import time
import uuid

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

TEST_REDIS_URL = os.getenv("TEST_CELERY_BROKER_URL", "redis://127.0.0.1:6379/15")
if not TEST_REDIS_URL.rstrip("/").endswith("/15"):
    raise RuntimeError(f"Refusing to run isolated test Celery worker on non-DB15 Redis: {TEST_REDIS_URL}")

os.environ.setdefault("CELERY_BROKER_URL", TEST_REDIS_URL)
os.environ.setdefault("REDIS_URL", TEST_REDIS_URL)
os.environ.setdefault(
    "DATABASE_URL",
    os.getenv("TEST_DATABASE_URL", "postgresql+psycopg://yemenscan_user:yemenscan_secure_password123@localhost:5432/yemenscan_test_db"),
)

import redis
from celery import Celery

from core import db_service, session as sess_mod
from core.scan_lifecycle import (
    AttemptResultPublisher,
    ExecutionManifestStore,
    LeaseHeartbeatManager,
    acquire_owned_attempt,
    default_worker_owner,
    evaluate_task_admission,
)
from database import SessionLocal

iso_celery = Celery(
    "yemenscan_rel_test",
    broker=TEST_REDIS_URL,
    backend=TEST_REDIS_URL,
)
iso_celery.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    task_reject_on_worker_lost=True,
    broker_connection_retry_on_startup=True,
    broker_transport_options={
        "visibility_timeout": 28800,
        "health_check_interval": 30,
        "socket_keepalive": True,
        "retry_on_timeout": True,
    },
    result_expires=300,
)


@iso_celery.task(bind=True, name="yemenscan.test.synthetic_scan")
def synthetic_lifecycle_scan(
    self,
    scan_id: str,
    domain: str = "rel-pg.example.com",
    hold_seconds: float = 0.8,
    resume: bool = False,
):
    scans_override = os.getenv("YEMENSCAN_TEST_SCANS_DIR")
    if scans_override:
        sess_mod.SCANS_DIR = scans_override

    req = getattr(self, "request", None)
    task_id = str(getattr(req, "id", None) or f"iso-{uuid.uuid4().hex[:8]}")
    dinfo = getattr(req, "delivery_info", None) or {}
    redelivered = bool(dinfo.get("redelivered", False))
    sdir = sess_mod.get_session_dir(scan_id)
    os.makedirs(sdir, exist_ok=True)

    rc = redis.Redis.from_url(TEST_REDIS_URL, socket_connect_timeout=1.0, socket_timeout=1.5, decode_responses=True)

    decision = evaluate_task_admission(
        scan_id=scan_id,
        session_dir=sdir,
        task_id=task_id,
        resume=resume,
        redelivered=redelivered,
        redis_client=rc,
    )
    if not decision.allowed:
        return {
            "status": "skipped",
            "reason": decision.reason,
            "action": decision.action,
            "scan_id": scan_id,
            "task_id": task_id,
            "worker_pid": os.getpid(),
        }

    acquired, identity, lease, holder = acquire_owned_attempt(
        scan_id=scan_id,
        session_dir=sdir,
        task_id=task_id,
        owner=default_worker_owner(),
        domain=domain,
        ttl_seconds=10.0,
        redis_client=rc,
        db_session_factory=SessionLocal,
    )
    if not acquired or identity is None or lease is None:
        return {
            "status": "skipped",
            "reason": (holder or {}).get("reason", "lease_race_lost") if isinstance(holder, dict) else "lease_race_lost",
            "scan_id": scan_id,
            "task_id": task_id,
            "worker_pid": os.getpid(),
        }

    with LeaseHeartbeatManager(lease=lease, renew_interval=0.2, stall_timeout_seconds=15.0) as hb:
        steps = max(1, int(round(hold_seconds / 0.15)))
        for idx in range(steps):
            hb.record_progress(stage="synthetic_phase", tool="synthetic", work_done=idx + 1, work_total=steps)
            time.sleep(max(0.05, hold_seconds / steps))
            hb.assert_healthy()

        findings = [
            {
                "id": "SYNTH-CELERY-001",
                "title": "Synthetic Lifecycle Verification Finding",
                "severity": "HIGH",
                "url": f"https://{domain}/api/health",
            }
        ]
        pub = AttemptResultPublisher(sdir, scan_id, identity)
        bundle = pub.publish_atomic(
            domain=domain,
            final_status="completed",
            tool_statuses={"synthetic": "success"},
            scan_profile="comprehensive",
            unified_findings=findings,
            metadata_dict={"worker_pid": os.getpid(), "synthetic": True},
            lease_or_mgr=hb,
            db_session_factory=SessionLocal,
            ingest_fn=db_service.ingest_scan_from_directory,
        )
        sess_mod.update_status(
            scan_id,
            status="completed",
            stage="completed",
            progress=100,
            is_completed=True,
            has_error=False,
            attempt_id=identity.attempt_id,
            fencing_token=identity.fencing_token,
            extra_fields={
                "published_attempt_id": identity.attempt_id,
                "published_at": bundle.get("published_at"),
                "publication_state": "committed",
            },
        )
        ExecutionManifestStore.mark_attempt_status(session_dir=sdir, attempt_id=identity.attempt_id, status="completed")
        return {
            "status": "completed",
            "scan_id": scan_id,
            "task_id": task_id,
            "attempt_id": identity.attempt_id,
            "fencing_token": identity.fencing_token,
            "worker_pid": os.getpid(),
        }
