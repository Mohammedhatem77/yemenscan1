"""
Isolated Celery Prefork worker module for Task 02 F08 SoftTimeLimitExceeded verification.

Strictly binds to Redis DB 15 (`redis://127.0.0.1:6379/15`) and PostgreSQL
`yemenscan_test_db`. Executes synthetic lifecycle tasks ONLY (never real scanners).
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
    raise RuntimeError(f"Refusing to run F08 test worker on non-DB15 Redis: {TEST_REDIS_URL}")

os.environ["CELERY_BROKER_URL"] = TEST_REDIS_URL
os.environ["CELERY_RESULT_BACKEND"] = TEST_REDIS_URL
os.environ["REDIS_URL"] = TEST_REDIS_URL
from tests.pg_test_utils import get_test_postgres_url

os.environ["DATABASE_URL"] = get_test_postgres_url()

from celery import Celery
from celery.exceptions import SoftTimeLimitExceeded

from core import db_service, session as sess_mod
from core.runner import is_lifecycle_abort_exception
from core.scan_lifecycle import (
    AttemptResultPublisher,
    ExecutionManifestStore,
    LeaseHeartbeatManager,
    acquire_owned_attempt,
    default_worker_owner,
    evaluate_task_admission,
)
from database import SessionLocal

f08_celery = Celery("yemenscan_f08_prefork_test", broker=TEST_REDIS_URL, backend=TEST_REDIS_URL)
f08_celery.conf.update(
    broker_url=TEST_REDIS_URL,
    result_backend=TEST_REDIS_URL,
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    task_reject_on_worker_lost=True,
    broker_transport_options={"visibility_timeout": 28800},
    result_expires=300,
)


@f08_celery.task(bind=True, name="yemenscan.test.f08_soft_timeout")
def synthetic_soft_timeout_scan(self, scan_id: str, domain: str = "f08-pg.example.com", can_continue: bool = False):
    scans_override = os.getenv("YEMENSCAN_TEST_SCANS_DIR")
    if scans_override:
        sess_mod.SCANS_DIR = scans_override

    req = getattr(self, "request", None)
    task_id = str(getattr(req, "id", None) or f"f08-{uuid.uuid4().hex[:8]}")
    sdir = sess_mod.get_session_dir(scan_id)
    os.makedirs(sdir, exist_ok=True)

    decision = evaluate_task_admission(scan_id=scan_id, session_dir=sdir, task_id=task_id, resume=False)
    if not decision.allowed:
        return {"status": "skipped", "reason": decision.reason}

    acquired, identity, lease, holder = acquire_owned_attempt(
        scan_id=scan_id,
        session_dir=sdir,
        task_id=task_id,
        owner=default_worker_owner(),
        domain=domain,
        ttl_seconds=15.0,
        db_session_factory=SessionLocal,
    )
    if not acquired or identity is None or lease is None:
        return {"status": "skipped", "reason": "lease_race_lost"}

    retry_containers_launched = 0
    propagated = False
    try:
        with LeaseHeartbeatManager(lease=lease, renew_interval=0.2, stall_timeout_seconds=15.0) as hb:
            try:
                # Simulates HardenedDockerBackend.execute_batch's generic except handler:
                # a real Celery prefork timer fires SoftTimeLimitExceeded during the wait loop.
                try:
                    while True:
                        hb.assert_healthy()
                        time.sleep(0.05)
                except Exception as exc:
                    if is_lifecycle_abort_exception(exc):
                        propagated = isinstance(exc, SoftTimeLimitExceeded)
                        ExecutionManifestStore.mark_attempt_status(sdir, identity.attempt_id, "timed_out", reason=type(exc).__name__)
                        raise
                    retry_containers_launched += 1
                    raise
            except SoftTimeLimitExceeded:
                ExecutionManifestStore.mark_attempt_status(sdir, identity.attempt_id, "timed_out", reason="SoftTimeLimitExceeded")
                findings = [{
                    "id": "SYNTH-F08-PARTIAL",
                    "title": "Synthetic Partial Finding Preserved on Soft Timeout",
                    "severity": "LOW",
                    "url": f"https://{domain}/api/partial",
                }]
                pub = AttemptResultPublisher(sdir, scan_id, identity)
                bundle = pub.publish_atomic(
                    domain=domain,
                    final_status="timed_out",
                    tool_statuses={"synthetic": "timed_out"},
                    scan_profile="comprehensive",
                    unified_findings=findings,
                    metadata_dict={"soft_timeout_propagated": propagated, "retry_containers_launched": retry_containers_launched},
                    lease_or_mgr=hb,
                    db_session_factory=SessionLocal,
                    ingest_fn=db_service.ingest_scan_from_directory,
                )
                sess_mod.update_status(
                    scan_id,
                    status="timed_out",
                    stage="timed_out",
                    tool="none",
                    progress=85,
                    is_completed=True,
                    has_error=True,
                    error="SoftTimeLimitExceeded",
                    attempt_id=identity.attempt_id,
                    fencing_token=identity.fencing_token,
                    clear_active_attempt=True,
                    extra_fields={
                        "published_attempt_id": identity.attempt_id,
                        "publication_state": "committed",
                        "terminal_reason": "soft_time_limit_exceeded",
                    },
                    force_transition=True,
                )
                return {
                    "status": "timed_out",
                    "soft_timeout_propagated": propagated,
                    "retry_containers_launched": retry_containers_launched,
                    "attempt_id": identity.attempt_id,
                    "fencing_token": identity.fencing_token,
                    "worker_pid": os.getpid(),
                    "published_at": bundle.get("published_at"),
                }
    finally:
        lease.release()
