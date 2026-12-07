"""
Helpers for scan profile cycle tracking.

The scheduler already owns queue creation and target/profile runtime state.
This module only derives cycle metadata from that state:
- current cycle row for each scan profile,
- progress counters,
- finished timestamp when every applicable target has been scanned.
"""

# pylint: disable=no-name-in-module

import logging

from sqlalchemy import and_, exists, func, or_, text

from .. import db
from ..models import (
    Jobs,
    FilteredScanTargets,
    ScanProfileCycles,
    ScanProfiles,
    TargetScanStates,
    Targets,
    assoc_scanprofiles_targets,
)
from .timeutils import utcnow_naive

SCANPROFILE_CYCLES_RETAINED = 2
logger = logging.getLogger("flask_appbuilder")


def dispatchable_profile_filter():
    """Restrict waiting jobs to enabled profiles and current search cycles."""
    current_filter = exists().where(
        and_(
            ScanProfiles.id == Jobs.scanprofile_id,
            ScanProfiles.scan_enabled.is_(True),
            ScanProfileCycles.id == Jobs.scanprofile_cycle_id,
            ScanProfileCycles.scanprofile_id == ScanProfiles.id,
            ScanProfileCycles.filter_revision == ScanProfiles.filter_revision,
        )
    )
    ordinary_profile = exists().where(
        and_(
            ScanProfiles.id == Jobs.scanprofile_id,
            ScanProfiles.scan_enabled.is_(True),
            or_(
                ScanProfiles.apply_to_all.is_(True),
                ScanProfiles.search_query.is_(None),
                ScanProfiles.search_query == "",
            ),
        )
    )
    return or_(Jobs.scanprofile_id.is_(None), ordinary_profile, current_filter)


def get_current_max_target_id():
    """
    Return the target high-water mark used when a new cycle starts.
    """
    return int(db.session.query(func.max(Targets.id)).scalar() or 0)


def get_running_scanprofile_cycle(scanprofile_id):
    """
    Return the newest running cycle for one profile, when present.
    """
    return (
        db.session.query(ScanProfileCycles)
        .filter(
            ScanProfileCycles.scanprofile_id == scanprofile_id,
            ScanProfileCycles.status == "running",
        )
        .order_by(ScanProfileCycles.started_at.desc(), ScanProfileCycles.id.desc())
        .first()
    )


def _active_applicable_state_query(profile, max_target_id=None):
    """
    Return target/profile states that currently belong to `profile`.

    `apply_to_all` profiles count every active target. Explicit profiles count
    only active targets still present in `scanprofiles_targets_assoc`.

    When `max_target_id` is provided, targets created after the cycle started
    are excluded. Existing targets associated with an explicit profile during
    the cycle may still join it; target ID is the intentional only boundary.
    """
    query = (
        db.session.query(TargetScanStates)
        .join(Targets, TargetScanStates.target_id == Targets.id)
        .filter(
            TargetScanStates.scanprofile_id == profile.id,
            Targets.active.is_(True),
        )
    )
    if max_target_id is not None:
        query = query.filter(Targets.id <= int(max_target_id))
    if profile.apply_to_all:
        return query

    return query.filter(
        exists().where(
            and_(
                assoc_scanprofiles_targets.c.scanprofile_id == profile.id,
                assoc_scanprofiles_targets.c.target_id == TargetScanStates.target_id,
            )
        )
    )


def prune_scanprofile_cycles(scanprofile_id, keep=SCANPROFILE_CYCLES_RETAINED):
    """
    Keep only the useful cycle rows for one scan profile.

    Retention is total rows per profile:
    - keep the newest running cycle when one exists,
    - fill remaining slots with newest finished cycles,
    - if no running cycle exists, keep the two newest finished cycles.

    Jobs and filtered target rows may reference old cycle rows. Filtered work
    is deleted and old jobs are unlinked before deleting cycles. Jobs still
    keep their scan profile label via `jobs.scanprofile_name`.
    """
    keep = max(1, int(keep or SCANPROFILE_CYCLES_RETAINED))
    cycles = (
        db.session.query(ScanProfileCycles)
        .filter(ScanProfileCycles.scanprofile_id == scanprofile_id)
        .all()
    )
    if len(cycles) <= keep:
        return 0

    running_cycles = sorted(
        (cycle for cycle in cycles if cycle.status == "running"),
        key=lambda cycle: (cycle.started_at, cycle.id),
        reverse=True,
    )
    finished_cycles = sorted(
        (cycle for cycle in cycles if cycle.status == "finished"),
        key=lambda cycle: (
            cycle.finished_at or cycle.started_at,
            cycle.started_at,
            cycle.id,
        ),
        reverse=True,
    )

    kept_ids = []
    if running_cycles:
        kept_ids.append(running_cycles[0].id)
    kept_ids.extend(
        cycle.id for cycle in finished_cycles[: max(0, keep - len(kept_ids))]
    )

    # If unexpected statuses exist, only keep them when no normal cycle filled
    # the retention budget.
    if len(kept_ids) < keep:
        other_cycles = sorted(
            (cycle for cycle in cycles if cycle.status not in {"running", "finished"}),
            key=lambda cycle: (cycle.started_at, cycle.id),
            reverse=True,
        )
        kept_ids.extend(cycle.id for cycle in other_cycles[: keep - len(kept_ids)])

    profile = (
        db.session.query(ScanProfiles)
        .filter(ScanProfiles.id == scanprofile_id)
        .one_or_none()
    )
    if profile is not None:
        kept_running_cycle = next(
            (cycle for cycle in running_cycles if cycle.id in kept_ids),
            None,
        )
        latest_finished_cycle = next(
            (cycle for cycle in finished_cycles if cycle.id in kept_ids),
            None,
        )
        profile.current_cycle_id = (
            kept_running_cycle.id if kept_running_cycle is not None else None
        )
        profile.last_cycle_finished_at = (
            latest_finished_cycle.finished_at
            if latest_finished_cycle is not None
            else None
        )

    obsolete_ids = [cycle.id for cycle in cycles if cycle.id not in set(kept_ids)]
    if not obsolete_ids:
        return 0

    db.session.query(FilteredScanTargets).filter(
        FilteredScanTargets.cycle_id.in_(obsolete_ids)
    ).delete(synchronize_session=False)
    db.session.query(Jobs).filter(Jobs.scanprofile_cycle_id.in_(obsolete_ids)).update(
        {Jobs.scanprofile_cycle_id: None},
        synchronize_session=False,
    )
    deleted = (
        db.session.query(ScanProfileCycles)
        .filter(ScanProfileCycles.id.in_(obsolete_ids))
        .delete(synchronize_session=False)
        or 0
    )
    return deleted


def prune_all_scanprofile_cycles(keep=SCANPROFILE_CYCLES_RETAINED):
    """
    Apply cycle retention to every scan profile that has cycle history.
    """
    profile_ids = [
        row[0]
        for row in db.session.query(ScanProfileCycles.scanprofile_id).distinct().all()
    ]
    return sum(
        prune_scanprofile_cycles(profile_id, keep=keep) for profile_id in profile_ids
    )


def _unfinished_job_counts(cycle_id):
    """
    Count queued and active unfinished jobs attached to one cycle.
    """
    rows = (
        db.session.query(Jobs.active, func.count(Jobs.id))
        .filter(
            Jobs.scanprofile_cycle_id == cycle_id,
            Jobs.finished.is_(False),
        )
        .group_by(Jobs.active)
        .all()
    )
    counts = {False: 0, True: 0}
    for active, count in rows:
        counts[bool(active)] = int(count or 0)
    return counts[False], counts[True]


def _finished_job_scan_unit_count(cycle_id):
    """
    Count scan units from finished jobs attached to a cycle.
    """
    if cycle_id is None:
        return 0
    return (
        db.session.query(func.coalesce(func.sum(Jobs.scan_unit_count), 0))
        .filter(
            Jobs.scanprofile_cycle_id == cycle_id,
            Jobs.finished.is_(True),
        )
        .scalar()
        or 0
    )


def reconcile_scanprofile_cycle(
    scanprofile_id,
    cycle=None,
    now=None,
    prune_history=True,
):
    """
    Recalculate one running scan-profile cycle from persisted runtime state.

    Completion rule:
    - target belongs to cycle if it is active, currently applicable to the
      profile, and its id is not above the cycle high-water mark,
    - target is complete if its target/profile state has `working = False` and
      `last_scan >= cycle.started_at`,
    - cycle finishes only when all bounded states are complete and there are no
      unfinished jobs attached to the cycle.

    The function is idempotent and does not commit. Callers own transaction
    boundaries so scheduler ticks, API job completion, and admin deletes can
    keep their existing commit behavior. Latency-sensitive callers pass
    ``prune_history=False`` because unlinking jobs from obsolete cycles can be
    a large write and is not required to reconcile the current cycle.
    """
    now = now or utcnow_naive()
    if cycle is None:
        cycle = get_running_scanprofile_cycle(scanprofile_id)
    if cycle is None:
        return None

    profile = (
        db.session.query(ScanProfiles)
        .filter(ScanProfiles.id == scanprofile_id)
        .one_or_none()
    )
    if profile is None:
        return None

    if cycle.max_target_id is None:
        cycle.max_target_id = get_current_max_target_id()

    if cycle.filter_revision is not None:
        legacy_target_count = (
            db.session.query(func.count(FilteredScanTargets.id))
            .filter(FilteredScanTargets.cycle_id == cycle.id)
            .scalar()
            or 0
        )
        if legacy_target_count:
            target_count = legacy_target_count
            completed_count = (
                db.session.query(func.count(FilteredScanTargets.id))
                .join(Jobs, FilteredScanTargets.job_id == Jobs.id)
                .filter(
                    FilteredScanTargets.cycle_id == cycle.id,
                    FilteredScanTargets.status != "cancelled",
                    Jobs.finished.is_(True),
                )
                .scalar()
                or 0
            )
        else:
            target_count = cycle.scan_unit_count or 0
            completed_count = (
                db.session.query(func.coalesce(func.sum(Jobs.scan_unit_count), 0))
                .filter(
                    Jobs.scanprofile_cycle_id == cycle.id,
                    Jobs.finished.is_(True),
                )
                .scalar()
                or 0
            )
        queued_jobs, active_jobs = _unfinished_job_counts(cycle.id)
        cycle.target_count = target_count
        cycle.completed_target_count = completed_count
        cycle.scan_unit_count = target_count
        cycle.completed_scan_unit_count = completed_count
        if legacy_target_count and cycle.preparation_status in {"queued", "no_matches"}:
            if (
                db.session.query(FilteredScanTargets.id)
                .filter_by(cycle_id=cycle.id, status="pending", job_id=None)
                .first()
                is not None
            ):
                cycle.preparation_status = "ready"
        preparation_done = cycle.preparation_status in {
            "queued",
            "no_matches",
            "cancelled",
        }
        if preparation_done and queued_jobs + active_jobs == 0:
            cycle.status = "finished"
            cycle.finished_at = cycle.finished_at or now
            profile.current_cycle_id = None
            profile.last_cycle_finished_at = cycle.finished_at
        else:
            cycle.status = "running"
            cycle.finished_at = None
            profile.current_cycle_id = cycle.id
        if prune_history:
            prune_scanprofile_cycles(scanprofile_id)
        return cycle

    state_query = _active_applicable_state_query(profile, cycle.max_target_id)
    target_count = state_query.count()
    scan_unit_count = (
        state_query.with_entities(
            func.coalesce(func.sum(Targets.scan_unit_count), 0)
        ).scalar()
        or 0
    )
    completed_state_query = (
        state_query.filter(
            TargetScanStates.working.is_(False),
            TargetScanStates.requeue_required.is_(False),
            TargetScanStates.last_scan.isnot(None),
            TargetScanStates.last_scan >= cycle.started_at,
        )
        if cycle.started_at is not None
        else state_query.filter(False)
    )
    completed_count = completed_state_query.count()
    completed_state_scan_units = (
        completed_state_query.with_entities(
            func.coalesce(func.sum(Targets.scan_unit_count), 0)
        ).scalar()
        or 0
    )
    completed_scan_unit_count = max(
        int(cycle.completed_scan_unit_count or 0),
        int(completed_state_scan_units or 0),
        int(_finished_job_scan_unit_count(cycle.id) or 0),
    )
    if scan_unit_count:
        completed_scan_unit_count = min(completed_scan_unit_count, scan_unit_count)
    queued_jobs, active_jobs = _unfinished_job_counts(cycle.id)
    unfinished_jobs = queued_jobs + active_jobs

    cycle.target_count = target_count
    cycle.completed_target_count = completed_count
    cycle.scan_unit_count = scan_unit_count
    cycle.completed_scan_unit_count = completed_scan_unit_count

    logger.debug(
        "Scan cycle reconcile: cycle_id=%s profile_id=%s max_target_id=%s "
        "targets=%s completed_targets=%s scan_units=%s "
        "completed_scan_units=%s queued_jobs=%s active_jobs=%s "
        "completion_blocked=%s",
        cycle.id,
        scanprofile_id,
        cycle.max_target_id,
        target_count,
        completed_count,
        scan_unit_count,
        completed_scan_unit_count,
        queued_jobs,
        active_jobs,
        completed_count < target_count or unfinished_jobs > 0,
    )

    if completed_count >= target_count and unfinished_jobs == 0:
        cycle.status = "finished"
        cycle.finished_at = cycle.finished_at or now
        cycle.completed_scan_unit_count = cycle.scan_unit_count
        profile.current_cycle_id = None
        profile.last_cycle_finished_at = cycle.finished_at
    else:
        cycle.status = "running"
        cycle.finished_at = None
        profile.current_cycle_id = cycle.id

    if prune_history:
        prune_scanprofile_cycles(scanprofile_id)
    return cycle


def get_or_create_running_cycle(
    scanprofile_id,
    now=None,
    max_target_id=None,
    reconcile=True,
):
    """
    Return current running cycle for a profile, creating one if needed.

    The scheduler calls this only after it found due target/profile states.
    Starting the cycle before jobs are inserted gives every new job the same
    `started_at` boundary and lets completion be derived from later
    `last_scan` values.

    Callers that pass ``reconcile=False`` must establish the profile's current
    cycle reference and commit immediately. This lets queue generation persist
    a new cycle before CPU-side job preparation, without retaining SQLite's
    writer lock during that work. Existing callers keep the historical
    reconcile-on-return behavior by default.
    """
    now = now or utcnow_naive()
    cycle = get_running_scanprofile_cycle(scanprofile_id)
    if cycle is None:
        if max_target_id is None:
            max_target_id = get_current_max_target_id()
        cycle = ScanProfileCycles(
            scanprofile_id=scanprofile_id,
            started_at=now,
            status="running",
            max_target_id=int(max_target_id),
        )
        db.session.add(cycle)
        db.session.flush()
    elif cycle.max_target_id is None:
        cycle.max_target_id = int(
            get_current_max_target_id() if max_target_id is None else max_target_id
        )

    if not reconcile:
        return cycle
    return reconcile_scanprofile_cycle(scanprofile_id, cycle=cycle, now=now)


def reconcile_running_scanprofile_cycles(now=None):
    """
    Recalculate every running cycle once.

    This runs at scheduler start so cycle metadata survives process restarts
    and catches state changes from admin edits without changing scheduling
    order or batching.
    """
    now = now or utcnow_naive()
    running_cycles = (
        db.session.query(ScanProfileCycles)
        .filter(ScanProfileCycles.status == "running")
        .order_by(ScanProfileCycles.scanprofile_id.asc(), ScanProfileCycles.id.asc())
        .all()
    )
    for cycle in running_cycles:
        reconcile_scanprofile_cycle(cycle.scanprofile_id, cycle=cycle, now=now)
    return len(running_cycles)


def release_orphaned_scan_states_for_profile(scanprofile_id, target_ids=None):
    """
    Release working states for a profile after admin job deletion.

    The scheduler still has its periodic global orphan repair. This targeted
    path exists so deleting a job does not leave the profile cycle waiting for
    the next global sweep when affected targets can be known from the deleted
    job rows.
    """
    params = {"profile_id": scanprofile_id}
    target_filter = ""
    if target_ids is not None:
        target_ids = sorted({int(target_id) for target_id in target_ids})
        if not target_ids:
            return 0
        target_params = {
            f"target_id_{index}": target_id
            for index, target_id in enumerate(target_ids)
        }
        params.update(target_params)
        placeholders = ", ".join(
            f":target_id_{index}" for index in range(len(target_ids))
        )
        target_filter = f"AND tss.target_id IN ({placeholders})"

    released = (
        db.session.execute(
            text(f"""
                UPDATE target_scan_states AS tss
                   SET working = 0
                 WHERE tss.scanprofile_id = :profile_id
                   AND tss.working = 1
                   {target_filter}
                   AND NOT EXISTS (
                        SELECT 1
                          FROM jobs_targets_assoc AS jta
                          JOIN jobs AS j ON j.id = jta.job_id
                         WHERE jta.target_id = tss.target_id
                           AND j.scanprofile_id = tss.scanprofile_id
                           AND j.finished = 0
                   )
                """),
            params,
        ).rowcount
        or 0
    )

    affected_target_ids = target_ids
    if affected_target_ids is None:
        affected_target_ids = [
            row[0]
            for row in db.session.execute(
                text("""
                    SELECT target_id
                      FROM target_scan_states
                     WHERE scanprofile_id = :profile_id
                    """),
                {"profile_id": scanprofile_id},
            ).fetchall()
        ]

    for target_id in affected_target_ids:
        db.session.execute(
            text("""
                UPDATE targets
                   SET working = 0
                 WHERE id = :target_id
                   AND working = 1
                   AND NOT EXISTS (
                        SELECT 1
                          FROM target_scan_states AS tss
                         WHERE tss.target_id = targets.id
                           AND tss.working = 1
                   )
                """),
            {"target_id": target_id},
        )

    return released
