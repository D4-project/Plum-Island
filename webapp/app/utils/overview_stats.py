"""Publish the inventory counters used by Stats Overview."""

from netaddr import IPNetwork
from sqlalchemy import func, select

from app.models import Ports, Targets
from app.utils.detection_stats import OVERVIEW_FILE, publish_snapshot
from app.utils.mutils import is_valid_cidr, is_valid_fqdn, is_valid_ip
from app.utils.timeutils import utcnow_aware

TARGET_BATCH = 1000


def _target_batches(engine):
    """Read by primary key, releasing the SQL connection before validating names."""
    targets = select(Targets.id, Targets.value).order_by(Targets.id).limit(TARGET_BATCH)
    with engine.connect() as conn:
        last_id = conn.scalar(select(func.max(Targets.id)))
    cursor = None
    while last_id is not None and cursor != last_id:
        page = targets.where(Targets.id <= last_id)
        if cursor is not None:
            page = page.where(Targets.id > cursor)
        with engine.connect() as conn:
            rows = conn.execute(page).all()
        if not rows:
            return
        yield rows
        cursor = rows[-1].id


def refresh_overview(engine, indexer, directory, extra_suffixes, stopping):
    """Count all configured targets in bounded reads and publish the complete totals."""
    cidrs = fqdns = addresses = cidr_hosts = 0
    for rows in _target_batches(engine):
        if stopping():
            return
        for row in rows:
            value = str(row.value or "").strip()
            if is_valid_ip(value):
                addresses += 1
            elif is_valid_cidr(value):
                cidrs += 1
                cidr_hosts += int(IPNetwork(value).size)
            elif is_valid_fqdn(value, extra_suffixes):
                fqdns += 1

    if stopping():
        return
    with engine.connect() as conn:
        scanned_ports = conn.scalar(
            select(func.count(Ports.id.distinct()))
            .select_from(Ports)
            .join(Ports.scanprofiles)
        )
    objects = indexer.objects_count()
    publish_snapshot(
        directory,
        OVERVIEW_FILE,
        {
            "cidr_count": cidrs,
            "fqdn_count": fqdns,
            "cidr_host_count": cidr_hosts,
            "total_hosts_to_scan": addresses + fqdns + cidr_hosts,
            "scanned_port_count": scanned_ports,
            "kv_scanned_host_count": objects["ip_count"],
            "kv_scan_result_count": objects["uid_count"],
            "published": utcnow_aware().strftime("%Y-%m-%d %H:%M UTC"),
        },
    )
