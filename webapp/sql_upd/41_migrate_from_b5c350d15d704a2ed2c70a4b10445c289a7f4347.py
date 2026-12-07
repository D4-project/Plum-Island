"""Remember target/profile work invalidated while older jobs can still report."""

# pylint: disable=invalid-name


def migrate(connection):
    """Keep existing scan history and initialize pending regeneration to false."""
    columns = {
        row[1] for row in connection.execute("PRAGMA table_info(target_scan_states)")
    }
    if "requeue_required" not in columns:
        connection.execute(
            "ALTER TABLE target_scan_states ADD COLUMN requeue_required BOOLEAN NOT NULL DEFAULT 0"
        )
    connection.execute(
        "CREATE INDEX IF NOT EXISTS idx_filtered_scan_targets_job ON filtered_scan_targets(job_id)"
    )
    connection.execute(
        "CREATE INDEX IF NOT EXISTS idx_target_state_requeue ON target_scan_states"
        "(requeue_required, scanprofile_id, working, target_id) WHERE requeue_required = 1"
    )
