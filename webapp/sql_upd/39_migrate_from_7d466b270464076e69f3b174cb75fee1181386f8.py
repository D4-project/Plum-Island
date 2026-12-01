"""Index both directions of the report-to-target association."""

# pylint: disable=invalid-name


def migrate(connection):
    """Keep all existing associations, including duplicate pairs."""
    connection.execute(
        "CREATE INDEX IF NOT EXISTS idx_jobs_targets_job_target "
        "ON jobs_targets_assoc (job_id, target_id)"
    )
    connection.execute(
        "CREATE INDEX IF NOT EXISTS idx_jobs_targets_target_job "
        "ON jobs_targets_assoc (target_id, job_id)"
    )
