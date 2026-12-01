"""Persist the start of each report slice before submitting an export batch."""

# pylint: disable=invalid-name


def migrate(connection):
    """Existing pending tasks keep their previously recorded UID and offset."""
    columns = {row[1] for row in connection.execute("PRAGMA table_info(jobs)")}
    if "meili_submission_start" not in columns:
        connection.execute("ALTER TABLE jobs ADD COLUMN meili_submission_start INTEGER")
