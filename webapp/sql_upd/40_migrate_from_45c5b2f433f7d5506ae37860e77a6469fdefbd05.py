"""Store the optional executable paths and versions reported by agents."""

# pylint: disable=invalid-name


def migrate(connection):
    """Preserve existing bots and their scanner capabilities."""
    columns = {row[1] for row in connection.execute("PRAGMA table_info(bots)")}
    if "tool_versions" not in columns:
        connection.execute("ALTER TABLE bots ADD COLUMN tool_versions JSON")
