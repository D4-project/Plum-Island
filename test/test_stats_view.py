"""Regression checks for the operational Stats view."""

import ast
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[1]


class StatsViewTest(unittest.TestCase):
    """Each tab reads only its own data source."""

    def test_cached_tabs_and_activity_tabs_use_their_own_sources(self):
        """Overview and Detections perform exactly one cache read per request."""
        tree = ast.parse((ROOT / "webapp/app/views.py").read_text())
        view = next(
            node
            for node in tree.body
            if isinstance(node, ast.ClassDef) and node.name == "StatsView"
        )
        view.bases = []
        view.body = [
            node
            for node in view.body
            if isinstance(node, ast.FunctionDef) and node.name == "index"
        ]
        view.body[0].decorator_list = []

        namespace = {
            "db": SimpleNamespace(session=Mock()),
            "app": SimpleNamespace(config={"STATS_REFRESH_TIME": "03:45"}),
            "state_directory": Mock(return_value=ROOT),
            "OVERVIEW_FILE": "stats-overview.json",
            "utcnow_naive": lambda: None,
            "request": SimpleNamespace(args={"tab": "overview"}),
            "PERIODS": ("hour", "hour48"),
            "activity_series": Mock(return_value={}),
            "ingestion_series": Mock(return_value={}),
        }
        module = ast.fix_missing_locations(ast.Module(body=[view], type_ignores=[]))
        exec(compile(module, "<isolated StatsView>", "exec"), namespace)
        instance = namespace["StatsView"]()
        instance.render_template = lambda _name, **context: context

        for snapshot in (None, {"scanned_port_count": 7}):
            namespace["read_snapshot"] = Mock(return_value=snapshot)
            for period, tool in (("hour", "all"), ("hour48", "masscan")):
                namespace["request"].args = {
                    "tab": "overview",
                    "period": period,
                    "tool": tool,
                }
                context = instance.index()
                self.assertEqual(context["stats"], snapshot)
                self.assertEqual(context["refresh_time"], "03:45")
                namespace["read_snapshot"].assert_called_once_with(
                    ROOT, namespace["OVERVIEW_FILE"]
                )
                namespace["read_snapshot"].reset_mock()
        namespace["activity_series"].assert_not_called()
        namespace["ingestion_series"].assert_not_called()

        # Legacy Graphs links still select Scanning.
        namespace["request"].args = {"tab": "graphs", "period": "bad", "tool": "bad"}
        graphs = instance.index()
        self.assertEqual(graphs["stats_tab"], "scanning")
        self.assertNotIn("stats", graphs)
        namespace["activity_series"].assert_called_once_with(
            namespace["db"].session, None, "hour", "all"
        )

        namespace["request"].args = {"tab": "ingestion", "period": "hour48"}
        ingestion = instance.index()
        self.assertEqual(ingestion["stats_tab"], "ingestion")
        self.assertNotIn("stats", ingestion)
        namespace["ingestion_series"].assert_called_once_with(
            namespace["db"].session, None, "hour48"
        )

        namespace["request"].args = {"tab": "detections"}
        for snapshot in (None, {"end": "yesterday"}):
            namespace["read_snapshot"] = Mock(return_value=snapshot)
            cached = instance.index()
            self.assertEqual(cached["detections"], snapshot)
            self.assertEqual(cached["refresh_time"], "03:45")
            namespace["read_snapshot"].assert_called_once_with(ROOT)
        namespace["db"].session.query.assert_not_called()


if __name__ == "__main__":
    unittest.main()
