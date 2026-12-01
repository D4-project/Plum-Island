"""Foreground ingestion takes precedence between background writes."""

import tempfile
import threading
import unittest
from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import Mock, patch

from app.utils import index_reconciliation as reconciliation


class IndexWritePriorityTest(unittest.TestCase):
    """Regression checks for index write priority test."""

    def test_kvrocks_uses_resp2(self):
        """Verify kvrocks uses resp2."""
        with patch("app.utils.kvrocks.redis.Redis") as connection:
            reconciliation.KVrocksIndexer(socket_timeout=10)
        self.assertEqual(connection.call_args.kwargs["protocol"], 2)

    def test_queue_snapshot_does_not_acquire_capture_barrier(self):
        """Verify queue snapshot does not acquire capture barrier."""
        raw = Mock()
        with patch.object(
            reconciliation,
            "write_barrier",
            side_effect=AssertionError("capture barrier acquired"),
        ):
            reconciliation.queue_snapshot(raw, {"revision": "one"}, full=True)
        raw.pipeline.return_value.execute.assert_called_once()

    def test_parse_outside_barrier_retries_when_generation_changes(self):
        """Verify parse outside barrier retries when generation changes."""
        raw = Mock()
        raw.mget.side_effect = [(g, None) for g in ("old", "new", "new", "new")]
        snapshots = [{"revision": "old"}, {"revision": "new"}]
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.dict("os.environ", {"PLUM_INDEX_STATE_DIR": directory}),
            patch.object(reconciliation, "read_json", side_effect=snapshots),
            patch.object(
                reconciliation,
                "RulePlan",
                side_effect=lambda snapshot: SimpleNamespace(
                    snapshot=snapshot, evaluate=lambda *_args, **_kwargs: ([], {})
                ),
            ),
            patch.object(reconciliation, "_ingest_batch") as save,
        ):

            def parse(_source, _snapshot):
                """Provide the parse test fixture."""
                with reconciliation.file_lock(
                    reconciliation.state_directory() / "writes.lock", blocking=False
                ):
                    return {"uid": "one"}

            with patch.object(
                reconciliation, "parsed_source", side_effect=parse
            ) as parsed:
                reconciliation.ingest_sources(raw, [{"id": "one"}], {})
            self.assertEqual(parsed.call_count, 2)
            save.assert_called_once()
            self.assertEqual(save.call_args.args[1:3], ("new", snapshots[1]))

    def test_gui_arrives_during_parsing_before_first_write(self):
        raw = Mock()
        raw.mget.side_effect = [(None, None)] + [(None, "1")] * 5
        sizes = []
        with (
            patch.object(
                reconciliation, "_ingestion_plan", return_value=(Mock(), False, False)
            ),
            patch.object(
                reconciliation, "_prepare_observation", side_effect=lambda doc, _: doc
            ) as prepare,
            patch.object(reconciliation, "write_barrier", return_value=nullcontext()),
            patch.object(reconciliation, "_ingest_batch") as write,
        ):
            sources = [{"id": uid} for uid in ("a", "b", "c")]
            reconciliation.ingest_sources(
                raw, sources, {}, on_batch=lambda n, gui: sizes.append((n, gui))
            )
        self.assertEqual(prepare.call_count, 3)
        self.assertEqual(sizes, [(1, True)] * 3)
        self.assertEqual(
            [call.args[3] for call in write.call_args_list], [[s] for s in sources]
        )

    def test_large_documents_and_duplicate_uids_split_groups(self):
        huge = {"id": "big", "data": "x" * reconciliation.INGEST_BATCH_BYTES}
        docs = [{"id": "a"}, huge, {"id": "b"}, {"id": "c"}, {"id": "b"}]
        self.assertEqual(
            list(reconciliation._source_groups(docs)),
            [docs[:1], [huge], docs[2:4], docs[4:]],
        )

    def test_background_yields_to_waiting_ingestion(self):
        """Verify background yields to waiting ingestion."""
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.dict("os.environ", {"PLUM_INDEX_STATE_DIR": directory}),
        ):
            waiting = threading.Event()
            foreground_done = threading.Event()
            order = []

            def foreground():
                """Provide the foreground test fixture."""
                waiting.set()
                with reconciliation.write_barrier():
                    order.append("ingestion")
                foreground_done.set()

            def background():
                """Provide the background test fixture."""
                with reconciliation.write_barrier(background=True):
                    order.append("retag")

            # Hold the write lock while foreground advertises its priority.
            with reconciliation.file_lock(
                reconciliation.state_directory() / "writes.lock"
            ):
                first = threading.Thread(target=foreground)
                first.start()
                self.assertTrue(waiting.wait(2))
                # Observe the actual foreground intent, rather than relying on sleep.
                for _ in range(200):
                    try:
                        with reconciliation.file_lock(
                            reconciliation.state_directory() / "ingestion.lock",
                            blocking=False,
                        ):
                            pass
                    except BlockingIOError:
                        break
                    threading.Event().wait(0.01)
                else:
                    self.fail("Foreground did not advertise pending ingestion")
                second = threading.Thread(target=background)
                second.start()
            self.assertTrue(foreground_done.wait(2))
            first.join(2)
            second.join(2)
            self.assertFalse(second.is_alive())
            self.assertEqual(order, ["ingestion", "retag"])
