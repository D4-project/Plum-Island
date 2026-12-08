"""Verify dump history before destructive replacement, without live services."""

import fnmatch
import importlib
import io
import json
import sys
import tempfile
import unittest
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
with mock.patch.object(
    sys, "path", [str(ROOT / "tools"), str(ROOT / "webapp/app/utils"), *sys.path]
):
    importer = importlib.import_module("tools.reimport_port_dump")
    KVrocksIndexer = importlib.import_module("kvrocks").KVrocksIndexer
rebuild = importer.index_kvrocks


class MemoryPipeline:
    """Execute queued operations against an isolated in-memory store."""

    def __init__(self, store):
        """Provide the init test fixture."""
        self.store, self.calls = store, []

    def __getattr__(self, name):
        """Provide the getattr test fixture."""

        def queue(*args, **kwargs):
            """Provide the queue test fixture."""
            self.calls.append((name, args, kwargs))
            return self

        return queue

    def execute(self):
        """Return reads and apply writes in command order."""
        result = [
            getattr(self.store, name)(*args, **kwargs)
            for name, args, kwargs in self.calls
        ]
        self.calls.clear()
        return result


class MemoryStore:
    """Minimal Kvrocks command semantics needed for rebuild/index tests."""

    # pylint: disable=missing-function-docstring
    def __init__(self):
        """Provide the init test fixture."""
        self.data = {
            "doc:u": {"ip": "8.8.8.8", "first_seen": "100", "last_seen": "500"}
        }

    def pipeline(self, **_kwargs):
        """Provide the pipeline test fixture."""
        return MemoryPipeline(self)

    def scan_iter(self, match, **_kwargs):
        """Provide the scan iter test fixture."""
        return iter([key for key in self.data if fnmatch.fnmatchcase(key, match)])

    def delete(self, *keys):
        """Provide the delete test fixture."""
        found = sum(key in self.data for key in keys)
        for key in keys:
            self.data.pop(key, None)
        return found

    def hgetall(self, key):
        """Provide the hgetall test fixture."""
        return dict(self.data.get(key, {}))

    def get(self, key):
        """Read a string value."""
        return self.data.get(key)

    def mget(self, *keys):
        """Read multiple string values in request order."""
        return [self.get(key) for key in keys]

    def smembers(self, key):
        """Provide the smembers test fixture."""
        return set(self.data.get(key, set()))

    def smismember(self, key, values):
        """Check multiple memberships in request order."""
        members = self.smembers(key)
        return [value in members for value in values]

    def hset(self, key, mapping):
        """Provide the hset test fixture."""
        self.data.setdefault(key, {}).update(mapping)

    def zadd(self, key, mapping):
        """Provide the zadd test fixture."""
        self.data.setdefault(key, {}).update(mapping)

    def sadd(self, key, *values):
        """Provide the sadd test fixture."""
        self.data.setdefault(key, set()).update(values)

    def srem(self, key, value):
        """Provide the srem test fixture."""
        self.data.setdefault(key, set()).discard(value)

    def set(self, key, value):
        """Provide the set test fixture."""
        self.data[key] = value


class ReimportHistoryTests(unittest.TestCase):
    """History validation must precede every backend mutation."""

    def setUp(self):
        # unittest owns this context and closes it even when setUp/test fails.
        # pylint: disable=consider-using-with
        """Create isolated state for the regression checks."""
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        # pylint: enable=consider-using-with
        self.document = self.root / "renamed-file.json"
        self.document.write_text(
            json.dumps({"id": "u", "ip": "8.8.8.8", "body": {"endtime": 300}})
        )
        self.companion = self.document.with_suffix(".time")
        self.stack = self.enterContext(ExitStack())
        self.stack.enter_context(
            mock.patch.object(rebuild, "KVrocksIndexer", KVrocksIndexer)
        )
        self.stack.enter_context(redirect_stdout(io.StringIO()))

    def backend_mocks(self):
        """Keep real validation while isolating configuration and backend writes."""
        mocks = {
            "load_tool_config": mock.Mock(return_value=10),
            "validate_out_targets": mock.Mock(),
            "print_out_targets": mock.Mock(),
            "prepare_index_kvrocks_runtime": mock.Mock(),
            "replace_meili_from_dump": mock.Mock(),
            "rebuild_kvrocks_from_dump": mock.Mock(return_value=(1, 1, 0)),
        }
        self.stack.enter_context(mock.patch.multiple(importer, **mocks))
        return mocks

    def run_import(self, *extra):
        """Exercise the real CLI control flow with a disposable dump."""
        importer.main(
            [
                "--input-dir",
                str(self.root),
                "--workers",
                "1",
                "--areyousure_yes",
                *extra,
            ]
        )

    def test_bad_history_stops_before_both_backends(self):
        """Missing, partial and malformed dates cannot reach replacement calls."""
        backends = self.backend_mocks()
        contents = (
            None,
            "{broken",
            "[]",
            "{}",
            '{"first_seen": 100}',
            '{"last_seen": 500}',
            '{"first_seen": null, "last_seen": 500}',
            '{"first_seen": true, "last_seen": 500}',
            '{"first_seen": -1, "last_seen": 500}',
            '{"first_seen": 500, "last_seen": 100}',
            '{"first_seen": "NaN", "last_seen": 500}',
            '{"first_seen": 100, "last_seen": "Infinity"}',
        )
        for content in contents:
            with self.subTest(content=content):
                self.companion.unlink(missing_ok=True)
                if content is not None:
                    self.companion.write_text(content)
                with self.assertRaisesRegex(SystemExit, "Incomplete dump history"):
                    self.run_import()
        backends["replace_meili_from_dump"].assert_not_called()
        backends["rebuild_kvrocks_from_dump"].assert_not_called()

    def test_snapshot_validated_once_before_meili_and_passed_to_rebuild(self):
        """Use document IDs, retaining validated dates through Meili replacement."""
        self.companion.write_text('{"first_seen": 100, "last_seen": 500}')
        backends = self.backend_mocks()
        backends["replace_meili_from_dump"].side_effect = (
            lambda *_args: self.companion.unlink()
        )
        with mock.patch.object(
            importer, "load_time_snapshot", wraps=importer.load_time_snapshot
        ) as load:
            self.run_import()
        self.assertEqual(load.call_count, 1)
        backends["rebuild_kvrocks_from_dump"].assert_called_once_with(
            self.root, 10, 1, 1, seen_snapshot={"u": (100, 500)}
        )

    def test_explicit_override_warns_and_allows_scan_date_fallback(self):
        """The existing destruction confirmation alone never bypasses history checks."""
        backends = self.backend_mocks()
        warning = io.StringIO()
        with redirect_stderr(warning):
            self.run_import("--allow-history-loss")
        self.assertIn("historical bounds may be lost", warning.getvalue())
        backends["replace_meili_from_dump"].assert_called_once()
        self.assertEqual(
            backends["rebuild_kvrocks_from_dump"].call_args.kwargs["seen_snapshot"], {}
        )

    def test_meili_only_does_not_require_history(self):
        """Skipping Kvrocks leaves historical metadata untouched."""
        backends = self.backend_mocks()
        self.run_import("--skip-kvrocks")
        backends["replace_meili_from_dump"].assert_called_once()
        backends["rebuild_kvrocks_from_dump"].assert_not_called()
        backends["prepare_index_kvrocks_runtime"].assert_not_called()

    def test_duplicate_uid_merges_bounds_and_accepts_epoch_zero(self):
        """Different filenames with one document ID cannot overwrite its history."""
        self.companion.write_text('{"first_seen": 100, "last_seen": 500}')
        other = self.root / "another.json"
        other.write_text(self.document.read_text())
        other.with_suffix(".time").write_text('{"first_seen": 0, "last_seen": 300}')
        self.assertEqual(importer.load_time_snapshot(self.root), {"u": (0, 500)})

    def test_companion_and_raw_capture_each_keep_their_own_names_and_dates(self):
        """A newer raw capture may contain a name absent from its companion."""
        a = '[["a.example.org"],["example.org"]]'
        b = '[["b.example.org"],["example.org"]]'
        self.companion.write_text(
            json.dumps(
                {"first_seen": 1, "last_seen": 500, "requested_history": {a: [10, 20]}}
            )
        )
        doc = {
            "uid": "u",
            "fqdn_requested": ["b.example.org"],
            "domain_requested": ["example.org"],
            "_requested_at": 300,
        }
        rebuild.apply_seen_snapshot(doc, importer.load_time_snapshot(self.root))
        self.assertEqual(doc["_requested_history"], {a: [10, 20], b: [300, 300]})
        self.assertEqual((doc["first_seen"], doc["last_seen"]), (1, 500))

    def test_invalid_document_is_rejected_even_with_history_override(self):
        """Do not assign dates to an absent or unusable document identity."""
        backends = self.backend_mocks()
        self.document.write_text("{}")
        with self.assertRaisesRegex(SystemExit, "Invalid dump document"):
            self.run_import("--allow-history-loss")
        backends["replace_meili_from_dump"].assert_not_called()
        backends["rebuild_kvrocks_from_dump"].assert_not_called()

    def test_standard_rebuild_preserves_hashes_and_date_indexes(self):
        """The normal rebuild retains historical bounds without a RAM snapshot."""
        indexer = KVrocksIndexer.__new__(KVrocksIndexer)
        indexer.r = MemoryStore()
        self.assertIsNone(rebuild.rebuild_kvrocks(indexer))
        indexer.add_documents_batch([{"uid": "u", "ip": "8.8.8.8", "last_seen": 300}])
        self.assertEqual(indexer.r.hgetall("doc:u")["first_seen"], "100")
        self.assertEqual(indexer.r.hgetall("doc:u")["last_seen"], "500")
        self.assertEqual(indexer.r.data["first_seen_index"]["u"], 100)
        self.assertEqual(indexer.r.data["last_seen_index"]["u"], 500)

    def test_dump_rebuild_restores_validated_history_after_deletion(self):
        """Exercise companion loading, deletion, snapshot application and indexing."""
        self.companion.write_text('{"first_seen": 100, "last_seen": 500}')
        store = MemoryStore()
        with mock.patch.object(
            KVrocksIndexer, "__init__", lambda obj, *_args: setattr(obj, "r", store)
        ), mock.patch.multiple(
            rebuild,
            load_active_tag_rules=mock.Mock(return_value=([], 0)),
            install_graceful_interrupt_handler=mock.Mock(),
            STOP_REQUESTED=False,
            parse_json=lambda doc, *_args, **_kwargs: {
                "uid": doc["id"],
                "ip": doc["ip"],
                "last_seen": doc["body"]["endtime"],
            },
            prepare_kvrocks_document=lambda _raw, parsed, **_kwargs: parsed,
        ):
            self.assertEqual(
                importer.rebuild_kvrocks_from_dump(self.root, 10, 1, 1), (1, 1, 0)
            )
        self.assertEqual(
            store.hgetall("doc:u"),
            {"ip": "8.8.8.8", "first_seen": "100", "last_seen": "500"},
        )
        self.assertEqual(store.data["first_seen_index"]["u"], 100)
        self.assertEqual(store.data["last_seen_index"]["u"], 500)

    def test_same_uid_in_one_batch_preserves_earliest_and_latest(self):
        """A repeated observation cannot shrink history written in its own batch."""
        indexer = KVrocksIndexer.__new__(KVrocksIndexer)
        for stamps in ((700, 0, 200), (0, 200, 700)):
            with self.subTest(stamps=stamps):
                indexer.r = MemoryStore()
                docs = [
                    {"uid": "u", "ip": "8.8.8.8", "last_seen": stamp}
                    for stamp in stamps
                ]
                indexer.add_documents_batch(docs)
                history = indexer.r.hgetall("doc:u")
                self.assertEqual(
                    (history["first_seen"], history["last_seen"]), ("0", "700")
                )
                self.assertEqual(indexer.r.data["first_seen_index"]["u"], 0)
                self.assertEqual(indexer.r.data["last_seen_index"]["u"], 700)
