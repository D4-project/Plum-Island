"""Frozen parser revisions survive only an explicitly compatible storage fix."""

import os
import tempfile
import time
import unittest
from pathlib import Path
from test.test_reimport_history import MemoryStore
from test.test_tag_reconciliation import snapshot
from unittest.mock import Mock, patch

from app.utils.index_generations import ACTIVE, read_json, write_json
from app.utils.index_reconciliation import (
    PARSER_CHANGED,
    ReconciliationWorker,
    SnapshotInvalid,
    coverage_profile,
)
from app.utils.index_revision_compat import (
    REQUESTED_HISTORY_REVISION,
    compatible_code_revision,
)
from app.utils.index_supervisor import IndexSupervisor
from app.utils.tag_reconciliation import RulePlan, code_revision

SEARCH_BUILD = (
    "ec7f73c5483c2c7c8d03d60cfbc2b10bcfbe7c6b9b2d7b39b1a2126ffcb6e6c8"
    "fcefca30e237c8d18c188c6aa543592fce951f25f19db86459dead19a7faf488"
)

PRE_COPY_FIX_REVISION = (
    "0b328bca199730c3db289ebc6a7ea7ad835418f48b32102006d186c7622032f907"
    "2408cadd38b2be55a4e1b479bd0b9c6790d1a645f6beab70f4d0e996342509"
)
COPY_FIX_BUILD = (
    "a15d58e516d701c284361138b729c3d0f64f02437b8c1be5ed63b00452dbf9b923"
    "a98bcacb722f26fde4194277173ff1d6ccd195099ebcb467a0d20d1fdce31f"
)


class StorageRevisionTest(unittest.TestCase):
    """A storage fix must neither invalidate frozen inputs nor hide new code."""

    def test_requested_history_requires_new_document_coverage(self):
        """The previous writer did not preserve the requested-name history."""
        self.assertNotEqual(
            code_revision(),
            "c7f71270c04631abe0364e6994b0dc1ab94602780f4209162d41d84d4bcedfd5b3"
            "52305c66e21f2bf5de7fc2e10e13d3727fb32022abb9786ebb279ce550da84",
        )

    def test_ptr_history_requires_new_document_coverage(self):
        """Sources indexed before PTR history need a reconciliation pass."""
        self.assertNotEqual(
            code_revision(),
            "2a5fc881e0be523ffb82ed06cc3cbf77c0b558b8ee2489661b8e2b96a95b92dc"
            "5dcbe34eb545ae3439a68918375d1ee2bdf21243f8e45fa0f16eff35b566c7b8",
        )

    def test_batched_writer_keeps_deployed_reverse_read_revision(self):
        """A frozen job from the deployed reader resumes after the writer update."""
        deployed = (
            "ea3f202f66030c12cc27abb497c9bc921f99d6640f82b8a33edc39499fde65ab5"
            "789d3e7075f0b0358e3037f80014ea3105d2abaedcf31f6385668f8cc11bd65"
        )
        canonical = (
            "a45819bf65c1334c10292103b5adf8fe9806c75e3f38ed02fa1c289211ad4946"
            "502d749b9d26a483ffe9100ddc68fe31564608ccbbd992aacdb537802d3984aa"
        )
        self.assertEqual(compatible_code_revision(deployed), canonical)
        cached_writer = (
            "f0d8c0342efbcd4560ce245ae6266cc559048e260d8b28891d77e26c94aa5358"
            "0dd34bf0ea3f055f769efe0fa5c2f0c64a449e65767f3c66cdc1ebc94fbcd33a"
        )
        self.assertEqual(compatible_code_revision(cached_writer), canonical)
        # Older generations can have exact membership keys with untrimmed text.
        self.assertNotEqual(code_revision(), canonical)

    def test_copy_fix_keeps_published_coverage_and_frozen_revision(self):
        """Existing jobs and document coverage use the pre-fix fingerprint."""
        self.assertEqual(
            compatible_code_revision(COPY_FIX_BUILD), PRE_COPY_FIX_REVISION
        )

    def test_service_extraction_requires_new_document_coverage(self):
        """Archived documents need reparsing to populate the observed service field."""
        self.assertNotEqual(code_revision(), PRE_COPY_FIX_REVISION)

    def test_other_code_changes_still_invalidate_the_revision(self):
        """Neither parser nor subsequent storage edits inherit this exception."""
        root = Path(__file__).resolve().parents[1] / "webapp" / "app" / "utils"
        original = {
            path: path.read_text(encoding="utf-8") for path in root.glob("*.py")
        }
        current_revision = code_revision()
        for changed in (
            "result_parser.py",
            "kvrocks.py",
            "index_generations.py",
            "kvrocks_document_index.py",
        ):
            with self.subTest(changed=changed):

                def edited(path, changed_file=changed, **_kwargs):
                    """Provide the edited test fixture."""
                    content = original[path]
                    return (
                        content + "\n# changed\n"
                        if path.name == changed_file
                        else content
                    )

                with patch.object(Path, "read_text", edited):
                    self.assertNotEqual(code_revision(), current_revision)

    def test_unknown_builds_are_not_aliased(self):
        """Compatibility is exact, never a global parser-version bypass."""
        self.assertEqual(compatible_code_revision("another-build"), "another-build")


class SearchCheckpointTest(unittest.TestCase):
    """Reproduce a worker blocked by a read-only Search deployment."""

    def setUp(self):
        directory = self.enterContext(
            tempfile.TemporaryDirectory()  # pylint: disable=consider-using-with
        )
        self.enterContext(patch.dict(os.environ, {"PLUM_INDEX_STATE_DIR": directory}))
        self.rules = [("one", "port:443", ["proto:https"])]
        self.current = snapshot(self.rules)
        self.raw = MemoryStore()
        self.raw.set(ACTIVE, "live")

    def freeze(self, build, message=PARSER_CHANGED):
        """Persist the compact checkpoint and immutable inputs separately."""
        with patch("app.utils.tag_reconciliation.code_revision", return_value=build):
            frozen = snapshot(self.rules)
        write_json(
            self.raw,
            "g:stage:inputs",
            {
                "snapshot": frozen,
                "previous": self.current,
                "candidate_sources": ["all_uids"],
            },
        )
        write_json(
            self.raw,
            "job",
            {
                "id": "stage",
                "phase": "blocked",
                "message": message,
                "snapshot_revision": frozen["revision"],
                "candidate_source": 1,
                "cursor": 77,
                "processed": 42,
                "journal_offset": 11,
                "pending_uids": ["next"],
                "scan_complete": False,
                "full": False,
                "retry_at": time.time() + 3600,
            },
        )
        return frozen

    def test_search_builds_keep_frozen_rules_and_positions(self):
        """Both sides of the deployment resume even with a newer desired rule."""
        self.assertEqual(code_revision(), REQUESTED_HISTORY_REVISION)
        for build in (REQUESTED_HISTORY_REVISION, SEARCH_BUILD):
            for desired in (
                self.current,
                snapshot(self.rules + [("two", "port:22", ["proto:ssh"])]),
            ):
                with self.subTest(build=build, desired=desired["revision"]):
                    frozen = self.freeze(build)
                    before = read_json(self.raw, "job")
                    with patch("app.utils.index_supervisor.subprocess.Popen") as launch:
                        IndexSupervisor(self.raw, {}).tick(desired)
                        launch.assert_called_once()
                    worker = ReconciliationWorker(self.raw, Mock())
                    self.assertTrue(worker.start())
                    self.assertEqual(worker.job["snapshot"], frozen)
                    self.assertEqual(read_json(self.raw, "desired"), desired)
                    self.assertEqual(self.raw.get(ACTIVE), "live")
                    self.assertFalse(worker.plan.changed)
                    self.assertTrue(worker.plan.covered(coverage_profile(self.current)))
                    self.assertTrue(
                        RulePlan(self.current).covered(coverage_profile(frozen))
                    )
                    resumed = read_json(self.raw, "job")
                    self.assertEqual(resumed["phase"], "scanning")
                    for key in (
                        "id",
                        "cursor",
                        "processed",
                        "journal_offset",
                        "pending_uids",
                    ):
                        self.assertEqual(resumed[key], before[key])

    def test_incompatible_code_and_other_blocks_stay_protected(self):
        """Neither an unrelated block nor unknown code qualifies for the retry."""
        with patch("app.utils.index_supervisor.subprocess.Popen") as launch:
            self.freeze(REQUESTED_HISTORY_REVISION, "Invalid rule")
            IndexSupervisor(self.raw, {}).tick(self.current)
            unknown = self.freeze("unknown")
            IndexSupervisor(self.raw, {}).tick(self.current)
            launch.assert_not_called()
        # With no newer desired revision the worker must reject a direct resume.
        write_json(self.raw, "desired", unknown)
        with self.assertRaisesRegex(SnapshotInvalid, "Parser changed"):
            ReconciliationWorker(self.raw, Mock()).start()
        self.assertEqual(self.raw.get(ACTIVE), "live")
