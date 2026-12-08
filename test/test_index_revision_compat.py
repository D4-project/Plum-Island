"""Frozen parser revisions survive only an explicitly compatible storage fix."""

import unittest
from pathlib import Path
from unittest.mock import patch

from app.utils.index_revision_compat import compatible_code_revision
from app.utils.tag_reconciliation import code_revision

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
