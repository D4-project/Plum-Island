"""Verify persisted capture writes and field replacements against a local store."""

from copy import deepcopy
from unittest import TestCase

from test.test_kvrocks_search import make_indexer
from test.test_reimport_history import MemoryStore


class CaptureStore(MemoryStore):
    """Support removing deprecated hash fields from an existing capture."""

    def hdel(self, key, field):
        """Remove a field from an existing hash."""
        self.data.get(key, {}).pop(field, None)


class KvrocksDocumentIndexTest(TestCase):
    """Preserve the indexed data and replay behavior of batched writes."""

    def test_duplicate_observations_keep_history_and_update_field_memberships(self):
        """Merge older dates and PTRs while indexing the last payload for each UID."""
        indexer = make_indexer()
        indexer.r = store = CaptureStore()
        store.data.update(
            {
                "doc:u": {
                    "ip": "192.0.2.4",
                    "first_seen": "100",
                    "last_seen": "500",
                    "nse_marker": "legacy",
                },
                "engine:masscan": {"u"},
                "engines:u": {"masscan"},
                "nodata:true": {"u"},
                "nodatas:u": {"true"},
                "http_title:stale": {"u"},
                "http_titles:u": {"stale"},
            }
        )
        documents = [
            {
                "uid": "u",
                "ip": "192.0.2.4",
                "last_seen": 600,
                "_ptr_observation": (["mx.example.org"], 600),
            },
            {
                "uid": "u",
                "ip": "192.0.2.4",
                "last_seen": 50,
                "_ptr_observation": (["old.example.org", "mx.example.org"], 50),
                "engine": "nmap",
                "http_title": [" Current Title "],
                "tag": ["vendor:example"],
            },
            {"uid": "v", "ip": "198.51.100.4", "engine": " MASSCAN "},
        ]
        original = deepcopy(documents)
        indexer.add_documents_batch(documents, batch_size=2)
        self.assertEqual(documents, original)
        self.assertEqual(
            store.hgetall("doc:u"),
            {"ip": "192.0.2.4", "first_seen": "50", "last_seen": "600"},
        )
        self.assertEqual(store.data["first_seen_index"], {"u": 50})
        self.assertEqual(store.data["last_seen_index"], {"u": 600})
        self.assertEqual(
            store.hgetall("ptr_seen:u"), {"mx.example.org": 600, "old.example.org": 50}
        )
        self.assertEqual(store.smembers("ptr:old.example.org"), {"u"})
        self.assertEqual(store.smembers("engine:masscan"), {"v"})
        self.assertEqual(store.smembers("nodata:true"), set())
        self.assertEqual(store.smembers("http_title:stale"), set())
        self.assertEqual(store.smembers("http_title:current title"), {"u"})
        self.assertEqual(store.smembers("net:192.0.2.0/24"), {"u"})
        self.assertEqual(store.smembers("tag_catalogue"), {"vendor:example"})
        expected = deepcopy(store.data)
        indexer.add_documents_batch(documents, batch_size=2)
        self.assertEqual(store.data, expected)

    def test_tag_free_write_and_single_field_replacement(self):
        """Preserve tags in structural writes and metadata in field replacements."""
        indexer = make_indexer()
        indexer.r = store = CaptureStore()
        document = {
            "uid": "u",
            "ip": "192.0.2.4",
            "last_seen": 600,
            "tag": ["type:old"],
        }
        indexer.add_documents_batch([document])
        indexer.add_documents_batch(
            [dict(document, tag=["type:ignore"])], include_tags=False
        )
        self.assertEqual(store.smembers("tags:u"), {"type:old"})
        self.assertEqual(store.smembers("tag_catalogue"), {"type:old"})

        metadata = store.hgetall("doc:u")
        indexer.replace_field_values_batch(
            " tag ",
            [{"uid": " "}, {"uid": " u ", "tag": [" TYPE:New ", "type:new", None]}],
            batch_size=1,
        )
        self.assertEqual(store.smembers("tag:type:old"), set())
        self.assertEqual(store.smembers("tags:u"), {"type:new"})
        self.assertEqual(store.smembers("tag:type:new"), {"u"})
        self.assertEqual(store.smembers("tag_catalogue"), {"type:old", "type:new"})
        self.assertEqual(store.hgetall("doc:u"), metadata)
        self.assertEqual(store.data["last_seen_index"], {"u": 600})
