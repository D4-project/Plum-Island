"""Deterministic raw observations and a disposable store for Search Scans."""

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from test.test_ptr_search import PtrStore
from test.test_reimport_history import MemoryPipeline
from test.test_tag_reconciliation import snapshot

from app.utils import index_reconciliation
from app.utils.index_generations import ACTIVE, CONTROL

# These are only strings. Use globally formatted addresses to exercise the
# production parser and enrichment checks which reject documentation ranges.
WEB = "93.184.216.34"
SUBJECT = "93.184.216.35"
ISSUER = "93.184.217.10"
V6 = "2001:4860:abcd::1"
NEIGHBOR = "2001:4860:abcd::10"
RULES = snapshot(
    [
        ("nginx", "http_server.bg:nginx", ["product:nginx", "proto:http"]),
        ("ssh", "banner.bg:ssh-", ["proto:ssh"]),
    ],
    {"server": True, "x-test": True},
)


def activate(store, generation):
    """Publish a full generation while leaving earlier generations readable."""
    store.set(f"{CONTROL}g:{generation}:parent", "-")
    store.set(ACTIVE, generation)


def ingest(store, captures):
    """Pass raw observations through the parser and managed index writer."""
    with TemporaryDirectory() as directory, patch.object(
        index_reconciliation, "state_directory", return_value=Path(directory)
    ):
        index_reconciliation.ingest_sources(store, captures, RULES)


class SearchPipeline(MemoryPipeline):
    """Expose the queued commands to the real request diagnostics."""

    @property
    def command_stack(self):
        """Return a snapshot before MemoryPipeline clears its command list."""
        return [((name.upper(), *args), options) for name, args, options in self.calls]


class SearchStore(PtrStore):
    """Implement the remaining Redis primitives for page reads and exports."""

    def __init__(self):
        super().__init__()
        self.data.clear()

    def set(self, key, value, *, nx=False):
        """Ingestion uses SET NX to register an immutable coverage profile."""
        if not nx or key not in self.data:
            super().set(key, value)

    def pipeline(self, **_kwargs):
        return SearchPipeline(self)

    def scan_iter(self, match, **kwargs):
        """The in-memory catalogue fits in one SCAN reply."""
        return iter(self.execute_command("SCAN", match, **kwargs)[1])

    def execute_command(self, command, match, **kwargs):
        """Expose SCAN to the same hook as the redis-py client."""
        if command != "SCAN":
            raise AssertionError(command)
        return 0, list(super().scan_iter(match, **kwargs))

    def hmget(self, key, *fields):
        """Return fields in the request order, including missing values."""
        return [self.data.get(key, {}).get(field) for field in fields]

    def sscan(self, key, cursor=0, count=10):
        """Support incremental history reads."""
        members = sorted(self.smembers(key))
        end = cursor + count
        return (end if end < len(members) else 0), members[cursor:end]

    def zscore(self, key, member):
        """Look up one observation timestamp."""
        return self.data.get(key, {}).get(member)

    def zrangebyscore(self, key, minimum, maximum):
        return super().zrangebyscore(key, float(minimum), float(maximum))

    def zrevrangebyscore(  # pylint: disable=too-many-arguments
        self, key, maximum, minimum, *, start, num, withscores=False
    ):
        """Use reverse member order for timestamp ties, as in Kvrocks."""
        members = self.zrangebyscore(key, minimum, maximum)[::-1][start : start + num]
        if withscores:
            return [(member, self.zscore(key, member)) for member in members]
        return members


def observation(  # pylint: disable=too-many-arguments
    uid, ip, port, at, *scripts, hostname=None, ptr=None, engine=None, service=None
):
    """Build the single-port JSON shape handed to the index parser."""
    body = {
        "endtime": at,
        "hostnames": [
            {"type": kind, "name": name}
            for kind, name in (("user", hostname), ("PTR", ptr))
            if name
        ],
        "ports": [
            {
                "portid": str(port),
                "protocol": "tcp",
                "state": {"state": "open"},
                "scripts": list(scripts),
            }
        ],
    }
    if engine:
        body["engine"] = engine
    if service:
        body["ports"][0]["service"] = {"name": service, "method": "probed"}
    return {"id": uid, "ip": ip, "body": body}


def certificate(subject, issuer):
    """Generate distinct structured subject and issuer evidence."""
    return {
        "id": "ssl-cert",
        "subject": {"commonName": subject},
        "issuer": {"commonName": issuer},
    }


def sample_observations():
    """Include separate matching branches, an overlap, near misses and two IP families."""
    return [
        observation(
            "title",
            WEB,
            443,
            290,
            {"id": "http-title", "output": "Admin Trellix Console"},
            {
                "id": "http-headers",
                "output": (
                    "Server: nginx/1.26\r\nX-Test: Build:42\r\n"
                    'Set-Cookie: ExampleID=unused\r\nETag: "revision-9"'
                ),
            },
            {
                "id": "http-mm-sha-favicon",
                "favicon_file": "/img/favicon.ico",
                "favicon_mmhash": "-54321",
                "favicon_md5": "a1" * 16,
                "favicon_sha256": "b2" * 32,
            },
            hostname="www.example.org",
            ptr="new.example.org",
        ),
        observation(
            "ssh",
            WEB,
            22,
            110,
            {"id": "banner", "output": "SSH-2.0-Example"},
            ptr="old.example.org",
            service="ssh",
        ),
        observation(
            "subject",
            SUBJECT,
            443,
            250,
            {
                **certificate("Trellix Appliance", "Example CA"),
                "md5": "c3" * 16,
                "sha1": "d4" * 20,
                "sha256": "e5" * 32,
                "extensions": {
                    "X509v3 Subject Alternative Name": "DNS:alias.example.com"
                },
            },
            hostname="app.example.org",
        ),
        observation(
            "issuer",
            ISSUER,
            8443,
            240,
            certificate("mail.example.net", "TRELLIX CA"),
            hostname="mail.example.net",
        ),
        observation(
            "both",
            V6,
            443,
            200,
            {"id": "http-title", "output": "Trellix"},
            certificate("v6.example.org", "Trellix CA"),
            hostname="v6.example.org",
        ),
        observation("empty", V6, 25, 190, engine="masscan"),
        observation("neighbor", NEIGHBOR, 443, 180, engine="masscan"),
        observation(
            "outside",
            "93.184.217.12",
            443,
            99,
            {"id": "http-title", "output": "Trellix"},
        ),
    ]


def bulk_observations(count):
    """Tie all timestamps across multiple page and reverse-index batch boundaries."""
    for number in range(1, count + 1):
        yield observation(
            f"bulk-{number}",
            f"93.184.218.{number}",
            8080,
            270,
            {"id": "http-title", "output": f"Synthetic page {number}"},
        )
