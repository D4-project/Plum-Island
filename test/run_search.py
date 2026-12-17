"""Run Search Scans with temporary configuration and optional private Kvrocks.

From the repository root, run python -m test.run_search [--kvrocks PATH].
Only a local executable is accepted. Never reuse an application database.
"""

import argparse
from contextlib import contextmanager, nullcontext
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

import redis

ROOT = Path(__file__).resolve().parents[1]


@contextmanager
def local_kvrocks(binary, folder):
    """Start an empty server on a private socket, with no TCP bind directive."""
    socket = folder / "test.sock"
    config = folder / "kvrocks.conf"
    config.write_text(
        f"dir {folder}\nunixsocket {socket}\nunixsocketperm 700\n"
        "workers 1\ndaemonize no\n",
        encoding="utf-8",
    )
    client = redis.Redis(
        unix_socket_path=str(socket),
        decode_responses=True,
        protocol=2,
        socket_connect_timeout=1,
        socket_timeout=5,
    )
    log = folder / "server.log"
    with log.open("wb") as stream, subprocess.Popen(
        [str(binary.resolve()), "-c", str(config)],
        cwd=folder,
        stdout=stream,
        stderr=subprocess.STDOUT,
    ) as server:
        try:
            deadline = time.monotonic() + 10
            while server.poll() is None and time.monotonic() < deadline:
                if socket.exists():
                    try:
                        if client.ping():
                            break
                    except redis.ConnectionError:
                        pass
                time.sleep(0.05)
            else:
                raise RuntimeError(f"Kvrocks did not start. {log.read_text()[-1500:]}")
            yield client
        finally:
            client.close()
            if server.poll() is None:
                server.terminate()
                try:
                    server.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    server.kill()


def run(folder, client):
    """Configure the application before test imports create the Flask instance."""
    webapp = ROOT / "webapp"
    config = (webapp / "config.py.template").read_text(encoding="utf-8")
    (folder / "config.py").write_text(
        config + '\nMEILI_DATABASE_URI = "http://127.0.0.1:1"\nKVROCKS_PORT = 1\n',
        encoding="utf-8",
    )
    os.environ["PLUM_SETTINGS_DIR"] = str(folder / "settings")
    os.environ["PLUM_INDEX_STATE_DIR"] = str(folder / "state")
    os.environ.pop("PLUM_SETTINGS_SNAPSHOT", None)
    os.environ.pop("WERKZEUG_RUN_MAIN", None)
    sys.path[:0] = [str(folder), str(webapp), str(webapp / "tags")]
    # Flask must load the temporary config before any application imports.
    # pylint: disable-next=import-outside-toplevel
    from test.test_search_routes import SearchRoutesTest

    suite = unittest.defaultTestLoader.loadTestsFromTestCase(SearchRoutesTest)
    backend = (
        nullcontext()
        if client is None
        else patch.object(SearchRoutesTest, "store_factory", return_value=client)
    )
    with backend:
        return unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful()


def main():
    """Run the same route assertions in memory or against an isolated server."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kvrocks", type=Path, help="Local Kvrocks executable")
    args = parser.parse_args()
    with TemporaryDirectory(prefix="plum-search-") as directory:
        folder = Path(directory)
        backend = local_kvrocks(args.kvrocks, folder) if args.kvrocks else nullcontext()
        with backend as client:
            return 0 if run(folder, client) else 1


if __name__ == "__main__":
    raise SystemExit(main())
