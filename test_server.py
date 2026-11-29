"""
test_server.py - integration tests for server.py (CNT3004).

The server must already be running. Credentials come from the command line or
environment, never from this file:

    python test_server.py --user talen --password '...'
    python test_server.py --user talen --password '...' --host <vm-ip> --big 200

    (or set TEST_USER / TEST_PASSWORD instead of the flags)

Each test makes its own folder under storage/ and cleans up after itself.
--big N additionally uploads and downloads an N-MB file and prints the rate.
--csv PATH checks transfers.csv (only works where the server's files are visible).
"""

import argparse
import csv
import hashlib
import os
import socket
import sys
import tempfile
import threading
import time
import traceback

from login_protocol import client_login
from protocol import recv_exact, recv_header, send_file, send_header
from tls_helpers import make_client_context

ARGS = None


# ============================ helpers =======================================

def connect(user=None, password=None):
    raw = socket.create_connection((ARGS.host, ARGS.port), timeout=30)
    raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    ctx = make_client_context()          # ASSUMED: works with no arguments
    s = ctx.wrap_socket(raw, server_hostname=ARGS.host)
    ok, msg = client_login(s, user or ARGS.user, password or ARGS.password)
    if not ok:
        s.close()
        raise RuntimeError(f"login failed: {msg}")
    return s


def req(s, **hdr):
    send_header(s, hdr)
    return recv_header(s)


def sha_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def make_file(directory, name, size):
    path = os.path.join(directory, name)
    with open(path, "wb") as f:
        f.write(os.urandom(size))
    return path


def upload(s, name, path, confirm=False):
    """Returns the final reply header."""
    size = os.path.getsize(path)
    hdr = {"cmd": "UPLOAD", "name": name, "size": size}
    if confirm:
        hdr["confirm"] = True
    send_header(s, hdr)
    if confirm:
        r = recv_header(s)
        if r["status"] != "ready":
            return r
    send_file(s, path, size)
    return recv_header(s)


def download(s, name, dest):
    """Returns the reply header; writes the bytes to dest on success."""
    send_header(s, {"cmd": "DOWNLOAD", "name": name})
    r = recv_header(s)
    if r["status"] != "ok":
        return r
    remaining = r["size"]
    with open(dest, "wb") as f:
        while remaining:
            chunk = s.recv(min(65536, remaining))
            if not chunk:
                raise ConnectionError("lost during download")
            f.write(chunk)
            remaining -= len(chunk)
    return r


class Sandbox:
    """A fresh server folder for one test, removed afterwards."""

    def __init__(self):
        self.name = f"testrun_{int(time.time() * 1000)}_{threading.get_ident()}"
        self.s = connect()
        assert req(self.s, cmd="MKDIR", name=self.name)["status"] == "ok"
        assert req(self.s, cmd="CD", path=self.name)["status"] == "ok"

    def close(self):
        try:
            entries = req(self.s, cmd="LIST")["entries"]
            for e in entries:
                req(self.s, cmd="DELETE", name=e["name"])
            req(self.s, cmd="CD", path="..")
            req(self.s, cmd="DELETE", name=self.name)
            send_header(self.s, {"cmd": "QUIT"})
        except Exception:
            pass
        self.s.close()


# ============================ tests =========================================

def test_wrong_password_rejected():
    try:
        connect(password="definitely-wrong-password")
    except RuntimeError:
        return
    raise AssertionError("login with a wrong password was accepted")


def test_mkdir_cd_list():
    sb = Sandbox()
    try:
        s = sb.s
        assert req(s, cmd="MKDIR", name="sub")["status"] == "ok"
        assert req(s, cmd="MKDIR", name="sub")["status"] == "error"   # duplicate
        entries = req(s, cmd="LIST")["entries"]
        assert {"name": "sub", "type": "dir", "size": 0} in entries
        assert req(s, cmd="CD", path="sub")["status"] == "ok"
        assert req(s, cmd="CD", path="nope")["status"] == "error"
        assert req(s, cmd="CD", path="..")["status"] == "ok"
    finally:
        sb.close()


def test_path_escape_blocked():
    sb = Sandbox()
    try:
        s = sb.s
        assert req(s, cmd="CD", path="../../..")["status"] == "error"
        assert req(s, cmd="MKDIR", name="../../escaped")["status"] == "error"
        assert req(s, cmd="DOWNLOAD", name="../../server.py")["status"] == "error"
        assert req(s, cmd="DELETE", name="../../server.py")["status"] == "error"
        assert req(s, cmd="CD", path="/etc")["status"] == "error"
    finally:
        sb.close()


def test_upload_download_roundtrip():
    sb = Sandbox()
    tmp = tempfile.mkdtemp()
    try:
        for size in (0, 1, 1000, 1_000_000):
            src = make_file(tmp, f"f{size}.bin", size)
            assert upload(sb.s, f"f{size}.bin", src)["status"] == "ok", size
            dst = os.path.join(tmp, f"back{size}.bin")
            assert download(sb.s, f"f{size}.bin", dst)["status"] == "ok", size
            assert sha_file(src) == sha_file(dst), f"hash mismatch at {size} bytes"
    finally:
        sb.close()


def test_download_missing_file():
    sb = Sandbox()
    try:
        r = req(sb.s, cmd="DOWNLOAD", name="ghost.bin")
        assert r["status"] == "error"
    finally:
        sb.close()


def test_overwrite_prompt():
    sb = Sandbox()
    tmp = tempfile.mkdtemp()
    try:
        s = sb.s
        a = make_file(tmp, "a.bin", 100)
        b = make_file(tmp, "b.bin", 200)
        assert upload(s, "x.bin", a, confirm=True)["status"] == "ok"
        # second upload of the same name: server must ask first
        send_header(s, {"cmd": "UPLOAD", "name": "x.bin", "size": 200, "confirm": True})
        assert recv_header(s)["status"] == "exists"
        send_header(s, {"overwrite": False})
        assert recv_header(s)["status"] == "error"          # cancelled
        # still the original 100 bytes
        sizes = {e["name"]: e["size"] for e in req(s, cmd="LIST")["entries"]}
        assert sizes["x.bin"] == 100
        # now agree to overwrite
        send_header(s, {"cmd": "UPLOAD", "name": "x.bin", "size": 200, "confirm": True})
        assert recv_header(s)["status"] == "exists"
        send_header(s, {"overwrite": True})
        assert recv_header(s)["status"] == "ready"
        send_file(s, b, 200)
        assert recv_header(s)["status"] == "ok"
        sizes = {e["name"]: e["size"] for e in req(s, cmd="LIST")["entries"]}
        assert sizes["x.bin"] == 200
    finally:
        sb.close()


def test_delete_rules():
    sb = Sandbox()
    tmp = tempfile.mkdtemp()
    try:
        s = sb.s
        assert req(s, cmd="DELETE", name="ghost")["status"] == "error"
        assert req(s, cmd="MKDIR", name="full")["status"] == "ok"
        assert req(s, cmd="CD", path="full")["status"] == "ok"
        assert upload(s, "inside.bin", make_file(tmp, "i.bin", 10))["status"] == "ok"
        assert req(s, cmd="CD", path="..")["status"] == "ok"
        assert req(s, cmd="DELETE", name="full")["status"] == "error"   # not empty
        assert req(s, cmd="CD", path="full")["status"] == "ok"
        assert req(s, cmd="DELETE", name="inside.bin")["status"] == "ok"
        assert req(s, cmd="CD", path="..")["status"] == "ok"
        assert req(s, cmd="DELETE", name="full")["status"] == "ok"      # now empty
    finally:
        sb.close()


def test_delete_blocked_while_transferring():
    sb = Sandbox()
    other = connect()
    try:
        # start an upload but send only half of it
        send_header(sb.s, {"cmd": "UPLOAD", "name": "slow.bin", "size": 2000})
        sb.s.sendall(os.urandom(1000))
        time.sleep(0.5)
        assert req(other, cmd="CD", path=sb.name)["status"] == "ok"
        r = req(other, cmd="DELETE", name="slow.bin")
        assert r["status"] == "error", "delete of a file mid-transfer was allowed"
        sb.s.sendall(os.urandom(1000))                   # finish the upload
        assert recv_header(sb.s)["status"] == "ok"
        time.sleep(0.2)
        assert req(other, cmd="DELETE", name="slow.bin")["status"] == "ok"
    finally:
        other.close()
        sb.close()


def test_unknown_command_keeps_session():
    sb = Sandbox()
    try:
        assert req(sb.s, cmd="EXPLODE")["status"] == "error"
        assert req(sb.s, cmd="LIST")["status"] == "ok"     # session still alive
    finally:
        sb.close()


def test_three_clients_at_once():
    errors = []
    tmp = tempfile.mkdtemp()

    def worker(i):
        sb = None
        try:
            sb = Sandbox()
            for n in range(3):
                src = make_file(tmp, f"w{i}_{n}.bin", 300_000 + i * 1000 + n)
                name = f"c{i}_{n}.bin"
                assert upload(sb.s, name, src)["status"] == "ok"
                dst = os.path.join(tmp, f"w{i}_{n}.back")
                assert download(sb.s, name, dst)["status"] == "ok"
                assert sha_file(src) == sha_file(dst)
        except Exception:
            errors.append(f"client {i}: {traceback.format_exc()}")
        finally:
            if sb:
                sb.close()

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(3)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors, "\n".join(errors)


def test_client_drop_midupload_leaves_no_partial():
    sb = Sandbox()
    try:
        send_header(sb.s, {"cmd": "UPLOAD", "name": "dropped.bin", "size": 5000})
        sb.s.sendall(os.urandom(100))
        sb.s.close()                                      # vanish mid-transfer
        time.sleep(0.5)
        s2 = connect()
        try:
            assert req(s2, cmd="CD", path=sb.name)["status"] == "ok"
            names = [e["name"] for e in req(s2, cmd="LIST")["entries"]]
            assert "dropped.bin" not in names
            # and the file must not be stuck as 'busy'
            assert req(s2, cmd="DELETE", name="dropped.bin")["status"] == "error"
        finally:
            req(s2, cmd="CD", path="..")
            req(s2, cmd="DELETE", name=sb.name)
            s2.close()
    finally:
        sb.s = socket.socket()                            # already closed above


def test_transfer_log():
    if not ARGS.csv:
        raise Skip("pass --csv PATH to check transfers.csv")
    with open(ARGS.csv, newline="") as f:
        rows = list(csv.DictReader(f))
    want = ["timestamp", "client", "username", "operation", "filename", "bytes",
            "duration_s", "status", "concurrent_clients", "response_s"]
    assert rows, "transfers.csv has no rows"
    assert list(rows[0].keys()) == want, f"columns are {list(rows[0].keys())}"
    assert {r["operation"] for r in rows} <= {"upload", "download"}


def test_big_file():
    if not ARGS.big:
        raise Skip("pass --big MB to run")
    size = ARGS.big * 1024 * 1024
    tmp = tempfile.mkdtemp()
    src = os.path.join(tmp, "big.bin")
    with open(src, "wb") as f:                            # write in 1 MB blocks
        for _ in range(ARGS.big):
            f.write(os.urandom(1024 * 1024))
    sb = Sandbox()
    try:
        t0 = time.perf_counter()
        assert upload(sb.s, "big.bin", src)["status"] == "ok"
        up = time.perf_counter() - t0
        dst = os.path.join(tmp, "big.back")
        t0 = time.perf_counter()
        assert download(sb.s, "big.bin", dst)["status"] == "ok"
        down = time.perf_counter() - t0
        assert sha_file(src) == sha_file(dst), "big file hash mismatch"
        print(f"      upload {size / up / 1e6:.1f} MB/s, download {size / down / 1e6:.1f} MB/s")
    finally:
        sb.close()
        for p in (src, os.path.join(tmp, "big.back")):
            if os.path.exists(p):
                os.remove(p)


# ============================ runner ========================================

class Skip(Exception):
    pass


def main():
    global ARGS
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="localhost")
    ap.add_argument("--port", type=int, default=5050)
    ap.add_argument("--user", default=os.environ.get("TEST_USER"))
    ap.add_argument("--password", default=os.environ.get("TEST_PASSWORD"))
    ap.add_argument("--big", type=int, default=0, help="also test an N-MB file")
    ap.add_argument("--csv", default=None, help="path to transfers.csv to verify")
    ARGS = ap.parse_args()
    if not ARGS.user or not ARGS.password:
        sys.exit("need --user/--password (or TEST_USER / TEST_PASSWORD)")

    tests = [v for k, v in sorted(globals().items())
             if k.startswith("test_") and callable(v)]
    passed = failed = skipped = 0
    for t in tests:
        try:
            t()
            print(f"PASS  {t.__name__}")
            passed += 1
        except Skip as e:
            print(f"SKIP  {t.__name__} ({e})")
            skipped += 1
        except Exception:
            print(f"FAIL  {t.__name__}\n{traceback.format_exc()}")
            failed += 1
    print(f"\n{passed} passed, {failed} failed, {skipped} skipped")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()