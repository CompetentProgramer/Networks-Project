"""
test_client.py - tests for client.py through the FileClient class (CNT3004).

The server must already be running (python server.py). Credentials come from the
command line or environment, never from this file:

    python test_client.py --user alice --password '...'
    (or set TEST_USER / TEST_PASSWORD)

Covers: overwrite prompt, rejected upload keeps the session alive, subfolder
create/delete, same-name concurrent uploads, and the interactive `connect` /
`subfolder` commands. Each test cleans up after itself.
"""

import argparse
import os
import subprocess
import sys
import tempfile
import threading
import traceback

from client import FileClient, FileExistsOnServer, FileShareError

ARGS = None


def new_client():
    c = FileClient(ARGS.host, ARGS.port, ARGS.user, ARGS.password, cafile=ARGS.cafile)
    c.connect()
    return c


def make_file(directory, name, size, fill=None):
    path = os.path.join(directory, name)
    with open(path, "wb") as f:
        f.write(bytes([fill]) * size if fill is not None else os.urandom(size))
    return path


def sizes(c):
    return {e["name"]: e["size"] for e in c.list_dir()}


def test_overwrite_prompt():
    c, tmp = new_client(), tempfile.mkdtemp()
    try:
        a = make_file(tmp, "ow.bin", 100)
        b = make_file(tmp, "ow.bin.new", 200)
        c.upload(a, "ow_test.bin")
        asked = []

        def no(name):
            asked.append(name)
            return False

        try:
            c.upload(b, "ow_test.bin", confirm_overwrite=no)
            raise AssertionError("declined overwrite did not raise")
        except FileExistsOnServer:
            pass
        assert asked == ["ow_test.bin"], "user was not asked"
        assert sizes(c)["ow_test.bin"] == 100, "file changed although user said no"
        c.upload(b, "ow_test.bin", confirm_overwrite=lambda n: True)
        assert sizes(c)["ow_test.bin"] == 200, "overwrite=yes did not replace file"
        c.upload(a, "ow_test.bin", overwrite=True)
        assert sizes(c)["ow_test.bin"] == 100
    finally:
        try:
            c.delete("ow_test.bin")
        except Exception:
            pass
        c.close()


def test_rejected_upload_keeps_session():
    c, tmp = new_client(), tempfile.mkdtemp()
    try:
        big = make_file(tmp, "big.bin", 5_000_000)
        try:
            c.upload(big, "no_such_folder_xyz/big.bin")
            raise AssertionError("upload into a missing folder was accepted")
        except FileShareError as e:
            assert "does not exist" in str(e), e
        c.list_dir()                                  # session must still work
        c.mkdir("rej_tmp")
        c.rmdir("rej_tmp")
    finally:
        c.close()


def test_download_missing_and_delete_missing():
    c = new_client()
    try:
        for fn in (lambda: c.download("definitely_missing.bin", tempfile.mkdtemp()),
                   lambda: c.delete("definitely_missing.bin")):
            try:
                fn()
                raise AssertionError("expected an error")
            except FileShareError:
                pass
        c.list_dir()
    finally:
        c.close()


def test_subfolder_create_delete():
    c, tmp = new_client(), tempfile.mkdtemp()
    try:
        c.mkdir("sf_test/inner")                      # nested path
        names = {e["name"]: e["type"] for e in c.list_dir()}
        assert names.get("sf_test") == "dir"
        c.cd("sf_test")
        c.upload(make_file(tmp, "f.txt", 10), "f.txt")
        c.cd("..")
        try:
            c.rmdir("sf_test")
            raise AssertionError("non-empty folder was deleted")
        except FileShareError:
            pass
        c.cd("sf_test")
        try:
            c.rmdir("f.txt")                           # a file is not a subfolder
            raise AssertionError("rmdir removed a file")
        except FileShareError:
            pass
        c.delete("f.txt")
        c.cd("..")
        c.rmdir("sf_test/inner")
        c.rmdir("sf_test")
        assert "sf_test" not in sizes(c)
        try:
            c.rmdir("sf_test")
            raise AssertionError("deleting a missing folder succeeded")
        except FileShareError:
            pass
    finally:
        c.close()


def test_same_name_concurrent_uploads():
    tmp = tempfile.mkdtemp()
    f1 = make_file(tmp, "r1.bin", 20_000_000, fill=1)
    f2 = make_file(tmp, "r2.bin", 20_000_000, fill=2)
    results = {}

    def go(i, path):
        c = new_client()
        try:
            c.upload(path, "race_test.bin", overwrite=True)
            results[i] = "ok"
        except FileShareError as e:
            results[i] = f"refused: {e}"
        finally:
            c.close()

    ts = [threading.Thread(target=go, args=(1, f1)), threading.Thread(target=go, args=(2, f2))]
    [t.start() for t in ts]
    [t.join() for t in ts]
    c = new_client()
    try:
        assert "ok" in results.values(), results
        assert sizes(c).get("race_test.bin") == 20_000_000, "file missing or damaged"
        dest = tempfile.mkdtemp()
        _, _, p = c.download("race_test.bin", dest)
        data = open(p, "rb").read()
        assert len(set(data[::4096])) == 1, "file contains bytes from both uploads"
        c.delete("race_test.bin")
    finally:
        c.close()


def test_interactive_commands():
    """Drive client.py like a user: connect, dir, subfolder, overwrite prompt."""
    tmp = tempfile.mkdtemp()
    f = make_file(tmp, "inter.txt", 50)
    script = "\n".join([
        "dir",                                         # not connected yet
        f"connect {ARGS.host} {ARGS.port}",
        "subfolder create it_dir",
        "dir",
        "cd it_dir",
        f"upload {f}",
        f"upload {f}",                                 # prompts, answer n
        "n",
        f"upload {f}",                                 # prompts, answer y
        "y",
        "download inter.txt",
        "delete inter.txt",
        "cd ..",
        "subfolder delete it_dir",
        "disconnect",
        "dir",
        "quit", ""])
    env = dict(os.environ, FILE_SHARE_PASSWORD=ARGS.password)
    cmd = [sys.executable, "client.py", "--user", ARGS.user, "--port", str(ARGS.port)]
    if ARGS.cafile:
        cmd += ["--cafile", ARGS.cafile]
    out = subprocess.run(cmd, input=script, capture_output=True, text=True,
                         env=env, timeout=60, cwd=tmp if False else None).stdout
    assert out.count("Not connected") >= 2, out
    assert "Welcome" in out, out
    assert "created" in out and "it_dir" in out, out
    assert "Upload cancelled" in out, out
    assert out.count("Uploaded") == 2, out             # first upload + overwritten one
    assert "Downloaded" in out and "MB/s" in out, out
    assert "deleted folder" in out or "Subfolder deleted" in out, out
    assert "Disconnected" in out, out
    assert "Unknown or incomplete" not in out, out
    shutil_path = os.path.join("downloads", "inter.txt")
    if os.path.exists(shutil_path):
        os.remove(shutil_path)


class Skip(Exception):
    pass


def main():
    global ARGS
    p = argparse.ArgumentParser()
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=5050)
    p.add_argument("--user", default=os.environ.get("TEST_USER"))
    p.add_argument("--password", default=os.environ.get("TEST_PASSWORD"))
    p.add_argument("--cafile")
    ARGS = p.parse_args()
    if not ARGS.user or not ARGS.password:
        sys.exit("need --user/--password (or TEST_USER / TEST_PASSWORD)")
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    failed = 0
    for t in tests:
        try:
            t()
            print(f"PASS  {t.__name__}")
        except Exception:
            failed += 1
            print(f"FAIL  {t.__name__}")
            traceback.print_exc()
    print(f"\n{len(tests) - failed} passed, {failed} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()