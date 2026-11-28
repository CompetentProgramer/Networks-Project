"""
server.py - multi-client, TLS-secured file sharing server (CNT3004).

Run:
    python server.py --host 0.0.0.0 --port 5050

Session sequence (one thread per client):
    TCP accept -> TCP_NODELAY -> TLS handshake -> AUTH (login) -> command loop

Commands (header fields) and replies match the contract at the top of client.py:
    LIST                -> {"status":"ok", "entries":[{"name","type","size"}, ...]}
    MKDIR name          -> {"status":"ok", "msg":...}
    CD path             -> {"status":"ok", "msg":...}     (never leaves STORAGE_ROOT)
    DELETE name         -> {"status":"ok", "msg":...}     (file or empty folder)
    UPLOAD name, size   -> {"status":"ready"} | {"status":"exists"} first (see
                           overwrite prompt below), then <size> raw bytes,
                           then {"status":"ok", "msg":...}
    DOWNLOAD name       -> {"status":"ok", "size":N} then <N> raw bytes
    QUIT                -> {"status":"ok"} and the connection closes
    any failure         -> {"status":"error", "msg":"why"}

Overwrite prompt (NEW - the client must be updated to match):
    After the UPLOAD header, the server answers BEFORE any file bytes move:
        {"status":"ready"}   -> client sends the bytes
        {"status":"exists"}  -> client asks the user, then sends
                                {"overwrite": true|false}; server then replies
                                {"status":"ready"} or {"status":"error", ...}

Every transfer is appended to transfers.csv (columns in LOG_COLUMNS), which the
analysis.py "report" command reads.
"""

import argparse
import csv
import os
import socket
import threading
import time
from datetime import datetime

from protocol import recv_header, send_header           # shared framing (Carson)
from login_protocol import server_login                 # ASSUMED name/signature, see note
from tls_helpers import make_server_context             # ASSUMED name

DEFAULT_PORT = 5050
STORAGE_ROOT = os.path.realpath("storage")   # every client path is confined here
LOG_FILE = "transfers.csv"
CHUNK = 64 * 1024                            # stream big files in chunks, never whole
LOG_COLUMNS = ["timestamp", "client", "username", "operation",
               "filename", "bytes", "duration_s", "status"]

# --- shared state (guarded by locks because many client threads touch it) -----
_log_lock = threading.Lock()
_busy_lock = threading.Lock()
_busy = {}          # absolute path -> number of transfers currently using it


# ============================ helpers =======================================

def log_transfer(client, username, operation, filename, nbytes, duration, status):
    """Append one row to transfers.csv (thread-safe)."""
    with _log_lock:
        new_file = not os.path.exists(LOG_FILE) or os.path.getsize(LOG_FILE) == 0
        with open(LOG_FILE, "a", newline="") as f:
            w = csv.writer(f)
            if new_file:
                w.writerow(LOG_COLUMNS)
            w.writerow([datetime.now().isoformat(timespec="seconds"), client,
                        username, operation, filename, nbytes,
                        f"{duration:.6f}", status])


def safe_path(base, name):
    """Join name onto base and make sure the result stays inside STORAGE_ROOT.
    Blocks '..' escapes and symlink tricks by resolving the real path."""
    full = os.path.realpath(os.path.join(base, name))
    if full != STORAGE_ROOT and not full.startswith(STORAGE_ROOT + os.sep):
        raise ValueError("path is outside the storage folder")
    return full


def rel(path):
    """Path as shown to the client, relative to the storage root."""
    r = os.path.relpath(path, STORAGE_ROOT)
    return "/" if r == "." else "/" + r.replace(os.sep, "/")


def mark_busy(path):
    with _busy_lock:
        _busy[path] = _busy.get(path, 0) + 1


def release(path):
    with _busy_lock:
        _busy[path] -= 1
        if _busy[path] <= 0:
            del _busy[path]


def is_busy(path):
    with _busy_lock:
        return path in _busy


def recv_exact_to_file(conn, f, size):
    """Read exactly `size` raw bytes from the socket into file f."""
    remaining = size
    while remaining > 0:
        chunk = conn.recv(min(CHUNK, remaining))
        if not chunk:
            raise ConnectionError("client disconnected mid-upload")
        f.write(chunk)
        remaining -= len(chunk)


def err(conn, msg):
    send_header(conn, {"status": "error", "msg": msg})


# ============================ command handlers ==============================

def do_list(conn, state, hdr):
    entries = []
    for name in sorted(os.listdir(state["cwd"])):
        p = os.path.join(state["cwd"], name)
        if name.endswith(".part"):          # hide in-progress uploads
            continue
        isdir = os.path.isdir(p)
        entries.append({"name": name, "type": "dir" if isdir else "file",
                        "size": 0 if isdir else os.path.getsize(p)})
    send_header(conn, {"status": "ok", "entries": entries})


def do_mkdir(conn, state, hdr):
    target = safe_path(state["cwd"], hdr["name"])
    if os.path.exists(target):
        return err(conn, "already exists")
    os.makedirs(target)
    send_header(conn, {"status": "ok", "msg": f"created {rel(target)}"})


def do_cd(conn, state, hdr):
    target = safe_path(state["cwd"], hdr["path"])
    if not os.path.isdir(target):
        return err(conn, "no such folder")
    state["cwd"] = target
    send_header(conn, {"status": "ok", "msg": f"now in {rel(target)}"})


def do_delete(conn, state, hdr):
    target = safe_path(state["cwd"], hdr["name"])
    if target == STORAGE_ROOT:
        return err(conn, "cannot delete the storage root")
    if not os.path.exists(target):
        return err(conn, "no such file or folder")
    if is_busy(target):
        return err(conn, "file is currently being transferred")
    if os.path.isdir(target):
        if os.listdir(target):
            return err(conn, "folder is not empty")
        os.rmdir(target)
    else:
        os.remove(target)
    send_header(conn, {"status": "ok", "msg": f"deleted {hdr['name']}"})


def do_upload(conn, state, hdr):
    name, size = hdr["name"], hdr["size"]
    if not isinstance(size, int) or size < 0:
        return err(conn, "invalid size")
    target = safe_path(state["cwd"], name)
    if os.path.isdir(target):
        return err(conn, "a folder with that name exists")
    if is_busy(target):
        return err(conn, "file is currently being transferred")
    parent = os.path.dirname(target)
    if not os.path.isdir(parent):
        return err(conn, "destination folder does not exist")

    # overwrite prompt: ask the client before any bytes move
    if os.path.exists(target):
        send_header(conn, {"status": "exists"})
        answer = recv_header(conn)
        if not answer or not answer.get("overwrite"):
            return err(conn, "upload cancelled (file exists)")
    send_header(conn, {"status": "ready"})

    tmp = target + ".part"                   # write aside, rename when complete
    start = time.perf_counter()
    status = "ok"
    mark_busy(target)
    try:
        with open(tmp, "wb") as f:
            recv_exact_to_file(conn, f, size)
        os.replace(tmp, target)
        send_header(conn, {"status": "ok", "msg": f"uploaded {name} ({size} bytes)"})
    except Exception:
        status = "error"
        if os.path.exists(tmp):
            os.remove(tmp)
        raise
    finally:
        release(target)
        log_transfer(state["addr"], state["user"], "upload", name,
                     size if status == "ok" else 0,
                     time.perf_counter() - start, status)


def do_download(conn, state, hdr):
    name = hdr["name"]
    target = safe_path(state["cwd"], name)
    if not os.path.isfile(target):
        return err(conn, "no such file")
    size = os.path.getsize(target)
    start = time.perf_counter()
    status = "ok"
    mark_busy(target)
    try:
        send_header(conn, {"status": "ok", "size": size})
        with open(target, "rb") as f:
            while True:
                chunk = f.read(CHUNK)
                if not chunk:
                    break
                conn.sendall(chunk)
    except Exception:
        status = "error"
        raise
    finally:
        release(target)
        log_transfer(state["addr"], state["user"], "download", name,
                     size if status == "ok" else 0,
                     time.perf_counter() - start, status)


HANDLERS = {"LIST": do_list, "MKDIR": do_mkdir, "CD": do_cd,
            "DELETE": do_delete, "UPLOAD": do_upload, "DOWNLOAD": do_download}


# ============================ per-client thread =============================

def handle_client(raw_conn, addr, ctx):
    label = f"{addr[0]}:{addr[1]}"
    conn = None
    try:
        conn = ctx.wrap_socket(raw_conn, server_side=True)      # TLS handshake
        # ASSUMPTION: server_login runs the AUTH exchange (3 attempts, replies
        # to the client) and returns the username, or None on failure.
        user = server_login(conn)
        if not user:
            print(f"[{label}] login failed")
            return
        print(f"[{label}] {user} logged in")
        state = {"cwd": STORAGE_ROOT, "user": user, "addr": label}

        while True:
            hdr = recv_header(conn)
            if hdr is None:                      # client closed the connection
                break
            cmd = str(hdr.get("cmd", "")).upper()
            if cmd == "QUIT":
                send_header(conn, {"status": "ok", "msg": "bye"})
                break
            handler = HANDLERS.get(cmd)
            if handler is None:
                err(conn, f"unknown command: {cmd}")
                continue
            try:
                handler(conn, state, hdr)
            except (ConnectionError, OSError):
                raise                            # connection is gone: end session
            except KeyError as e:
                err(conn, f"missing field: {e}")
            except ValueError as e:
                err(conn, str(e))
            except Exception as e:               # keep the session alive
                err(conn, f"server error: {e}")
    except Exception as e:
        print(f"[{label}] session ended: {e}")
    finally:
        try:
            (conn or raw_conn).close()
        except OSError:
            pass
        print(f"[{label}] disconnected")


# ============================ main ==========================================

def main():
    ap = argparse.ArgumentParser(description="TLS file sharing server")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    args = ap.parse_args()

    os.makedirs(STORAGE_ROOT, exist_ok=True)
    ctx = make_server_context()                  # ASSUMED: loads server.crt/server.key

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.host, args.port))
    srv.listen()
    print(f"listening on {args.host}:{args.port}, storage = {STORAGE_ROOT}")

    try:
        while True:
            conn, addr = srv.accept()
            # TCP_NODELAY must be set BEFORE the TLS wrap (avoids the ~43 ms
            # Nagle/delayed-ACK stall on small transfers).
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            threading.Thread(target=handle_client, args=(conn, addr, ctx),
                             daemon=True).start()
    except KeyboardInterrupt:
        print("\nshutting down")
    finally:
        srv.close()


if __name__ == "__main__":
    main()