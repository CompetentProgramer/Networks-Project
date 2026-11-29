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
    RMDIR name          -> {"status":"ok", "msg":...}     (empty folder only; used by "subfolder delete")
    UPLOAD name, size   -> <size> raw bytes, then {"status":"ok", "msg":...}
    DOWNLOAD name       -> {"status":"ok", "size":N} then <N> raw bytes
    QUIT                -> {"status":"ok"} and the connection closes
    any failure         -> {"status":"error", "msg":"why"}

Overwrite prompt (opt-in): if the UPLOAD header contains "confirm": true, the
server answers BEFORE any file bytes move:
    {"status":"ready"}   -> client sends the bytes
    {"status":"exists"}  -> client asks the user, then sends
                            {"overwrite": true|false}; server then replies
                            {"status":"ready"} or {"status":"error", ...}
Clients that do not send "confirm" just send the bytes right after the header
and an existing file is overwritten.

File naming: files are stored as TS001.txt / AS002.wav / VS003.mp4 / OS004.bin
(see naming.py). Clients still see and use their original file names.

Statistics: the analysis module's ServerStats (analysis.py) is created when the
server starts and records every transfer to transfers.csv (rate inputs, transfer
time, response time and the number of clients connected at the time). The
analysis.py "report" command reads that file; Ctrl+C prints a summary.
"""

import argparse
import os
import socket
import threading
import time

from protocol import recv_header, send_header, send_file, recv_file
from login_protocol import server_login
from tls_helpers import make_server_context
from naming import FileIndex
from analysis import ServerStats

DEFAULT_PORT = 5050
STORAGE_ROOT = os.path.realpath("storage")   # every client path is confined here
LOG_FILE = "transfers.csv"
stats = ServerStats(LOG_FILE)    # analysis module, started with the server

# The name index lives next to the storage folder, NOT inside it, so clients
# can never list, download or delete it.
index = FileIndex(os.path.join(os.path.dirname(STORAGE_ROOT), "index.json"))

# --- shared state (guarded by locks because many client threads touch it) -----
_log_lock = threading.Lock()
_busy_lock = threading.Lock()
_busy = {}          # client-visible absolute path -> transfers currently using it
_clients_lock = threading.Lock()
_active_clients = 0  # logged-in clients right now (third metric: server load)


# ============================ helpers =======================================

def log_transfer(client, username, operation, filename, nbytes, duration,
                 status, response=0.0):
    """Record one transfer through the analysis module (thread-safe)."""
    with _clients_lock:
        load = _active_clients
    stats.record(client=client, username=username, operation=operation,
                 filename=filename, bytes=nbytes, duration_s=duration,
                 status=status, concurrent_clients=load, response_s=response)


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


# --- logical (client-visible) path <-> physical (stored) file ----------------
# `target` below is always the client-visible absolute path, e.g.
# <root>/docs/report.txt. The file really lives at <root>/docs/TS001.txt.

def key_of(target):
    """Index key: client-visible path relative to the root, with '/'."""
    k = os.path.relpath(target, STORAGE_ROOT).replace(os.sep, "/")
    return "" if k == "." else k


def physical(target, stored):
    return os.path.join(os.path.dirname(target), stored)


def file_physical(target):
    """Real path of the stored file behind this client path, or None."""
    stored = index.lookup(key_of(target))
    if stored is None:
        return None
    p = physical(target, stored)
    return p if os.path.isfile(p) else None


def kind(target):
    """'dir', 'file' or None for this client path."""
    if os.path.isdir(target):
        return "dir"
    return "file" if file_physical(target) else None


def mark_busy(path):
    with _busy_lock:
        _busy[path] = _busy.get(path, 0) + 1


def try_claim(path):
    """Exclusive claim for an upload. False if the path is in use by anyone.
    Check-and-set happens under one lock, so two uploads of the same new
    name can no longer both get in."""
    with _busy_lock:
        if path in _busy:
            return False
        _busy[path] = 1
        return True


def release(path):
    with _busy_lock:
        _busy[path] -= 1
        if _busy[path] <= 0:
            del _busy[path]


def is_busy(path):
    with _busy_lock:
        return path in _busy


def err(conn, msg):
    send_header(conn, {"status": "error", "msg": msg})


# ============================ command handlers ==============================

def do_list(conn, state, hdr):
    cwd = state["cwd"]
    entries = []
    for name in os.listdir(cwd):                       # real subfolders
        if os.path.isdir(os.path.join(cwd, name)):
            entries.append({"name": name, "type": "dir", "size": 0})
    for original, stored in index.list_dir(key_of(cwd)):   # files, original names
        p = os.path.join(cwd, stored)
        if os.path.isfile(p):
            entries.append({"name": original, "type": "file",
                            "size": os.path.getsize(p)})
    entries.sort(key=lambda e: (e["type"] != "dir", e["name"]))
    send_header(conn, {"status": "ok", "entries": entries})


def do_mkdir(conn, state, hdr):
    target = safe_path(state["cwd"], hdr["name"])
    if kind(target):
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
    k = kind(target)
    if k is None:
        return err(conn, "no such file or folder")
    if is_busy(target):
        return err(conn, "file is currently being transferred")
    if k == "dir":
        if os.listdir(target):
            return err(conn, "folder is not empty")
        os.rmdir(target)
    else:
        os.remove(file_physical(target))
        index.remove(key_of(target))
    send_header(conn, {"status": "ok", "msg": f"deleted {hdr['name']}"})


def do_rmdir(conn, state, hdr):
    """subfolder delete: like DELETE but only ever removes an empty folder."""
    target = safe_path(state["cwd"], hdr["name"])
    if target == STORAGE_ROOT:
        return err(conn, "cannot delete the storage root")
    if not os.path.isdir(target):
        return err(conn, "no such folder")
    if os.listdir(target):
        return err(conn, "folder is not empty")
    os.rmdir(target)
    send_header(conn, {"status": "ok", "msg": f"deleted folder {hdr['name']}"})


def do_upload(conn, state, hdr):
    t_req = time.perf_counter()                  # response time starts here
    name, size = hdr["name"], hdr["size"]
    if not isinstance(size, int) or size < 0:
        return err(conn, "invalid size")
    target = safe_path(state["cwd"], name)
    if target == STORAGE_ROOT or os.path.isdir(target):
        return err(conn, "a folder with that name exists")
    if not os.path.isdir(os.path.dirname(target)):
        return err(conn, "destination folder does not exist")
    # Exclusive claim (atomic): refuses if another upload/download/delete
    # already holds this path, so two same-name uploads cannot collide.
    if not try_claim(target):
        return err(conn, "file is currently being transferred")

    start = None
    status = "ok"
    response = 0.0
    key = key_of(target)
    was_new = False
    tmp = None
    try:
        # overwrite prompt: only for clients that opt in with "confirm": true.
        # Older clients just send the bytes right after the header.
        if hdr.get("confirm"):
            if file_physical(target):
                send_header(conn, {"status": "exists"})
                answer = recv_header(conn)
                if not answer or not answer.get("overwrite"):
                    return err(conn, "upload cancelled (file exists)")
            send_header(conn, {"status": "ready"})

        was_new = index.lookup(key) is None
        stored = index.assign(key)               # e.g. TS001.txt
        dest = physical(target, stored)
        tmp = dest + ".part"                     # write aside, rename when complete

        response = time.perf_counter() - t_req
        start = time.perf_counter()
        try:
            recv_file(conn, tmp, size)
            os.replace(tmp, dest)
            send_header(conn, {"status": "ok",
                               "msg": f"uploaded {name} ({size} bytes)"})
        except Exception:
            status = "error"
            if os.path.exists(tmp):
                os.remove(tmp)
            if was_new:                          # don't leave a ghost index entry
                index.remove(key)
            raise
        finally:
            log_transfer(state["addr"], state["user"], "upload", name,
                         size if status == "ok" else 0,
                         time.perf_counter() - start, status, response)
    finally:
        release(target)


def do_download(conn, state, hdr):
    t_req = time.perf_counter()                  # response time starts here
    name = hdr["name"]
    target = safe_path(state["cwd"], name)
    path = file_physical(target)
    if path is None:
        return err(conn, "no such file")
    size = os.path.getsize(path)
    status = "ok"
    response = 0.0
    start = time.perf_counter()
    mark_busy(target)
    try:
        send_header(conn, {"status": "ok", "size": size})
        response = time.perf_counter() - t_req
        send_file(conn, path, size)
    except Exception:
        status = "error"
        raise
    finally:
        release(target)
        log_transfer(state["addr"], state["user"], "download", name,
                     size if status == "ok" else 0,
                     time.perf_counter() - start, status, response)


HANDLERS = {"LIST": do_list, "MKDIR": do_mkdir, "CD": do_cd,
            "DELETE": do_delete, "RMDIR": do_rmdir, "UPLOAD": do_upload, "DOWNLOAD": do_download}


# ============================ per-client thread =============================

def handle_client(raw_conn, addr, ctx):
    global _active_clients
    label = f"{addr[0]}:{addr[1]}"
    conn = None
    counted = False
    try:
        conn = ctx.wrap_socket(raw_conn, server_side=True)      # TLS handshake
        # server_login runs the AUTH exchange (3 attempts, replies to the
        # client) and returns the username, or None on failure.
        user = server_login(conn, addr)
        if not user:
            print(f"[{label}] login failed")
            return
        print(f"[{label}] {user} logged in")
        with _clients_lock:
            _active_clients += 1
        counted = True
        state = {"cwd": STORAGE_ROOT, "user": user, "addr": label}

        while True:
            try:
                hdr = recv_header(conn)
            except ConnectionError:
                break                            # client closed the connection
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
        if counted:
            with _clients_lock:
                _active_clients -= 1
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
    ctx = make_server_context()                  # loads server.crt / server.key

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
        stats.summary()
    finally:
        srv.close()


if __name__ == "__main__":
    main()