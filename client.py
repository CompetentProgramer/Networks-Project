"""
1. Interactive:
       python client.py
   then type: connect <ip> [port] | dir | mkdir <name> | cd <path>
              | subfolder create <path> | subfolder delete <path>
              | upload <file> | download <name> | delete <name>
              | disconnect | quit
   (python client.py --host <ip> --user alice connects right away.)

2. As a library (used by analysis.py for the benchmark):
       c = FileClient(host, port, user, password)
       c.connect()
       c.upload("report.pdf")

Connection sequence:  TCP connect -> TLS handshake -> AUTH (login) -> commands.
Message format and helpers come from protocol.py; TLS and login come from
tls_helpers.py and login_protocol.py (authentication teammate's modules).

Assumed server replies (agree these with the server owner):
    LIST      -> {"status":"ok", "entries":[{"name":..., "type":"file"|"dir", "size":N}, ...]}
    MKDIR/CD/DELETE -> {"status":"ok", "msg":...}
    UPLOAD    -> client sends header {"cmd","name","size","confirm":true} and WAITS:
                   {"status":"ready"}  -> client sends <size> raw bytes
                   {"status":"exists"} -> client asks the user, sends {"overwrite":bool}
                   {"status":"error"}  -> rejected, no bytes are sent
                 after the bytes the server answers {"status":"ok", "msg":...}
    RMDIR     -> {"status":"ok", "msg":...}  (subfolder delete, empty folders only)
    DOWNLOAD  -> server answers {"status":"ok", "size":N} then <N> raw bytes
    any failure -> {"status":"error", "msg":"why"}
"""

import argparse
import getpass
import os
import socket
import ssl
import sys
import time

from login_protocol import client_login
from protocol import recv_file, recv_header, send_file, send_header
from tls_helpers import make_client_context

DEFAULT_PORT = 5050


class FileShareError(Exception):
    """Raised when the server answers with status "error"."""


class FileExistsOnServer(FileShareError):
    """Upload cancelled because the file exists and overwriting was declined."""


class FileClient:
    """One connection to the server. Each public method is one user command."""

    def __init__(self, host, port, user, password, use_tls=True, cafile=None):
        self.host = host
        self.port = port
        self.user = user
        self.password = password
        self.use_tls = use_tls
        self.cafile = cafile            # path to server.crt (defaults to ./server.crt)
        self.sock = None
        self.last_response_s = 0.0      # time to the server's first reply (3rd metric)

    # ---- connection ---------------------------------------------------------

    def connect(self):
        """TCP connect, TLS handshake, then log in. Raises on any failure."""
        raw = socket.create_connection((self.host, self.port), timeout=30)
        # Send small writes (header, then file bytes) immediately instead of waiting to batch them.
        # add a ~40 ms stall to every small transfer (found during analysis).
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            if self.use_tls:
                raw = make_client_context(self.cafile).wrap_socket(raw)
            ok, message = client_login(raw, self.user, self.password,
                                       allow_plaintext=not self.use_tls)
        except Exception:
            raw.close()
            raise
        if not ok:
            raw.close()
            raise PermissionError(message)
        self.sock = raw
        return message

    def close(self):
        """Tell the server we are leaving, then close the socket."""
        if self.sock is None:
            return
        try:
            send_header(self.sock, {"cmd": "QUIT"})
            recv_header(self.sock)
        except (OSError, ConnectionError):
            pass                         # server already gone; nothing to do
        finally:
            self.sock.close()
            self.sock = None

    # ---- helpers ------------------------------------------------------------

    def _request(self, header):
        """Send one command header and return the server's reply dict."""
        send_header(self.sock, header)
        return self._checked(recv_header(self.sock))

    @staticmethod
    def _checked(reply):
        """Turn an error reply into an exception so callers can't ignore it."""
        if reply.get("status") != "ok":
            raise FileShareError(reply.get("msg", "unknown server error"))
        return reply

    # ---- commands -----------------------------------------------------------

    def list_dir(self):
        """Return the list of entries in the server's current directory."""
        return self._request({"cmd": "LIST"}).get("entries", [])

    def mkdir(self, name):
        return self._request({"cmd": "MKDIR", "name": name}).get("msg", "")

    def cd(self, path):
        return self._request({"cmd": "CD", "path": path}).get("msg", "")

    def delete(self, name):
        return self._request({"cmd": "DELETE", "name": name}).get("msg", "")

    def rmdir(self, name):
        """Delete an (empty) subfolder."""
        return self._request({"cmd": "RMDIR", "name": name}).get("msg", "")

    def upload(self, local_path, remote_name=None, overwrite=False,
               confirm_overwrite=None):
        """
        Upload a local file. Returns (bytes_sent, seconds).

        The server answers BEFORE any file bytes move, so a rejected upload
        (missing folder, file busy, ...) raises FileShareError and the session
        stays usable. If the file already exists the server asks: overwrite=True
        agrees, otherwise confirm_overwrite(name) is called (it returns True or
        False); declining raises FileExistsOnServer. The returned time covers
        sending the bytes AND waiting for the server's final ok (not the time
        the user spent answering the prompt).
        """
        size = os.path.getsize(local_path)
        name = remote_name or os.path.basename(local_path)
        t0 = time.perf_counter()
        send_header(self.sock, {"cmd": "UPLOAD", "name": name, "size": size,
                                "confirm": True})
        reply = recv_header(self.sock)
        self.last_response_s = time.perf_counter() - t0
        if reply.get("status") == "exists":
            go = overwrite or (confirm_overwrite(name) if confirm_overwrite else False)
            send_header(self.sock, {"overwrite": bool(go)})
            reply = recv_header(self.sock)           # "ready", or "error" if declined
            if not go:
                raise FileExistsOnServer(f"{name} already exists on the server")
        if reply.get("status") != "ready":           # error -> raise, nothing sent
            raise FileShareError(reply.get("msg", "unknown server error"))
        start = time.perf_counter()
        send_file(self.sock, local_path, size)
        self._checked(recv_header(self.sock))
        return size, time.perf_counter() - start

    def download(self, name, dest_dir="downloads"):
        """
        Download a file into dest_dir. Returns (bytes_received, seconds, saved_path).
        """
        os.makedirs(dest_dir, exist_ok=True)
        # basename() stops a malicious server from writing outside dest_dir
        dest = os.path.join(dest_dir, os.path.basename(name))
        start = time.perf_counter()
        send_header(self.sock, {"cmd": "DOWNLOAD", "name": name})
        reply = self._checked(recv_header(self.sock))
        self.last_response_s = time.perf_counter() - start
        size = int(reply["size"])
        recv_file(self.sock, dest, size)
        return size, time.perf_counter() - start, dest


# ---- interactive command loop -------------------------------------------------

def _print_entries(entries):
    """Print a directory listing; accepts dicts or plain strings."""
    if not entries:
        print("(empty)")
        return
    for e in entries:
        if isinstance(e, dict):
            kind = "<DIR> " if e.get("type") == "dir" else "      "
            size = "" if e.get("type") == "dir" else f"{e.get('size', 0):>12,} B"
            print(f"  {kind} {e.get('name', '?'):<30} {size}")
        else:
            print(f"  {e}")


HELP = ("Commands: connect <ip> [port] | dir | mkdir <name> | cd <path> | "
        "subfolder create|delete <path> | upload <file> | download <name> | "
        "delete <name> | disconnect | quit")


def open_connection(host, port, user, args):
    """Ask for the password (env var or hidden prompt), connect and log in."""
    password = os.environ.get("FILE_SHARE_PASSWORD") or \
        getpass.getpass(f"Password for {user}: ")
    client = FileClient(host, port, user, password,
                        use_tls=not args.no_tls, cafile=args.cafile)
    print(client.connect())
    return client


def ask_overwrite(name):
    answer = input(f"'{name}' already exists on the server. Overwrite? [y/N] ")
    return answer.strip().lower() in ("y", "yes")


def interactive(args, client=None):
    """Read commands from the keyboard until the user types quit."""
    print(HELP)
    while True:
        prompt = f"{client.user}> " if client else "client> "
        try:
            line = input(prompt).strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not line:
            continue
        cmd, _, arg = line.partition(" ")
        cmd, arg = cmd.lower(), arg.strip()
        try:
            if cmd in ("quit", "exit"):
                break
            elif cmd == "connect":
                parts = arg.split()
                if not parts:
                    print("Usage: connect <server-ip> [port]")
                    continue
                if client:
                    client.close()
                    client = None
                port = int(parts[1]) if len(parts) > 1 else DEFAULT_PORT
                user = args.user or input("Username: ").strip()
                client = open_connection(parts[0], port, user, args)
            elif cmd == "disconnect":
                if client:
                    client.close()
                    client = None
                    print("Disconnected")
                else:
                    print("Not connected")
            elif client is None:
                print("Not connected. Use: connect <server-ip> [port]")
            elif cmd in ("dir", "ls", "list"):
                _print_entries(client.list_dir())
            elif cmd == "mkdir" and arg:
                print(client.mkdir(arg) or "Folder created")
            elif cmd == "cd" and arg:
                print(client.cd(arg) or f"Now in {arg}")
            elif cmd == "subfolder":
                action, _, path = arg.partition(" ")
                action, path = action.lower(), path.strip()
                if action == "create" and path:
                    print(client.mkdir(path) or "Subfolder created")
                elif action == "delete" and path:
                    print(client.rmdir(path) or "Subfolder deleted")
                else:
                    print("Usage: subfolder create <path> | subfolder delete <path>")
            elif cmd in ("delete", "rm") and arg:
                print(client.delete(arg) or "Deleted")
            elif cmd == "upload" and arg:
                size, secs = client.upload(arg, confirm_overwrite=ask_overwrite)
                print(f"Uploaded {size:,} bytes in {secs:.3f}s "
                      f"({size / secs / 1e6:.2f} MB/s)")
            elif cmd == "download" and arg:
                size, secs, path = client.download(arg)
                print(f"Downloaded {size:,} bytes in {secs:.3f}s "
                      f"({size / secs / 1e6:.2f} MB/s) -> {path}")
            else:
                print("Unknown or incomplete command")
        except FileExistsOnServer as err:
            print(f"Upload cancelled: {err}")
        except FileNotFoundError as err:
            print(f"Local file error: {err}")
        except FileShareError as err:
            print(f"Server error: {err}")
        except PermissionError as err:
            print(f"Login failed: {err}")
        except ssl.SSLError as err:
            print(f"TLS error: {err}")
        except ValueError:
            print("Invalid port number")
        except (ConnectionError, OSError) as err:
            print(f"Connection problem: {err}")
            if client:
                client.close()
                client = None
            print("Disconnected. Use: connect <server-ip> [port]")
    if client:
        client.close()


def main():
    parser = argparse.ArgumentParser(description="CNT3004 file sharing client")
    parser.add_argument("--host", help="connect immediately (or use the connect command)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--user", help="username (asked on connect if not given)")
    parser.add_argument("--cafile", help="server.crt path (default ./server.crt)")
    parser.add_argument("--no-tls", action="store_true",
                        help="plaintext, ONLY for the Wireshark comparison")
    args = parser.parse_args()

    client = None
    if args.host:
        if not args.user:
            args.user = input("Username: ").strip()
        try:
            client = open_connection(args.host, args.port, args.user, args)
        except PermissionError as err:
            print(f"Login failed: {err}")
            sys.exit(1)
        except ssl.SSLError as err:
            print(f"TLS error: {err}")
            sys.exit(1)
        except (ConnectionError, OSError) as err:
            print(f"Connection problem: {err}")
            sys.exit(1)
    interactive(args, client)


if __name__ == "__main__":
    main()