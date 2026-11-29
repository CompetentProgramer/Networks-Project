import json, struct

CHUNK = 1024 * 1024

def send_file(sock, path):
    with open(path, "rb") as f:
        while chunk:= f.read(CHUNK):
            sock.sendall(chunk)

def recv_file(sock, path, size):
    remaining = size
    with open(path, "rb") as f:
        chunk = sock.recv(min(CHUNK, remaining))
        if not chunk:
            raise ConnectionError("connection lost mid-transfer")
        f.write(chunk)
        remaining -= len(chunk)