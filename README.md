# CNT3004 – Socket-Based Networked File Sharing Cloud Server

Team: Carson (client, protocol, analysis), Matthew Pollock (authentication + TLS), Talen (server, file naming)
Course: CNT3004 Computer Networks
Repository: https://github.com/CompetentProgramer/Networks-Project

## Overview
A multi-client file sharing server that runs on a Google Cloud VM. Clients connect over TCP, log in (salted SHA-256 password check inside a TLS connection) and can upload, download, delete, list a directory and create/delete subfolders. The server records every transfer through the analysis module (`ServerStats`) to a CSV file, and `analysis.py` also benchmarks concurrent clients and turns the data into statistics and graphs.

## Modules
| File | Purpose |
|------|---------|
| `protocol.py` | Shared message format and send/receive helpers |
| `client.py` | Command-line client (`connect`, `dir`, `upload`, `download`, `delete`, `subfolder`, ...) |
| `server.py` | TCP server, one thread per client, command handlers, transfer statistics hook |
| `naming.py` | Logical file names on the server: `TS001.txt`, `AS001.wav`, `VS001.mp4`, `OS001.bin` |
| `analysis.py` | `ServerStats` (started by the server), benchmark mode, report/graph mode |
| `password_store.py`, `add_user.py` | Salted SHA-256 password storage (`users.json`) |
| `generate_tls_cert.py`, `tls_helpers.py` | Self-signed certificate and TLS contexts |
| `login_protocol.py` | The AUTH exchange (3 attempts, TLS required) |
| `test_server.py`, `test_client.py`, `test_password_store.py` | Tests |
| `AUTH_README.md` | Details of the authentication and TLS design |

## Wire protocol
Every message is a 4-byte big-endian length followed by a UTF-8 JSON header. If the header has an integer `size` field, exactly that many raw bytes follow (file contents).

| Command | Header fields | Notes |
|---------|---------------|-------|
| `AUTH` | `user`, `password` | Sent first, inside TLS. 3 attempts |
| `LIST` | – | Entries `{name, type, size}` of the current directory |
| `MKDIR` | `name` | Creates a subfolder (client command `subfolder create`) |
| `RMDIR` | `name` | Deletes an empty subfolder (client command `subfolder delete`) |
| `CD` | `path` | Supports `..` and `a/b`; never leaves the storage root |
| `DELETE` | `name` | Deletes a file or empty folder. Error if the file is being transferred or missing |
| `UPLOAD` | `name`, `size`, `confirm` | Server answers `ready`, `exists` (client replies `{overwrite: bool}`) or `error` BEFORE the `size` bytes are sent |
| `DOWNLOAD` | `name` | Server replies with `size`, then the bytes. Error if the file does not exist |
| `QUIT` | – | Closes the session |

Every server reply has `status` (`ok`, `ready`, `exists` or `error`) and usually `msg`.

## File naming
Files are stored as `TS###` (text), `AS###` (audio), `VS###` (video) or `OS###` (other) plus the original extension. A counter per type guarantees unique names. Clients keep using the original names; `naming.py` keeps the mapping in `index.json` next to the storage folder (not inside it, so clients can never touch it).

## Statistics (analysis module)
`server.py` creates a `ServerStats` object (in `analysis.py`) at start-up. Each transfer appends one row to `transfers.csv`:

`timestamp, client, username, operation, filename, bytes, duration_s, status, concurrent_clients, response_s`

- data rate: `bytes / duration_s / 1,000,000` (MB/s)
- transfer time: `duration_s`
- third metric: `response_s` (time from the request to the server's first reply) and `concurrent_clients` (clients logged in at that moment)

Ctrl+C on the server prints a summary. `analysis.py benchmark` records the same metrics from the client side to `benchmark.csv`; `analysis.py report` prints tables and saves graphs to `graphs/`.

## Running
```
pip install -r requirements.txt

# once, on the machine that runs the server (the GCP VM)
python3 generate_tls_cert.py        # creates server.key (secret) and server.crt
python3 add_user.py alice           # hidden password prompt, creates users.json

# server (on the GCP VM)
python3 server.py --port 5050

# client: copy server.crt next to client.py first
python3 client.py
client> connect <server-ip> 5050     # asks for username and password
alice> dir | upload <file> | download <name> | delete <name>
alice> subfolder create reports | subfolder delete reports | disconnect | quit

# analysis (set the password for scripts)
export FILE_SHARE_PASSWORD=...
python3 analysis.py benchmark --host <server-ip> --user alice --sizes 1MB,25MB,500MB --clients 1,2,3 --repeats 3
python3 analysis.py report --bench benchmark.csv --server-log transfers.csv

# tests (server must be running)
python3 test_server.py --user alice --password '...' --big 200
python3 test_client.py --user alice --password '...'
python3 -m unittest test_password_store
```
Never commit `users.json`, `server.key` or `server.crt` (they are in `.gitignore`).

## Progress
- [x] Protocol agreed
- [x] Client: connect, dir, subfolder, upload (with overwrite prompt), download, delete
- [x] Server: file operations, naming convention, in-use protection
- [x] Server: statistics logging to CSV through the analysis module
- [x] Server: multithreading
- [x] Authentication (salted SHA-256) and TLS
- [x] Analysis: benchmark, stats, graphs
- [x] GCP deployment and benchmark run on the VM
- [ ] Security assessment
- [ ] Report and video

## Rules for the team
- Commit often, with a message that says what you changed. The rubric grades the git log per member.
- Each person works mainly in their own module to avoid merge conflicts.
- Keep this README's protocol table in sync with the code.
