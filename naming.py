"""
naming.py - logical file naming for the server (CNT3004).

Every uploaded file is stored on disk under a generated name that shows its
type and is unique, e.g. TS001.txt (Text-Server), AS002.wav (Audio-Server),
VS003.mp4 (Video-Server), OS004.bin (Other-Server). Clients keep using the
original names: this index maps the client-visible path to the stored name.

    index key   = path relative to the storage root, always with "/"
                  ("report.txt", "projects/demo.mp4")
    index value = stored file name only ("TS001.txt"); the folder part of the
                  path is kept as is, so subfolders still work.

The index is saved to a JSON file OUTSIDE the storage folder, so clients can
never see, download or delete it.
"""

import json
import os
import posixpath
import threading

TYPE_MAP = {
    ".txt": "TS", ".csv": "TS", ".md": "TS", ".log": "TS",
    ".mp3": "AS", ".wav": "AS", ".flac": "AS", ".aac": "AS",
    ".mp4": "VS", ".mov": "VS", ".avi": "VS", ".mkv": "VS",
}
PREFIXES = ("TS", "AS", "VS", "OS")


class FileIndex:
    def __init__(self, index_path):
        self.path = index_path
        self.lock = threading.Lock()
        self.data = {"counters": {p: 0 for p in PREFIXES}, "files": {}}
        if os.path.exists(self.path):
            with open(self.path) as f:
                loaded = json.load(f)
            self.data["counters"].update(loaded.get("counters", {}))
            self.data["files"].update(loaded.get("files", {}))

    def _save(self):
        """Write atomically. Caller must hold self.lock."""
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(self.data, f, indent=2)
        os.replace(tmp, self.path)

    def exists(self, key):
        with self.lock:
            return key in self.data["files"]

    def lookup(self, key):
        """Stored name for this client path, or None."""
        with self.lock:
            return self.data["files"].get(key)

    def assign(self, key):
        """Stored name for this client path; creates a new one if needed.
        Re-uploading the same path reuses its stored name (overwrite)."""
        with self.lock:
            if key in self.data["files"]:
                return self.data["files"][key]
            ext = posixpath.splitext(posixpath.basename(key))[1].lower()
            prefix = TYPE_MAP.get(ext, "OS")
            self.data["counters"][prefix] += 1
            stored = f"{prefix}{self.data['counters'][prefix]:03d}{ext}"
            self.data["files"][key] = stored
            self._save()
            return stored

    def remove(self, key):
        """Forget a file. Returns its stored name, or None if unknown."""
        with self.lock:
            stored = self.data["files"].pop(key, None)
            if stored:
                self._save()
            return stored

    def list_dir(self, rel_dir=""):
        """(original_name, stored_name) for the files directly inside rel_dir
        ("" is the storage root)."""
        with self.lock:
            return [(posixpath.basename(k), v)
                    for k, v in self.data["files"].items()
                    if posixpath.dirname(k) == rel_dir]