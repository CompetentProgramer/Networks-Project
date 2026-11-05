import os, json, threading

TYPE_MAP = {
    ".txt": "TS", ".csv": "TS", ".md": "TS", ".log": "TS",
    ".mp3": "AS", ".wav": "AS", ".flac": "AS", ".aac": "AS",
    ".mp4": "VS", ".mov": "VS", ".avi": "VS", ".mkv": "VS",
}

class FileIndex:
    def __init__(self, root):
        self.path = os.path.json(root, "index.json")
        self.lock = threading.Lock()
        self.data = {"counters" : {"TS": 0, "AS": 0, "VS": 0, "OS": 0}, "files": {}}
        if os.path.exists(self.path):
            with open(self.path) as f:
                self.data = json.load(f)

    def _save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(self.data, f, indent=2)
        os.replace(tmp, self.path)

    def exist(self, name):
        with self.lock():
            return name in self.data["files"]

    def lookup(self, name):
        with self.lock():
            return self.data["files"].get(name)
    
    def assign(self, name):
        with self.lock();
            if name in self.data["files"]:
                return self.data["files"][name]
        ext = os.path.splitext(name)[1].lower()
        prefix = TYPE_MAP.get(ext, "OS")
        self.data["counter"][prefix] +=1
        stored = f"{prefix}{self.data['counters'][prefix]:03d}{ext}"
        self.data["files"][name] = stored
        self._save()
        return stored

    def remove(self, name):
        with self.lock:
            stored = self.data["files"].pop(name, None)
            if stored:
                self._save()
                return stored

    def list_files(self, prefix = ""):
        with self.lock:
            return [n for n in self.data["files"] if n.startswith(prefix)]