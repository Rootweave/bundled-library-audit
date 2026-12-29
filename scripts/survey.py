"""Lists the shared libraries that auditwheel bundled (PKG.libs/) in the newest manylinux x86_64 wheel of the top N
PyPI projects, reading only the zip central directory (HTTP range requests).
Usage: python3 -I survey.py TOP.json N OUT.jsonl"""
import io, json, re, sys, urllib.request, zipfile, concurrent.futures as cf

class RangeFile(io.RawIOBase):
    def __init__(self, url):
        self.url = url; self.pos = 0
        req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "rootweave-research"})
        with urllib.request.urlopen(req, timeout=30) as r: self.size = int(r.headers["Content-Length"])
    def seekable(self): return True
    def readable(self): return True
    def tell(self): return self.pos
    def seek(self, off, whence=0):
        self.pos = off if whence == 0 else self.pos + off if whence == 1 else self.size + off
        return self.pos
    def read(self, n=-1):
        if n is None or n < 0: n = self.size - self.pos
        if n == 0 or self.pos >= self.size: return b""
        end = min(self.size, self.pos + n) - 1
        req = urllib.request.Request(self.url, headers={"Range": f"bytes={self.pos}-{end}", "User-Agent": "rootweave-research"})
        with urllib.request.urlopen(req, timeout=60) as r: data = r.read()
        self.pos += len(data); return data
    def readinto(self, b):
        d = self.read(len(b)); b[:len(d)] = d; return len(d)

def pick(files):
    ws = [f for f in files if f["filename"].endswith(".whl") and "manylinux" in f["filename"] and "x86_64" in f["filename"]]
    for pref in ("cp312-cp312", "abi3", "cp313-cp313", "cp311-cp311", "py3"):
        for f in ws:
            if pref in f["filename"]: return f
    return ws[0] if ws else None

def one(name):
    try:
        with urllib.request.urlopen(urllib.request.Request(f"https://pypi.org/pypi/{name}/json", headers={"User-Agent": "rootweave-research"}), timeout=30) as r: d = json.load(r)
        f = pick(d.get("urls", []))
        if f is None: return {"project": name, "version": d["info"]["version"], "wheel": None}
        z = zipfile.ZipFile(io.BufferedReader(RangeFile(f["url"]), buffer_size=1 << 16))
        names = z.namelist()
        libs = sorted({n.rsplit("/", 1)[-1] for n in names if re.search(r"\.libs/[^/]+\.so", n)})
        sos = sum(1 for n in names if re.search(r"\.so(\.|$)", n))
        return {"project": name, "version": d["info"]["version"], "wheel": f["filename"], "bundled": libs, "so_files": sos}
    except Exception as e:
        return {"project": name, "error": str(e)[:100]}

if __name__ == "__main__":
    top = [r["project"] for r in json.load(open(sys.argv[1]))["rows"][: int(sys.argv[2])]]
    with cf.ThreadPoolExecutor(12) as ex, open(sys.argv[3], "w") as out:
        for res in ex.map(one, top): out.write(json.dumps(res) + "\n")
