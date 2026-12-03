import hashlib, sys
from pathlib import Path
repo, base = Path(sys.argv[1]), Path(sys.argv[2])
raw = base.read_bytes()
bad = 0
for line in raw.decode().splitlines():
    if not line.strip():
        continue
    h, p = line.split(None, 1)
    p = p.strip().lstrip("*")
    f = repo / p
    if not f.exists() or hashlib.sha256(f.read_bytes()).hexdigest() != h:
        bad += 1
        print("MISMATCH", p)
print(base.name, "file_sha", hashlib.sha256(raw).hexdigest(), "mismatches", bad)
