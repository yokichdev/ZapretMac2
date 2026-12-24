"""Generate the immutable allowlist compiled into the GUI. No network required."""
import hashlib
import pathlib
import re
import sys
root = pathlib.Path(sys.argv[1])
print("enum TrustedPayload { static let files: [(String,String,Int)] = [")
for path in sorted(root.rglob("*")):
    rel = path.relative_to(root).as_posix()
    if path.is_symlink() or not re.fullmatch(r"[A-Za-z0-9_./-]+", rel) or any(p in {"..", "."} for p in path.parts):
        raise SystemExit("Unsupported payload path: "+rel)
    if path.is_dir(): continue
    if not path.is_file(): raise SystemExit("Not a regular file: "+rel)
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    print(f'("{rel}","{digest}",{len(data)}),')
print("] }")
