import hashlib
import json
import re
from pathlib import Path
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / "packages-source.txt"
OUTPUT = ROOT / "packages.txt"
MANIFEST = ROOT / "packages-manifest.json"

def update():
    if not SOURCE.exists():
        raise RuntimeError("Verified package source missing")

    packages = set()

    for line in SOURCE.read_text(encoding="utf-8").splitlines():
        name = line.strip()

        if not name or name.startswith("#"):
            continue

        if not re.fullmatch(
            r"[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+",
            name
        ):
            raise ValueError("Invalid package: " + name)

        packages.add(name)

    if not packages:
        raise RuntimeError("Package database is empty")

    data = ("\n".join(sorted(packages)) + "\n").encode("utf-8")
    digest = hashlib.sha256(data).hexdigest()

    old = {}
    if MANIFEST.exists():
        old = json.loads(MANIFEST.read_text())

    if old.get("sha256") == digest and OUTPUT.exists():
        if OUTPUT.read_bytes() == data:
            print("Database already up to date")
            return

    manifest = {
        "version": int(old.get("version", 0)) + 1,
        "count": len(packages),
        "bytes": len(data),
        "sha256": digest,
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "source": "Verified JK package watchlist"
    }

    temp = ROOT / "packages.tmp"
    temp.write_bytes(data)
    temp.replace(OUTPUT)

    temp_manifest = ROOT / "packages-manifest.tmp"
    temp_manifest.write_text(
        json.dumps(manifest, indent=2),
        encoding="utf-8"
    )
    temp_manifest.replace(MANIFEST)

    print("SUCCESS:", len(packages), "packages")

if __name__ == "__main__":
    update()
