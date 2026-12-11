"""配信するファイルの基準値（SHA-384、SRI と同じ書式）を作る。

Docker のビルド時に1回だけ実行し、/app/integrity_manifest.json に書く（root 所有・アプリの利用者は書けない）。
アプリは起動後にこの基準値と今のファイルを突き合わせる（/admin/api/integrity）。
"""
import base64
import hashlib
import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent
MANIFEST_NAME = "integrity_manifest.json"
TARGETS = ("main.py", "static", "templates")


def sri(data: bytes) -> str:
    return "sha384-" + base64.b64encode(hashlib.sha384(data).digest()).decode("ascii")


def collect() -> dict:
    files = {}
    for target in TARGETS:
        path = ROOT / target
        if path.is_file():
            files[target] = sri(path.read_bytes())
        elif path.is_dir():
            for f in sorted(path.rglob("*")):
                if f.is_file():
                    files[f.relative_to(ROOT).as_posix()] = sri(f.read_bytes())
    return files


if __name__ == "__main__":
    out = {"algorithm": "sha384", "files": collect()}
    (ROOT / MANIFEST_NAME).write_text(json.dumps(out, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {MANIFEST_NAME} ({len(out['files'])} files)")
