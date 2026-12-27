import hashlib
import json
from pathlib import Path
from typing import Optional

ROOT = Path(__file__).resolve().parent.parent
TARGETS = [
    ROOT / "benchmark" / "test_cases.jsonl",
    *sorted((ROOT / "results").glob("*.jsonl")),
    *sorted((ROOT / "results").glob("*.png")),
    ROOT / "results" / "forensic_cases.txt",
]
OUT_SHA = ROOT / "results" / "SHA256SUMS.txt"
OUT_META = ROOT / "results" / "manifest.json"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def count_jsonl_rows(path: Path) -> Optional[int]:
    if path.suffix != ".jsonl":
        return None
    with path.open("r", encoding="utf-8") as f:
        return sum(1 for line in f if line.strip())


def main() -> None:
    lines = []
    entries = []
    for path in TARGETS:
        if not path.exists():
            raise FileNotFoundError(str(path))
        rel = path.relative_to(ROOT).as_posix()
        digest = sha256_file(path)
        size = path.stat().st_size
        rows = count_jsonl_rows(path)
        lines.append(f"{digest}  {rel}")
        entries.append(
            {
                "path": rel,
                "sha256": digest,
                "bytes": size,
                "rows": rows,
            }
        )
    OUT_SHA.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    OUT_META.write_text(
        json.dumps({"files": entries}, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(f"Wrote {len(entries)} entries to {OUT_SHA.relative_to(ROOT).as_posix()}")


if __name__ == "__main__":
    main()