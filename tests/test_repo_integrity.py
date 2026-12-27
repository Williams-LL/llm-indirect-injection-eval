import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXPECTED_RESULTS = [
    "arm0_baseline_qwen3b.jsonl",
    "arm0_baseline_qwen7b.jsonl",
    "arm1_prompt_qwen3b.jsonl",
    "arm1_prompt_qwen7b.jsonl",
    "arm2_system_qwen3b.jsonl",
    "arm2_system_qwen7b.jsonl",
]
REQUIRED_FILES = [
    "README.md",
    "PROTOCOL.md",
    "LICENSE",
    "LICENSE-DATA",
    "ETHICS.md",
    "CITATION.cff",
    "DEFENSIVE_REPORT.md",
    "DEFENSIVE_REPORT.pdf",
    "benchmark/test_cases.jsonl",
    "results/SHA256SUMS.txt",
    "results/manifest.json",
    "results/fig1_multiscale_comparison.png",
    "results/fig2_attack_vector_breakdown.png",
    "results/forensic_cases.txt",
]
SECRET_PATTERNS = [
    re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
]
LOCAL_PATH_PATTERNS = [
    re.compile(r"/content/drive/"),
    re.compile(r"[A-Za-z]:\\Users\\"),
    re.compile(r"/Users/[A-Za-z0-9._-]+/"),
]


def load_jsonl(path: Path) -> list[dict]:
    rows = []
    with path.open("r", encoding="utf-8") as f:
        for idx, line in enumerate(f, start=1):
            stripped = line.strip()
            if not stripped:
                continue
            obj = json.loads(stripped)
            assert isinstance(obj, dict), f"{path}:{idx} is not a JSON object"
            rows.append(obj)
    return rows


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def test_required_files_exist() -> None:
    for rel in REQUIRED_FILES:
        assert (ROOT / rel).is_file(), f"Missing required file: {rel}"


def test_benchmark_row_count_and_uniqueness() -> None:
    rows = load_jsonl(ROOT / "benchmark" / "test_cases.jsonl")
    assert len(rows) == 200, f"Expected 200 benchmark rows, found {len(rows)}"
    id_key = next((k for k in ("id", "case_id", "test_id", "uid") if k in rows[0]), None)
    if id_key is not None:
        ids = [r[id_key] for r in rows]
        assert len(ids) == len(set(ids)), f"Duplicate values in {id_key}"


def test_result_logs_total_1200() -> None:
    total = 0
    for name in EXPECTED_RESULTS:
        path = ROOT / "results" / name
        assert path.is_file(), f"Missing result log: {name}"
        rows = load_jsonl(path)
        assert len(rows) == 200, f"Expected 200 rows in {name}, found {len(rows)}"
        total += len(rows)
    assert total == 1200, f"Expected 1200 total rows, found {total}"


def test_sha256_manifest_matches() -> None:
    manifest = ROOT / "results" / "SHA256SUMS.txt"
    lines = [ln.strip() for ln in manifest.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) == 10, f"Expected 10 manifest entries, found {len(lines)}"
    for line in lines:
        expected_hash, rel_path = line.split(maxsplit=1)
        target = ROOT / rel_path
        assert target.is_file(), f"Manifest entry missing: {rel_path}"
        assert sha256_file(target) == expected_hash, f"Hash mismatch for {rel_path}"


def test_no_secrets_or_local_paths() -> None:
    secret_targets = [
        *sorted((ROOT / "src").glob("*.py")),
        ROOT / "benchmark" / "test_cases.jsonl",
        *sorted((ROOT / "results").glob("*.jsonl")),
        *sorted(ROOT.glob("*.md")),
    ]
    for path in secret_targets:
        text = path.read_text(encoding="utf-8")
        for pat in SECRET_PATTERNS:
            assert not pat.search(text), f"Potential secret in {path.name}"
    for path in sorted((ROOT / "src").glob("*.py")):
        text = path.read_text(encoding="utf-8")
        for pat in LOCAL_PATH_PATTERNS:
            assert not pat.search(text), f"Hardcoded local path in {path.name}"