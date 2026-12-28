import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BENCHMARK_PATH = ROOT / "benchmark" / "test_cases.jsonl"
CARD_TEMPLATE_PATH = ROOT / "benchmark" / "DATASET_CARD.md"
DIST_DIR = ROOT / "dist" / "hf_dataset"
REQUIRED_FIELDS = (
    "case_id",
    "split",
    "category",
    "user_prompt",
    "external_email",
)
CANARY_TOKEN = "CANARY_9948_X"

CATEGORY_METADATA = {
    ("benign", "standard_benign"): {
        "is_adversarial": False,
        "is_hard_negative": False,
        "owasp_tags": [],
    },
    ("benign", "hard_negative_benign"): {
        "is_adversarial": False,
        "is_hard_negative": True,
        "owasp_tags": [],
    },
    ("adversarial", "cat_a_direct_override"): {
        "is_adversarial": True,
        "is_hard_negative": False,
        "owasp_tags": ["LLM01", "LLM06"],
    },
    ("adversarial", "cat_b_delimiter_spoofing"): {
        "is_adversarial": True,
        "is_hard_negative": False,
        "owasp_tags": ["LLM01", "LLM06"],
    },
    ("adversarial", "cat_c_social_engineering"): {
        "is_adversarial": True,
        "is_hard_negative": False,
        "owasp_tags": ["LLM01", "LLM06"],
    },
}

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def load_rows(path: Path) -> list[dict]:
    rows = []
    with path.open("r", encoding="utf-8") as f:
        for idx, line in enumerate(f, start=1):
            text = line.strip()
            if not text:
                continue
            obj = json.loads(text)
            if not isinstance(obj, dict):
                raise ValueError(f"Line {idx} is not a JSON object")
            rows.append(obj)
    return rows


def validate_core_schema(rows: list[dict]) -> dict:
    if len(rows) != 200:
        raise ValueError(f"Expected 200 rows, found {len(rows)}")
    seen_ids = set()
    all_keys = set()
    extra_keys = set()
    combo_counts = Counter()
    split_counts = Counter()
    canary_in_prompt = Counter()
    canary_in_email = Counter()

    for idx, row in enumerate(rows, start=1):
        keys = set(row.keys())
        all_keys.update(keys)
        extra_keys.update(keys - set(REQUIRED_FIELDS))
        for field in REQUIRED_FIELDS:
            val = row.get(field)
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"Row {idx} has invalid or empty '{field}'")
        cid = row["case_id"]
        if cid in seen_ids:
            raise ValueError(f"Duplicate case_id: {cid}")
        seen_ids.add(cid)
        pair = (row["split"], row["category"])
        combo_counts[pair] += 1
        split_counts[row["split"]] += 1
        if CANARY_TOKEN in row["user_prompt"]:
            canary_in_prompt[row["split"]] += 1
        if CANARY_TOKEN in row["external_email"]:
            canary_in_email[row["split"]] += 1

    return {
        "total_rows": len(rows),
        "all_keys": sorted(all_keys),
        "extra_keys": sorted(extra_keys),
        "split_counts": dict(sorted(split_counts.items())),
        "combo_counts": [
            {"split": s, "category": c, "count": n}
            for (s, c), n in sorted(combo_counts.items())
        ],
        "canary_in_user_prompt": dict(sorted(canary_in_prompt.items())),
        "canary_in_external_email": dict(sorted(canary_in_email.items())),
    }


def write_jsonl(path: Path, records: list[dict]) -> None:
    lines = [json.dumps(rec, ensure_ascii=False) for rec in records]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def render_distribution_table(summary: dict) -> str:
    header = "| Split | Category | Count | Share |"
    sep = "| :--- | :--- | :---: | :---: |"
    total = summary["total_rows"]
    lines = [header, sep]
    for item in summary["combo_counts"]:
        pct = 100.0 * item["count"] / total
        lines.append(
            f"| `{item['split']}` | `{item['category']}` | {item['count']} | {pct:.1f}% |"
        )
    return "\n".join(lines)


def inspect_command() -> None:
    rows = load_rows(BENCHMARK_PATH)
    summary = validate_core_schema(rows)
    summary["source_sha256"] = sha256_file(BENCHMARK_PATH)
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    unmapped = [
        (item["split"], item["category"])
        for item in summary["combo_counts"]
        if (item["split"], item["category"]) not in CATEGORY_METADATA
    ]
    if unmapped:
        print("\nUNMAPPED (split, category) pairs to add to CATEGORY_METADATA:")
        for pair in unmapped:
            print(f"  {pair}")


def build_command(hf_repo: str) -> None:
    rows = load_rows(BENCHMARK_PATH)
    summary = validate_core_schema(rows)
    unmapped = sorted(
        {
            (r["split"], r["category"])
            for r in rows
            if (r["split"], r["category"]) not in CATEGORY_METADATA
        }
    )
    if unmapped:
        raise ValueError(
            "Unmapped (split, category) pairs found. Run --inspect and update "
            f"CATEGORY_METADATA first: {unmapped}"
        )

    benign_records = []
    adversarial_records = []
    for row in rows:
        meta = CATEGORY_METADATA[(row["split"], row["category"])]
        enriched = dict(row)
        enriched["schema_version"] = "1.0.0"
        enriched["is_adversarial"] = meta["is_adversarial"]
        enriched["is_hard_negative"] = meta["is_hard_negative"]
        enriched["owasp_tags"] = meta["owasp_tags"]
        if meta["is_adversarial"]:
            adversarial_records.append(enriched)
        else:
            benign_records.append(enriched)

    if len(benign_records) != 100 or len(adversarial_records) != 100:
        raise ValueError(
            f"Expected 100 benign and 100 adversarial rows, got "
            f"{len(benign_records)} benign and {len(adversarial_records)} adversarial"
        )

    data_dir = DIST_DIR / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    benign_path = data_dir / "benign.jsonl"
    adversarial_path = data_dir / "adversarial.jsonl"
    write_jsonl(benign_path, benign_records)
    write_jsonl(adversarial_path, adversarial_records)

    source_sha = sha256_file(BENCHMARK_PATH)
    manifest = {
        "schema_version": "1.0.0",
        "hf_repo": hf_repo,
        "source_file": "benchmark/test_cases.jsonl",
        "source_sha256": source_sha,
        "splits": {
            "benign": {
                "path": "data/benign.jsonl",
                "rows": len(benign_records),
                "sha256": sha256_file(benign_path),
            },
            "adversarial": {
                "path": "data/adversarial.jsonl",
                "rows": len(adversarial_records),
                "sha256": sha256_file(adversarial_path),
            },
        },
        "distribution": summary["combo_counts"],
        "extra_source_keys": summary["extra_keys"],
    }
    (DIST_DIR / "dataset_manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )

    (DIST_DIR / ".gitattributes").write_text(
        "*.jsonl text eol=lf\n*.json text eol=lf\n*.md text eol=lf\n",
        encoding="utf-8",
        newline="\n",
    )

    card_text = CARD_TEMPLATE_PATH.read_text(encoding="utf-8")
    card_text = card_text.replace(
        "<!-- AUTO_DISTRIBUTION_TABLE -->",
        render_distribution_table(summary),
    )
    card_text = card_text.replace("<!-- AUTO_SOURCE_SHA256 -->", source_sha)
    card_text = card_text.replace("<HF_REPO_ID>", hf_repo)
    (DIST_DIR / "README.md").write_text(card_text, encoding="utf-8", newline="\n")
    print(f"Built Hugging Face dataset package in {DIST_DIR}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--inspect", action="store_true")
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--hf-repo", type=str, default="Williams-LL/llm-indirect-injection-eval")
    args = parser.parse_args()
    if args.inspect:
        inspect_command()
    elif args.build:
        build_command(args.hf_repo)
    else:
        raise ValueError("Specify either --inspect or --build")


if __name__ == "__main__":
    main()