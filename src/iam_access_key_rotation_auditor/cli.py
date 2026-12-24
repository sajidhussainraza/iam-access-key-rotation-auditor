"""CLI for IAM Access Key Rotation Auditor."""
import argparse, json
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
try:
    from iam_access_key_rotation_auditor.core import analyze
except ImportError:  # direct file execution
    from core import analyze

DEMO = json.loads('[{"id": "svc-deploy", "key_age_days": 30, "active_keys": 1, "unused_days": 1, "human_user": false}, {"id": "dave.dev", "key_age_days": 800, "active_keys": 2, "unused_days": 300, "human_user": true}]')

def main(argv=None):
    ap = argparse.ArgumentParser(description="IAM Access Key Rotation Auditor - Cyber Legends")
    ap.add_argument("input", nargs="?", help="JSON file: list of items (see examples/sample.json)")
    ap.add_argument("--demo", action="store_true", help="run with built-in demo data")
    ap.add_argument("--output", help="write JSON report to this file")
    args = ap.parse_args(argv)
    data = DEMO if (args.demo or not args.input) else json.loads(Path(args.input).read_text(encoding="utf-8"))
    text = json.dumps(analyze(data), indent=2)
    print(text)
    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
