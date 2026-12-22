"""Read Semgrep's JSON and decide the run: fail on a HIGH finding.

HIGH = a security rule whose own metadata says impact HIGH and confidence MEDIUM or HIGH. Rules
that say confidence LOW (audit-style: "this call deserves a look") are listed as notices and never
fail the run; they are the noisy end of the rule set. Prints rule, file and line only, never source.
"""
import json
import sys

HIGH_CONFIDENCE = {"MEDIUM", "HIGH"}


def classify(results):
    high, notice = [], []
    for r in results:
        m = r["extra"].get("metadata") or {}
        if m.get("category") != "security" or m.get("impact") != "HIGH":
            continue
        (high if m.get("confidence") in HIGH_CONFIDENCE else notice).append(r)
    return high, notice


def main(path):
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    high, notice = classify(data["results"])
    for r in high:
        print(f"::error file={r['path']},line={r['start']['line']}::{r['check_id'].split('.')[-1]}")
    print(f"semgrep: {len(high)} high finding(s), {len(notice)} low-confidence notice(s), "
          f"{len(data.get('errors', []))} scan error(s)")
    return 1 if high else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
