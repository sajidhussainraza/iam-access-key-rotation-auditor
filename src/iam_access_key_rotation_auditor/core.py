"""IAM Access Key Rotation Auditor - Cyber Legends. Rule-based analysis of exported JSON metadata.

No network calls, no credentials. Input: a JSON list of items (dicts) with an
"id" field plus the fields named in CHECKS. See examples/sample.json.
"""
CHECKS = [{'id': 'KEY-01', 'field': 'key_age_days', 'op': 'gt', 'value': 90, 'severity': 'high', 'message': 'Access key older than 90 days'}, {'id': 'KEY-02', 'field': 'key_age_days', 'op': 'gt', 'value': 365, 'severity': 'critical', 'message': 'Access key older than a year'}, {'id': 'KEY-03', 'field': 'active_keys', 'op': 'gt', 'value': 1, 'severity': 'medium', 'message': 'More than one active access key'}, {'id': 'KEY-04', 'field': 'unused_days', 'op': 'gt', 'value': 90, 'severity': 'high', 'message': 'Access key unused for over 90 days'}, {'id': 'KEY-05', 'field': 'human_user', 'op': 'eq', 'value': True, 'severity': 'medium', 'message': 'Human user has long-lived access keys'}]
WEIGHTS = {"critical": 40, "high": 25, "medium": 12, "low": 5}

def _hit(check, item):
    value = item.get(check["field"])
    op, target = check["op"], check["value"]
    if op == "missing": return value is None or value == ""
    if op == "falsy": return not value
    if op == "eq": return value == target
    if op == "ne": return value != target
    if op == "in": return value in target
    if op == "contains": return isinstance(value, (list, str)) and target in value
    if op in ("gt", "lt"):
        if not isinstance(value, (int, float)) or isinstance(value, bool): return False
        return value > target if op == "gt" else value < target
    raise ValueError(f"unknown op {op}")

def analyze_item(item):
    if not isinstance(item, dict): raise ValueError("each item must be a JSON object")
    findings = [{"check": c["id"], "severity": c["severity"], "field": c["field"],
                 "message": c["message"]} for c in CHECKS if _hit(c, item)]
    score = min(100, sum(WEIGHTS[f["severity"]] for f in findings))
    grade = "critical" if score >= 70 else "high" if score >= 40 else "medium" if score >= 15 else "low" if score > 0 else "clean"
    return {"id": item.get("id", ""), "risk_score": score, "grade": grade, "findings": findings}

def analyze(items):
    if not isinstance(items, list): raise ValueError("input must be a JSON list of items")
    rows = sorted((analyze_item(i) for i in items), key=lambda r: -r["risk_score"])
    counts = {s: sum(1 for r in rows for f in r["findings"] if f["severity"] == s)
              for s in ("critical", "high", "medium", "low")}
    total = len(rows)
    clean = sum(1 for r in rows if r["grade"] == "clean")
    return {"total": total, "clean": clean,
            "clean_pct": round(100 * clean / total, 1) if total else 0.0,
            "finding_counts": counts,
            "total_findings": sum(counts.values()),
            "items": rows}
