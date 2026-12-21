#!/usr/bin/env python3
"""Convert gitleaks.toml (MIT) to the embedded rule file. Needs Python 3.11+.

Usage: gen_secret_rules.py gitleaks.toml internal/adapters/gitleaks/rules_gen.json
"""
import json, sys, tomllib


def allow(a):
    # AND conditions are skipped: reporting too much is safer than hiding.
    if a.get("condition", "OR").upper() == "AND":
        return None
    return {"regexes": a.get("regexes", []), "stopwords": a.get("stopwords", []),
            "paths": a.get("paths", []) + [r"(^|/)rules_gen\.json$"], "target": a.get("regexTarget", "secret")}


with open(sys.argv[1], "rb") as f:
    cfg = tomllib.load(f)
glob = cfg.get("allowlists") or [cfg.get("allowlist", {})]
rules = []
for r in cfg["rules"]:
    if "regex" not in r:
        continue  # path-only rule
    lists = glob + r.get("allowlists", [])
    rules.append({"id": r["id"], "description": r.get("description", r["id"]),
                  "regex": r["regex"], "path": r.get("path", ""),
                  "keywords": [k.lower() for k in r.get("keywords", [])],
                  "entropy": r.get("entropy", 0), "group": r.get("secretGroup", 0),
                  "allow": [x for x in map(allow, lists) if x]})
with open(sys.argv[2], "w", encoding="utf-8") as f:
    json.dump(rules, f, indent=1)
    f.write("\n")
print(len(rules), "rules")
