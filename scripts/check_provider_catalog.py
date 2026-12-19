"""Verify coverage against a local copy of the pinned Gitleaks rule catalog."""

import argparse
import hashlib
from pathlib import Path

import tomllib

from gawblin.detection import _registry


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", type=Path, required=True)
    args = parser.parse_args()
    payload = args.upstream.read_bytes()
    registry = _registry()
    if hashlib.sha256(payload).hexdigest() != registry["source_sha256"]:
        parser.exit(1, "Pinned Gitleaks rule catalog digest mismatch\n")
    rules = [rule["id"] for rule in tomllib.loads(payload.decode("utf-8"))["rules"]]
    catalog = registry["rules"]
    upstream = set(rules)
    missing, extra, duplicate = set(upstream) - catalog.keys(), catalog.keys() - upstream, len(rules) - len(upstream)
    if missing or extra or duplicate:
        parser.exit(1, f"Catalog coverage mismatch: {len(missing)} missing, {len(extra)} extra, {duplicate} duplicate\n")
    mapped = sum(name is not None for name in catalog.values())
    print(f"{len(rules)} rules accounted for: {mapped} attributed, {len(rules) - mapped} explicitly Unknown")


if __name__ == "__main__":
    main()
