# SPDX-License-Identifier: AGPL-3.0-or-later
"""Retention of complete Restic snapshots, independent of branch policy."""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import time


def check(ok):
    if not ok:
        raise ValueError("invalid archive policy or inventory")


def full_id(value):
    check(isinstance(value, str) and re.fullmatch("[a-f0-9]{64}", value))
    return value


def load_policy(path):
    def unique(items):
        result = dict(items)
        check(len(result) == len(items))
        return result

    data = json.loads(Path(path).read_text(), object_pairs_hook=unique)
    defaults = dict(mode="preview", daily=7, weekly=5, monthly=12, pins=[],
                    max_remove=10, max_percent=25)
    check(isinstance(data, dict) and data.keys() <= defaults.keys() | {"repository"})
    rules = defaults | data
    check(rules["mode"] in ("preview", "auto"))
    if "repository" in rules or rules["mode"] == "auto":
        full_id(rules.get("repository"))
    for key in ("daily", "weekly", "monthly"):
        check(type(rules[key]) is int and 0 <= rules[key] <= 10000)
    for key, maximum in (("max_remove", 1000), ("max_percent", 100)):
        check(type(rules[key]) is int and 1 <= rules[key] <= maximum)
    check(isinstance(rules["pins"], list))
    for pin in rules["pins"]:
        full_id(pin)
    return rules


def node_id(key):
    check(len(key) == 32)
    return hashlib.sha256(b"kitsunebi/restic/catalog/v1\0" + key).hexdigest()


def remember(state, key, archive, created, verified, save):
    catalog = state / "catalog" / node_id(key)
    catalog.mkdir(mode=0o700, parents=True, exist_ok=True)
    save(catalog / full_id(archive), dict(created=created, verified=verified))
    return catalog


def inventory(restic):
    data = json.loads(b"".join(restic("snapshots", "--json")))
    check(isinstance(data, list))
    rows = {full_id(row["id"]): row.get("tags") for row in data}
    check(len(rows) == len(data))
    return rows


def select(rows, catalog, current, rules, now):
    check(current in rows and set(rules["pins"]) <= rows.keys())
    protected = {}
    verified = {}
    for sid, tags in rows.items():
        path = catalog / full_id(sid)
        if tags != ["kitsunebi"] or not path.is_file():
            protected[sid] = ["unmanaged"]
            continue
        record = json.loads(path.read_text())
        created, checked = record["created"], record["verified"]
        check(type(created) is int and type(checked) is int and 0 < created <= checked <= now)
        verified[sid] = created
    check(current in verified and verified[current] == max(verified.values()))
    protected[current] = ["latest"]
    for sid in rules["pins"]:
        protected.setdefault(sid, []).append("pin")
    seen = {key: set() for key in ("daily", "weekly", "monthly")}
    # On a same-second tie the just-verified archive wins every period.
    for sid in sorted(verified, key=lambda x: (verified[x], x == current, x), reverse=True):
        day = datetime.fromtimestamp(verified[sid], timezone.utc).date()
        keys = dict(daily=day, weekly=day.isocalendar()[:2], monthly=(day.year, day.month))
        for key, period in keys.items():
            if len(seen[key]) < rules[key] and period not in seen[key]:
                protected.setdefault(sid, []).append(key)
                seen[key].add(period)
    candidates = sorted(verified.keys() - protected.keys())
    count = len(candidates)
    allowed = count <= rules["max_remove"] and 100 * count <= rules["max_percent"] * len(verified)
    return dict(verified=len(verified), protected=protected, candidates=candidates,
                status="planned" if allowed else "review_required")


def process(path, state, catalog, current, restic, save):
    rules = load_policy(path)
    journal = state / "archive-policy.json"
    pending = state / "forget-pending.json"
    check(not pending.exists())

    def repository():
        return full_id(json.loads(b"".join(restic("cat", "config")))["id"])

    repo = repository()
    check(rules.get("repository", repo) == repo)
    rows = inventory(restic)
    report = select(rows, catalog, current, rules, int(time.time()))
    report.update(repository=repo, archive=current, policy=rules, calculated=int(time.time()))
    candidates = report["candidates"]

    def finish(status, forgotten=0):
        report["status"] = status
        save(journal, report)
        return dict(status=status, candidates=len(candidates), forgotten=forgotten)

    if report["status"] == "review_required":
        return finish("review_required")
    if rules["mode"] == "preview":
        return finish("preview")
    if not candidates:
        return finish("no_changes")

    # An unconfirmed branch commit must not lose its recovery point.
    branch = state / "retention.json"
    if branch.exists():
        check(all(row["status"] != "pending"
                  for row in json.loads(branch.read_text())["targets"].values()))
    check(load_policy(path) == rules and repository() == repo and inventory(restic) == rows)
    save(pending, report)
    restic("forget", *candidates)
    remaining = inventory(restic)
    check(remaining == {sid: tags for sid, tags in rows.items() if sid in report["protected"]})
    result = finish("forgotten", len(candidates))
    pending.unlink()
    return result
