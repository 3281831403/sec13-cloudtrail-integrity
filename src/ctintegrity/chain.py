"""CloudTrail log integrity: digest payloads, hash chaining and window continuity."""

from __future__ import annotations

import hashlib
import json

ERROR = "invalid cloudtrail digest manifest"
STAGES = ("manifest", "order", "objects", "chain", "window", "verdict")
MAX_DIGESTS = 4
MAX_LOGS = 4
MAX_OBJECTS = 16
MAX_TEXT = 200


def _text(value, limit=MAX_TEXT):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _hex(value, width=64):
    text = _text(value, width)
    if len(text) != width:
        raise ValueError(ERROR)
    if any(char not in "0123456789abcdef" for char in text):
        raise ValueError(ERROR)
    return text


def canonical_json(payload):
    """Serialize a digest payload into canonical bytes."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _payload(digest):
    return {
        "key": digest["key"],
        "start": digest["start"],
        "end": digest["end"],
        "previous_key": digest["previous_key"],
        "previous_hash": digest["previous_hash"],
        "size": digest["size"],
        "logs": sorted(
            (
                {"key": item["key"], "hash": item["hash"], "size": item["size"]}
                for item in digest["logs"]
            ),
            key=lambda item: item["key"],
        ),
    }


def digest_hash(digest):
    """Derive the hexadecimal digest of one digest record."""
    return hashlib.sha256(canonical_json(_payload(digest))).hexdigest()


def profile():
    """Report the vocabulary, the budgets and the stage order."""
    return {
        "stages": list(STAGES),
        "max_digests": MAX_DIGESTS,
        "max_logs": MAX_LOGS,
        "max_objects": MAX_OBJECTS,
        "hash_width": 64,
    }


def parse_manifest(manifest):
    """Validate the trail manifest, the object ledger and the digest list."""
    if not isinstance(manifest, dict):
        raise ValueError(ERROR)
    if set(manifest) != {"trail", "bucket", "objects", "digests"}:
        raise ValueError(ERROR)
    trail = _text(manifest["trail"], 64)
    bucket = _text(manifest["bucket"], 64)
    objects = manifest["objects"]
    if not isinstance(objects, dict) or not 1 <= len(objects) <= MAX_OBJECTS:
        raise ValueError(ERROR)
    ledger = {}
    for name in objects:
        entry = objects[name]
        if not isinstance(entry, dict) or set(entry) != {"hash", "size"}:
            raise ValueError(ERROR)
        ledger[_text(name, MAX_TEXT)] = {
            "hash": _hex(entry["hash"]),
            "size": _count(entry["size"], 0, 10**10),
        }
    raw = manifest["digests"]
    if not isinstance(raw, list) or not 1 <= len(raw) <= MAX_DIGESTS:
        raise ValueError(ERROR)
    digests = []
    seen = set()
    for item in raw:
        if not isinstance(item, dict):
            raise ValueError(ERROR)
        allowed = {"key", "start", "end", "previous_key", "previous_hash", "hash", "logs", "size"}
        if set(item) != allowed:
            raise ValueError(ERROR)
        key = _text(item["key"], MAX_TEXT)
        if key in seen:
            raise ValueError(ERROR)
        seen.add(key)
        start = _count(item["start"], 0, 10**10)
        end = _count(item["end"], 0, 10**10)
        if end <= start:
            raise ValueError(ERROR)
        previous_key = item["previous_key"]
        if previous_key != "":
            previous_key = _text(previous_key, MAX_TEXT)
        previous_hash = item["previous_hash"]
        if previous_hash != "":
            previous_hash = _hex(previous_hash)
        digest_value = _hex(item["hash"])
        raw_logs = item["logs"]
        if not isinstance(raw_logs, list) or not 1 <= len(raw_logs) <= MAX_LOGS:
            raise ValueError(ERROR)
        logs = []
        for log in raw_logs:
            if not isinstance(log, dict) or set(log) != {"key", "hash", "size"}:
                raise ValueError(ERROR)
            logs.append(
                {
                    "key": _text(log["key"], MAX_TEXT),
                    "hash": _hex(log["hash"]),
                    "size": _count(log["size"], 0, 10**10),
                }
            )
        digests.append(
            {
                "key": key,
                "start": start,
                "end": end,
                "previous_key": previous_key,
                "previous_hash": previous_hash,
                "hash": digest_value,
                "logs": logs,
                "size": _count(item["size"], 0, 10**10),
            }
        )
    return {
        "state": "manifest",
        "stage": "manifest",
        "stages": list(STAGES[:1]),
        "trail": trail,
        "bucket": bucket,
        "objects": ledger,
        "digests": digests,
    }


def _expect(state, stage):
    """Only accept the output of the immediately preceding stage."""
    return isinstance(state, dict) and state.get("state") == stage


def check_order(state):
    """Sort the digest list by start time and key."""
    if not _expect(state, "manifest"):
        return state
    digests = sorted(
        (dict(item) for item in state["digests"]),
        key=lambda item: (item["start"], item["key"]),
    )
    out = dict(state)
    out["digests"] = digests
    out["state"] = "order"
    out["stage"] = "order"
    out["stages"] = list(STAGES[:2])
    return out


def check_objects(state):
    """Check the log object ledger and the per-digest size total."""
    if not _expect(state, "order"):
        return state
    seen = set()
    for digest in state["digests"]:
        total = 0
        for log in digest["logs"]:
            if log["key"] in seen:
                raise ValueError(ERROR)
            seen.add(log["key"])
            stored = state["objects"].get(log["key"])
            if stored is None:
                raise ValueError(ERROR)
            if stored["hash"] != log["hash"] or stored["size"] != log["size"]:
                raise ValueError(ERROR)
            total += log["size"]
        if digest["size"] != total:
            raise ValueError(ERROR)
    out = dict(state)
    out["records"] = sum(len(item["logs"]) for item in state["digests"])
    out["state"] = "objects"
    out["stage"] = "objects"
    out["stages"] = list(STAGES[:3])
    return out


def check_chain(state):
    """Recompute every digest hash and verify the previous link."""
    if not _expect(state, "objects"):
        return state
    previous = None
    for digest in state["digests"]:
        computed = digest_hash(digest)
        if computed != digest["hash"]:
            raise ValueError(ERROR)
        if previous is None:
            if digest["previous_key"] != "" or digest["previous_hash"] != "":
                raise ValueError(ERROR)
        else:
            if digest["previous_key"] != previous["key"]:
                raise ValueError(ERROR)
            if digest["previous_hash"] != previous["hash"]:
                raise ValueError(ERROR)
        previous = digest
    out = dict(state)
    out["last_hash"] = previous["hash"]
    out["state"] = "chain"
    out["stage"] = "chain"
    out["stages"] = list(STAGES[:4])
    return out


def check_windows(state):
    """Require consecutive digests to touch without gaps or overlaps."""
    if not _expect(state, "chain"):
        return state
    previous = None
    for digest in state["digests"]:
        if previous is not None and digest["start"] != previous["end"]:
            raise ValueError(ERROR)
        previous = digest
    out = dict(state)
    out["state"] = "window"
    out["stage"] = "window"
    out["stages"] = list(STAGES[:5])
    return out


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "digests": [],
        "records": 0,
        "last_hash": "",
        "trail": "",
    }


def run_validation(manifest):
    """Walk manifest, order, objects, chain, window and verdict."""
    try:
        parsed = parse_manifest(manifest)
    except ValueError:
        return _reject("manifest", "manifest_malformed")
    try:
        ordered = check_order(parsed)
    except ValueError:
        return _reject("order", "order_refused")
    try:
        ledger = check_objects(ordered)
    except ValueError:
        return _reject("objects", "objects_refused")
    try:
        chained = check_chain(ledger)
    except ValueError:
        return _reject("chain", "chain_broken")
    try:
        windowed = check_windows(chained)
    except ValueError:
        return _reject("window", "window_broken")
    return {
        "state": "valid",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "digests": [item["key"] for item in windowed["digests"]],
        "records": windowed["records"],
        "last_hash": windowed["last_hash"],
        "trail": windowed["trail"],
    }