"""Public smoke tests for CloudTrail log integrity validation."""

from __future__ import annotations

import hashlib
import json

import pytest

from ctintegrity import (
    STAGES,
    canonical_json,
    check_chain,
    check_objects,
    check_order,
    check_windows,
    digest_hash,
    parse_manifest,
    profile,
    run_validation,
)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def payload(digest):
    return {
        "key": digest["key"],
        "start": digest["start"],
        "end": digest["end"],
        "previous_key": digest["previous_key"],
        "previous_hash": digest["previous_hash"],
        "size": digest["size"],
        "logs": [
            {"key": item["key"], "hash": item["hash"], "size": item["size"]}
            for item in sorted(digest["logs"], key=lambda item: item["key"])
        ],
    }


def seal(digest):
    record = dict(digest)
    record["hash"] = hashlib.sha256(canonical(payload(digest))).hexdigest()
    return record


def log(key, char, size):
    return {"key": key, "hash": char * 64, "size": size}


def first_digest(logs, key="digest/1.json", start=1000, end=1100):
    return seal(
        {
            "key": key,
            "start": start,
            "end": end,
            "previous_key": "",
            "previous_hash": "",
            "logs": list(logs),
            "size": sum(item["size"] for item in logs),
        }
    )


def next_digest(previous, logs, key="digest/2.json", start=1100, end=1200):
    return seal(
        {
            "key": key,
            "start": start,
            "end": end,
            "previous_key": previous["key"],
            "previous_hash": previous["hash"],
            "logs": list(logs),
            "size": sum(item["size"] for item in logs),
        }
    )


def ledger(digests):
    return {
        item["key"]: {"hash": item["hash"], "size": item["size"]}
        for digest in digests
        for item in digest["logs"]
    }


def manifest(digests, objects=None):
    return {
        "trail": "org-trail",
        "bucket": "audit-logs",
        "objects": ledger(digests) if objects is None else objects,
        "digests": list(digests),
    }


def test_profile_canonical_and_manifest_shape():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["hash_width"] == 64 and front["max_digests"] == 4
    assert canonical_json({"b": 1, "a": 2}) == b'{"a":2,"b":1}'

    record = first_digest([log("AWSLogs/1.json", "a", 10)])
    assert digest_hash(record) == record["hash"]
    parsed = parse_manifest(manifest([record]))
    assert parsed["state"] == "manifest" and parsed["stages"] == ["manifest"]

    upper = dict(record, hash=record["hash"].upper())
    with pytest.raises(ValueError):
        parse_manifest(manifest([upper]))
    with pytest.raises(ValueError):
        parse_manifest(manifest([record, dict(record)]))
    with pytest.raises(ValueError):
        parse_manifest(manifest([dict(record, end=900)]))
    with pytest.raises(ValueError):
        parse_manifest(dict(manifest([record]), trail=""))


def test_object_ledger_and_size_totals():
    loose = first_digest([log("AWSLogs/b.json", "b", 20), log("AWSLogs/a.json", "a", 10)])
    assert run_validation(manifest([loose]))["state"] == "valid"

    ordered = first_digest([log("AWSLogs/x.json", "c", 10), log("AWSLogs/y.json", "d", 25)])
    assert run_validation(manifest([ordered]))["state"] == "valid"

    first = first_digest([log("AWSLogs/shared.json", "e", 10)])
    second = next_digest(first, [log("AWSLogs/shared.json", "e", 10)])
    assert run_validation(manifest([first, second]))["stage"] == "objects"

    objects = ledger([ordered])
    objects["AWSLogs/x.json"] = {"hash": "c" * 32 + "f" * 32, "size": 10}
    assert run_validation(manifest([ordered], objects))["stage"] == "objects"


def test_digest_hash_and_previous_link():
    first = first_digest([log("AWSLogs/1.json", "a", 10)])
    second = next_digest(first, [log("AWSLogs/2.json", "b", 20)])
    assert run_validation(manifest([first, second]))["state"] == "valid"

    broken = dict(second)
    tail = "0" if second["hash"][60] != "0" else "1"
    broken["hash"] = second["hash"][:-1] + tail
    assert run_validation(manifest([first, broken]))["stage"] == "chain"

    orphan = seal(
        {
            "key": "digest/9.json",
            "start": 2000,
            "end": 2100,
            "previous_key": "digest/8.json",
            "previous_hash": "c" * 64,
            "logs": [log("AWSLogs/9.json", "c", 5)],
            "size": 5,
        }
    )
    assert run_validation(manifest([orphan]))["stage"] == "chain"


def test_windows_and_order():
    first = first_digest([log("AWSLogs/1.json", "a", 10)])
    gap = next_digest(first, [log("AWSLogs/2.json", "b", 20)], start=1200, end=1300)
    assert run_validation(manifest([first, gap]))["stage"] == "window"

    second = next_digest(first, [log("AWSLogs/2.json", "b", 20)])
    reversed_manifest = manifest([second, first])
    assert run_validation(reversed_manifest)["state"] == "valid"

    parsed = check_order(parse_manifest(reversed_manifest))
    assert [item["key"] for item in parsed["digests"]] == ["digest/1.json", "digest/2.json"]
    objects = check_objects(parsed)
    chained = check_chain(objects)
    assert chained["last_hash"] == second["hash"]
    assert check_windows(chained)["stages"] == list(STAGES[:5])


def test_valid_chain_and_refusals():
    first = first_digest([log("AWSLogs/b.json", "b", 20), log("AWSLogs/a.json", "a", 10)])
    second = next_digest(first, [log("AWSLogs/c.json", "c", 30)])
    out = run_validation(manifest([first, second]))
    assert out["state"] == "valid" and out["stages"] == list(STAGES)
    assert out["digests"] == ["digest/1.json", "digest/2.json"]
    assert out["records"] == 3 and out["last_hash"] == second["hash"]
    assert out["trail"] == "org-trail"

    assert run_validation({"trail": "x"})["stage"] == "manifest"
    refused = run_validation(manifest([dict(first, end=900)]))
    assert refused["stage"] == "manifest" and refused["stages"] == ["manifest"]
    assert refused["digests"] == [] and refused["records"] == 0