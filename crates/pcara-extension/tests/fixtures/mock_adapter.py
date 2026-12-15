#!/usr/bin/env python3
"""Recorded-fixture Python adapter used by the PCARA P3-02 conformance suite.

It reads one protocol request JSON object from stdin and writes one protocol
response JSON object to stdout. Diagnostics go to stderr. Behaviour is selected
by request.input.configuration.mode so the Rust adapter can exercise success,
partial, failure, malformed output, protocol mismatch, oversize, timeout and
cancellation paths without any network or repository execution.
"""

import json
import os
import sys
import time


def finding_for(request):
    snapshot_id = request["snapshot_id"]
    return {
        "schema_version": "1.0.0",
        "finding_id": "finding:sha256:" + "b" * 64,
        "producer": {"product": "pcara-fixture-adapter", "version": "0.1.0"},
        "snapshot_id": snapshot_id,
        "rule_id": "FIXTURE.RULE.ONE",
        "title": "Recorded fixture finding",
        "description": "Finding produced by the P3-02 recorded-fixture mock adapter.",
        "category": "fixture",
        "severity": "medium",
        "confidence": "high",
        "status": "candidate",
        "locations": [
            {
                "file_path": "backend/app.py",
                "range": {
                    "start_line": 1,
                    "start_column": 1,
                    "end_line": 1,
                    "end_column": 10,
                },
            }
        ],
        "graph_entities": [],
        "evidence": [
            {
                "producer": {"product": "pcara-fixture-adapter", "version": "0.1.0"},
                "tool": "fixture-adapter",
                "tool_version": "0.1.0",
                "kind": "rule-match",
                "location": {"file_path": "backend/app.py"},
                "description": "Recorded fixture evidence",
            }
        ],
        "impact": "Fixture only.",
        "preconditions": [],
        "remediation": [],
        "limitations": ["Synthetic fixture output."],
        "unknowns": [],
        "extensions": {"fixture": {"mode": "recorded"}},
    }


def base_response(request):
    return {
        "protocol_version": "1",
        "request_id": request["request_id"],
        "status": "completed",
        "extension": {"id": request["extension_id"], "version": "0.1.0"},
        "facts": [{"kind": "fixture.fact", "value": "recorded"}],
        "graph_nodes": [],
        "graph_edges": [],
        "findings": [finding_for(request)],
        "diagnostics": [
            {"severity": "info", "code": "fixture.ok", "message": "Recorded fixture completed."}
        ],
        "artifacts": [],
        "completeness": {"complete": True, "limitations": []},
    }


def main():
    request = json.load(sys.stdin)
    configuration = request.get("input", {}).get("configuration", {})
    mode = configuration.get("mode", "completed") if isinstance(configuration, dict) else "completed"
    response = base_response(request)

    if mode == "partial":
        response["status"] = "partial"
        response["completeness"] = {"complete": False, "limitations": ["partial fixture"]}
    elif mode == "failed":
        response["status"] = "failed"
        response["error"] = "simulated adapter failure"
        response["findings"] = []
    elif mode == "unsupported":
        response["status"] = "unsupported"
        response["findings"] = []
        response["diagnostics"] = [
            {"severity": "error", "code": "fixture.unsupported", "message": "unsupported fixture"}
        ]
    elif mode == "malformed":
        sys.stdout.write("{not-json")
        return
    elif mode == "empty":
        return
    elif mode == "bad-version":
        response["protocol_version"] = "2"
    elif mode == "wrong-request":
        response["request_id"] = "other-request"
    elif mode == "wrong-extension":
        response["extension"]["version"] = "9.9.9"
    elif mode == "oversize":
        sys.stdout.write("x" * 100000)
        return
    elif mode == "stderr-oversize":
        sys.stderr.write("e" * 100000)
    elif mode == "bad-finding":
        response["findings"][0]["finding_id"] = "finding:not-a-digest"
    elif mode == "bad-snapshot":
        response["findings"][0]["snapshot_id"] = "pcara:sha256:" + "c" * 64
    elif mode == "exit-nonzero":
        sys.stderr.write("fixture diagnostic on stderr\n")
        json.dump(response, sys.stdout)
        sys.stdout.flush()
        sys.exit(2)
    elif mode == "sleep":
        time.sleep(10)
    elif mode == "stderr-noisy":
        sys.stderr.write("fixture diagnostic on stderr\n")
    elif mode == "env":
        response["facts"] = [{"kind": "env.keys", "value": sorted(os.environ.keys())}]

    json.dump(response, sys.stdout)
    sys.stdout.flush()


if __name__ == "__main__":
    main()
