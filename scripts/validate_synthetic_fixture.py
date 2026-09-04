#!/usr/bin/env python3
"""Validate the repository's strict, non-executable synthetic JSONL fixture."""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

sys.dont_write_bytecode = True

try:
    from scripts.generate_synthetic_fixture import ALLOWED_FIELDS, build_events
except ModuleNotFoundError:  # Direct script execution from repository root.
    from generate_synthetic_fixture import ALLOWED_FIELDS, build_events

EXPECTED_EVENTS = 24
EXPECTED_LABEL = "SYNTHETIC_NON_EXECUTABLE"
EXPECTED_HOST = "SOC-LAB-WS01"
MAX_STRING_LENGTH = 128
SAFE_TEXT = re.compile(r"^[A-Za-z0-9_.:-]+$")
EXPECTED_COUNTS = {
    "baseline_process": 12,
    "lsass_access_signal": 3,
    "command_encoding_indicator": 3,
    "successful_logon": 3,
    "process_context": 3,
}
CATEGORY_RULES: dict[str, dict[str, object]] = {
    "baseline_process": {
        "Channel": "Synthetic-Security",
        "EventID": 1,
        "SourceProcess": "lab-simulator.exe",
        "TargetProcess": "none",
        "GrantedAccess": "none",
        "EncodingIndicator": False,
        "TargetUserName": "lab.user",
        "ProcessName": "baseline-app.exe",
        "Outcome": "observed",
    },
    "lsass_access_signal": {
        "Channel": "Synthetic-Sysmon",
        "EventID": 10,
        "SourceProcess": "lab-simulator.exe",
        "TargetProcess": "lsass.exe",
        "EncodingIndicator": False,
        "TargetUserName": "lab.user",
        "ProcessName": "lab-simulator.exe",
        "Outcome": "observed",
    },
    "command_encoding_indicator": {
        "Channel": "Synthetic-PowerShell",
        "EventID": 4103,
        "SourceProcess": "lab-simulator.exe",
        "TargetProcess": "none",
        "GrantedAccess": "none",
        "EncodingIndicator": True,
        "TargetUserName": "lab.user",
        "ProcessName": "powershell.exe",
        "Outcome": "observed",
    },
    "successful_logon": {
        "Channel": "Synthetic-Security",
        "EventID": 4624,
        "SourceProcess": "lab-simulator.exe",
        "TargetProcess": "none",
        "GrantedAccess": "none",
        "EncodingIndicator": False,
        "TargetUserName": "lab.user",
        "ProcessName": "logon-session",
        "Outcome": "success",
    },
    "process_context": {
        "Channel": "Synthetic-Sysmon",
        "EventID": 1,
        "SourceProcess": "lab-simulator.exe",
        "TargetProcess": "none",
        "GrantedAccess": "none",
        "EncodingIndicator": False,
        "TargetUserName": "lab.user",
        "ProcessName": "administrative-tool.exe",
        "Outcome": "observed",
    },
}
ALLOWED_MASKS = {"0x1010", "0x1410", "0x1438"}


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> object:
    raise ValueError(f"non-standard JSON constant: {value}")


def validate_fixture(path: Path) -> list[str]:
    failures: list[str] = []
    events: list[dict[str, object]] = []

    try:
        fixture_text = path.read_bytes().decode("utf-8")
        lines = fixture_text.splitlines()
    except (OSError, UnicodeError) as exc:
        return [f"cannot read fixture: {exc}"]

    if len(lines) != EXPECTED_EVENTS:
        failures.append(f"expected {EXPECTED_EVENTS} JSONL records, found {len(lines)}")

    for line_number, line in enumerate(lines, start=1):
        try:
            event = json.loads(
                line,
                object_pairs_hook=_reject_duplicate_keys,
                parse_constant=_reject_json_constant,
            )
        except json.JSONDecodeError as exc:
            failures.append(f"line {line_number}: invalid JSON: {exc.msg}")
            continue
        except ValueError as exc:
            failures.append(f"line {line_number}: {exc}")
            continue

        if not isinstance(event, dict):
            failures.append(f"line {line_number}: event must be a JSON object")
            continue

        events.append(event)
        if set(event) != ALLOWED_FIELDS:
            failures.append(f"line {line_number}: field allowlist mismatch")
            continue

        if type(event["EventID"]) is not int:
            failures.append(f"line {line_number}: EventID must be exactly int")
        if type(event["EncodingIndicator"]) is not bool:
            failures.append(f"line {line_number}: EncodingIndicator must be exactly bool")

        for field in ALLOWED_FIELDS - {"EventID", "EncodingIndicator"}:
            value = event[field]
            if type(value) is not str:
                failures.append(f"line {line_number}: {field} must be exactly str")
                continue
            if len(value) > MAX_STRING_LENGTH:
                failures.append(f"line {line_number}: {field} exceeds {MAX_STRING_LENGTH} characters")
            if not SAFE_TEXT.fullmatch(value):
                failures.append(f"line {line_number}: {field} contains characters outside the allowlist")

        if event["SimulationLabel"] != EXPECTED_LABEL:
            failures.append(f"line {line_number}: missing synthetic safety label")
        if event["Hostname"] != EXPECTED_HOST:
            failures.append(f"line {line_number}: unexpected host")

        try:
            datetime.strptime(event["EventTime"] if type(event["EventTime"]) is str else "", "%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            failures.append(f"line {line_number}: EventTime must use UTC ISO-8601 format")

        category = event["EventCategory"]
        rules = CATEGORY_RULES.get(category) if type(category) is str else None
        if rules is None:
            failures.append(f"line {line_number}: EventCategory is not allowed")
            continue
        for field, expected in rules.items():
            if event[field] != expected or type(event[field]) is not type(expected):
                failures.append(f"line {line_number}: {category} requires {field}={expected!r}")
        if category == "lsass_access_signal" and (
            type(event["GrantedAccess"]) is not str or event["GrantedAccess"] not in ALLOWED_MASKS
        ):
            failures.append(f"line {line_number}: lsass_access_signal GrantedAccess is not allowed")

    categories = [
        event.get("EventCategory")
        for event in events
        if type(event.get("EventCategory")) is str
    ]
    counts = Counter(categories)
    if counts != Counter(EXPECTED_COUNTS):
        failures.append(f"category counts must be exactly {EXPECTED_COUNTS}")

    timestamps = [
        event.get("EventTime")
        for event in events
        if type(event.get("EventTime")) is str
    ]
    if len(timestamps) != len(events) or len(set(timestamps)) != len(timestamps):
        failures.append("EventTime values must be unique")

    lsass_matches = sum(
        event.get("EventID") == 10
        and event.get("TargetProcess") == "lsass.exe"
        and type(event.get("GrantedAccess")) is str
        and event.get("GrantedAccess") in ALLOWED_MASKS
        and event.get("SourceProcess") not in {"MsMpEng.exe", "svchost.exe"}
        for event in events
    )
    if lsass_matches != 3:
        failures.append(f"LSASS detection lead must match exactly 3 events, found {lsass_matches}")

    encoding_matches = sum(
        event.get("EventID") == 4103 and event.get("EncodingIndicator") is True for event in events
    )
    if encoding_matches != 3:
        failures.append(f"encoding detection lead must match exactly 3 events, found {encoding_matches}")

    if events != build_events():
        failures.append("fixture must exactly equal build_events() output")
    expected_text = "".join(
        json.dumps(event, sort_keys=True, separators=(",", ":")) + "\n" for event in build_events()
    )
    if fixture_text != expected_text:
        failures.append("fixture canonical serialization must exactly match build_events()")

    return failures


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "fixture",
        nargs="?",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "fixtures" / "synthetic_credential_access.jsonl",
    )
    args = parser.parse_args()
    failures = validate_fixture(args.fixture)
    if failures:
        print("Synthetic fixture validation FAILED:")
        for failure in failures:
            print(f"- {failure}")
        return 1
    print(f"Synthetic fixture validation passed: {EXPECTED_EVENTS} canonical inert events.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
