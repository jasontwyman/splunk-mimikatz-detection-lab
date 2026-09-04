#!/usr/bin/env python3
"""Generate a deterministic, non-executable SIEM fixture for the portfolio lab."""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

ALLOWED_FIELDS = {
    "EventTime",
    "Hostname",
    "Channel",
    "EventID",
    "EventCategory",
    "SourceProcess",
    "TargetProcess",
    "GrantedAccess",
    "EncodingIndicator",
    "TargetUserName",
    "ProcessName",
    "SimulationLabel",
    "Outcome",
}


def _event(offset: int, **overrides: object) -> dict[str, object]:
    event: dict[str, object] = {
        "EventTime": (datetime(2026, 9, 1, 16, 0, tzinfo=timezone.utc) + timedelta(minutes=offset)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        ),
        "Hostname": "SOC-LAB-WS01",
        "Channel": "Synthetic-Security",
        "EventID": 1,
        "EventCategory": "baseline_process",
        "SourceProcess": "lab-simulator.exe",
        "TargetProcess": "none",
        "GrantedAccess": "none",
        "EncodingIndicator": False,
        "TargetUserName": "lab.user",
        "ProcessName": "baseline-app.exe",
        "SimulationLabel": "SYNTHETIC_NON_EXECUTABLE",
        "Outcome": "observed",
    }
    event.update(overrides)
    if set(event) != ALLOWED_FIELDS:
        raise ValueError("generated event fields do not match the allowlist")
    return event


def build_events() -> list[dict[str, object]]:
    events: list[dict[str, object]] = []

    for offset in range(12):
        events.append(_event(offset))

    for offset, mask in enumerate(("0x1010", "0x1410", "0x1438"), start=12):
        events.append(
            _event(
                offset,
                Channel="Synthetic-Sysmon",
                EventID=10,
                EventCategory="lsass_access_signal",
                SourceProcess="lab-simulator.exe",
                TargetProcess="lsass.exe",
                GrantedAccess=mask,
                ProcessName="lab-simulator.exe",
            )
        )

    for offset in range(15, 18):
        events.append(
            _event(
                offset,
                Channel="Synthetic-PowerShell",
                EventID=4103,
                EventCategory="command_encoding_indicator",
                EncodingIndicator=True,
                ProcessName="powershell.exe",
            )
        )

    for offset in range(18, 21):
        events.append(
            _event(
                offset,
                EventID=4624,
                EventCategory="successful_logon",
                ProcessName="logon-session",
                Outcome="success",
            )
        )

    for offset in range(21, 24):
        events.append(
            _event(
                offset,
                Channel="Synthetic-Sysmon",
                EventCategory="process_context",
                ProcessName="administrative-tool.exe",
            )
        )

    return events


def write_fixture(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as stream:
        for event in build_events():
            stream.write(json.dumps(event, sort_keys=True, separators=(",", ":")) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "output",
        nargs="?",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "fixtures" / "synthetic_credential_access.jsonl",
    )
    args = parser.parse_args()
    write_fixture(args.output)
    print(f"Wrote {len(build_events())} synthetic non-executable events to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
