#!/usr/bin/env python3
"""Validate the safe public repository and the tested Splunk app configuration."""

from __future__ import annotations

import configparser
import py_compile
import re
import struct
import sys
import tempfile
import xml.etree.ElementTree as ET
import zlib
from pathlib import Path

sys.dont_write_bytecode = True

try:
    from scripts.validate_synthetic_fixture import validate_fixture
except ModuleNotFoundError:  # Direct execution from the repository root.
    from validate_synthetic_fixture import validate_fixture

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "mimikatz_detection_lab/default"
INDEX = "security_datasets"
SOURCETYPE = "mordor:mimikatz"
DATASET_START = "1596796200"
DATASET_END = "1596796800"
EVIDENCE_IMAGES = (
    "docs/images/splunk-dashboard-overview-real-telemetry.png",
    "docs/images/splunk-runtime-validation.png",
)
EXPECTED_EVIDENCE_DIMENSIONS = {
    "docs/images/splunk-dashboard-overview-real-telemetry.png": (1342, 637),
    "docs/images/splunk-runtime-validation.png": (1280, 413),
}

ALLOWED_REPOSITORY_PATHS = {
    ".gitignore",
    "LICENSE.md",
    "LICENSES/CC-BY-4.0.txt",
    "LICENSES/MIT.txt",
    "README.md",
    "docs/build-guide.md",
    *EVIDENCE_IMAGES,
    "fixtures/synthetic_credential_access.jsonl",
    "mimikatz_detection_lab/default/app.conf",
    "mimikatz_detection_lab/default/data/ui/views/mimikatz_credential_dumping_dashboard.xml",
    "mimikatz_detection_lab/default/indexes.conf",
    "mimikatz_detection_lab/default/inputs.conf",
    "mimikatz_detection_lab/default/props.conf",
    "mimikatz_detection_lab/default/savedsearches.conf",
    "scripts/generate_synthetic_fixture.py",
    "scripts/validate_repository.py",
    "scripts/validate_synthetic_fixture.py",
    "tests/test_repository.py",
    "tests/test_synthetic_fixture.py",
}
TEXT_SUFFIXES = {"", ".conf", ".jsonl", ".md", ".py", ".txt", ".xml"}
FORBIDDEN_SUFFIXES = {".7z", ".bat", ".cmd", ".deb", ".dll", ".exe", ".gz", ".key", ".p12", ".pfx", ".ps1", ".rar", ".tar", ".zip"}
LONG_ENCODED_TOKEN = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{300,}={0,2}(?![A-Za-z0-9+/])")
CREDENTIAL_ASSIGNMENT = re.compile(
    r"(?im)\b(?:api[_-]?key|password|passwd|secret|token|authorization|bearer|cookie)\b"
    r"\s*[:=]\s*(?:\"[^\"\r\n]{6,}\"|'[^'\r\n]{6,}'|[^\s#]{6,})"
)
EXPECTED_MONITOR = "monitor:///opt/splunk/var/spool/mimikatz-lab/empire_mimikatz_logonpasswords_2020-08-07103224.json"
SENSITIVE_TEXT_PATTERNS = (
    ("private-key marker", re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----", re.IGNORECASE)),
    (
        "JWT-like token",
        re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"),
    ),
    (
        "credentialed connection URI",
        re.compile(r"(?i)\b(?:amqps?|mongodb(?:\+srv)?|mysql|postgres(?:ql)?|redis)://[^\s:/@]+:[^\s/@]+@"),
    ),
)

LSASS_QUERY = (
    'index=security_datasets sourcetype="mordor:mimikatz" EventID=10 '
    'TargetImage="*lsass.exe" GrantedAccess IN ("0x1010", "0x1410", "0x1438") '
    'NOT (SourceImage IN ("*MsMpEng.exe", "*svchost.exe")) '
    '| table _time Hostname SourceImage TargetImage GrantedAccess'
)
ENCODED_QUERY = (
    'index=security_datasets sourcetype="mordor:mimikatz" (EventID=800 OR EventID=4103) '
    '(Message="*-enc *" OR Message="*-EncodedCommand *") '
    '| rex field=Message "(?i)-(?:enc|encodedcommand)\\s+(?<EncodedCommand>\\S+)" '
    '| where isnotnull(EncodedCommand) '
    '| stats dc(EncodedCommand) as DistinctEncodedCommands min(_time) as FirstSeen '
    'max(_time) as LastSeen by Hostname | convert ctime(FirstSeen) ctime(LastSeen) '
    '| table Hostname DistinctEncodedCommands FirstSeen LastSeen'
)
SAVED_SEARCH_QUERIES = {
    "Suspicious LSASS Process Access - Possible Credential Dumping (T1003.001)": LSASS_QUERY,
    "PowerShell EncodedCommand Usage - Review Lead (T1059.001, T1027.010)": ENCODED_QUERY,
}
DASHBOARD_QUERIES = (
    'index=security_datasets sourcetype="mordor:mimikatz" earliest=1596796200 latest=1596796800 '
    '| timechart span=10s count by Channel',
    'index=security_datasets sourcetype="mordor:mimikatz" earliest=1596796200 latest=1596796800 '
    '| stats count by EventID | sort -count | head 10',
    'index=security_datasets sourcetype="mordor:mimikatz" earliest=1596796200 latest=1596796800 '
    'EventID=4624 | stats count by TargetUserName Hostname | sort -count',
    'index=security_datasets sourcetype="mordor:mimikatz" earliest=1596796200 latest=1596796800 '
    'EventID=10 TargetImage="*lsass.exe" GrantedAccess IN ("0x1010", "0x1410", "0x1438") '
    'NOT (SourceImage IN ("*MsMpEng.exe", "*svchost.exe")) '
    '| table _time Hostname SourceImage TargetImage GrantedAccess | sort _time',
    ENCODED_QUERY,
    'index=security_datasets sourcetype="mordor:mimikatz" earliest=1596796200 latest=1596796800 '
    'EventID=1 | table _time Hostname Image ProcessId | head 15',
)


def load_conf(path: Path) -> configparser.ConfigParser:
    parser = configparser.ConfigParser(
        interpolation=None,
        strict=True,
        delimiters=("=",),
        comment_prefixes=("#",),
    )
    parser.optionxform = str
    with path.open(encoding="utf-8-sig") as stream:
        parser.read_file(stream)
    return parser


def require_exact_conf_shape(
    parser: configparser.ConfigParser,
    filename: str,
    expected: dict[str, set[str]],
    failures: list[str],
) -> None:
    if set(parser.sections()) != set(expected):
        failures.append(f"{filename} stanza names drifted")
    for section, expected_keys in expected.items():
        if parser.has_section(section) and set(parser[section]) != expected_keys:
            failures.append(f"{filename} key set drifted in [{section}]")


def png_structure(path: Path) -> tuple[list[bytes], tuple[int, int]]:
    data = path.read_bytes()
    if not data.startswith(bytes((137, 80, 78, 71, 13, 10, 26, 10))):
        raise ValueError("invalid PNG signature")
    if len(data) < 33 or data[12:16] != b"IHDR" or struct.unpack(">I", data[8:12])[0] != 13:
        raise ValueError("PNG must begin with a 13-byte IHDR chunk")
    dimensions = struct.unpack(">II", data[16:24])
    offset = 8
    chunks: list[bytes] = []
    while offset + 12 <= len(data):
        length = struct.unpack(">I", data[offset : offset + 4])[0]
        chunk_type = data[offset + 4 : offset + 8]
        end = offset + 12 + length
        if end > len(data):
            raise ValueError("truncated PNG chunk")
        payload = data[offset + 8 : offset + 8 + length]
        stored_crc = struct.unpack(">I", data[offset + 8 + length : end])[0]
        calculated_crc = zlib.crc32(chunk_type)
        calculated_crc = zlib.crc32(payload, calculated_crc) & 0xFFFFFFFF
        if stored_crc != calculated_crc:
            raise ValueError("PNG CRC mismatch")
        chunks.append(chunk_type)
        offset = end
        if chunk_type == b"IEND":
            break
    if not chunks or chunks[-1] != b"IEND" or offset != len(data):
        raise ValueError("incomplete PNG structure")
    return chunks, dimensions


def is_link_or_reparse_point(path: Path) -> bool:
    attributes = getattr(path.lstat(), "st_file_attributes", 0)
    return path.is_symlink() or bool(attributes & 0x400)


def validate_repository(root: Path = ROOT) -> list[str]:
    failures = validate_fixture(root / "fixtures/synthetic_credential_access.jsonl")
    observed_paths: set[str] = set()

    for path in root.rglob("*"):
        if ".git" in path.parts:
            continue
        relative = path.relative_to(root).as_posix()
        if is_link_or_reparse_point(path):
            failures.append(f"repository path must not be a link or reparse point: {relative}")
            continue
        if not path.is_file():
            continue
        observed_paths.add(relative)
        if "__pycache__" in path.parts or path.suffix.lower() == ".pyc":
            failures.append(f"Python cache artifact must be absent: {relative}")
            continue
        if relative not in ALLOWED_REPOSITORY_PATHS:
            failures.append(f"unexpected repository path: {relative}")
        if path.suffix.lower() in FORBIDDEN_SUFFIXES:
            failures.append(f"prohibited file type: {relative}")
        if path.stat().st_size > 2 * 1024 * 1024:
            failures.append(f"repository file exceeds 2 MiB: {relative}")
        if path.suffix.lower() in TEXT_SUFFIXES:
            try:
                text = path.read_text(encoding="utf-8-sig")
            except (OSError, UnicodeError) as exc:
                failures.append(f"repository file must be UTF-8 text: {relative}: {exc}")
                continue
            if LONG_ENCODED_TOKEN.search(text):
                failures.append(f"long encoded-looking token must not be stored: {relative}")
            if CREDENTIAL_ASSIGNMENT.search(text):
                failures.append(f"credential-like assignment must not be stored: {relative}")
            for label, pattern in SENSITIVE_TEXT_PATTERNS:
                if pattern.search(text):
                    failures.append(f"{label} must not be stored: {relative}")
            if any((ord(character) < 32 and ord(character) not in {9, 10, 13}) or ord(character) == 127 for character in text):
                failures.append(f"text control character must not be stored: {relative}")

    for relative in sorted(ALLOWED_REPOSITORY_PATHS - observed_paths):
        failures.append(f"missing allowlisted repository path: {relative}")

    for relative in EVIDENCE_IMAGES:
        try:
            chunks, dimensions = png_structure(root / relative)
            expected_dimensions = EXPECTED_EVIDENCE_DIMENSIONS[relative]
            if dimensions != expected_dimensions:
                expected_width, expected_height = expected_dimensions
                failures.append(
                    f"evidence PNG dimensions must be {expected_width}x{expected_height}: "
                    f"{relative}: observed {dimensions[0]}x{dimensions[1]}"
                )
            approved_chunks = {b"IHDR", b"IDAT", b"IEND"}
            unapproved_chunks = sorted({chunk for chunk in chunks if chunk not in approved_chunks})
            if unapproved_chunks:
                labels = [chunk.decode("ascii", errors="replace") for chunk in unapproved_chunks]
                failures.append(f"evidence PNG contains unapproved PNG chunk: {relative}: {labels}")
            if chunks[0] != b"IHDR" or chunks.count(b"IHDR") != 1 or b"IDAT" not in chunks:
                failures.append(f"evidence PNG chunk order is invalid: {relative}")
            forbidden_metadata = {b"tEXt", b"zTXt", b"iTXt", b"eXIf"}
            present = sorted(chunk.decode("ascii") for chunk in forbidden_metadata.intersection(chunks))
            if present:
                failures.append(f"evidence PNG contains metadata chunks: {relative}: {present}")
        except (OSError, ValueError) as exc:
            failures.append(f"evidence PNG validation failed: {relative}: {exc}")

    with tempfile.TemporaryDirectory(prefix="splunk-lab-compile-") as compile_dir:
        for script in sorted((root / "scripts").glob("*.py")):
            try:
                py_compile.compile(
                    str(script),
                    cfile=str(Path(compile_dir) / f"{script.stem}.pyc"),
                    doraise=True,
                )
            except py_compile.PyCompileError as exc:
                failures.append(f"Python compile failed for {script.relative_to(root)}: {exc}")

    try:
        app = load_conf(root / "mimikatz_detection_lab/default/app.conf")
        require_exact_conf_shape(
            app,
            "app.conf",
            {
                "install": {"is_configured"},
                "ui": {"is_visible", "label"},
                "launcher": {"author", "description", "version"},
                "package": {"id"},
            },
            failures,
        )
        if app.get("install", "is_configured", fallback="") != "1":
            failures.append("app.conf is_configured must be 1")
        if app.get("ui", "label", fallback="") != "Mimikatz Credential Dumping Detection Lab":
            failures.append("app.conf label drifted")
    except (OSError, configparser.Error) as exc:
        failures.append(f"app.conf validation failed: {exc}")

    try:
        props = load_conf(root / "mimikatz_detection_lab/default/props.conf")
        expected_props = {
            "KV_MODE": "json",
            "LINE_BREAKER": r"([\r\n]+)",
            "SHOULD_LINEMERGE": "false",
            "TIME_PREFIX": '"EventTime":"',
            "TIME_FORMAT": "%Y-%m-%d %H:%M:%S",
            "MAX_TIMESTAMP_LOOKAHEAD": "25",
            "MAX_DAYS_AGO": "10000",
            "TRUNCATE": "100000",
        }
        require_exact_conf_shape(
            props,
            "props.conf",
            {SOURCETYPE: set(expected_props) | {"category", "pulldown_type", "description"}},
            failures,
        )
        if not props.has_section(SOURCETYPE):
            failures.append(f"missing [{SOURCETYPE}] stanza")
        else:
            for key, value in expected_props.items():
                if props[SOURCETYPE].get(key) != value:
                    failures.append(f"props.conf {key} must be {value!r}")
    except (OSError, configparser.Error) as exc:
        failures.append(f"props.conf validation failed: {exc}")

    try:
        indexes = load_conf(root / "mimikatz_detection_lab/default/indexes.conf")
        expected_index = {
            "homePath": "$SPLUNK_DB/security_datasets/db",
            "coldPath": "$SPLUNK_DB/security_datasets/colddb",
            "thawedPath": "$SPLUNK_DB/security_datasets/thaweddb",
            "frozenTimePeriodInSecs": "315360000",
            "quarantinePastSecs": "315360000",
            "maxTotalDataSizeMB": "1024",
        }
        require_exact_conf_shape(indexes, "indexes.conf", {INDEX: set(expected_index)}, failures)
        if not indexes.has_section(INDEX):
            failures.append(f"missing [{INDEX}] index stanza")
        else:
            for key, value in expected_index.items():
                if indexes[INDEX].get(key) != value:
                    failures.append(f"indexes.conf {key} must be {value}")
    except (OSError, configparser.Error) as exc:
        failures.append(f"indexes.conf validation failed: {exc}")

    try:
        inputs = load_conf(root / "mimikatz_detection_lab/default/inputs.conf")
        require_exact_conf_shape(
            inputs,
            "inputs.conf",
            {EXPECTED_MONITOR: {"disabled", "index", "sourcetype", "crcSalt"}},
            failures,
        )
        monitor_sections = inputs.sections()
        if set(monitor_sections) != {EXPECTED_MONITOR}:
            failures.append("inputs.conf stanza set drifted from the single disabled monitor template")
        else:
            monitor = inputs[EXPECTED_MONITOR]
            for key, value in {"disabled": "1", "index": INDEX, "sourcetype": SOURCETYPE}.items():
                if monitor.get(key) != value:
                    failures.append(f"inputs.conf {key} must be {value}")
    except (OSError, configparser.Error) as exc:
        failures.append(f"inputs.conf validation failed: {exc}")

    try:
        searches = load_conf(root / "mimikatz_detection_lab/default/savedsearches.conf")
        saved_search_keys = {
            "search",
            "description",
            "dispatch.earliest_time",
            "dispatch.latest_time",
            "cron_schedule",
            "enableSched",
            "alert.severity",
            "alert.track",
            "alert.digest_mode",
            "alert.suppress",
            "alert.suppress.period",
            "alert.suppress.fields",
            "counttype",
            "relation",
            "quantity",
            "action.email",
        }
        require_exact_conf_shape(
            searches,
            "savedsearches.conf",
            {name: saved_search_keys for name in SAVED_SEARCH_QUERIES},
            failures,
        )
        if set(searches.sections()) != set(SAVED_SEARCH_QUERIES):
            failures.append("saved-search stanza names drifted")
        for name, canonical in SAVED_SEARCH_QUERIES.items():
            if not searches.has_section(name):
                continue
            stanza = searches[name]
            if stanza.get("search") != canonical:
                failures.append(f"{name}: canonical search drifted")
            if stanza.get("enableSched") != "0":
                failures.append(f"{name}: schedule must ship disabled")
            if (
                stanza.get("cron_schedule") != "0 * * * *"
                or stanza.get("dispatch.earliest_time") != "-70m@m"
                or stanza.get("dispatch.latest_time") != "-10m@m"
            ):
                failures.append(f"{name}: delayed hourly dispatch window drifted")
        encoded = searches.get(
            "PowerShell EncodedCommand Usage - Review Lead (T1059.001, T1027.010)",
            "search",
            fallback="",
        )
        if "| table _time Hostname EncodedCommand" in encoded:
            failures.append("encoded-command saved search must not output raw token values")
    except (OSError, configparser.Error) as exc:
        failures.append(f"savedsearches.conf validation failed: {exc}")

    dashboard_path = root / "mimikatz_detection_lab/default/data/ui/views/mimikatz_credential_dumping_dashboard.xml"
    try:
        dashboard = ET.parse(dashboard_path).getroot()
        panels = dashboard.findall(".//panel")
        searches = dashboard.findall(".//search")
        if len(panels) != 6 or len(searches) != 6:
            failures.append(f"dashboard must contain six panels/searches, found {len(panels)}/{len(searches)}")
        for number, search_node in enumerate(searches, start=1):
            query = search_node.findtext("query", "").strip()
            if number <= len(DASHBOARD_QUERIES) and query != DASHBOARD_QUERIES[number - 1]:
                failures.append(f"dashboard query {number}: canonical query drifted")
            if f"index={INDEX}" not in query or f'sourcetype="{SOURCETYPE}"' not in query:
                failures.append(f"dashboard query {number}: index/sourcetype scope drifted")
            if len(re.findall(r"(?i)(?<![A-Za-z0-9_])index\s*=", query)) != 1:
                failures.append(f"dashboard query {number}: must contain exactly one index constraint")
            if len(re.findall(r"(?i)(?<![A-Za-z0-9_])sourcetype\s*=", query)) != 1:
                failures.append(f"dashboard query {number}: must contain exactly one sourcetype constraint")
            if "EncodedCommand" in query and query != ENCODED_QUERY:
                failures.append(
                    f"dashboard query {number}: EncodedCommand field may appear only in the safe canonical aggregate"
                )
            inline = f"earliest={DATASET_START}" in query and f"latest={DATASET_END}" in query
            elements = (
                search_node.findtext("earliest") == DATASET_START
                and search_node.findtext("latest") == DATASET_END
            )
            if not (inline or elements):
                failures.append(f"dashboard query {number}: bounded dataset time range missing")
        dashboard_text = dashboard_path.read_text(encoding="utf-8-sig")
        if "| table _time Hostname EncodedCommand" in dashboard_text:
            failures.append("dashboard must not display raw encoded token values")
        if "stats dc(EncodedCommand) as DistinctEncodedCommands" not in dashboard_text:
            failures.append("dashboard must use the safe EncodedCommand aggregate")
        encoded_panels = [
            panel
            for panel in panels
            if panel.findtext("title", "").startswith("PowerShell EncodedCommand Usage Summary")
        ]
        if len(encoded_panels) != 1:
            failures.append("dashboard must contain exactly one EncodedCommand summary panel")
        else:
            encoded_query = encoded_panels[0].findtext(".//query", "").strip()
            if encoded_query != ENCODED_QUERY:
                failures.append("encoded-command dashboard query drifted from the safe canonical aggregate")
    except (OSError, ET.ParseError) as exc:
        failures.append(f"dashboard XML validation failed: {exc}")

    required_doc_facts = {
        "README.md": (
            "6,026",
            "2020-08-07 10:32:22",
            "2020-08-07 10:35:24",
            "Saved-search schedules",
            "Both disabled",
            "not standalone proof",
            "remained in `SPLUNK-LAB`",
        ),
        "docs/build-guide.md": (
            "6,026",
            "virtual cable is disconnected",
            "enableSched = 0",
            "Do not open, copy, decode, publish, or screenshot the extracted token",
            "passwordless `sudo` no longer succeeds",
        ),
    }
    for relative, facts in required_doc_facts.items():
        try:
            text = (root / relative).read_text(encoding="utf-8-sig")
            for fact in facts:
                if fact not in text:
                    failures.append(f"{relative}: required evidence wording missing: {fact}")
        except OSError as exc:
            failures.append(f"cannot read {relative}: {exc}")

    try:
        ignore_lines = (root / ".gitignore").read_text(encoding="utf-8-sig").splitlines()
        for required in ("__pycache__/", "*.zip", "*.exe", "*.key"):
            if required not in ignore_lines:
                failures.append(f".gitignore must contain {required}")
    except OSError as exc:
        failures.append(f"cannot validate .gitignore: {exc}")

    return failures


def main() -> int:
    failures = validate_repository()
    if failures:
        print("Repository validation FAILED:")
        for failure in failures:
            print(f"- {failure}")
        return 1
    print("Repository validation passed: safe fixture, public storage surface, Splunk configuration, bounded dashboard, disabled schedules, documentation, and sanitized evidence are consistent.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
