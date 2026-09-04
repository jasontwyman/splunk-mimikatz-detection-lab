from __future__ import annotations

import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zlib
from pathlib import Path

from scripts.generate_synthetic_fixture import ALLOWED_FIELDS, build_events, write_fixture
from scripts.validate_repository import validate_repository
from scripts.validate_synthetic_fixture import validate_fixture

ROOT = Path(__file__).resolve().parents[1]


class SyntheticFixtureTests(unittest.TestCase):
    def copy_repository(self, directory: str) -> Path:
        copy = Path(directory) / "repo"
        shutil.copytree(ROOT, copy, ignore=shutil.ignore_patterns(".git", "__pycache__"))
        return copy

    def test_generated_events_are_inert_and_strictly_allowlisted(self) -> None:
        events = build_events()
        self.assertEqual(24, len(events))
        self.assertTrue(all(set(event) == ALLOWED_FIELDS for event in events))
        self.assertTrue(all(event["SimulationLabel"] == "SYNTHETIC_NON_EXECUTABLE" for event in events))
        self.assertTrue(all(isinstance(event["EncodingIndicator"], bool) for event in events))
        self.assertTrue(all(len(value) <= 128 for event in events for value in event.values() if isinstance(value, str)))
        prohibited = {"CommandLine", "Message", "EncodedCommand", "Payload", "ScriptBlock"}
        self.assertTrue(all(prohibited.isdisjoint(event) for event in events))

    def test_validator_accepts_generated_fixture(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory) / "fixture.jsonl"
            write_fixture(fixture)
            self.assertEqual([], validate_fixture(fixture))

    def test_validator_rejects_unknown_fields(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory) / "fixture.jsonl"
            event = build_events()[0] | {"UnexpectedField": "not allowed"}
            fixture.write_text(json.dumps(event) + "\n", encoding="utf-8")
            self.assertTrue(any("field allowlist" in item for item in validate_fixture(fixture)))

    def test_validator_returns_failures_for_unhashable_wrong_types(self) -> None:
        cases = {
            "EventCategory": (0, []),
            "EventTime": (0, {}),
            "GrantedAccess": (12, []),
        }
        for field, (event_index, value) in cases.items():
            with self.subTest(field=field), tempfile.TemporaryDirectory() as directory:
                fixture = Path(directory) / "fixture.jsonl"
                events = build_events()
                events[event_index][field] = value
                fixture.write_text("".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")
                self.assertTrue(validate_fixture(fixture))

    def test_validator_rejects_boolean_event_id(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory) / "fixture.jsonl"
            events = build_events()
            events[0]["EventID"] = True
            fixture.write_text("".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")
            self.assertTrue(any("EventID must be exactly int" in item for item in validate_fixture(fixture)))

    def test_validator_enforces_canonical_schema_and_dataset_invariants(self) -> None:
        mutations = {
            "string type": lambda events: events[0].__setitem__("Hostname", 7),
            "allowed value": lambda events: events[0].__setitem__("Outcome", "other"),
            "allowed characters": lambda events: events[0].__setitem__("TargetUserName", "lab user"),
            "category relation": lambda events: events[0].__setitem__("EventID", 10),
            "category count": lambda events: events[0].__setitem__("EventCategory", "process_context"),
            "detection count": lambda events: events[12].__setitem__("SourceProcess", "MsMpEng.exe"),
            "unique timestamp": lambda events: events[1].__setitem__("EventTime", events[0]["EventTime"]),
            "expected host": lambda events: events[0].__setitem__("Hostname", "SOC-LAB-WS02"),
            "allowed mask": lambda events: events[12].__setitem__("GrantedAccess", "0x0000"),
        }
        for label, mutate in mutations.items():
            with self.subTest(label=label), tempfile.TemporaryDirectory() as directory:
                fixture = Path(directory) / "fixture.jsonl"
                events = build_events()
                mutate(events)
                fixture.write_text("".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")
                self.assertTrue(validate_fixture(fixture), f"mutation was accepted: {label}")

    def test_validator_rejects_duplicate_json_keys(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory) / "fixture.jsonl"
            lines = [json.dumps(event) for event in build_events()]
            lines[0] = lines[0][:-1] + ', "Hostname": "SOC-LAB-WS01"}'
            fixture.write_text("\n".join(lines) + "\n", encoding="utf-8")
            self.assertTrue(any("duplicate JSON key" in item for item in validate_fixture(fixture)))

    def test_validator_rejects_nonstandard_json_constants(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory) / "fixture.jsonl"
            events = build_events()
            events[0]["EventID"] = float("nan")
            fixture.write_text("".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")
            self.assertTrue(any("non-standard JSON constant" in item for item in validate_fixture(fixture)))

    def test_validator_requires_exact_generated_fixture(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory) / "fixture.jsonl"
            events = list(reversed(build_events()))
            fixture.write_text("".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")
            self.assertTrue(any("build_events" in item for item in validate_fixture(fixture)))

    def test_validator_requires_canonical_fixture_serialization(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory) / "fixture.jsonl"
            fixture.write_text("".join(json.dumps(event) + "\n" for event in build_events()), encoding="utf-8")
            self.assertTrue(any("canonical serialization" in item for item in validate_fixture(fixture)))

    def test_repository_validator_accepts_real_telemetry_portfolio(self) -> None:
        self.assertEqual([], validate_repository(ROOT))

    def test_app_targets_real_sourcetype_and_disabled_monitor(self) -> None:
        props = (ROOT / "mimikatz_detection_lab/default/props.conf").read_text(encoding="utf-8")
        inputs = (ROOT / "mimikatz_detection_lab/default/inputs.conf").read_text(encoding="utf-8")
        app = (ROOT / "mimikatz_detection_lab/default/app.conf").read_text(encoding="utf-8")
        self.assertIn("[mordor:mimikatz]", props)
        self.assertIn("MAX_DAYS_AGO = 10000", props)
        self.assertIn("TRUNCATE = 100000", props)
        self.assertIn("disabled = 1", inputs)
        self.assertIn("is_configured = 1", app)

    def test_dashboard_is_bounded_scoped_and_never_outputs_raw_encoded_value(self) -> None:
        path = ROOT / "mimikatz_detection_lab/default/data/ui/views/mimikatz_credential_dumping_dashboard.xml"
        root = ET.parse(path).getroot()
        searches = root.findall(".//search")
        self.assertEqual(6, len(searches))
        for search in searches:
            query = search.findtext("query", "")
            self.assertIn("index=security_datasets", query)
            self.assertIn('sourcetype="mordor:mimikatz"', query)
            inline = "earliest=1596796200" in query and "latest=1596796800" in query
            elements = search.findtext("earliest") == "1596796200" and search.findtext("latest") == "1596796800"
            self.assertTrue(inline or elements)
        text = path.read_text(encoding="utf-8")
        self.assertIn("stats dc(EncodedCommand) as DistinctEncodedCommands", text)
        self.assertNotIn("| table _time Hostname EncodedCommand", text)

    def test_dashboard_process_summary_omits_raw_command_lines(self) -> None:
        text = (
            ROOT
            / "mimikatz_detection_lab/default/data/ui/views/mimikatz_credential_dumping_dashboard.xml"
        ).read_text(encoding="utf-8")
        self.assertNotIn("CommandLine", text)

    def test_repository_validator_rejects_noncanonical_dashboard_searches(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            copy = self.copy_repository(directory)
            path = copy / "mimikatz_detection_lab/default/data/ui/views/mimikatz_credential_dumping_dashboard.xml"
            text = path.read_text(encoding="utf-8").replace(
                'index=security_datasets sourcetype="mordor:mimikatz" earliest=1596796200',
                'NOT index=security_datasets sourcetype="mordor:mimikatz" earliest=1596796200',
                1,
            )
            path.write_text(text, encoding="utf-8")
            self.assertTrue(any("canonical query drifted" in item for item in validate_repository(copy)))

    def test_saved_searches_are_disabled_bounded_and_safe(self) -> None:
        text = (ROOT / "mimikatz_detection_lab/default/savedsearches.conf").read_text(encoding="utf-8")
        self.assertEqual(2, text.count("enableSched = 0"))
        self.assertEqual(2, text.count("dispatch.earliest_time = -70m@m"))
        self.assertEqual(2, text.count("dispatch.latest_time = -10m@m"))
        self.assertIn("stats dc(EncodedCommand) as DistinctEncodedCommands", text)
        self.assertNotIn("| table _time Hostname EncodedCommand", text)

    def test_documentation_states_runtime_and_containment_boundaries(self) -> None:
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        guide = (ROOT / "docs/build-guide.md").read_text(encoding="utf-8")
        for fact in ("6,026", "2020-08-07 10:32:22", "enableSched = 0", "SPLUNK-LAB"):
            self.assertIn(fact, readme + guide)
        self.assertIn("not standalone proof", readme)
        self.assertIn("Do not open, copy, decode, publish, or screenshot the extracted token", guide)

    def test_repository_validator_rejects_config_and_dashboard_drift(self) -> None:
        cases = {
            "props.conf MAX_DAYS_AGO": (
                "mimikatz_detection_lab/default/props.conf",
                "MAX_DAYS_AGO = 10000",
                "MAX_DAYS_AGO = 365",
                "MAX_DAYS_AGO",
            ),
            "input enabled": (
                "mimikatz_detection_lab/default/inputs.conf",
                "disabled = 1",
                "disabled = 0",
                "inputs.conf disabled",
            ),
            "dashboard scope": (
                "mimikatz_detection_lab/default/data/ui/views/mimikatz_credential_dumping_dashboard.xml",
                "index=security_datasets",
                "index=other",
                "index/sourcetype scope",
            ),
            "dashboard time": (
                "mimikatz_detection_lab/default/data/ui/views/mimikatz_credential_dumping_dashboard.xml",
                "earliest=1596796200",
                "earliest=0",
                "bounded dataset time range",
            ),
            "saved schedule": (
                "mimikatz_detection_lab/default/savedsearches.conf",
                "enableSched = 0",
                "enableSched = 1",
                "schedule must ship disabled",
            ),
        }
        for label, (relative, old, new, expected) in cases.items():
            with self.subTest(label=label), tempfile.TemporaryDirectory() as directory:
                copy = self.copy_repository(directory)
                path = copy / relative
                path.write_text(path.read_text(encoding="utf-8").replace(old, new, 1), encoding="utf-8")
                self.assertTrue(any(expected in item for item in validate_repository(copy)))

    def test_repository_validator_rejects_raw_encoded_output(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            copy = self.copy_repository(directory)
            path = copy / "mimikatz_detection_lab/default/data/ui/views/mimikatz_credential_dumping_dashboard.xml"
            text = path.read_text(encoding="utf-8").replace(
                "| table Hostname DistinctEncodedCommands FirstSeen LastSeen",
                "| table _time Hostname EncodedCommand",
            )
            path.write_text(text, encoding="utf-8")
            failures = validate_repository(copy)
            self.assertTrue(any("raw encoded token" in item for item in failures))

    def test_repository_validator_rejects_unexpected_or_missing_paths(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            copy = self.copy_repository(directory)
            (copy / "unexpected.txt").write_text("neutral placeholder\n", encoding="utf-8")
            (copy / "LICENSES/MIT.txt").unlink()
            failures = validate_repository(copy)
            self.assertTrue(any("unexpected repository path" in item for item in failures))
            self.assertTrue(any("missing allowlisted repository path" in item for item in failures))

    def test_repository_validator_rejects_binary_text_and_oversized_files(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            copy = self.copy_repository(directory)
            (copy / "LICENSES/MIT.txt").write_bytes(bytes([0, 255]))
            failures = validate_repository(copy)
            self.assertTrue(any("must be UTF-8 text" in item for item in failures))
        with tempfile.TemporaryDirectory() as directory:
            copy = self.copy_repository(directory)
            (copy / "LICENSES/MIT.txt").write_text("x" * (2 * 1024 * 1024 + 1), encoding="utf-8")
            failures = validate_repository(copy)
            self.assertTrue(any("exceeds 2 MiB" in item for item in failures))

    def test_repository_validator_rejects_python_cache_and_invalid_evidence_png(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            copy = self.copy_repository(directory)
            cache = copy / "scripts/__pycache__"
            cache.mkdir()
            (cache / "neutral.pyc").write_bytes(b"neutral-cache-placeholder")
            (copy / "docs/images/splunk-runtime-validation.png").write_bytes(b"not-a-png")
            failures = validate_repository(copy)
            self.assertTrue(any("Python cache artifact" in item for item in failures))
            self.assertTrue(any("evidence PNG validation failed" in item for item in failures))

    def test_repository_validator_rejects_png_crc_corruption(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            copy = self.copy_repository(directory)
            path = copy / "docs/images/splunk-runtime-validation.png"
            data = bytearray(path.read_bytes())
            data[-20] ^= 1
            path.write_bytes(data)
            self.assertTrue(any("PNG CRC mismatch" in item for item in validate_repository(copy)))

    def test_repository_validator_rejects_wrong_evidence_dimensions(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            copy = self.copy_repository(directory)
            path = copy / "docs/images/splunk-runtime-validation.png"
            data = bytearray(path.read_bytes())
            data[16:20] = struct.pack(">I", 1279)
            data[29:33] = struct.pack(">I", zlib.crc32(data[12:29]) & 0xFFFFFFFF)
            path.write_bytes(data)
            self.assertTrue(any("dimensions must be 1280x413" in item for item in validate_repository(copy)))

    def test_repository_validator_rejects_unapproved_png_chunks(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            copy = self.copy_repository(directory)
            path = copy / "docs/images/splunk-runtime-validation.png"
            data = bytearray(path.read_bytes())
            chunk_type = b"tIME"
            payload = bytes((0, 0, 0, 0, 0, 0, 0))
            chunk = (
                struct.pack(">I", len(payload))
                + chunk_type
                + payload
                + struct.pack(">I", zlib.crc32(chunk_type + payload) & 0xFFFFFFFF)
            )
            data[33:33] = chunk
            path.write_bytes(data)
            self.assertTrue(any("unapproved PNG chunk" in item for item in validate_repository(copy)))

    def test_repository_validator_rejects_long_encoded_looking_tokens(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            copy = self.copy_repository(directory)
            with (copy / "README.md").open("a", encoding="utf-8") as stream:
                stream.write("\n" + "A" * 320 + "\n")
            self.assertTrue(any("long encoded-looking token" in item for item in validate_repository(copy)))

    def test_repository_validator_requires_cache_ignore(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            copy = self.copy_repository(directory)
            ignore = copy / ".gitignore"
            ignore.write_text(ignore.read_text(encoding="utf-8").replace("__pycache__/", "cache/"), encoding="utf-8")
            self.assertTrue(any("__pycache__" in item for item in validate_repository(copy)))

    def test_repository_validator_rejects_credential_like_assignments(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            copy = self.copy_repository(directory)
            with (copy / "README.md").open("a", encoding="utf-8") as stream:
                stream.write("\npass" + "word = example-" + "secret-123456\n")
            self.assertTrue(any("credential-like assignment" in item for item in validate_repository(copy)))

    def test_repository_validator_scans_dashboard_xml_for_credentials(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            copy = self.copy_repository(directory)
            path = copy / "mimikatz_detection_lab/default/data/ui/views/mimikatz_credential_dumping_dashboard.xml"
            text = path.read_text(encoding="utf-8").replace(
                "results require analyst validation.",
                "results require analyst validation; pass" + "word = example-" + "secret-123456.",
            )
            path.write_text(text, encoding="utf-8")
            self.assertTrue(any("credential-like assignment" in item for item in validate_repository(copy)))

    def test_repository_validator_rejects_common_secret_artifacts(self) -> None:
        cases = {
            "private-key marker": "-----BEGIN " + "PRIVATE KEY-----\n",
            "JWT-like token": "eyJ" + "A" * 24 + "." + "eyJ" + "B" * 24 + "." + "C" * 24,
            "credentialed connection URI": "postgresql://" + "labuser:" + "examplepass@localhost/labdb",
        }
        for expected, artifact in cases.items():
            with self.subTest(expected=expected), tempfile.TemporaryDirectory() as directory:
                copy = self.copy_repository(directory)
                with (copy / "README.md").open("a", encoding="utf-8") as stream:
                    stream.write("\n" + artifact + "\n")
                self.assertTrue(any(expected in item for item in validate_repository(copy)))

    def test_repository_validator_rejects_text_control_characters(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            copy = self.copy_repository(directory)
            with (copy / "README.md").open("a", encoding="utf-8") as stream:
                stream.write("\x00")
            self.assertTrue(any("control character" in item for item in validate_repository(copy)))

    def test_repository_validator_rejects_extra_input_stanzas(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            copy = self.copy_repository(directory)
            with (copy / "mimikatz_detection_lab/default/inputs.conf").open("a", encoding="utf-8") as stream:
                stream.write("\n[script://neutral-placeholder]\ndisabled = 0\n")
            self.assertTrue(any("inputs.conf stanza set drifted" in item for item in validate_repository(copy)))

    def test_repository_validator_rejects_extra_configuration_stanzas(self) -> None:
        cases = {
            "app.conf": "\n[neutral-extra]\nvalue = 1\n",
            "props.conf": "\n[neutral:extra]\nvalue = 1\n",
            "indexes.conf": "\n[neutral_extra]\nvalue = 1\n",
        }
        for filename, addition in cases.items():
            with self.subTest(filename=filename), tempfile.TemporaryDirectory() as directory:
                copy = self.copy_repository(directory)
                path = copy / "mimikatz_detection_lab/default" / filename
                with path.open("a", encoding="utf-8") as stream:
                    stream.write(addition)
                self.assertTrue(any(f"{filename} stanza names drifted" in item for item in validate_repository(copy)))

    def test_repository_validator_rejects_unapproved_configuration_keys(self) -> None:
        cases = {
            "app.conf": "[install]",
            "props.conf": "[mordor:mimikatz]",
            "indexes.conf": "[security_datasets]",
            "inputs.conf": "[monitor:///opt/splunk/var/spool/mimikatz-lab/empire_mimikatz_logonpasswords_2020-08-07103224.json]",
            "savedsearches.conf": "[Suspicious LSASS Process Access - Possible Credential Dumping (T1003.001)]",
        }
        for filename, section in cases.items():
            with self.subTest(filename=filename), tempfile.TemporaryDirectory() as directory:
                copy = self.copy_repository(directory)
                path = copy / "mimikatz_detection_lab/default" / filename
                text = path.read_text(encoding="utf-8").replace(section, section + "\nneutral_extra = 1", 1)
                path.write_text(text, encoding="utf-8")
                self.assertTrue(any(f"{filename} key set drifted" in item for item in validate_repository(copy)))

    def test_repository_validator_rejects_directory_links(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            copy = self.copy_repository(directory)
            outside = base / "outside"
            outside.mkdir()
            (outside / "neutral.txt").write_text("neutral\n", encoding="utf-8")
            link = copy / "linked-directory"
            if os.name == "nt":
                result = subprocess.run(
                    ["cmd.exe", "/c", "mklink", "/J", str(link), str(outside)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(0, result.returncode, result.stdout + result.stderr)
            else:
                link.symlink_to(outside, target_is_directory=True)
            self.assertTrue(any("link or reparse point" in item for item in validate_repository(copy)))

    def test_repository_validator_rejects_raw_encoded_field_pipeline_bypasses(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            copy = self.copy_repository(directory)
            path = copy / "mimikatz_detection_lab/default/data/ui/views/mimikatz_credential_dumping_dashboard.xml"
            text = path.read_text(encoding="utf-8").replace(
                "| stats dc(EncodedCommand) as DistinctEncodedCommands",
                "| eventstats values(EncodedCommand) as ReviewValue | stats dc(EncodedCommand) as DistinctEncodedCommands",
            )
            path.write_text(text, encoding="utf-8")
            self.assertTrue(any("encoded-command dashboard query drifted" in item for item in validate_repository(copy)))

    def test_repository_validator_rejects_encoded_field_in_other_dashboard_panels(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            copy = self.copy_repository(directory)
            path = copy / "mimikatz_detection_lab/default/data/ui/views/mimikatz_credential_dumping_dashboard.xml"
            text = path.read_text(encoding="utf-8").replace(
                "| timechart span=10s count by Channel",
                "| timechart span=10s count by Channel | eval ReviewValue=EncodedCommand | table ReviewValue",
                1,
            )
            path.write_text(text, encoding="utf-8")
            self.assertTrue(any("EncodedCommand field may appear only" in item for item in validate_repository(copy)))

    def test_repository_validator_rejects_broadened_dashboard_index_scope(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            copy = self.copy_repository(directory)
            path = copy / "mimikatz_detection_lab/default/data/ui/views/mimikatz_credential_dumping_dashboard.xml"
            text = path.read_text(encoding="utf-8").replace(
                "index=security_datasets sourcetype=",
                "index=security_datasets OR index=* sourcetype=",
                1,
            )
            path.write_text(text, encoding="utf-8")
            self.assertTrue(any("exactly one index constraint" in item for item in validate_repository(copy)))

    def test_validation_scripts_run_directly_from_repository_root(self) -> None:
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        for script in ("validate_synthetic_fixture.py", "validate_repository.py"):
            result = subprocess.run(
                [sys.executable, "-B", str(ROOT / "scripts" / script)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
                env=env,
            )
            self.assertEqual(0, result.returncode, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
