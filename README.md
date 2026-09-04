# Mimikatz Detection Engineering Lab — Isolated Real Telemetry

A Splunk Enterprise detection-engineering project validated against 6,026 real OTRF Security-Datasets events. The dataset, extraction, Splunk index, searches, and raw results stayed inside a dedicated VirtualBox Ubuntu VM; this repository contains only configuration, safe documentation, two sanitized evidence images, and an optional inert test fixture.

![Splunk dashboard validated against the isolated dataset](docs/images/splunk-dashboard-overview-real-telemetry.png)

## Lab validation record

| Item | Verified value |
|---|---|
| Splunk | Enterprise 10.4.2, build `33c3bf42cd73` |
| Guest | Ubuntu Server 24.04 in `SPLUNK-LAB` |
| Dataset | OTRF Security-Datasets `empire_mimikatz_logonpasswords` |
| Source archive SHA-256 | `bb4c057b62d781be5426e011872ba1a15070c07afbb24848a14458f4b22b06fb` |
| Index / sourcetype | `security_datasets` / `mordor:mimikatz` |
| Source records | 6,026 valid JSON records |
| Indexed events after duplicate cleanup | 6,026 |
| Indexed event span | 2020-08-07 10:32:22 through 2020-08-07 10:35:24 |
| LSASS-access review leads | 1 |
| Distinct EncodedCommand review leads | 1 |
| Saved-search schedules | Both disabled (`enableSched = 0`) |

![Sanitized runtime count and time-span validation](docs/images/splunk-runtime-validation.png)

The published dashboard image preserves the three visible aggregate panels: event volume over time, Top Event IDs, and Windows logon activity by target account. The separate runtime image preserves the indexed count, time bounds, and both detection-result counts.

## Public evidence boundary

- The two published images directly support 6,026 indexed events, the indexed time span, the visible aggregate dashboard panels, one LSASS-access review lead, and one distinct EncodedCommand review lead.
- The source archive checksum, 6,026 source-record validation, effective `btool` schedule state, hypervisor isolation, outbound-deny checks, and passwordless-sudo cleanup were verified during the controlled lab run and are documented as operator-validated state; raw logs and additional screenshots were deliberately not exported.
- `MORDORDC$` and `MORDORDC.theshire.local` are fictitious identifiers from the public OTRF dataset. `jason@splunk-lab` is the non-secret account and hostname of the disposable lab VM.
- Repository validators prove only the host-safe fixture, allowlist, configuration consistency, and evidence-file structure. They do not substitute for Splunk runtime validation.

## What this demonstrates

- isolated acquisition and analysis of potentially malicious telemetry;
- deterministic one-shot ingestion and duplicate-index recovery;
- JSON sourcetype and historical timestamp handling;
- SPL for process-access and PowerShell command-encoding review leads;
- MITRE ATT&CK mapping and explicit evidence limits;
- disabled-by-default alert engineering with bounded production templates;
- dashboard validation against the source telemetry rather than a pre-labeled synthetic substitute.

## Containment architecture

```text
Temporary online phase                   Offline analysis phase
----------------------                   ----------------------
Internet --> VirtualBox NAT --> VM        virtual cable disconnected
              downloads only              archive extraction + validation
                                           one-shot Splunk ingestion
Windows host                              searches + index remain in VM
  - Defender enabled
  - no dataset/index/raw export           Evidence phase
  - no shared folders                     --------------
  - no clipboard or drag-and-drop         guest outbound firewall: DROP
  - no USB passthrough                    localhost-only SSH/Web forwards
                                          sanitized browser rendering only
```

The VM used one NAT adapter and no bridged or second adapter. A clean pre-analysis snapshot was taken before extraction. During extraction and initial indexing, the virtual cable was disconnected. For final browser evidence, the cable was reconnected only after a guest `OUTPUT DROP` firewall was active; host forwards were bound to `127.0.0.1`. Direct internet and DNS from the guest were tested and failed while the localhost SSH and Splunk Web paths remained available.

Windows Chrome rendered Splunk Web through the loopback-only forward. It was a viewer, not a storage or processing location: the source archive, extracted JSON, Splunk buckets, dispatch data, and raw event content remained in `SPLUNK-LAB`.

## Detection content

### LSASS process access — T1003.001

```spl
index=security_datasets sourcetype="mordor:mimikatz" EventID=10
TargetImage="*lsass.exe"
GrantedAccess IN ("0x1010", "0x1410", "0x1438")
NOT (SourceImage IN ("*MsMpEng.exe", "*svchost.exe"))
| table _time Hostname SourceImage TargetImage GrantedAccess
```

Validated result: one review lead. The access event is consistent with a process opening LSASS with a VM-read-capable mask; it is not standalone proof that credential material was successfully dumped.

### PowerShell EncodedCommand usage — T1059.001, T1027.010

```spl
index=security_datasets sourcetype="mordor:mimikatz"
(EventID=800 OR EventID=4103)
(Message="*-enc *" OR Message="*-EncodedCommand *")
| rex field=Message "(?i)-(?:enc|encodedcommand)\s+(?<EncodedCommand>\S+)"
| where isnotnull(EncodedCommand)
| stats dc(EncodedCommand) as DistinctEncodedCommands
        min(_time) as FirstSeen max(_time) as LastSeen by Hostname
| convert ctime(FirstSeen) ctime(LastSeen)
| table Hostname DistinctEncodedCommands FirstSeen LastSeen
```

Validated result: one distinct review lead. The public configuration reports only per-host counts and time bounds; it does not display or preserve the extracted token value. The result proves matching telemetry, not decoded intent or successful execution.

## Investigation decisions and production tuning

- Prioritize LSASS access when the source process is unusual for the host, the access mask includes VM-read rights, and nearby process/network activity supports credential-access behavior.
- Treat EncodedCommand use as a review lead, not an automatic incident. Baseline approved administration tools, deployment systems, service accounts, parent processes, code-signing state, and host role before adding exclusions.
- Correlate both detections with process creation, authentication anomalies, endpoint alerts, and outbound connections. Escalate on converging evidence rather than either match alone.
- Keep the delayed hourly window and suppression settings as templates until ingestion delay, field completeness, duplicate behavior, and false-positive volume are measured on a live feed.
- This static dataset validates search behavior and analyst workflow; it does not measure production prevalence, alert latency, or detection precision.

## ATT&CK mapping

| Technique | Name | Evidence in this lab |
|---|---|---|
| [T1003.001](https://attack.mitre.org/techniques/T1003/001/) | OS Credential Dumping: LSASS Memory | Sysmon process-access lead targeting LSASS |
| [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | Command and Scripting Interpreter: PowerShell | PowerShell event content containing the relevant switch |
| [T1027.010](https://attack.mitre.org/techniques/T1027/010/) | Command Obfuscation | Encoded-command review lead without publishing the token |

## Repository contents

- `mimikatz_detection_lab/default/` — tested Splunk app configuration.
- `docs/build-guide.md` — staged build, validation, containment, and cleanup procedure.
- `docs/images/` — sanitized runtime dashboard evidence only.
- `fixtures/` and `scripts/generate_synthetic_fixture.py` — optional 24-event inert regression fixture for host-safe parser testing; it is not presented as the runtime evidence.
- `scripts/validate_repository.py` — fail-closed static repository and configuration validation.
- `tests/` — dependency-free regression tests.

The OTRF archive and events are intentionally not redistributed here. Source metadata is available in the [OTRF Security-Datasets credential-access host collection](https://github.com/OTRF/Security-Datasets/tree/master/datasets/atomic/windows/credential_access/host).

## Static verification

```bash
python scripts/generate_synthetic_fixture.py
python scripts/validate_synthetic_fixture.py
python scripts/validate_repository.py
python -B -m unittest discover -s tests -v
```

These commands operate only on inert repository content. Real-telemetry runtime validation must be performed inside an isolated disposable VM as described in the build guide.

## Evidence limits

- This is a historical dataset replay, not a live endpoint compromise.
- The detections produce analyst review leads, not automatic proof of credential theft or malicious execution.
- Saved-search schedules were deliberately disabled; the lab does not claim an alert fired.
- The deployment is a single-node portfolio environment, not a production Splunk architecture.
- The VM was retained for reproducibility. Raw telemetry and Splunk index data remain guest-only.

## Licensing

Original code and configuration are MIT licensed; original prose is CC BY 4.0. The sanitized screenshot and referenced third-party interfaces/data are excluded from those grants as described in [`LICENSE.md`](LICENSE.md).
