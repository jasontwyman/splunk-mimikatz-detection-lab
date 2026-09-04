# Build Guide — Isolated Splunk Real-Telemetry Lab

This guide reproduces the validated lab without placing the OTRF archive, extracted events, Splunk index, raw search results, or attack-bearing content on an everyday workstation.

## 1. Security boundary

Use a dedicated disposable VM. Do not reproduce the real-telemetry phase directly on the host.

Required VirtualBox settings:

- one NAT adapter only; no bridged or second adapter;
- shared folders disabled;
- clipboard and drag-and-drop disabled;
- USB passthrough disabled;
- host security controls remain enabled;
- a clean snapshot is taken before the archive is opened;
- the virtual cable is disconnected before extraction and initial indexing.

With the VM powered off, the equivalent VirtualBox 7.2 hardening commands are:

```bash
VBoxManage modifyvm "SPLUNK-LAB" --nic1=nat --nic2=none \
  --clipboard-mode=disabled --clipboard-file-transfers=disabled \
  --drag-and-drop=disabled --usb-ohci=off --usb-ehci=off --usb-xhci=off
VBoxManage sharedfolder remove "SPLUNK-LAB" --name '<share-name>'  # repeat only for existing shares
VBoxManage showvminfo "SPLUNK-LAB" --machinereadable
```

The validated read-back had NIC 1 set to NAT, NIC 2 absent, no shared folders, clipboard/drag-and-drop disabled, and all USB controllers disabled.

Validated guest: Ubuntu Server 24.04 with 4 GB RAM, one vCPU, and a 60 GB disk. Splunk Web is resource-intensive with one vCPU, so dashboard completion can take several minutes; wait for final panel state rather than treating a spinner as an error.

## 2. Controlled online phase

Temporarily connect the NAT adapter only to:

1. update the guest and install trusted prerequisites;
2. download the official Splunk Enterprise Linux package;
3. obtain `empire_mimikatz_logonpasswords` from the [OTRF Security-Datasets credential-access host collection](https://github.com/OTRF/Security-Datasets/tree/master/datasets/atomic/windows/credential_access/host).

Perform downloads inside the VM. Verify the Splunk package against Splunk's published checksum, record the dataset archive checksum, and compare it with the validated lab hash below before extraction. Keep the archive unopened during this phase.

Validated dataset archive:

```text
SHA-256: bb4c057b62d781be5426e011872ba1a15070c07afbb24848a14458f4b22b06fb
File: empire_mimikatz_logonpasswords.zip
```

Inside the guest, verify it before extraction:

```bash
sha256sum /home/jason/splunk-staging/empire_mimikatz_logonpasswords.zip
```

The validated instance used Splunk Enterprise 10.4.2 build `33c3bf42cd73` installed at `/opt/splunk` and run as OS user `splunk`.

## 3. Install the app

Copy only the repository's `mimikatz_detection_lab` directory into:

```text
/opt/splunk/etc/apps/mimikatz_detection_lab
```

Set ownership to the Splunk service account and validate effective configuration:

```bash
sudo chown -R splunk:splunk /opt/splunk/etc/apps/mimikatz_detection_lab
sudo -u splunk /opt/splunk/bin/splunk btool check
sudo -u splunk /opt/splunk/bin/splunk btool props list 'mordor:mimikatz'
```

Important settings:

| Setting | Value |
|---|---|
| Index | `security_datasets` |
| Sourcetype | `mordor:mimikatz` |
| `KV_MODE` | `json` |
| `LINE_BREAKER` | `([\r\n]+)` |
| `SHOULD_LINEMERGE` | `false` |
| `TIME_PREFIX` | `"EventTime":"` |
| `TIME_FORMAT` | `%Y-%m-%d %H:%M:%S` |
| `MAX_TIMESTAMP_LOOKAHEAD` | `25` |
| `MAX_DAYS_AGO` | `10000` |
| `TRUNCATE` | `100000` |

`TRUNCATE` is raised because 1,747 source lines exceed Splunk's 10,000-byte default. `MAX_DAYS_AGO` permits the historical 2020 event times.

## 4. Snapshot and disconnect

Before extraction:

1. stop unnecessary guest activity;
2. confirm the archive is still unopened;
3. take and verify a clean pre-analysis VM snapshot;
4. disconnect the virtual cable;
5. verify the guest NIC has no carrier;
6. verify shared folders, clipboard, drag-and-drop, USB, bridged networking, and NIC 2 remain disabled.

Do not proceed on assumption; record the hypervisor read-back.

## 5. Extract and validate inside the offline guest

Extract the archive only after the disconnect check. Validate the selected JSON file inside the guest:

- checksum matches the source metadata;
- exactly 6,026 JSON records are present;
- every record parses as JSON;
- the file never leaves the VM.

Use an in-guest parser that emits only validation totals, never event content. The validated archive produced `RECORDS=6026`; its ten most frequent source Event IDs were `800:2940`, `4103:1695`, `10:272`, `5156:211`, `5158:195`, `12:154`, `3:90`, `4658:86`, `7:81`, and `4656:49`. These are source-record counts, not a substitute for the separate Splunk index validation.

Place the validated source where the `splunk` account can traverse and read it:

```text
/opt/splunk/var/spool/mimikatz-lab/empire_mimikatz_logonpasswords_2020-08-07103224.json
```

Set ownership to `splunk:splunk`. Avoid placing the source below a private home directory; Splunk cannot monitor a readable file if it cannot traverse a parent directory.

## 6. Ingest exactly once

The packaged monitor is intentionally disabled. Use one-shot ingestion so a restart cannot duplicate the static file:

```bash
sudo -u splunk /opt/splunk/bin/splunk add oneshot \
  /opt/splunk/var/spool/mimikatz-lab/empire_mimikatz_logonpasswords_2020-08-07103224.json \
  -index security_datasets \
  -sourcetype mordor:mimikatz
```

Do not combine an enabled monitor with one-shot ingestion. If a duplicate ingest occurs, disable the monitor first, then clean only the disposable index:

```bash
sudo -u splunk /opt/splunk/bin/splunk stop
sudo -u splunk /opt/splunk/bin/splunk clean eventdata -index security_datasets
sudo -u splunk /opt/splunk/bin/splunk start
```

Run the `tstats` count below and require zero events before performing one one-shot ingest. Never use an all-index cleanup command.

## 7. Validate the clean index

Authoritative indexed count:

```spl
| tstats count where index=security_datasets by sourcetype
```

Expected result: 6,026 events for `mordor:mimikatz`.

Count and indexed time span:

```spl
| tstats count min(_time) as minTime max(_time) as maxTime
  where index=security_datasets
| convert ctime(minTime) ctime(maxTime)
```

Validated values:

- count: 6,026;
- first event: 2020-08-07 10:32:22;
- last event: 2020-08-07 10:35:24.

For Splunk CLI searches in this environment, use the base search directly. A redundant leading `search` produced misleading zero-result output during troubleshooting.

## 8. Validate detection leads

LSASS-access count:

```spl
index=security_datasets sourcetype="mordor:mimikatz" earliest=0 latest=now
EventID=10 TargetImage="*lsass.exe"
GrantedAccess IN ("0x1010", "0x1410", "0x1438")
NOT (SourceImage IN ("*MsMpEng.exe", "*svchost.exe"))
| stats count
```

Validated result: `1`.

Encoded-command count without displaying the extracted value:

```spl
index=security_datasets sourcetype="mordor:mimikatz" earliest=0 latest=now
(EventID=800 OR EventID=4103)
(Message="*-enc *" OR Message="*-EncodedCommand *")
| rex field=Message "(?i)-(?:enc|encodedcommand)\s+(?<EncodedCommand>\S+)"
| where isnotnull(EncodedCommand)
| dedup Hostname EncodedCommand
| stats count
```

Validated result: `1`. Do not open, copy, decode, publish, or screenshot the extracted token.

Both results are review leads. Neither alone proves successful credential dumping, decoded intent, or malicious execution.

## 9. Validate dashboard and schedules

Open **Mimikatz Credential Dumping - Detection Overview** and wait for all six panels to finish. The dashboard uses the bounded dataset window `1596796200` through `1596796800` so a historical replay renders consistently.

Verify both saved searches through effective configuration:

```bash
sudo -u splunk /opt/splunk/bin/splunk btool savedsearches list
```

Required result: `enableSched = 0` for both detections. The hourly `-70m@m` to `-10m@m` windows are production design templates only. A manual search or disabled saved-search definition is not evidence that an alert fired.

## 10. Localhost-only evidence access

If polished browser evidence is required, first install a guest outbound-deny firewall:

- allow loopback;
- allow `ESTABLISHED,RELATED` traffic;
- allow only the NAT-gateway path required for localhost forwarding;
- set the default guest `OUTPUT` policy to `DROP`.

The validated guest used enabled, persistent UFW policy. Apply the rules from the guest console before reconnecting the virtual cable:

```bash
sudo ufw default deny outgoing
sudo ufw allow out on lo
sudo ufw allow out to 10.0.2.2
sudo ufw allow from 10.0.2.2 to any port 22 proto tcp
sudo ufw allow from 10.0.2.2 to any port 18000 proto tcp
sudo ufw --force enable
sudo ufw status verbose
```

With the VM powered off, create loopback-only forwards on the host:

```bash
VBoxManage modifyvm "SPLUNK-LAB" --nat-pf1="ssh,tcp,127.0.0.1,2222,,22"
VBoxManage modifyvm "SPLUNK-LAB" --nat-pf1="splunkweb,tcp,127.0.0.1,18000,,18000"
VBoxManage showvminfo "SPLUNK-LAB" --machinereadable
```

If a named rule already exists, delete only that rule first with `--nat-pf1=delete=ssh` or `--nat-pf1=delete=splunkweb`, then recreate it. Require the read-back to show host IP `127.0.0.1` for both rules.

Reconnect the virtual cable only after the firewall is active. Verify direct internet and DNS fail from the guest while the two loopback-forwarded services remain reachable. A host browser may render Splunk Web, but the source, index, dispatch files, and analysis remain guest-side.

Example read-back probes:

```bash
timeout 10 curl -fsS https://example.com        # must fail
timeout 10 getent hosts example.com             # must fail
systemctl is-enabled ufw                         # enabled
systemctl is-active ufw                          # active
```

## 11. Evidence handling

Capture the minimum proof needed:

1. clean 6,026-event index count and time span;
2. EventID distribution;
3. one LSASS-access review lead;
4. one encoded-command review lead, shown only as a count or safe aggregate;
5. both schedules disabled;
6. dashboard panels complete;
7. final isolation state.

Crop screenshots to relevant content, strip metadata, and inspect at full resolution. Never publish credentials, cookies, session tokens, raw encoded values, unrelated tabs, source archives, exported events, or index files.

## 12. Cleanup and retained state

After evidence capture:

- remove temporary passwordless sudo rules;
- verify passwordless `sudo` no longer succeeds;
- remove temporary command and diagnostic files;
- disconnect the virtual cable unless localhost access is still needed;
- verify saved-search schedules remain disabled;
- retain the VM and final snapshot only if continued reproducibility is desired.

The validated lab retained its source and index inside `SPLUNK-LAB`; nothing was exported except safe configuration and sanitized raster evidence.

## 13. Host-safe repository checks

The repository includes an inert 24-event fixture for parser and safety regression tests only. It is not the evidence source for the runtime claims.

```bash
python scripts/generate_synthetic_fixture.py
python scripts/validate_synthetic_fixture.py
python scripts/validate_repository.py
python -B -m unittest discover -s tests -v
```

These commands do not acquire, decode, or execute external content.
