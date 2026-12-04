# Security Home Lab: Wazuh Detection and Validation

A two-VM defensive security lab built to practice collecting endpoint logs, investigating alerts, and validating a custom detection rule. The project demonstrates a monitoring workflow from a controlled test event to an expanded alert in the Wazuh dashboard.

Four test cases were validated: an invalid-user SSH login, a baseline file modification, a custom critical-file alert, and an ordinary-file negative control. This is a foundational learning project, not a production security deployment.

I also documented a targeted Ubuntu security update and built a Python tool that summarizes exported Wazuh findings, with 17 automated tests and a sample Markdown report.

## Explore the project

- **Custom detection:** [Critical configuration change rule](detections/critical-config-change.xml).
- **Test record:** [Expected and observed results for all four tests](docs/test-results.md).
- **Investigation:** [Controlled critical-file change analysis](docs/investigation.md).
- **Vulnerability remediation:** [Brotli security-update case study](docs/brotli-security-update.md).
- **Python reporting:** [Wazuh CSV summary tool](docs/python-reporting.md)
- **Evidence:** [Captured lab screenshots](screenshots/).

## Architecture

The lab runs locally on an M1 Pro Mac using VMware Fusion. The monitoring server and endpoint are separate Ubuntu Server ARM64 virtual machines.

```text
Mac
├── Browser: view the Wazuh dashboard
├── Terminal: administer the lab and generate a controlled SSH test
│
└── VMware Fusion
    ├── soc-siem
    │   └── Wazuh manager, indexer, and dashboard
    │
    └── soc-endpoint
        ├── Ubuntu Server 24.04.5 LTS ARM64
        ├── Wazuh agent 4.14.9
        ├── SSH authentication logs
        └── Real-time file-integrity monitoring

soc-endpoint ── security events ──> soc-siem ── alerts ──> Mac browser
```

All test activity was directed at the lab endpoint. The agent was enrolled as `soc-endpoint`, ID `001`, and confirmed Active in the dashboard before detection tests.

## What I implemented

- **Central monitoring:** Installed the Wazuh central components on `soc-siem` and connected the endpoint agent.
- **SSH investigation:** Generated a controlled login attempt using the nonexistent username `soc-lab-invalid` and checked the matching event's username, source IP, and log message.
- **File-integrity monitoring:** Added `/opt/soc-lab-watch` to the endpoint's real-time monitoring configuration and waited for the initial scan to finish.
- **Custom prioritization:** Implemented a child of the built-in file-modification rule to raise the priority of changes to one mock critical configuration file.
- **Scope validation:** Tested both a matching critical-file edit and a nonmatching ordinary-file edit.

## Validated results

| Test | Observed alert | Supporting evidence | Result | Screenshot |
|---|---|---|---|---|
| SSH login with a nonexistent username | Rule `5710`, level `5` | Expanded event contained `soc-lab-invalid` and `Failed password for invalid user` | Passed | [SSH test evidence](screenshots/ssh-invalid-user-alert.png), [Rule ID evidence](screenshots/ssh-invalid-user-rule-id.png) |
| Critical-file edit before customization | Rule `550`, level `7` | Correct file path, real-time mode, changed hashes, size 0 → 29 bytes | Passed | [Baseline file-change evidence](screenshots/file-change-alert.png) |
| Critical-file edit after customization | Rule `100100`, level `10` | Custom description, correct path, modified event, size 29 → 60 bytes | Passed | [Custom-rule positive test](screenshots/custom-rule-positive.png) |
| Ordinary-file edit after customization | Rule `550`, level `7` | Ordinary-file event arrived without matching rule `100100`; size 0 → 34 bytes | Passed | [Ordinary-file negative control](screenshots/custom-rule-negative-control.png) |

The negative control is important because the ordinary-file change was observed by the monitoring system. An absence of a custom alert alone would not distinguish correct rule behavior from missing telemetry.

## Detection evidence

The positive test below shows the custom rule matching the mock critical file. The negative control shows the ordinary-file change arriving under built-in rule `550` instead.

![Positive test: critical-demo.conf modification triggered rule 100100 at level 10](screenshots/custom-rule-positive.png)

![Negative control: ordinary-demo.txt modification triggered built-in rule 550 at level 7](screenshots/custom-rule-negative-control.png)

## Setup approach

The monitoring server was installed using Wazuh's all-in-one installation assistant, and the Linux ARM64 agent was deployed to the endpoint using the dashboard-generated command. The official documentation describes both workflows. ([Wazuh quickstart](https://documentation.wazuh.com/current/quickstart.html), [Linux agent installation](https://documentation.wazuh.com/current/installation-guide/wazuh-agent/wazuh-agent-package-linux.html))

On `soc-endpoint`, I created two harmless test files before enabling monitoring:

```bash
sudo mkdir -p /opt/soc-lab-watch
sudo touch /opt/soc-lab-watch/critical-demo.conf
sudo touch /opt/soc-lab-watch/ordinary-demo.txt
```

I added the following entry inside the existing `<syscheck>` section in `/var/ossec/etc/ossec.conf`, restarted the agent, and confirmed that the initial scan finished and real-time monitoring started. Wazuh documents directory monitoring with the `realtime` attribute. ([Wazuh FIM settings](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/basic-settings.html))

```xml
<directories check_all="yes" realtime="yes">/opt/soc-lab-watch</directories>
```

## Custom detection

The following group was added to `/var/ossec/etc/rules/local_rules.xml` on `soc-siem`, separately from the existing example group. Wazuh's documented FIM rule pattern uses parent rule `550` and the `file` field to narrow modification detections. ([Wazuh FIM rule examples](https://documentation.wazuh.com/current/user-manual/capabilities/malware-detection/fim-threat-detection-rules.html))

```xml
<group name="soc_lab,">
  <rule id="100100" level="10">
    <if_sid>550</if_sid>
    <field name="file" type="pcre2">^/opt/soc-lab-watch/critical-demo\.conf$</field>
    <description>SOC lab: mock critical configuration file modified: $(file)</description>
    <group>configuration_change,</group>
  </rule>
</group>
```

- **Parent condition:** A file-modification event matches built-in rule `550`.
- **Path condition:** The file path is exactly `/opt/soc-lab-watch/critical-demo.conf`.
- **Output:** The matching event receives custom rule `100100` at level `10`.
- **Negative control:** A modification to `/opt/soc-lab-watch/ordinary-demo.txt` remains under the ordinary built-in modification rule.

The rule does not determine whether an edit was authorized or malicious. The higher level is a lab-specific prioritization choice, not a measured statement about business risk.

## Testing approach

The positive test appended a timestamped marker to the mock critical file. The negative control used a different existing file in the same monitored directory.

```bash
# Run on soc-endpoint: matching file
printf 'positive-test-%s\n' "$(date -u +%Y%m%dT%H%M%SZ)" | sudo tee -a /opt/soc-lab-watch/critical-demo.conf

# Run on soc-endpoint: nonmatching file
printf 'negative-control-%s\n' "$(date -u +%Y%m%dT%H%M%SZ)" | sudo tee -a /opt/soc-lab-watch/ordinary-demo.txt
```

I checked newly generated events in Threat Hunting rather than expecting earlier alerts to change. For the positive test, I filtered by `agent.name:"soc-endpoint" AND rule.id:"100100"`; for the negative control, I filtered by the ordinary file's path and checked which rule actually fired.

## Troubleshooting and lessons

- **Rule-group structure:** My first edit accidentally placed the custom outer `<group>` inside the existing example group. I corrected the file so the two outer groups were separate.
- **Validation before restart:** The recommended pre-restart check is `sudo /var/ossec/bin/wazuh-analysisd -t`, followed by checking manager status after applying a valid change. The analysis daemon's `-t` option tests its configuration. ([Wazuh configuration-test reference](https://documentation.wazuh.com/current/user-manual/reference/daemons/wazuh-analysisd.html))
- **Alert inspection:** I verified the actual username and file paths in expanded events rather than relying only on summary counts.
- **Evidence-based claims:** A failed login is not proof of a brute-force attack, and a file-modification alert is not proof of malicious activity or successful blocking.

## Limitations

- **Small test set:** One monitored endpoint and a small number of controlled events do not establish comprehensive coverage, production readiness, or a false-positive rate.
- **Authorized changes:** An approved edit to the mock critical file would also trigger the custom rule.
- **Narrow scope:** The custom rule covers modifications to one exact path, not every configuration file or all file additions and deletions.
- **Detection only:** No automatic containment or blocking was demonstrated.

## Repository contents

- `detections/`: Custom Wazuh rule for changes to a mock critical configuration file.
- `docs/`: Detection test results, investigation notes, the Brotli remediation case, and the Python reporting guide.
- `screenshots/`: [Active-agent evidence](screenshots/endpoint-active.png), detection tests, and package-remediation evidence.
- `wazuh_report.py`: Python tool for summarizing a Wazuh CSV export.
- `tests/test_wazuh_report.py`: Automated tests for the reporting tool.
- `reports/vulnerability-summary.md`: Sample report generated from a lab export. The raw CSV is not included.

Passwords, private keys, credential archives, and VM images are not project deliverables. Review the files and commit history before any public release; the evidence images intentionally retain lab hostnames and private IP addresses.

## Attribution

This was a guided learning project using Wazuh documentation and AI-assisted instructions and documentation drafting. Configuration and tests were performed in my own lab, and the results above were checked against captured Wazuh alerts.

Rules `5710` and `550` are built-in Wazuh detections, not original work by me. Rule `100100` is a simple lab-specific customization based on the documented parent-rule pattern.
