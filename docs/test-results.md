# SOC Home Lab: Validated Test Results

Lab date: October 26, 2026.

## Summary

Built a two-VM Wazuh lab and validated endpoint log collection, SSH invalid-user detection, real-time file-integrity monitoring, and a custom path-specific detection. Four controlled test cases produced the expected alerts, including a negative control that arrived at the monitoring system without triggering the custom rule.

This record is based on expanded Wazuh alert screenshots and the endpoint's startup log. It documents the observed test results, not production readiness or attack prevention.

## Environment

| Component | Observed configuration |
|---|---|
| Host | M1 Pro Mac; VMware Fusion |
| Monitoring server | `soc-siem`, Ubuntu Server ARM64; Wazuh central components |
| Monitored endpoint | `soc-endpoint`, Ubuntu Server 24.04.5 LTS ARM64 |
| Endpoint agent | ID `001`, Wazuh version `4.14.9`, group `default`; dashboard status Active |
| Watched directory | `/opt/soc-lab-watch`, configured for real-time file-integrity monitoring |

The endpoint startup log confirmed connection to the manager, completion of the initial integrity scan, and activation of real-time monitoring before the file tests.

## Test results

| Test | Expected result | Observed evidence | Result |
|---|---|---|---|
| SSH login using a nonexistent username | Authentication-related alert for `soc-endpoint` | Expanded event showed `data.srcuser: soc-lab-invalid` and `Failed password for invalid user soc-lab-invalid`; rule `5710`, level `5` | Passed |
| Baseline edit to `critical-demo.conf` | Built-in file-modification alert | Exact file path, mode `realtime`, changed hashes, and size change from 0 to 29 bytes; rule `550`, level `7` | Passed |
| Edit to `critical-demo.conf` after custom rule deployment | Custom rule `100100`, level `10` | Exact file path, custom description and groups, `syscheck.event: modified`, and size change from 29 to 60 bytes; rule `100100`, level `10` | Passed |
| Edit to `ordinary-demo.txt` | Ordinary FIM modification alert, not custom rule `100100` | Exact ordinary-file path, mode `realtime`, and size change from 0 to 34 bytes; built-in rule `550`, level `7` | Passed |

For the negative control, the observed ordinary-file alert is important: it shows that monitoring received the change, rather than the absence of a custom alert merely reflecting a collection failure.

## Custom detection

The custom rule raises the priority of modification events for one mock critical configuration file. It follows Wazuh's documented pattern of using built-in modification rule `550` as a parent and matching the `file` field. ([Wazuh FIM rule examples](https://documentation.wazuh.com/current/user-manual/capabilities/malware-detection/fim-threat-detection-rules.html))

The rule is versioned separately as the [critical configuration change detection](../detections/critical-config-change.xml). Its exact-path condition is `^/opt/soc-lab-watch/critical-demo\.conf$`, and its configured alert level is `10`.

This group was added separately from the existing example group in the server's local rules file. The observed custom alert demonstrates that the rule was loaded and matched the positive test.

## Interpretation and limitations

- **Demonstrated:** Endpoint-to-dashboard event delivery, built-in SSH and FIM detections, custom-rule execution, and discrimination between one matching and one nonmatching file path.
- **Not demonstrated:** Attack blocking, malicious intent, production readiness, comprehensive detection coverage, or a measured false-positive rate.
- **Expected false positive:** An authorized modification to the exact mock critical-file path also triggers the custom rule.
- **Scope limitation:** The custom rule covers modification events for that exact path. It does not cover every configuration file, all file additions or deletions, or every way an attacker could alter a system.
- **Attribution:** Rules `5710` and `550` are built-in Wazuh detections. Rule `100100` is the lab-specific customization; do not claim authorship of the built-in rules.

## Captured evidence

The following screenshots were captured during testing and are stored in the repository's `screenshots` folder. Each entry opens the corresponding evidence image.

| Screenshot | Evidence |
|---|---|
| [Active endpoint](../screenshots/endpoint-active.png) | Agent `001`, `soc-endpoint`, Active status |
| [SSH invalid-user alert](../screenshots/ssh-invalid-user-alert.png) | Expanded SSH event containing the test username |
| [SSH rule ID and severity](../screenshots/ssh-invalid-user-rule-id.png) | Results table showing rule `5710`, level `5`, for the invalid-user SSH alerts |
| [Baseline file-change alert](../screenshots/file-change-alert.png) | Expanded baseline rule `550` event for the mock critical file |
| [Custom-rule positive test](../screenshots/custom-rule-positive.png) | Expanded rule `100100` event for the mock critical file |
| [Ordinary-file negative control](../screenshots/custom-rule-negative-control.png) | Expanded rule `550` event for the ordinary file |

Review screenshots and text for credentials and personal information before any public upload. No passwords or installation credential archives belong in the repository.

## Dashboard queries

For the positive test, the query used the endpoint name and custom rule ID:

```text
agent.name:"soc-endpoint" AND rule.id:"100100"
```

For the negative control, the query selected the ordinary file's path without preselecting a rule ID:

```text
agent.name:"soc-endpoint" AND syscheck.path:"/opt/soc-lab-watch/ordinary-demo.txt"
```

Inspect the rule that actually fired for the ordinary file rather than filtering for the expected rule in advance. When reviewing historical results, select a time range that includes the original test events.

The [file-change investigation](investigation.md) explains the evidence assessment and disposition. Return to the [project overview](../README.md) for the architecture and setup.
