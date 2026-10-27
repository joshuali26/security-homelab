# Investigation: Controlled Critical Configuration File Change

Lab date: October 26, 2026.

## Executive summary

A controlled edit to `/opt/soc-lab-watch/critical-demo.conf` on `soc-endpoint` generated custom Wazuh rule `100100` at level `10`. The alert showed a real-time modification and size increasing from 29 to 60 bytes.

An ordinary-file edit produced built-in rule `550` at level `7`, not the custom rule. The detection distinguished the two tested paths; this does not establish malicious activity, attack prevention, or production readiness.

## Objective and scope

The objective was to prioritize changes to one mock critical file. Tests used harmless text markers on the lab endpoint, not a real application configuration or malware.

The Wazuh server was `soc-siem`; the Ubuntu Server ARM64 endpoint was `soc-endpoint`, agent `001`, confirmed Active before testing.

## Detection logic

The rule uses built-in parent `550` and an exact `file`-field match, following Wazuh's documented FIM customization pattern. ([Wazuh FIM rule examples](https://documentation.wazuh.com/current/user-manual/capabilities/malware-detection/fim-threat-detection-rules.html))

| Condition | Value |
|---|---|
| Parent rule | `550` |
| Required path expression | `^/opt/soc-lab-watch/critical-demo\.conf$` |
| Custom rule | `100100` |
| Configured level | `10` |
| Expected description | `SOC lab: mock critical configuration file modified: /opt/soc-lab-watch/critical-demo.conf` |

The rule is stored as the [critical configuration change detection](../detections/critical-config-change.xml). Its higher level is a lab-specific priority, not a finding of maliciousness.

## Investigation sequence

The sequence below follows the recorded test order. It is not a precise, timestamped forensic timeline.

| Stage | Action and evidence |
|---|---|
| Establish monitoring | The endpoint startup log confirmed monitoring of `/opt/soc-lab-watch`, completion of the initial FIM scan, and activation of real-time monitoring. |
| Validate the baseline | An initial edit to the mock critical file generated built-in rule `550`; the expanded event showed a size change from 0 to 29 bytes. |
| Apply the customization | The custom rule was placed in its own outer group in the server's local rules file, correcting an earlier nested-group edit. |
| Run the positive test | Appended a timestamped marker to the critical file. The expanded alert showed rule `100100`, level `10`, the exact path, and size 29 → 60 bytes. |
| Run the negative control | Appended a different marker to `ordinary-demo.txt`. The expanded alert showed the ordinary-file path, size 0 → 34 bytes, and rule `550`, level `7`. |

## Evidence assessment

- **Correct endpoint:** Both test alerts identified agent `001`, `soc-endpoint`.
- **Correct event:** The positive alert showed `syscheck.event: modified` and the expected critical-file path.
- **Observed change:** The positive event reported changes to size, modification time, MD5, SHA-1, and SHA-256 attributes.
- **Custom rule execution:** The positive alert contained rule `100100`, the custom description, and the `soc_lab` and `configuration_change` groups.
- **Negative-control delivery:** The ordinary-file event appeared in the dashboard under built-in rule `550`, showing that collection worked without the custom rule matching that tested path.

The ordinary-file query selected its path without preselecting a rule ID. This avoided hiding a possible custom-rule match.

## Disposition and response

Disposition: expected, authorized lab activity; the positive test and negative control passed.

No containment action was included in the test workflow. Blocking, malware identification, and compromise were not demonstrated.

For an unexpected real-world alert, investigate approval, changed content, the responsible user or process, and related activity before deciding on escalation. Those questions were outside this validation.

## Limitations and follow-up

- **Authorization:** An approved edit to this file would also trigger the rule.
- **Coverage:** Only modifications to one exact path are covered, not every configuration file or additions and deletions.
- **Sample size:** Two test cases do not measure a false-positive rate or prove exhaustive coverage.
- **Attribution:** Reviewed evidence establishes the change and rule match, not complete user/process attribution.
- **Follow-up:** Add neighboring-filename, creation/deletion, repeated-edit, and approved-change test cases.

## Supporting evidence

The supporting screenshots are saved in the repository. They document the baseline, positive test, and negative control:

- **Baseline:** [Built-in file-change alert](../screenshots/file-change-alert.png).
- **Positive test:** [Custom critical-file alert](../screenshots/custom-rule-positive.png).
- **Negative control:** [Ordinary-file alert](../screenshots/custom-rule-negative-control.png).

The broader [four-test record](test-results.md) includes the separate SSH validation. That SSH test is not treated as part of a malicious incident.
