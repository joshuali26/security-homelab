# Vulnerability Remediation: Brotli Security Update

On October 28, 2026, I upgraded `libbrotli1` on my Ubuntu lab endpoint from `1.1.0-2build2` to `1.1.0-2ubuntu0.1` and verified the installed version afterward. The updated version matches Ubuntu's documented fix for CVE-2026-111497 on Ubuntu 24.04 LTS. ([Ubuntu security notice USN-8956-1](https://ubuntu.com/security/notices/USN-8956-1))

This is a vendor-advisory-based package-remediation case, not the closure of an observed Wazuh alert. Both the package-name and CVE-ID searches in Wazuh returned no matching records before the update.

## Environment and scope

| Item | Lab observation |
|---|---|
| Lab date | October 28, 2026 |
| Endpoint | `soc-endpoint`, Ubuntu Server 24.04.5 LTS, ARM64 |
| Monitoring server | `soc-siem`, running Wazuh central components |
| Updated binary package | `libbrotli1` |
| Installed version before change | `1.1.0-2build2` |
| Installed version after change | `1.1.0-2ubuntu0.1` |
| Change scope | One package upgraded; no packages newly installed or removed |

Only my own lab endpoint was modified. This change did not update the Linux kernel or resolve the separate kernel finding investigated earlier.

## Advisory validation

Ubuntu published USN-8956-1 on October 26, 2026 for CVE-2026-111497, describing a Brotli compressed-stream handling issue that could potentially cause denial of service or arbitrary code execution. The notice lists `libbrotli1` version `1.1.0-2ubuntu0.1` as the corrected package for Ubuntu 24.04 LTS. ([Ubuntu security notice USN-8956-1](https://ubuntu.com/security/notices/USN-8956-1))

My endpoint's refreshed APT package information offered that version as an upgrade from `1.1.0-2build2`. I selected a targeted package update rather than modifying unrelated packages or attempting to reproduce the vulnerability.

## Monitoring evidence before the update

The following queries were run in Wazuh's Vulnerability Detection Inventory:

```text
agent.name:"soc-endpoint" AND package.name:"libbrotli1"
```

```text
agent.name:"soc-endpoint" AND vulnerability.id:"CVE-2026-111497"
```

Both displayed `No results match your search criteria`. These observations establish only that no matching records were visible under those queries and dashboard filters at that time; the reason was not established, and no specific cause such as feed delay or package matching was confirmed.

The absence of a matching Wazuh record was not used as proof that the installed package was safe. The remediation decision relied on the observed installed version, the available update, and Ubuntu's advisory.

## Change and verification

### Record the installed version

I recorded the version before making the change:

```bash
dpkg-query -W -f='${Package}\t${Version}\n' libbrotli1
```

Observed result:

```text
libbrotli1    1.1.0-2build2
```

### Apply the targeted update

I ran:

```bash
sudo apt install --only-upgrade libbrotli1
```

The installation output showed one package upgraded, zero newly installed, zero removed, and zero left not upgraded. It showed `libbrotli1:arm64` being unpacked over the old version and configured at `1.1.0-2ubuntu0.1`.

### Verify the installed version and final checks

I repeated the version query after installation:

```bash
dpkg-query -W -f='${Package}\t${Version}\n' libbrotli1
```

Observed result:

```text
libbrotli1    1.1.0-2ubuntu0.1
```

I then checked for remaining package upgrades and the local Wazuh agent service state:

```bash
apt list --upgradable
systemctl is-active wazuh-agent
```

APT displayed `Listing... Done` without any package entries, and the Wazuh agent service returned `active`. The installation's post-update checks also reported no services requiring restart and no user sessions running outdated binaries; no reboot was performed as part of this recorded change.

On December 4, 2026, Wazuh’s software inventory showed `libbrotli1` at `1.1.0-2ubuntu0.1` on `soc-endpoint`, matching the version verified locally on Ubuntu.

## Evidence

| Screenshot | What it establishes |
|---|---|
| [Package-name search](../screenshots/brotli-wazuh-package-no-results.png) | No matching Wazuh inventory records under the package-name query and visible filters |
| [CVE-ID search](../screenshots/brotli-wazuh-cve-no-results.png) | No matching Wazuh inventory records under the CVE-ID query and visible filters |
| [Before-and-after update](../screenshots/brotli-update-before-after.png) | Original version, targeted installation, updated version, and post-install restart checks |
| [Final package and service checks](../screenshots/brotli-post-update-checks.png) | No listed APT upgrades and an active local Wazuh agent service |

## Outcome and limitations

- **Verified outcome:** The installed package changed to the Ubuntu-documented fixed version, with before-and-after terminal evidence.
- **Monitoring observation:** No matching Wazuh vulnerability record was observed before remediation. An alert disappearing or changing to resolved was therefore not demonstrated.
- **Service and inventory checks:** The local Wazuh agent service was active after the update. A later dashboard check confirmed the updated package version in Wazuh’s software inventory, not the closure of a vulnerability alert.
- **Package-update scope:** No pending APT upgrades were listed after this change. That does not establish that the endpoint has no remaining vulnerabilities.
- **Kernel scope:** The installer message that the running kernel appeared up to date is not a vulnerability-free certification; this Brotli update did not patch the kernel.
- **Testing boundary:** No exploit was run, and no successful attack, attack prevention, or comprehensive security assessment is claimed.
- **Assistance:** The workflow and documentation were developed with AI-assisted guidance. The commands were executed in my lab, and the results above reflect the captured output.

This case demonstrates a limited but complete package-remediation workflow: identify an available update, validate it against a vendor advisory, capture the initial state, apply a targeted change, and verify the installed version and local service state.
