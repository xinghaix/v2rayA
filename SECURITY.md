# Security Policy

## Supported Versions

This repository is a maintained fork of [v2rayA/v2rayA](https://github.com/v2rayA/v2rayA) following the `vX.Y.Z-N` release numbering scheme. Security fixes are provided for the latest release series only.

| Version | Supported |
| --- | --- |
| Latest `v2.5.x-*` release | Yes |
| Older releases | No |

## Reporting a Vulnerability

**Do not report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

Please report vulnerabilities privately using GitHub Private Vulnerability Reporting:

- https://github.com/xinghaix/v2rayA/security/advisories/new

If the vulnerability also affects upstream [v2rayA/v2rayA](https://github.com/v2rayA/v2rayA), please include that in your report so disclosure can be coordinated with upstream maintainers.

### What to Include

- Affected version / image digest and deployment mode (Docker, Linux host, transparent proxy type).
- Clear reproduction steps or a minimal proof of concept.
- Expected impact (privilege escalation, authentication bypass, arbitrary command execution, firewall bypass, secret exposure, etc.).

### Response Expectations

- Initial acknowledgement: within 72 hours.
- Status update and remediation plan: within 7 days after confirmation.
- Coordinated disclosure: after a patched release and updated container image are published.

## Security Model Notes

- Running v2rayA in transparent proxy mode (or Docker with `--privileged --network=host`) grants elevated host networking privileges.
- Keep the Web UI (`:2017`) bound to localhost or trusted LAN interfaces, never expose it unencrypted to the public internet, and use a strong account password.
- Hook scripts (`--transparent-hook`, `--core-hook`, custom TUN route scripts) execute with the service's privileges and must only be writable by trusted administrators.
