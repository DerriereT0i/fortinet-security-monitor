# Security policy

## Reporting a vulnerability in this project

Please do **not** open a public issue. Use GitHub's private
[vulnerability reporting](https://github.com/DerriereT0i/fortinet-security-monitor/security/advisories/new)
instead. You should get a first answer within 7 days.

Only the latest version on the `main` branch is supported.

## Vulnerabilities in the products it watches

This project is not affiliated with any of the vendors it watches. It only relays public information: each
vendor's own security advisories (or the CVE records it publishes) as its main source, the NVD as a fallback, the
CISA KEV catalog, CVE.org records and FIRST EPSS scores.
Report a vulnerability in a product to its vendor. Their security pages:
[Fortinet PSIRT](https://www.fortiguard.com/psirt),
[Ubiquiti security bulletins](https://community.ui.com/releases?tags=security),
[Synology security advisories](https://www.synology.com/security/advisory),
[Palo Alto Networks](https://security.paloaltonetworks.com/),
[Stormshield](https://advisories.stormshield.eu/),
[Cisco](https://sec.cloudapps.cisco.com/security/center/publicationListing.x),
[Cohesity](https://github.com/cohesity/SecAdvisory),
[QNAP](https://www.qnap.com/en/security-advisories),
[Sophos](https://www.sophos.com/en-us/security-advisories),
[Citrix](https://support.citrix.com/securitybulletins),
[Check Point](https://www.checkpoint.com/security-report/),
[Zyxel](https://www.zyxel.com/global/en/support/security-advisories),
[WatchGuard](https://www.watchguard.com/wgrd-psirt/advisories),
[VMware by Broadcom](https://support.broadcom.com/web/ecx/security-advisory),
[Veeam](https://www.veeam.com/knowledge-base.html).

## Keeping your secrets safe

Store `DISCORD_WEBHOOK`, `NOTIFY_URLS`, `CALLMEBOT_PHONE`, `CALLMEBOT_APIKEY` and `NVD_API_KEY` as GitHub Actions secrets or in a local `.env`
file (ignored by git). If a webhook URL leaks, delete it in Discord and create a new one.
