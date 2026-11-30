# Security policy

## Reporting a vulnerability in this project

Please do **not** open a public issue. Use GitHub's private
[vulnerability reporting](https://github.com/DerriereT0i/fortinet-security-monitor/security/advisories/new)
instead. You should get a first answer within 7 days.

Only the latest version on the `main` branch is supported.

## Vulnerabilities in Fortinet products

This project is not affiliated with Fortinet. It only relays public information: Fortinet's own
FortiGuard PSIRT advisories (RSS feed and CSAF files) as its main source, the NVD as a fallback, the CISA KEV
catalog, CVE.org records and FIRST EPSS scores.
Report vulnerabilities in Fortinet products to Fortinet's PSIRT: <https://www.fortiguard.com/psirt>.

## Keeping your secrets safe

Store `DISCORD_WEBHOOK`, `NOTIFY_URLS`, `CALLMEBOT_PHONE`, `CALLMEBOT_APIKEY` and `NVD_API_KEY` as GitHub Actions secrets or in a local `.env`
file (ignored by git). If a webhook URL leaks, delete it in Discord and create a new one.
