# Security policy

## Reporting a vulnerability in this project

Please do **not** open a public issue. Use GitHub's private
[vulnerability reporting](https://github.com/guillaumemen/fortinet-security-monitor/security/advisories/new)
instead. You should get a first answer within 7 days.

Only the latest version on the `main` branch is supported.

## Vulnerabilities in Fortinet products

This project only relays public NVD data and is not affiliated with Fortinet.
Report vulnerabilities in Fortinet products to Fortinet's PSIRT: <https://www.fortiguard.com/psirt>.

## Keeping your secrets safe

Store `DISCORD_WEBHOOK`, `NOTIFY_URLS` and `NVD_API_KEY` as GitHub Actions secrets or in a local `.env`
file (ignored by git). If a webhook URL leaks, delete it in Discord and create a new one.
