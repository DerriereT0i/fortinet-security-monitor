# Security Monitor

[![Tests](https://github.com/DerriereT0i/fortinet-security-monitor/actions/workflows/tests.yml/badge.svg)](https://github.com/DerriereT0i/fortinet-security-monitor/actions/workflows/tests.yml)
[![CodeQL](https://github.com/DerriereT0i/fortinet-security-monitor/actions/workflows/codeql.yml/badge.svg)](https://github.com/DerriereT0i/fortinet-security-monitor/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/DerriereT0i/fortinet-security-monitor/badge)](https://scorecard.dev/viewer/?uri=github.com/DerriereT0i/fortinet-security-monitor)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17346/badge)](https://www.bestpractices.dev/projects/17346)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A small Python bot that watches the **official security advisories of the vendors you use** and tells you when
a new vulnerability affects your equipment: **Check Point** (Quantum gateways and management…), **Cisco** (IOS,
IOS XE, NX-OS, ASA, FTD, ISE, Meraki…), **Citrix** (NetScaler ADC and Gateway, Workspace app…), **Cohesity**
(DataProtect, NetBackup…), **Fortinet** (FortiOS, FortiGate, FortiProxy, FortiWeb…), **MikroTik** (RouterOS, CHR,
SwOS…), **Palo Alto Networks** (PAN-OS,
GlobalProtect, Prisma Access…), **QNAP** (QTS, QuTS hero, apps…), **Sophos** (Sophos Firewall, SD-RED, Intercept
X…), **Stormshield** (SNS firewalls, SMC…), **Synology** (DSM, SRM, BeeStation, packages), **Ubiquiti UniFi** (UniFi
Network, UniFi OS, Dream Machines, gateways…), **Veeam** (Backup & Replication, agents…), **VMware by Broadcom**
(ESXi, vCenter, Workstation…), **WatchGuard** (Firebox Fireware OS, endpoint…) and **Zyxel** (USG FLEX, ATP,
switches, access points…).
It sends an alert to
**Discord**, **WhatsApp**, e-mail, Telegram, ntfy, Slack, Teams, Home Assistant and many more.
It runs for free on a GitHub Actions schedule, in Docker, or as a Python command.

**📘 [Step-by-step setup guide](https://derrieret0i.github.io/fortinet-security-monitor/en/setup.html)
· [Guide en français](https://derrieret0i.github.io/fortinet-security-monitor/fr/setup.html)
· [Configurator](https://derrieret0i.github.io/fortinet-security-monitor/configurator.html)** (fill in a form, copy the settings)

> **Not affiliated with any of the vendors it watches.** This is an independent community project. Check Point and
> Quantum are trademarks of Check Point Software Technologies Ltd.; Cisco, IOS, Meraki and other product names are
> trademarks of Cisco Systems, Inc.; Citrix and NetScaler are trademarks of Cloud Software Group, Inc.; Cohesity and
> NetBackup are trademarks of Cohesity, Inc.; Fortinet, FortiGate, FortiOS and other product names are trademarks of
> Fortinet, Inc.; MikroTik and RouterOS are trademarks of SIA Mikrotīkls; Palo Alto Networks, PAN-OS, GlobalProtect, Prisma and Cortex are trademarks of Palo Alto Networks,
> Inc.; QNAP, QTS and QuTS hero are trademarks of QNAP Systems, Inc.; Sophos is a trademark of Sophos Ltd.;
> Stormshield is a trademark of Stormshield SAS; Synology, DSM and other product names are trademarks of Synology
> Inc.; Ubiquiti, UniFi and other product names are trademarks of Ubiquiti Inc.; Veeam is a trademark of Veeam
> Software; VMware, ESXi and vCenter are trademarks of Broadcom Inc.; WatchGuard, Firebox and Fireware are trademarks
> of WatchGuard Technologies, Inc.; Zyxel is a trademark of Zyxel Communications Corp. Always check the official
> [Check Point advisories](https://support.checkpoint.com/),
> [Cisco security advisories](https://sec.cloudapps.cisco.com/security/center/publicationListing.x),
> [Citrix security bulletins](https://support.citrix.com/securitybulletins),
> [Cohesity security advisories](https://github.com/cohesity/SecAdvisory),
> [FortiGuard PSIRT advisories](https://www.fortiguard.com/psirt),
> [MikroTik security advisories](https://mikrotik.com/supportsec/security),
> [Palo Alto Networks security advisories](https://security.paloaltonetworks.com/),
> [QNAP security advisories](https://www.qnap.com/en/security-advisories),
> [Sophos security advisories](https://www.sophos.com/en-us/security-advisories),
> [Stormshield security advisories](https://advisories.stormshield.eu/),
> [Synology security advisories](https://www.synology.com/security/advisory),
> [Ubiquiti security bulletins](https://community.ui.com/releases?tags=security),
> [Veeam security bulletins](https://www.veeam.com/knowledge-base.html),
> [VMware security advisories](https://support.broadcom.com/web/ecx/security-advisory),
> [WatchGuard PSIRT advisories](https://www.watchguard.com/wgrd-psirt/advisories) or
> [Zyxel security advisories](https://www.zyxel.com/global/en/support/security-advisories) before acting.

## Features

- Reads each vendor's own feed, so alerts arrive the day the vendor publishes, with the CVSS score and the exact
  affected versions. No waiting for NVD. Pick your vendors with `VENDORS` (for example `VENDORS=unifi,synology`):
  - **Check Point** (`checkpoint`): CVE records (see below), grouped by `sk…` article, with the affected releases
    and Jumbo Hotfix takes.
  - **Cisco** (`cisco`): the PSIRT feed and the machine-readable CSAF file of each advisory, with the exact list of
    affected releases of each product, CVSS, CVEs and, when the advisory has one, its "First Fixed Release" table.
    Optionally, the free Cisco openVuln API gives the first fixed release of your IOS, IOS XE, NX-OS, ASA, FTD, FMC
    or FXOS version.
  - **Citrix** (`citrix`), with NetScaler: CVE records (see below; the Citrix support portal has no public feed),
    grouped by security bulletin (`CTX…`), with the affected versions, the fixed builds and the CVSS 4.0 score.
  - **Cohesity** (`cohesity`): the public advisories repository of Cohesity on GitHub, NetBackup included, with the
    affected products and versions, the fixed versions, CVSS (4.0 when given) and CVEs.
  - **Fortinet** (`fortinet`): the FortiGuard PSIRT feed and its machine-readable CSAF advisories.
  - **MikroTik** (`mikrotik`): the security advisories feed, with the fixed RouterOS release of each branch (stable,
    long-term, v6) as MikroTik writes it, and the CVSS score of the CVE records (MikroTik gives none).
  - **Palo Alto Networks** (`paloalto`): the official security advisories list (JSON), with the affected versions of
    each branch, the fixed hotfix of each maintenance release (`11.1.4-h7`), each platform of the GlobalProtect app,
    CVSS 4.0 and CVEs.
  - **QNAP** (`qnap`): the official advisories list and each advisory page, with the affected operating systems
    (QTS, QuTS hero, QuTScloud) and apps, the fixed version of each release line, QNAP's severity and CVEs.
  - **Sophos** (`sophos`): the security advisories feed and each advisory page, with Sophos's severity, CVEs, the
    affected products (and branch, such as Sophos Firewall v23.0) and the fix as Sophos describes it.
  - **Stormshield** (`stormshield`): the security advisories feed and each advisory page, with the affected
    products (SNS, SMC…) and versions, the fixed version of each branch, CVSS score and vector, and CVEs.
  - **Synology** (`synology`): the Product Security Advisory feed and each advisory page, with the affected systems
    and packages, the fixed version of each branch, CVSS and CVEs.
  - **Ubiquiti UniFi** (`unifi`): the official Security Advisory Bulletins feed, with the affected products and
    versions, the fixed version, CVSS and CVEs of each issue.
  - **Veeam** (`veeam`): CVE records (see below) published through HackerOne that point to a Veeam KB article.
  - **VMware** (`vmware`, alias `broadcom`): CVE records (see below) that point to a Broadcom security advisory.
  - **WatchGuard** (`watchguard`): CVE records (see below), grouped by advisory, with the affected versions.
  - **Zyxel** (`zyxel`): CVE records (see below), grouped by Zyxel advisory, with the affected firmware versions.

  *CVE records*: Check Point, Citrix, Veeam, VMware, WatchGuard and Zyxel publish no public advisory feed, so the bot
  reads the CVE records each of them publishes as CVE Numbering Authority (NVD, then CVE.org), one alert per
  advisory of the vendor.
- Falls back to the [NVD](https://nvd.nist.gov/) API if a vendor's feed is unreachable (or use both with `SOURCES`).
- Filters by product, minimum severity and **your installed versions** (e.g. only alerts that affect FortiOS 7.4.3).
- **CISA KEV** flag (known exploited vulnerability), read directly from CISA: a new alert when an already
  notified CVE is later added to the catalog, and an alert for any CVE of a watched vendor newly added to it.
- **EPSS** score: the probability that the CVE is exploited in the next 30 days ([FIRST](https://www.first.org/epss/)).
- Direct link to the vendor's advisory when NVD references it.
- Discord embeds, plus any of the [100+ services supported by Apprise](https://github.com/caronc/apprise/wiki).
- Each CVE is announced once; notified CVEs are stored in `seen_cves.json`.
- Quiet by default: you only get a message when a vulnerability is detected (optional "scan OK" heartbeat).

Example alert (fictitious data):

```
FortiGuard PSIRT · FG-IR-99-001
🔴 CRITICAL · FortiOS — Heap overflow in sslvpn
⚠️ ACTIVELY EXPLOITED (CISA KEV) — CISA fix deadline 2099-01-30

A heap-based buffer overflow in FortiOS SSL-VPN may allow ...

👉 What to do: Upgrade FortiOS 7.4.1 → 7.4.3 or later
CVSS 9.8 / 10      EPSS 50.0%      Published 2099-01-08
Your version: ⚠️ FortiOS 7.4.1 affected
Links: FortiGuard advisory · NVD
```

Alerts can be in English or French (`ALERT_LANGUAGE=fr`). When Fortinet publishes many advisories at once
(its monthly release), you get **one summary message** instead of a flood; exploited ones still get their own alert.

## Quick start with GitHub Actions

1. **Fork** this repository (or use it as a template).
2. In Discord, create a webhook: *Server settings → Integrations → Webhooks → New webhook*, then copy its URL.
3. In your fork, go to *Settings → Secrets and variables → Actions* and add:
   - secret `DISCORD_WEBHOOK`: the webhook URL, and/or secret `NOTIFY_URLS` for other services;
   - secret `NVD_API_KEY`: a free [NVD API key](https://nvd.nist.gov/developers/request-an-api-key) (optional);
   - variables (optional) from the table below, for example `MIN_SEVERITY=HIGH` or `INSTALLED_VERSIONS=FortiOS=7.4.3`.
4. Nothing to reset: the bot keeps its memory of notified advisories on a separate `monitor-state` branch,
   created on the first run (your fork starts empty).
5. Open the *Actions* tab, enable workflows, and run **Security advisory monitor** once by hand.

The workflow then runs twice a day (06:00 and 11:00 UTC; GitHub may start scheduled jobs late)
and saves its memory (`seen_cves.json`) on the `monitor-state` branch, so `main` stays protected.

## Running with Docker

```bash
cp .env.example .env     # then edit .env
docker compose up -d     # scans every 6 hours, state kept in a Docker volume
docker compose logs -f
```

## Running with Python

Requires Python 3.10 or newer.

```bash
pip install "security-monitor[apprise] @ git+https://github.com/DerriereT0i/fortinet-security-monitor"
export DISCORD_WEBHOOK="https://discord.com/api/webhooks/..."   # your own webhook
security-monitor
```

Try it without sending anything:

```bash
DRY_RUN=true DAYS_BACK=7 SEEN_FILE=/tmp/seen.json security-monitor
```

Check your settings (nothing is fetched or sent, no secret is printed), or print the version:

```bash
security-monitor --check
security-monitor --version
```

## Configuration

All settings are environment variables. See [`.env.example`](.env.example) for a commented example.

| Variable | Default | Description |
|---|---|---|
| `DISCORD_WEBHOOK` | *(empty)* | Discord webhook URL. |
| `NOTIFY_URLS` | *(empty)* | Space or comma separated [Apprise URLs](https://github.com/caronc/apprise/wiki), e.g. `mailtos://user:pass@example.com` or `ntfy://my-topic`. Needs the `apprise` extra (included in Docker and GitHub Actions). |
| `VENDORS` | `fortinet` | Vendors to watch, comma-separated: `checkpoint` (alias `check point`), `cisco`, `citrix` (alias `netscaler`), `cohesity`, `fortinet`, `mikrotik`, `paloalto` (alias `palo alto`), `qnap`, `sophos`, `stormshield`, `synology`, `unifi` (alias `ubiquiti`), `veeam`, `vmware` (alias `broadcom`), `watchguard`, `zyxel`. For example `fortinet,unifi,synology`. |
| `SOURCES` | `vendor` | `vendor` (each vendor's own feed: Cisco, Cohesity, FortiGuard PSIRT, MikroTik, Palo Alto Networks, QNAP, Sophos, Stormshield and Synology advisories, Ubiquiti bulletins; Check Point, Citrix, Veeam, VMware, WatchGuard and Zyxel CVE records), `nvd`, or `vendor,nvd`. NVD is used automatically for a vendor whose feed fails. `fortiguard` is still accepted as a synonym of `vendor`. |
| `CALLMEBOT_PHONE` / `CALLMEBOT_APIKEY` | *(empty)* | WhatsApp through the free [CallMeBot](https://www.callmebot.com/blog/free-api-whatsapp-messages/) gateway: your number in international format and the key CallMeBot sent you. |
| `NVD_API_KEY` | *(empty)* | Optional NVD API key (higher rate limit). |
| `CISCO_CLIENT_ID` / `CISCO_CLIENT_SECRET` | *(empty)* | Optional, Cisco only: credentials of the free [Cisco PSIRT openVuln API](https://developer.cisco.com/psirt/), to get the first fixed release of your IOS, IOS XE, NX-OS, ASA, FTD, FMC or FXOS version. Keep them as secrets. |
| `WATCHED_PRODUCTS` | every Check Point, Citrix and Cohesity product; main Cisco network and security products; main Fortinet products; every MikroTik product; Palo Alto Networks products except Idira; every QNAP, Sophos, Stormshield, Synology, UniFi, Veeam, VMware, WatchGuard and Zyxel product | Comma-separated names matched against the advisory products, description and CPE data. Each name applies to its own vendor (`FortiGate` to Fortinet, `UniFi Network Application` or `UDM-Pro` to UniFi); a vendor with no name in the list keeps its defaults. A name that belongs to no known vendor (e.g. `SSL-VPN`, or a Synology package such as `Media Server`) applies to every vendor, in addition to their own names or defaults. |
| `INSTALLED_VERSIONS` | *(empty)* | e.g. `FortiOS=7.4.3,UniFi Network Application=9.0.114,UDM-Pro=5.1.20,DSM=7.2.2-72806-3,PAN-OS=11.1.4-h7,SNS=4.8.12,IOS XE=17.9.4a,NetBackup=11.0.0.1,QTS=5.2.11.3661,NetScaler ADC=14.1-47.40,Fireware OS=12.11.5,VMware ESXi=8.0.3m,RouterOS=7.24.1` (`FortiGate` is accepted as FortiOS, `CHR` as RouterOS, `UniFi Network` as UniFi Network Application, `Panorama` as PAN-OS, `Stormshield Network Security` as SNS, `Veritas NetBackup` as NetBackup). A version is numbers separated by dots, optionally followed by one or two parts after hyphens (a build, an update number, or a hotfix such as `-h7`); Cisco releases are written as Cisco writes them (`17.9.4a`, `15.2(4)M3`, `X15.5.3`, `3.3 Patch 5`). Advisories whose affected versions exclude yours are skipped; advisories without version data are still notified. |
| `MIN_SEVERITY` | `LOW` | Lowest severity to notify: `LOW`, `MEDIUM`, `HIGH` or `CRITICAL`. Known exploited (KEV) vulnerabilities are always notified. |
| `DAYS_BACK` | `3` | Look-back window in days (1 to 120). |
| `NOTIFY_UNSCORED` | `false` | Also notify CVEs not scored yet. When `false`, they are retried on later runs. |
| `EPSS` | `true` | Add the EPSS score to alerts. |
| `ALERT_LANGUAGE` | `en` | Language of the alerts: `en` or `fr` (advisory descriptions stay as Fortinet wrote them). |
| `DIGEST_THRESHOLD` | `5` | Above this number of new advisories in one run, send one summary message. `0` = always one message per advisory. |
| `SEND_OK_MESSAGE` | `false` | Also send a "scan OK" message when nothing new is found (a heartbeat). By default you only get a message when a vulnerability is detected. |
| `SEEN_FILE` | `seen_cves.json` | File that stores notified CVEs. |
| `SEEN_RETENTION_DAYS` | `365` | Notified IDs older than this many days are removed from `SEEN_FILE`, so it stays small. `0` keeps everything. Must be greater than `DAYS_BACK`. |
| `INTERVAL_MINUTES` | `0` | `0` runs once; any other value scans in a loop (Docker default: 360). |
| `DRY_RUN` | `false` | Print alerts instead of sending them. |

At least one channel (`DISCORD_WEBHOOK`, `NOTIFY_URLS` or CallMeBot) is required, unless `DRY_RUN=true`.
Exit codes: `0` success, `1` every source failed or a notification error, `2` invalid configuration.

### Check Point

Add `checkpoint` to `VENDORS`. Check Point is read from the CVE records it publishes itself as CVE Numbering Authority (NVD, then CVE.org), on the day the
CVE is published, like Citrix. Products are named as in the records, with the brand:
`Check Point Quantum Security Gateway`, `Check Point Quantum Security Management`, `Check Point Harmony Endpoint`…
Write the release and the Jumbo Hotfix take with a hyphen: `Check Point Quantum Security Gateway=R81.20-99` (release
R81.20, take 99; `R82.20` alone when no Jumbo Hotfix is installed). The alert links the `sk` article of the advisory.
By default every Check Point product is watched.

### Cisco

Add `cisco` to `VENDORS` (for example `VENDORS=fortinet,cisco`). Each advisory gives one alert, with its Cisco ID
(`cisco-sa-asaftd-vpn-rce-r4rHZ4QV`). Advance notifications and informational notices are skipped, and so are the
updates of advisories first published before the look-back window (Cisco republishes old advisories when it adds
products).

- **Versions are compared with the exact list of affected releases** that Cisco publishes in each advisory, so write
  the release as Cisco does, as shown by `show version`: `IOS XE=17.9.4a`, `IOS=15.2(4)M3`, `NX-OS=10.3(4a)`,
  `ASA=9.18.4.5`, `FTD=7.4.1.1`, `ISE=3.3 Patch 5` (`3.3.0 Patch 5` and `3.3.0 p5` are the same), `Expressway=X15.5.3`.
- Short names are accepted for the main software: `IOS`, `IOS XE`, `IOS XR`, `NX-OS`, `ASA`, `FTD`, `FMC`, `FXOS`,
  `ISE`, `Secure Client` (or `AnyConnect`), `Cisco Expressway`. Other products take the name used in the advisories
  (`Cisco Catalyst SD-WAN Manager`, `Cisco Meraki MX Firmware`…).
- **Fixed releases**: when the advisory has a "First Fixed Release" table (ISE, Expressway, SD-WAN…), the alert gives
  the fix of your branch. For IOS, IOS XE, NX-OS, ASA, FTD, FMC and FXOS, Cisco gives fixed releases only through its
  [Software Checker](https://sec.cloudapps.cisco.com/security/center/softwarechecker.x) or the free
  [openVuln API](https://developer.cisco.com/psirt/): register an application there (a free Cisco account is enough)
  and set `CISCO_CLIENT_ID` and `CISCO_CLIENT_SECRET`; the bot then asks the API for the first fixed release of each
  of these versions in `INSTALLED_VERSIONS`.
- By default the main network and security products are watched: IOS, IOS XE, IOS XR, NX-OS, ASA, Firepower and
  Secure Firewall, FXOS, ISE, Secure Client and AnyConnect, Meraki, SD-WAN, Catalyst Center, Wireless LAN
  Controller, Small Business, Expressway, Unified Communications Manager and Secure Email. Name other products in
  `WATCHED_PRODUCTS` (for example `Webex`, `Unified Contact Center`).

### Citrix (with NetScaler)

Add `citrix` to `VENDORS` (for example `VENDORS=fortinet,citrix`). Citrix's security bulletins are on its support
portal, which has no public feed. The bot therefore reads the CVE records that Citrix publishes itself, as CVE
Numbering Authority: the NVD lists the CVEs Citrix published during the look-back window, and each CVE.org record
gives the affected versions and builds as Citrix wrote them. CVEs that point to the same bulletin give one alert,
named after the bulletin (`CTX694788`).

- NetScaler: write the release and build shown by `show version`, with a hyphen: `NetScaler ADC=14.1-47.40`,
  `NetScaler Gateway=13.1-59.18` (`Citrix ADC` and `Citrix Gateway` are accepted).
- Other products use the names of the CVE records: `Citrix Workspace app for Windows=2603.10`, `Citrix UniconOS`,
  `Citrix SecurAccess Client`…
- The NVD is queried once per run for Citrix (twice when it falls back to the keyword search): set `NVD_API_KEY` if
  you watch several vendors that rely on it. By default every Citrix product is watched.

### Cohesity (with NetBackup)

Add `cohesity` to `VENDORS` (for example `VENDORS=fortinet,cohesity`). Cohesity publishes its public advisories in
the [cohesity/SecAdvisory](https://github.com/cohesity/SecAdvisory) repository on GitHub; the bot reads the commit
feed of that repository to find new advisory files (`COH-2026-0002`, or a CVE number for older ones), so it is not
subject to the GitHub API rate limit. Each advisory gives one alert; a later update of an advisory is not
announced again.

- Products: `NetBackup` (also `Veritas NetBackup`), `NetBackup Flex Appliance`, `NetBackup Flex OS`, `Cohesity
  DataPlatform` (also `DataProtect`), `Cohesity Linux Agent`… with their versions, for example
  `INSTALLED_VERSIONS=NetBackup=11.0.0.1,DataProtect=7.1.2_u3`.
- CISA KEV entries under the former name "Veritas" are covered, and the NVD fallback searches both "cohesity"
  and "netbackup".
- By default every Cohesity product is watched. Backup Exec, InfoScale and Enterprise Vault, which went to Arctera
  rather than Cohesity, are not covered.

### MikroTik

Add `mikrotik` to `VENDORS` (for example `VENDORS=fortinet,mikrotik`). The bot reads MikroTik's security
advisories feed, one alert per advisory (an advisory that gathers several CVEs gives one alert). Write the RouterOS
version shown in *System → Packages* or by `/system resource print`: `RouterOS=7.24.1` (`CHR`, `RouterBOARD` and
`MikroTik RouterOS` are accepted names). MikroTik writes its fixes in words ("v7 stable - fixed, since 7.25.1",
"7.23.3 (long-term)", "Fixed in 7.24.2, 7.23.4 and 6.49.21"): the bot keeps the latest fix of each branch, and a
version below the lowest fixed branch of its major version is treated as affected. Beta and release-candidate
builds are not compared. MikroTik gives no severity: the alert uses the CVSS score of the CVE records on CVE.org
(when there is none yet, see `NOTIFY_UNSCORED`). By default every MikroTik product (RouterOS, SwOS, WinBox, The
Dude) is watched.

### Palo Alto Networks

Add `paloalto` to `VENDORS` (for example `VENDORS=fortinet,paloalto`). Each advisory gives one alert, with its ID
(`CVE-2026-0343`, or `PAN-SA-2026-0016` for bulletins without a CVE of their own). Informational bulletins and
"Portfolio Status" advisories in which no product is affected are skipped.

- **PAN-OS** (firewalls and Panorama): give the version shown on the dashboard, hotfix included:
  `PAN-OS=11.1.4-h7`. `Panorama` is accepted as a name for PAN-OS.
- **GlobalProtect app**: `GlobalProtect=6.3.3-h4` (also written `GlobalProtect App`).
- Other products use the name of the advisories: `Prisma Access Agent`, `Cortex XDR Agent`, `Prisma Browser`…
- By default the network and security products are watched (PAN-OS, GlobalProtect, Prisma Access, Prisma Browser,
  Prisma SD-WAN, Prisma Cloud, Cloud NGFW, Cortex XDR, XSOAR and XSIAM, Expedition, WildFire, User-ID Credential
  Agent). The **Idira** privileged access products (former CyberArk) are only watched when you name them in
  `WATCHED_PRODUCTS`, for example `Idira PAM Self-Hosted`.

### QNAP

Add `qnap` to `VENDORS` (for example `VENDORS=synology,qnap`). Each advisory gives one alert, with its QNAP ID
(`QSA-26-18`). Advisories in which QNAP states that its products are not affected are skipped.

- Operating systems: give the version shown in *Control Panel → System → Firmware Update*, without the build date:
  `QTS=5.2.11.3661`, `QuTS hero=h5.2.11.3661` (with its `h`), `QuTScloud=c5.2.9.3661`.
- Apps: their name and the version shown in the App Center, for example `QuMagie=2.9.0`, `Hybrid Backup Sync=25.1.4`.
- QNAP rarely gives a CVSS score: the alert uses QNAP's level (Critical, Important = high, Moderate = medium, Low) or
  the CVSS score written in the summary. By default every QNAP product is watched.

### Sophos

Add `sophos` to `VENDORS` (for example `VENDORS=fortinet,sophos`). Each advisory gives one alert, with its Sophos ID
(`sophos-sa-20261102-linux-kernel-tcp`). Advisories in which Sophos lists no affected product, and updates of
advisories first published before the look-back window, are skipped; services hosted and already fixed by Sophos are
left out.

- Products use their Sophos names: `Sophos Firewall` (also `SFOS`), `Sophos UTM` (also `SG UTM`), `Sophos Intercept X`…
  Sophos gives versions only as branches ("Sophos Firewall v23.0"): `INSTALLED_VERSIONS=Sophos Firewall=23.0.0.371`
  is then compared with that branch.
- Sophos fixes are hotfixes and pattern updates described in words: the "What to do" line quotes that text.
- Sophos's "Informational" level, used for third-party flaws it has assessed, is treated as low when a Sophos product
  is listed as affected. By default every Sophos product is watched.

### Stormshield

Add `stormshield` to `VENDORS` (for example `VENDORS=fortinet,stormshield`). Each advisory gives one alert, with an
ID such as `STORM-2026-020`. Advisories in which Stormshield states that none of its products is affected (news
about a third-party flaw) are skipped.

- Use the short names of the product lines: `SNS` (Stormshield Network Security firewalls), `SMC` (Stormshield
  Management Center), `SES` (Endpoint Security), `SDS` (Data Security), `Stormshield VPN Client`… The long names are accepted
  too. For example `INSTALLED_VERSIONS=SNS=4.8.12,SMC=3.9.2`.
- The SNS version is shown on the dashboard of the administration interface, or in the CLI with `SYSTEM VERSION`.
- By default every Stormshield product is watched.

### Synology

Add `synology` to `VENDORS` (for example `VENDORS=fortinet,synology`, or `VENDORS=synology` alone). Each advisory
gives one alert, with an ID such as `Synology-SA-26:24`. Advisories in which Synology states that none of its
products is affected are skipped.

- **Systems** (`DSM`, `SRM`, `BeeStation OS`, `DSMUC`…): give the full version shown in *Control Panel → Info Center*,
  with the update number after a hyphen: "DSM 7.2.2-72806 Update 3" is written `DSM=7.2.2-72806-3`.
- **Packages**: give the name used in the advisories and the version shown in *Package Center*, for example
  `Hyper Backup=4.1.0-3718` or `Synology Photos=1.7.1-10015`.
- `WATCHED_PRODUCTS` takes the same names (`DSM`, `Synology Photos`…). By default every Synology product is watched.

### Ubiquiti UniFi

Add `VENDORS=fortinet,unifi` (or `VENDORS=unifi` alone). Each Ubiquiti bulletin is split into one alert per group
of affected products, with an ID such as `UI-SAB-073`. Bulletins that name a device family ("Dream Machines",
"Cloud Gateways", "Cloud Keys"…) also match its models, so `INSTALLED_VERSIONS=UDM-Pro=5.1.20` works for them.
Use the names of the bulletins: application names (`UniFi Network Application`, `UniFi Protect Application`,
`UniFi Access Application`…) for the self-hosted or console applications, the model (`UDM-Pro`, `UCG-Max`…) with its
UniFi OS version for consoles and gateways.

### Veeam

Add `veeam` to `VENDORS`. Veeam publishes its CVEs through HackerOne's CVE Numbering Authority; the bot keeps those
that name Veeam and point to a Veeam KB article, one alert per article (`KB4934`). Write
`Veeam Backup & Replication=12.3.2.4165` (also `VBR`), `Veeam Agent for Microsoft Windows=…`. By default every Veeam
product is watched.

### VMware by Broadcom

Add `vmware` (or `broadcom`) to `VENDORS`. VMware is read from the CVE records it publishes itself as CVE Numbering Authority (NVD, then CVE.org), on the day the
CVE is published, like Citrix. VMware's CVE Numbering Authority also publishes Spring,
Salt and Cloud Foundry CVEs; only the records that point to a Broadcom security advisory are kept, and the CVEs of one
advisory give one alert (`Broadcom-SA-39626`). Write versions with the update letter as a third number: ESXi 8.0
Update 3m is `VMware ESXi=8.0.3m`, vCenter 8.0 U3n is `vCenter=8.0.3n`, 9.x releases as shown (`9.1.2.0`). `ESXi`,
`ESX`, `vCenter Server` and `VMware Workstation Pro` are accepted names. KEV entries under "Broadcom" are covered.
By default every VMware product is watched.

### WatchGuard

Add `watchguard` to `VENDORS`. WatchGuard is read from the CVE records it publishes itself as CVE Numbering Authority (NVD, then CVE.org), on the day the
CVE is published, like Citrix. Write `Fireware OS=12.11.5` (or `2026.1`),
`WatchGuard Endpoint Security=…`, `WatchGuard Agent=…`. WatchGuard publishes one advisory per CVE. By default every
WatchGuard product is watched.

### Zyxel

Add `zyxel` to `VENDORS`. Zyxel is read from the CVE records it publishes itself as CVE Numbering Authority (NVD, then CVE.org), on the day the
CVE is published, like Citrix. Zyxel's records list each model with its firmware: write the model with the
brand and the firmware version as Zyxel writes it, for example `Zyxel GS1900-24E=2.90(AAHK.2)C0` or
`Zyxel USG FLEX 100=5.38(ABUH.0)`. CVEs of one advisory give one alert. By default every Zyxel product is watched.

## Development

```bash
git clone https://github.com/DerriereT0i/fortinet-security-monitor.git
cd fortinet-security-monitor
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
ruff check .
mypy
pytest --cov
```

Tests use fake NVD, EPSS and Discord responses; they never call the network.

## Limits

- FortiGuard advisories about third-party components (Java, NGINX…) often list no affected Fortinet
  product yet: they are skipped unless you add the component name to `WATCHED_PRODUCTS`.
- When the NVD fallback is used, version data (CPE) is often missing on recent CVEs: the version
  filter then cannot decide and the CVE is notified anyway. For UniFi CVEs, which usually have no CPE data,
  products and versions are read from the description when it names them.
- Ubiquiti bulletins give one upper bound per release channel ("10.1.85 and earlier", "9.0.114 and earlier"):
  an installed version of an older channel that already has its fix can still be reported as affected; the
  "What to do" line then gives the right fixed version.
- Synology advisories list packages per system version ("X for DSM 7.2: upgrade to 3.2.1-1259") without saying which
  package versions run on which system: a package version is compared with the fix of its own major.minor branch,
  or with the next fix when its branch has none. When Synology ships the same package release with one build per
  system version, the highest build is used, so a package already fixed on an older system can still be reported.
  A version older than every branch listed in an advisory, or of a branch missing between two listed ones, is
  treated as affected. Synology publishes no CVSS-based severity: the alert uses the highest CVSS score of the advisory, and
  Synology's own level (Critical, Important, Moderate, Low) when there is no score. An advisory updated later
  (for example when a fix is released) is not announced again.
- Palo Alto Networks lists one fixed hotfix per maintenance release ("< 12.1.4-h16, < 12.1.7-h16"): a release between
  two of them (12.1.5) is treated as affected until the next listed fix, as the advisory's solution table says. The
  severity is the CVSS 4.0 base severity, not Palo Alto's own "threat" severity, which also weighs exploit
  maturity. For the GlobalProtect app, an installed version is compared with the ranges of every platform
  (Windows, macOS, Linux…): give the version of the platform you use. Fixes that depend on a content update rather
  than a software version (some Cortex XDR advisories) are not read: the alert sends you to the advisory. The bot reads
  the 200 latest advisories, more than a year of publications.
- Stormshield's feed lists only its 10 latest advisories: with a long `DAYS_BACK`, older advisories of the window
  are not read (the bot warns about it). The severity is the CVSS base score; the "overall" score of the advisory
  (an environmental score) and Stormshield's own level are not used. When an advisory lists only fixed versions,
  every older version of each branch is treated as affected.
- Cisco's feed lists its 50 latest publications, updates included: with a long `DAYS_BACK` in a busy month, older
  advisories of the window may not be read (the bot warns about it). An installed Cisco release is compared with the
  exact list of affected releases of the advisory: a release written differently from Cisco's own spelling (for
  example `17.9.4` for `17.9.4a`) is reported as not affected. Without the openVuln API, the IOS, IOS XE, NX-OS, ASA
  and FTD alerts send you to the advisory for the fixed release.
- Cohesity publishes few public advisories; advisories that are only on its customer support portal (sign-in
  required) are not read, nor are those still on Veritas's former site. When an advisory gives several upper bounds
  ("6.8.1_u4 and below, 7.0.1 and below"), each one is read as the bound of its own branch.
- QNAP lists one line per release ("QTS 5.2.11 and earlier → 5.2.11.3661", "QuTS hero h5.3.x → h6.0.2.3656"):
  a version older than the line is treated as affected, and a release line fixed only in a newer branch is affected
  as a whole. An advisory updated later (for example when a fix is released) is not announced again.
- Sophos's feed lists its 10 latest advisories, and Sophos gives no machine-readable version data: without a
  branch in the products table, every version of the product is treated as affected. An advisory published while
  Sophos is still reviewing its products is skipped; if Sophos later adds an affected product, the update is read
  only while the first publication is still in the look-back window.
- Citrix, Check Point, Zyxel, WatchGuard, VMware and Veeam are announced when the CVE is published, usually the
  day of the bulletin. A CVE record that gives several "before X" bounds for one product (one per release stream,
  such as Current Release and LTSR) is read as one bound per release line; Workspace app streams whose numbers
  overlap cannot be told apart.
- With `SEEN_RETENTION_DAYS`, an ID is forgotten after the retention period. The NVD source searches by
  last-modified date, so with `SOURCES=nvd` (or the NVD fallback) a CVE that NVD modifies after it was forgotten
  is announced again. Set `SEEN_RETENTION_DAYS=0` to keep everything.
- EPSS and KEV are informative signals, not a risk assessment of your own network.
- Without an API key the NVD allows about 5 requests per 30 seconds; the script waits between pages.

## Contributing and security

Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md), the
[code of conduct](CODE_OF_CONDUCT.md) and issues labelled *good first issue*.
To report a vulnerability in this project, see [SECURITY.md](SECURITY.md).
Changes are listed in the [changelog](CHANGELOG.md).

## License

[MIT](LICENSE)
