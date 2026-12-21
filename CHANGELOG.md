# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [semantic versioning](https://semver.org/).

## [Unreleased]

## [2.2.0] - 2026-12-21

### Added
- **MikroTik support** as an optional vendor: `VENDORS=mikrotik`. Reads MikroTik's official security advisories feed,
  one alert per advisory (an advisory gathering several CVEs gives one alert). The fixed RouterOS release of each
  branch is read from MikroTik's own words ("v7 stable - fixed, since 7.25.1", "7.23.3 (long-term)", "Fixed in
  7.24.2, 7.23.4 and 6.49.21", "versions before 7.21"); the latest fix of each branch is kept, and a version below
  the lowest fixed branch of its major version is affected. MikroTik gives no severity: the highest CVSS score of
  the CVE.org records of the advisory is used, and their RouterOS ranges when the text names no fix. Products:
  RouterOS (`CHR`, `RouterBOARD` accepted), SwOS, WinBox, The Dude, all watched by default. NVD (keyword
  `mikrotik`) as fallback, CISA KEV entries under "MikroTik". Configurator and setup guides updated.

### Changed
- Vendors are listed in alphabetical order everywhere: the configurator, the README (one section per vendor), the
  setup guides and the `VENDORS` error message. Fortinet stays the default vendor when `VENDORS` is not set; alerts
  still follow the order written in `VENDORS`.
- The configurator ticks Fortinet, the default vendor, when it opens.

## [2.1.0] - 2026-12-21

Twelve new vendors, each with its affected versions, fixed versions, severity, CVEs, CISA KEV entries and NVD
fallback, its documentation and its products in the configurator.

### Added
- **Palo Alto Networks support** as an optional vendor: `VENDORS=paloalto` (alias `palo alto`). Reads the official
  security advisories list (JSON) of security.paloaltonetworks.com: affected versions of each branch, fixed hotfix of
  each maintenance release (`< 12.1.4-h16, < 12.1.7-h16`), each platform of the GlobalProtect app, fixes announced
  with an ETA, CVSS 4.0 base score and CVEs. One alert per advisory (`CVE-…` or `PAN-SA-…`); informational bulletins
  and "Portfolio Status" advisories in which no product is affected are skipped. By default every network and
  security product is watched, the Idira privileged access products only when named. CISA KEV entries of vendor
  "Palo Alto Networks" and the NVD fallback are covered too.
- **Stormshield support** as an optional vendor: `VENDORS=stormshield`. Reads Stormshield's security advisories
  feed and each advisory page: affected products (SNS, SMC, SES…) and versions, fixed version of each branch, CVSS
  base score and vector, CVEs. One alert per advisory (`STORM-2026-020`); advisories in which no Stormshield product
  is affected are skipped. Short names (`SNS`, `SMC`) and long names are accepted. NVD fallback and CISA KEV covered.
- **Cisco support** as an optional vendor: `VENDORS=cisco`. Reads the Cisco PSIRT feed and the CSAF file of each
  advisory: exact list of affected releases of each product (IOS, IOS XE, NX-OS, ASA, FTD, ISE, Expressway…), CVSS
  score and vector, CVEs, first publication date, and the "First Fixed Release" table when there is one. Advance
  notifications, informational notices and updates of older advisories are skipped. Releases are compared as Cisco
  writes them (`17.9.4a`, `15.2(4)M3`, `3.3 Patch 5`). Optional `CISCO_CLIENT_ID` / `CISCO_CLIENT_SECRET` (free
  Cisco PSIRT openVuln API) add the first fixed release of IOS, IOS XE, NX-OS, ASA, FTD, FMC and FXOS versions.
  NVD fallback and CISA KEV covered.
- **Cohesity support** (NetBackup included) as an optional vendor: `VENDORS=cohesity`. Reads the commit feed of
  Cohesity's public advisories repository on GitHub (no API rate limit) and each new advisory file, in both its
  layouts: affected products and versions, fixed versions, CVSS (4.0 when given) and vector, CVEs. CISA KEV entries
  under the former name "Veritas" are covered; the NVD fallback searches "cohesity" and "netbackup".
- **QNAP support** as an optional vendor: `VENDORS=qnap`. Reads QNAP's official advisories list and each advisory
  page: affected operating systems (QTS, QuTS hero, QuTScloud) and apps, fixed version of each release line, QNAP's
  severity (or the CVSS score of the summary) and CVEs. Advisories in which no QNAP product is affected are skipped.
- **Sophos support** as an optional vendor: `VENDORS=sophos`. Reads Sophos's security advisories feed (severity,
  CVEs, first publication date) and each advisory page: overview, affected products and branches, fixes as Sophos
  describes them (hotfixes), quoted in the "What to do" line. Advisories with no affected Sophos product, updates of
  older advisories and services already fixed by Sophos are left out.
- **Citrix support** (NetScaler included) as an optional vendor: `VENDORS=citrix`. Citrix has no public feed: the
  bot reads the CVE records that Citrix publishes as CVE Numbering Authority (NVD filtered on Citrix's source
  identifier, then CVE.org), grouped into one alert per security bulletin (`CTX…`), with the affected versions and
  NetScaler builds (`14.1-47.46`) as Citrix wrote them and the CVSS 4.0 score. This source (`fetch_cna`) can serve
  any vendor that is a CVE Numbering Authority.
- **Check Point, Zyxel and WatchGuard support** as optional vendors (`checkpoint`, `zyxel`, `watchguard`), read
  from the CVE records each of them publishes as CVE Numbering Authority: Check Point Jumbo Hotfix takes
  (`R81.20-99`) and `sk` articles, Zyxel firmware versions per model (`2.90(AAHK.2)C0`) grouped by advisory, with a
  title taken from the advisory address when the records have none, WatchGuard Fireware OS ranges.
- **VMware by Broadcom and Veeam support** as optional vendors (`vmware`, alias `broadcom`; `veeam`), from their CVE
  records: VMware records that point to a Broadcom advisory (Spring and Salt records left out), releases such as
  "ESXi80U3m-25926933" or "8.0 U3n" read as 8.0.3m and 8.0.3n; Veeam records published through HackerOne that point
  to a Veeam KB article. CISA KEV entries under "Broadcom" are covered.
- A range "up to X included" includes the builds of X (12.3.2.4165 is up to 12.3.2).
- `INSTALLED_VERSIONS` accepts NetScaler releases (`NetScaler ADC=14.1-47.40`).
- A vendor can have several CISA KEV names and several NVD keywords.
- Versions with a final letter (`6.1.1c`) or a Cohesity update number (`6.8.1_u4`) are compared correctly.
- `INSTALLED_VERSIONS` accepts PAN-OS hotfixes (`PAN-OS=11.1.4-h7`); `Panorama` is read as PAN-OS and
  `GlobalProtect` as the GlobalProtect app.

### Changed
- `WATCHED_PRODUCTS` names are looked for in the advisory text as whole words: `IOS` no longer matches
  "scenarios", nor `ASA` "Pasadena".
- The "What to do" line without an installed version gives one line per product branch, with its latest fix.
  With an installed version outside every affected range, it no longer suggests an upgrade.

## [2.0.0] - 2026-12-21

### Added
- **Synology support** as an optional vendor: `VENDORS=fortinet,synology` (or any combination with `unifi`). Reads
  Synology's Product Security Advisory feed and each advisory page: affected systems and packages, fixed version of
  each branch, CVSS score and vector, CVEs. One alert per advisory (IDs such as `Synology-SA-26:24`); advisories in
  which Synology states that none of its products is affected are skipped. CISA KEV entries of vendor Synology and
  the NVD fallback are covered too.
- `INSTALLED_VERSIONS` accepts versions with hyphens, as Synology writes them (`DSM=7.2.2-72806-3`,
  `Hyper Backup=4.1.0-3718`).
- Help site and configurator: Synology as a vendor, with its products and versions. Fuzzing extended to the
  Synology parsers.
- `security-monitor --check` validates the configuration and prints a summary without any secret (nothing is
  fetched or sent; exit code `0` valid, `2` invalid). `--version` prints the version.
- `SEEN_RETENTION_DAYS` (default `365`): notified IDs older than this are removed from `seen_cves.json`, so the
  file no longer grows forever. `0` keeps everything; the value must be greater than `DAYS_BACK`. IDs stored
  without a date (old file format) get the date of the first run and expire one retention period later.
  The configurator has the matching field.
- Tests run on Python 3.10 to 3.15, with a minimum test coverage and type checking (mypy).

### Changed
- **The project is now called "Security Monitor"**: Fortinet was the first vendor, it is now one of three.
  **Breaking for Python and Docker Compose installs**: the command `fortinet-monitor` is now `security-monitor`,
  the Python package `fortinet-security-monitor` is now `security-monitor`, and the service of `docker-compose.yml`
  is `security-monitor` (so `docker compose run --rm security-monitor --check`). The scheduled GitHub workflow is
  named "Security advisory monitor". Settings, the state file and the alerts themselves do not change, and a fork
  that runs on GitHub Actions needs no change.
- **Configurator redesigned**: the four steps on the left, a live preview of the alert and your settings on the
  right (below on a phone); vendors and apps as tiles, product choices for every vendor (not only Fortinet), advanced settings folded, each problem shown under its field,
  secrets masked until you ask to see them, and a light/dark theme button. No vendor comes first any more: the page
  is titled "Security Monitor", none of the three vendors is ticked when it opens, and the help site and the
  configurator share a colour that belongs to no vendor. It still is a single offline file and produces the same
  settings as before for the same choices.
- The signature at the bottom of Discord alerts names the vendor of the advisory ("Fortinet Security Monitor",
  "Ubiquiti Security Monitor", "Synology Security Monitor") instead of always "Fortinet Security Monitor".

### Fixed
- **No more duplicate alerts when one channel fails**: if Discord delivers and Apprise or WhatsApp fails (or the
  other way round), the advisory is remembered and only the failed channel is retried on the next run, while the
  advisory is still in the look-back window. Before, every channel received the alert again.
- `seen_cves.json` is written in one step (temporary file, then rename), so a crash can no longer leave it
  half-written. An unreadable file is set aside as `seen_cves.json.corrupt` and the bot starts again from an empty
  memory instead of failing on every run.
- Loop mode (Docker): an unexpected error in one scan no longer stops the container; the next scan runs as planned.
- A malformed CVSS score, CISA KEV catalog, CVE.org record or NVD item no longer stops the run: the bad entry is
  skipped with a warning.
- Two advisories of a vendor that share the same CVEs (for example one per product) are now both announced; before,
  the second one was dropped silently. A CVE already announced from NVD still silences the vendor advisory for it.
- A `WATCHED_PRODUCTS` list that names only another vendor's products plus a name matching no vendor no longer
  replaces a vendor's default products with that name.
- The "What to do" line picks the lowest fixed version above the installed one when a branch lists several.
- Discord messages are retried on HTTP 5xx errors, and the EPSS lookup is retried like the other sources.
- Cleaning the HTML of an advisory now takes linear time: a malformed page with a long run of `<` characters
  could make one scan very slow.

### Security
- No known vulnerability is fixed in this release, so there is no CVE to report.
  The new Synology source is read over HTTPS only, like every other source, and the address of each advisory page
  is built from the advisory number, never taken from the feed.

## [1.3.0] - 2026-12-20

### Added
- **Ubiquiti UniFi support** as an optional second vendor: `VENDORS=fortinet,unifi` (or `unifi`, alias `ubiquiti`).
  Reads Ubiquiti's official Security Advisory Bulletins feed with rule-based parsing: affected products and version
  ranges (including release channels, device lists and device families such as "Dream Machines"), fixed versions,
  CVSS score and vector, CVEs. One alert per bulletin and group of affected products (IDs such as `UI-SAB-073`).
- `INSTALLED_VERSIONS` and the "What to do" line work for UniFi applications and devices
  (e.g. `UniFi Network Application=9.0.114`, `UDM-Pro=5.1.20`).
- CISA KEV entries of vendor Ubiquiti; NVD fallback for UniFi, with products and versions read from the description
  when the NVD record has no CPE data.
- `VENDORS` setting and a vendor registry: each vendor brings its own feed, NVD keyword, KEV name and default products.
  `WATCHED_PRODUCTS` entries apply to their own vendor; a vendor with no entry keeps its defaults.
- Fuzzing extended to the UniFi bulletin parsers.
- Help site and configurator: vendor choice and UniFi products and versions.
- OpenSSF Best Practices badge (passing level) in the README.

### Changed
- `SOURCES` now takes `vendor` (each vendor's own feed) and `nvd`; `fortiguard` is still accepted as a synonym
  of `vendor`. Default behaviour is unchanged: Fortinet only, from FortiGuard.
- The scheduled bot stores `seen_cves.json` on a dedicated `monitor-state` branch instead of committing to `main`,
  so `main` can require pull requests and passing checks. Forks start with an empty memory automatically.

### Security
- No known vulnerability is fixed in this release, so there is no CVE to report.
  The new Ubiquiti source is read over HTTPS only, like every other source.

## [1.2.0] - 2026-12-01

### Added
- **FortiGuard PSIRT as the main source**: Fortinet's RSS feed and machine-readable CSAF advisories. Alerts arrive
  the day Fortinet publishes, one alert per advisory with all its CVEs, CVSS and exact affected version ranges.
- **NVD as a fallback**: used automatically when FortiGuard is unreachable, or alongside it with `SOURCES=fortiguard,nvd`.
- **CISA KEV read directly from CISA**: exploited vulnerabilities are flagged, bypass `MIN_SEVERITY`, and Fortinet
  CVEs newly added to the catalog are alerted even if they are old (details from CVE.org).
- **New alert layout**: readable title (severity, product, advisory title), a **"What to do"** line with the fixed
  version for your branch (from Fortinet's remediation data), exploited banner, one-line scores and links.
- Alerts in English or French (`ALERT_LANGUAGE`), and one summary message when many advisories arrive at once
  (`DIGEST_THRESHOLD`, default 5); exploited ones keep their own alert.
- **WhatsApp** notifications through the CallMeBot gateway (`CALLMEBOT_PHONE`, `CALLMEBOT_APIKEY`).
- Markdown formatting for Apprise channels (HTML e-mail, Telegram, ntfy…) and WhatsApp bold text.
- **Help site** on GitHub Pages: step-by-step installation and usage guides in English and French for every
  channel (WhatsApp, Telegram, ntfy, e-mail, Discord, Slack, Teams, Home Assistant, Signal) and an offline configurator.
- `FortiGate` accepted as an alias of FortiOS in `INSTALLED_VERSIONS`.
- Fuzzing of the version-range and text parsers with Atheris, run in CI (PR #4).

### Changed
- **Quiet by default**: `SEND_OK_MESSAGE` now defaults to `false`; a message is sent only when a vulnerability is detected.
- New dependency: `defusedxml` (safe XML parsing of the RSS feed).
- Repository links point to `DerriereT0i/fortinet-security-monitor` (the account was renamed).

### Fixed
- HTTP requests (FortiGuard, NVD, CVE.org, CISA) are retried up to 3 times on timeouts, connection errors and
  HTTP 403/429/5xx, with a 60 s timeout.
- A malformed advisory with a huge version number no longer stops the whole run (PR #4).

### Security
- Minimum `requests` version raised to 2.33.0 (PR #3) to exclude releases affected by CVE-2024-47081,
  CVE-2024-35195 and CVE-2026-25645. The affected code paths are not used by this project (it never disables
  certificate verification and does not rely on `.netrc` credentials); the floor makes sure vulnerable
  releases cannot be installed.
- Dependencies installed from hash-pinned requirement files (`--require-hashes`) in CI, the monitor workflow
  and the Docker image (PR #4).
- Workflow token read-only by default (`permissions: contents: read`); only the monitor job may write, to commit
  `seen_cves.json` (PR #3).
- Docker base image pinned by digest (PR #3).
- Error messages never include the Discord webhook URL, the WhatsApp number or the CallMeBot key.

## [1.1.0] - 2026-11-30

### Added
- CISA KEV flag in alerts, and a second alert when an already notified CVE becomes known exploited.
- FIRST EPSS exploitation probability in alerts (`EPSS=false` to disable).
- Direct link to the FortiGuard PSIRT advisory when NVD references it.
- Notifications to e-mail, Slack, Teams, Telegram, ntfy, Matrix, Home Assistant and more through Apprise (`NOTIFY_URLS`).
- Installed-version filter (`INSTALLED_VERSIONS=FortiOS=7.4.3`) based on NVD CPE version ranges.
- pip package with the `fortinet-monitor` command, Docker image, docker-compose file and loop mode (`INTERVAL_MINUTES`).
- Dependabot, CodeQL, OpenSSF Scorecard, actions pinned by commit SHA, Docker build in CI.
- Issue and pull request templates, code of conduct, this changelog.

### Changed
- `seen_cves.json` now stores the notification date and KEV status of each CVE (the old list format is still read).

## [1.0.0] - 2026-11-30

### Added
- MIT license, README, contributing and security policies, example configuration.
- Configuration through environment variables, `DRY_RUN` mode, optional NVD API key.
- pytest suite and GitHub Actions CI (ruff + pytest).

### Fixed
- Affected products were never read (NVD 2.0 CPE structure).
- CVEs scored by NVD more than 3 days after publication were never notified (search now uses the last-modified date, with pagination).
- "Scan OK" was posted even when the NVD request failed.
- Discord rate limits (HTTP 429) are now retried; a missing webhook gives a clear error.
