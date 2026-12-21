---
layout: default
lang: en
title: Setup guide
description: Step-by-step setup of Security Monitor on GitHub Actions, Docker or Python, with every notification app.
---

# Setup guide
{:.no_toc}

This guide takes you from zero to your first alert. Count 10 to 15 minutes.
Prefer filling in a form? The [configurator](../configurator.html) writes the settings for you.
*[Version française](../fr/setup.html)*

* TOC
{:toc}

## 1. How it works

Twice a day (or at the interval you choose), the bot:

1. reads **the security advisories of the vendors you chose**: Fortinet (FortiGuard PSIRT feed and its
   machine-readable CSAF files), Cisco, Cohesity, MikroTik, Palo Alto Networks, QNAP, Sophos, Stormshield and Synology
   (security advisories), Ubiquiti (security bulletins for UniFi), and the CVE records that Check Point, Citrix,
   Veeam, VMware, WatchGuard and Zyxel publish;
   if a feed is unreachable it falls back to the NVD database;
2. keeps only the advisories about **your products**, **your versions** and the **severity** you chose;
3. adds two signals: **known exploited** (CISA KEV catalog) and **EPSS**, the probability of exploitation in the next 30 days;
4. sends **one message per new advisory** to your apps, and remembers it so it is never sent twice;
5. sends a new alert if an advisory you already received is later reported as exploited.

By default it stays silent when there is nothing new.

## 2. Choose where it runs

| Option | For whom | Cost | Reaches apps on your home network (Home Assistant, Signal server)? |
|---|---|---|---|
| **A. GitHub Actions** (recommended) | Everyone with a GitHub account | Free | No, only internet services |
| **B. Docker** | You have a NAS, a Raspberry Pi or a server | Free | Yes |
| **C. Python** | You want to test or develop | Free | Yes |

### A. GitHub Actions

1. Sign in to GitHub and open the [repository](https://github.com/DerriereT0i/fortinet-security-monitor).
   Click **Fork**, then **Create fork**.
2. In your fork, open the **Actions** tab and click **I understand my workflows, go ahead and enable them**.
3. Nothing to reset: the bot remembers what it already sent on a separate `monitor-state` branch,
   created on its first run. Your fork starts with an empty memory.
4. Go to **Settings → Secrets and variables → Actions**.
   - **Secrets** tab: the private values (webhook URLs, tokens, phone numbers). See [section 4](#4-connect-your-notification-app).
   - **Variables** tab: the settings (products, versions, severity). See [section 3](#3-choose-what-you-watch).
5. Back in **Actions**, choose **Security advisory monitor** → **Run workflow**. Open the run to read its log.
6. Done: the workflow now runs every day at 06:00 and 11:00 UTC (GitHub may start it a few minutes late).

> Secrets are never shown again once saved, and GitHub hides them in logs.

### B. Docker

```bash
git clone https://github.com/DerriereT0i/fortinet-security-monitor.git
cd fortinet-security-monitor
cp .env.example .env          # then edit .env with the values of sections 3 and 4
docker compose up -d          # scans every 6 hours; state kept in a Docker volume
docker compose logs -f        # read the log
```

Change the interval with `INTERVAL_MINUTES` in `docker-compose.yml`.

### C. Python

```bash
pip install "security-monitor[apprise] @ git+https://github.com/DerriereT0i/fortinet-security-monitor"
export DISCORD_WEBHOOK="https://discord.com/api/webhooks/..."   # or another channel, see section 4
security-monitor
```

On Windows PowerShell use `$env:DISCORD_WEBHOOK="..."` instead of `export`.

## 3. Choose what you watch

Set these as **Variables** on GitHub, or in your `.env` file.

| Setting | Example | What it does |
|---|---|---|
| `VENDORS` | `fortinet,unifi` | Vendors you use, comma-separated: `checkpoint`, `cisco`, `citrix`, `cohesity`, `fortinet` (default), `mikrotik`, `paloalto`, `qnap`, `sophos`, `stormshield`, `synology`, `unifi`, `veeam`, `vmware`, `watchguard`, `zyxel`. |
| `WATCHED_PRODUCTS` | `FortiOS,FortiGate,FortiClient` | Products you care about. Default: every Check Point, Citrix and Cohesity product, the main Cisco network and security products, the main Fortinet products, every MikroTik product, the Palo Alto Networks products except Idira, and every QNAP, Sophos, Stormshield, Synology, UniFi, Veeam, VMware, WatchGuard and Zyxel product. Each name counts for its own vendor. |
| `INSTALLED_VERSIONS` | `FortiOS=7.4.3,UDM-Pro=5.1.20` | Your versions. An advisory that does not affect them is skipped. |
| `MIN_SEVERITY` | `HIGH` | `LOW`, `MEDIUM`, `HIGH` or `CRITICAL`. Exploited vulnerabilities (KEV) are always sent. |
| `ALERT_LANGUAGE` | `fr` | Language of the alerts: `en` (default) or `fr`. |
| `DIGEST_THRESHOLD` | `5` | Above this many new advisories at once, one summary message instead of one per advisory (`0` = never). |
| `SEEN_RETENTION_DAYS` | `365` | Notified IDs older than this many days are forgotten, so the memory file stays small (`0` = keep everything; must be greater than `DAYS_BACK`). |
| `SEND_OK_MESSAGE` | `false` | `true` adds a "scan OK" message when nothing is new (a heartbeat). |

Each alert tells you **what to do**: with your version set, it gives the exact fixed version for your
branch (for example *Upgrade FortiOS 7.4.3 → 7.4.13 or later*).

**Finding your version.** On a FortiGate, the version is on the dashboard (*System Information → Firmware*),
or in the CLI with `get system status`. A FortiGate runs **FortiOS**: write `FortiOS=7.4.3`
(`FortiGate=7.4.3` is also accepted). Same idea for FortiManager, FortiAnalyzer, FortiProxy, FortiWeb…

**Check Point.** Add `checkpoint` to `VENDORS`. Write the release and the Jumbo Hotfix take:
`Check Point Quantum Security Gateway=R81.20-99`.

**Cisco.** Add `cisco` to `VENDORS` (for example `VENDORS=fortinet,cisco`). Write each release exactly as Cisco does,
as shown by `show version`: `IOS XE=17.9.4a`, `IOS=15.2(4)M3`, `NX-OS=10.3(4a)`, `ASA=9.18.4.5`, `FTD=7.4.1.1`,
`ISE=3.3 Patch 5`. The bot compares it with the exact list of affected releases of each advisory. To get the fixed
release of IOS, IOS XE, NX-OS, ASA, FTD, FMC and FXOS, register a free application on the
[Cisco PSIRT openVuln API](https://developer.cisco.com/psirt/) and add its two keys as secrets `CISCO_CLIENT_ID` and
`CISCO_CLIENT_SECRET` (optional: without them, the alert sends you to the advisory).

**Citrix.** Add `citrix` to `VENDORS` (for example `VENDORS=fortinet,citrix`). For NetScaler, write the release and
build shown by `show version` with a hyphen: `NetScaler ADC=14.1-47.40`, `NetScaler Gateway=13.1-59.18`.

**Cohesity.** Add `cohesity` to `VENDORS` (for example `VENDORS=fortinet,cohesity`). NetBackup is included (Cohesity
bought it from Veritas): write `NetBackup=11.0.0.1`, `DataProtect=7.1.2_u3` (Cohesity DataPlatform)… The bot reads
the public advisories that Cohesity publishes on GitHub.

**MikroTik.** Add `mikrotik` to `VENDORS` (for example `VENDORS=fortinet,mikrotik`). Write the RouterOS version
shown in *System → Packages* or by `/system resource print`: `RouterOS=7.24.1` (a CHR or a RouterBOARD runs RouterOS).
MikroTik gives no severity: the alert uses the CVSS score of the CVE records.

**Palo Alto Networks.** Add `paloalto` to `VENDORS` (for example `VENDORS=fortinet,paloalto`). For a firewall or
Panorama, write the **PAN-OS** version shown on the dashboard (*General Information → Software Version*) or in the
CLI with `show system info`, hotfix included: `PAN-OS=11.1.4-h7` (`Panorama=11.1.4-h7` is also accepted). For the
VPN client, write `GlobalProtect=6.3.3-h4` (version in *Settings → About*). By default every Palo Alto Networks
network and security product is watched; the **Idira** privileged access products (former CyberArk) only when you
name them in `WATCHED_PRODUCTS` (for example `Idira PAM Self-Hosted`). Informational bulletins are not sent.

**QNAP.** Add `qnap` to `VENDORS` (for example `VENDORS=synology,qnap`). Write the system version shown in *Control
Panel → System → Firmware Update*, without the build date: `QTS=5.2.11.3661`, `QuTS hero=h5.2.11.3661`. For an app,
its name and its version in the App Center: `QuMagie=2.9.0`.

**Sophos.** Add `sophos` to `VENDORS` (for example `VENDORS=fortinet,sophos`). For a firewall, write
`Sophos Firewall=23.0.0.371` (version shown on the control center). Sophos describes its fixes in words (hotfixes):
the alert quotes them.

**Stormshield.** Add `stormshield` to `VENDORS` (for example `VENDORS=fortinet,stormshield`). Write the short name of
the product line and its version: `SNS=4.8.12` for a Stormshield Network Security firewall (version on the dashboard
of the administration interface), `SMC=3.9.2` for Stormshield Management Center. Advisories in which Stormshield
states that none of its products is affected are not sent.

**Synology.** Add `synology` to `VENDORS` (for example `VENDORS=fortinet,synology`). For the system, write the full
version shown in *Control Panel → Info Center*, with the update number after a hyphen: "DSM 7.2.2-72806 Update 3"
becomes `DSM=7.2.2-72806-3` (same idea for `SRM` and `BeeStation OS`). For a package, write its name as in the
advisories and the version shown in *Package Center*: `Hyper Backup=4.1.0-3718`, `Synology Photos=1.7.1-10015`…
Advisories in which Synology states that none of its products is affected are not sent.

**Ubiquiti UniFi.** Set `VENDORS=fortinet,unifi` (or `unifi` alone). For a console or gateway (Dream Machine,
Cloud Gateway, Cloud Key…), write its model and its **UniFi OS** version, shown in *UniFi OS Settings → Control Plane →
Updates*: for example `UDM-Pro=5.1.20` or `UCG-Max=5.1.20`. For an application, write its name as in the bulletins:
`UniFi Network Application=9.0.114` (`UniFi Network=9.0.114` is also accepted), `UniFi Protect Application=7.1.87`…
Bulletins that only name a family ("Dream Machines", "Cloud Gateways") also reach the models of that family.

**Veeam.** Add `veeam` to `VENDORS`. Write `Veeam Backup & Replication=12.3.2.4165`.

**VMware.** Add `vmware` to `VENDORS`. The update letter becomes a third number: ESXi 8.0 Update 3m is
`VMware ESXi=8.0.3m`, vCenter 8.0 U3n is `vCenter=8.0.3n`.

**WatchGuard.** Add `watchguard` to `VENDORS`. Write `Fireware OS=12.11.5`.

**Zyxel.** Add `zyxel` to `VENDORS`. Write the model with the brand and its firmware as Zyxel writes it:
`Zyxel USG FLEX 100=5.38(ABUH.0)`.

> If an advisory gives no version data, it is still sent (better a message too many than a missed vulnerability).

## 4. Connect your notification app

Put each value in a GitHub **Secret** (or in `.env`). You can combine several apps:
`NOTIFY_URLS` accepts several addresses separated by a space.

### WhatsApp

**Simple way: CallMeBot** (free, for personal use).

1. Open the [CallMeBot WhatsApp page](https://www.callmebot.com/blog/free-api-whatsapp-messages/) and
   add the phone number shown there to your contacts.
2. Send it the WhatsApp message shown on that page (an "I allow callmebot to send me messages" request).
3. You receive an **API key** by WhatsApp.
4. Create two secrets: `CALLMEBOT_PHONE` = your number in international format (`+33…`), and `CALLMEBOT_APIKEY` = the key.

> CallMeBot is a third-party service, not WhatsApp itself: your number and the alert text go through it,
> and delivery is not guaranteed. For critical alerts, add a second app (ntfy or Telegram).

**Official way: WhatsApp Cloud API (Meta).** Reliable but heavy: a Meta Business account, a developer app,
a dedicated phone number and an approved message template. Once you have them:
`NOTIFY_URLS=whatsapp://ACCESS_TOKEN@PHONE_NUMBER_ID/+33XXXXXXXXX`
(see the [Apprise WhatsApp page](https://appriseit.com/services/whatsapp/)).

### Telegram

1. In Telegram, talk to **@BotFather**, send `/newbot`, choose a name: you get a **token** like `123456789:AA...`.
2. Send any message to your new bot, then open `https://api.telegram.org/bot<TOKEN>/getUpdates` in a browser
   and note the number after `"chat":{"id":` — your **chat id**.
3. Secret `NOTIFY_URLS` = `tgram://<TOKEN>/<CHAT_ID>`

### ntfy (push notifications, no account)

1. Install the **ntfy** app (Android, iOS) or use [ntfy.sh](https://ntfy.sh) in a browser.
2. Choose a **long, hard-to-guess topic name** (anyone who knows it can read it), e.g. `forti-alerts-8f3k2q9z`, and subscribe to it.
3. Secret `NOTIFY_URLS` = `ntfys://ntfy.sh/forti-alerts-8f3k2q9z`

### E-mail

- **Gmail**: turn on 2-step verification, create an [app password](https://myaccount.google.com/apppasswords), then
  `NOTIFY_URLS` = `mailtos://your.name:APP_PASSWORD@gmail.com`
- **Other provider**: `mailtos://user:password@example.com?smtp=smtp.example.com&from=alerts@example.com&to=you@example.com`

### Discord

1. *Server settings → Integrations → Webhooks → New webhook*, choose the channel, **Copy webhook URL**.
2. Secret `DISCORD_WEBHOOK` = that URL. Discord gets rich cards with colours and links.

### Slack

1. Add the **Incoming Webhooks** app to your workspace and pick a channel.
2. Secret `NOTIFY_URLS` = the URL it gives (`https://hooks.slack.com/services/...`).

### Microsoft Teams

1. In the channel, open **Workflows** and choose the template *Post to a channel when a webhook request is received*.
2. Copy the URL it gives, and set it as `NOTIFY_URLS`.

### Home Assistant

Needs option B or C (GitHub cannot reach your home network).

1. In Home Assistant: *Profile → Security → Long-lived access tokens → Create token*.
2. `NOTIFY_URLS` = `hassio://homeassistant.local:8123/<TOKEN>` (or `hassios://` over HTTPS).
   Alerts appear as Home Assistant notifications.

### Signal

Needs option B or C and a [signal-cli-rest-api](https://github.com/bbernhard/signal-cli-rest-api) server
linked to a phone number.
`NOTIFY_URLS` = `signal://localhost:8080/+33SENDER/+33RECIPIENT`

### Other apps

Pushover, Gotify, Matrix, Mattermost, Rocket.Chat, SMS through Twilio and about a hundred more work through
[Apprise](https://appriseit.com/): put their Apprise address in `NOTIFY_URLS`.

## 5. Test your setup

- **On GitHub**: add the variable `SEND_OK_MESSAGE` = `true`, run the workflow by hand (*Actions → Run workflow*).
  You should receive a "scan OK" message (or real alerts). Then set it back to `false` or delete it.
- **Locally, without sending anything**:
  `DRY_RUN=true DAYS_BACK=30 SEEN_FILE=/tmp/seen.json security-monitor` prints the alerts it would send.
- **Check your settings only**: `security-monitor --check` (with Docker: `docker compose run --rm security-monitor --check`)
  prints the configuration the bot understood, without any secret, and says whether it is valid. Nothing is fetched or sent.

## 6. If something goes wrong

| What you see | Meaning | What to do |
|---|---|---|
| `[CONFIG] ...` and exit code 2 | A setting is missing or wrong | Read the message, fix the variable or secret. |
| `[ERROR] every source failed` | FortiGuard and NVD both unreachable | Usually temporary; the next run will catch up (3-day window). |
| `[ERROR] notification for ...` | Your app refused the message | Check the webhook, token or key; recreate it if in doubt. |
| No message at all | Nothing new, or everything filtered | Normal in quiet mode. Test with section 5. |
| `[SKIP] ... product not watched` | Advisory about another product | Add the product to `WATCHED_PRODUCTS` if you want it. |

## 7. Keep it safe

- Webhook URLs, tokens, phone numbers and API keys go in **Secrets** or in `.env` (ignored by git), never in a commit.
- If one of them leaks, delete it on the service and create a new one.
- Found a security problem in this project? Use [private vulnerability reporting](https://github.com/DerriereT0i/fortinet-security-monitor/security/advisories/new).
