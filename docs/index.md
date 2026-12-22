---
layout: default
title: Home
---

# Security Monitor

Get an alert **the day your vendor publishes a vulnerability** (Fortinet, Palo Alto Networks, Cisco, Synology, QNAP and 11 more) that affects *your* products and versions,
on the messaging app you already use: WhatsApp, Telegram, ntfy, Discord, e-mail, Slack, Teams,
Signal, Home Assistant… Free, open source, no server needed.

*Recevez une alerte **le jour où votre éditeur publie une vulnérabilité** (Fortinet, Palo Alto Networks, Cisco, Synology, QNAP et 11 autres) qui touche vos produits et vos versions,
sur la messagerie que vous utilisez déjà. Gratuit, open source, sans serveur.*

<div class="cards">
  <div class="card">
    <h3>📘 Setup guide</h3>
    <p>Step by step: run it on GitHub Actions, Docker or Python, pick your products, connect your app.</p>
    <p><a href="en/setup.html">Read the guide (English)</a></p>
  </div>
  <div class="card">
    <h3>📗 Guide d'installation</h3>
    <p>Pas à pas : GitHub Actions, Docker ou Python, choix des produits, branchement de votre messagerie.</p>
    <p><a href="fr/setup.html">Lire le guide (français)</a></p>
  </div>
  <div class="card">
    <h3>🧩 Configurator</h3>
    <p>Fill in a form, copy the ready-made settings. Works offline; nothing you type leaves your browser.</p>
    <p><a href="configurator.html">Open the configurator</a></p>
  </div>
</div>

## What you get

- Alerts from each vendor's own advisories, with the exact affected versions: **Check Point**, **Cisco**, **Citrix (NetScaler)**, **Cohesity (NetBackup)**, **Fortinet**, **MikroTik**, **Palo Alto Networks**, **QNAP**, **Sophos**, **Stormshield**, **Synology**, **Ubiquiti UniFi**, **Veeam**, **VMware by Broadcom**, **WatchGuard** and **Zyxel**.
  Pick the ones you use with `VENDORS`. Vendors without a public feed are read from the CVE records they publish.
- Only what concerns you: filter by product, by **your installed version**, and by severity.
- A clear flag when a vulnerability is **known to be exploited** (CISA KEV), and its exploitation probability (EPSS).
- Quiet by default: one message per new advisory, nothing when there is nothing to report.

> This project is independent and **not affiliated with any of the vendors it watches**. Always read the vendor's
> official advisory before acting.
