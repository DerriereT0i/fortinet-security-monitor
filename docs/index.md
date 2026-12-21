---
layout: default
title: Home
---

# Fortinet Security Monitor

Get an alert **the day Fortinet (or Ubiquiti for UniFi, or Synology) publishes a vulnerability** that affects *your* products and versions,
on the messaging app you already use: WhatsApp, Telegram, ntfy, Discord, e-mail, Slack, Teams,
Signal, Home Assistant… Free, open source, no server needed.

*Recevez une alerte **le jour où Fortinet (ou Ubiquiti pour UniFi, ou Synology) publie une vulnérabilité** qui touche vos produits et vos versions,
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

- Alerts from **Fortinet's own advisories** (FortiGuard PSIRT), with the exact affected versions.
- Optional **Ubiquiti UniFi** support from Ubiquiti's official security bulletins (`VENDORS=fortinet,unifi`).
- Optional **Synology** support from Synology's official security advisories (`VENDORS=fortinet,synology`).
- Only what concerns you: filter by product, by **your installed version**, and by severity.
- A clear flag when a vulnerability is **known to be exploited** (CISA KEV), and its exploitation probability (EPSS).
- Quiet by default: one message per new advisory, nothing when there is nothing to report.

> This project is independent and **not affiliated with Fortinet, Inc., Ubiquiti Inc. or Synology Inc.** Always read the official
> [FortiGuard advisory](https://www.fortiguard.com/psirt), Ubiquiti bulletin or Synology advisory before acting.
