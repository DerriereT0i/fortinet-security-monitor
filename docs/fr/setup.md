---
layout: default
lang: fr
title: Guide d'installation
description: Installer Security Monitor pas à pas (GitHub Actions, Docker ou Python) et le brancher sur chaque messagerie.
---

# Guide d'installation
{:.no_toc}

Ce guide vous mène de zéro à votre première alerte. Comptez 10 à 15 minutes.
Vous préférez remplir un formulaire ? Le [configurateur](../configurator.html) écrit les réglages pour vous.
*[English version](../en/setup.html)*

* TOC
{:toc}

## 1. Comment ça marche

Deux fois par jour (ou à l'intervalle choisi), le bot :

1. lit **les avis de sécurité des éditeurs que vous avez choisis** : Fortinet (flux PSIRT de FortiGuard et ses
   fichiers CSAF lisibles par machine), Cisco, Cohesity, MikroTik, Palo Alto Networks, QNAP, Sophos, Stormshield et Synology
   (avis de sécurité), Ubiquiti (bulletins de sécurité pour UniFi), et les fiches CVE que Check Point, Citrix,
   Veeam, VMware, WatchGuard et Zyxel publient ;
   si un flux ne répond pas, il passe par la base NVD ;
2. ne garde que les avis qui concernent **vos produits**, **vos versions** et la **sévérité** choisie ;
3. ajoute deux indicateurs : **vulnérabilité exploitée** (catalogue KEV de la CISA) et **EPSS**, la probabilité d'exploitation dans les 30 jours ;
4. envoie **un message par nouvel avis** sur vos applications, et s'en souvient pour ne jamais l'envoyer deux fois ;
5. renvoie une alerte si un avis déjà reçu est ensuite signalé comme exploité.

Par défaut, il ne dit rien quand il n'y a rien de nouveau.

## 2. Choisir où le faire tourner

| Option | Pour qui | Coût | Atteint les services de votre réseau local (Home Assistant, serveur Signal) ? |
|---|---|---|---|
| **A. GitHub Actions** (conseillé) | Toute personne avec un compte GitHub | Gratuit | Non, seulement les services sur Internet |
| **B. Docker** | Vous avez un NAS, un Raspberry Pi ou un serveur | Gratuit | Oui |
| **C. Python** | Pour tester ou développer | Gratuit | Oui |

### A. GitHub Actions

1. Connectez-vous à GitHub et ouvrez le [dépôt](https://github.com/DerriereT0i/fortinet-security-monitor).
   Cliquez sur **Fork**, puis **Create fork**.
2. Dans votre copie, ouvrez l'onglet **Actions** et cliquez sur **I understand my workflows, go ahead and enable them**.
3. Rien à réinitialiser : le bot garde la mémoire de ce qu'il a déjà envoyé sur une branche à part, `monitor-state`,
   créée à sa première exécution. Votre copie démarre avec une mémoire vide.
4. Allez dans **Settings → Secrets and variables → Actions**.
   - Onglet **Secrets** : les valeurs privées (adresses de webhook, jetons, numéros de téléphone). Voir la [section 4](#4-brancher-votre-messagerie).
   - Onglet **Variables** : les réglages (produits, versions, sévérité). Voir la [section 3](#3-choisir-ce-que-vous-surveillez).
5. Revenez dans **Actions**, choisissez **Security advisory monitor** → **Run workflow**. Ouvrez l'exécution pour lire son journal.
6. C'est prêt : le workflow tourne chaque jour à 06:00 et 11:00 UTC (GitHub peut le lancer avec quelques minutes de retard).

> Un secret n'est plus jamais affiché une fois enregistré, et GitHub le masque dans les journaux.

### B. Docker

```bash
git clone https://github.com/DerriereT0i/fortinet-security-monitor.git
cd fortinet-security-monitor
cp .env.example .env          # puis remplissez .env avec les valeurs des sections 3 et 4
docker compose up -d          # analyse toutes les 6 heures ; l'état est gardé dans un volume Docker
docker compose logs -f        # lire le journal
```

Changez l'intervalle avec `INTERVAL_MINUTES` dans `docker-compose.yml`.

### C. Python

```bash
pip install "security-monitor[apprise] @ git+https://github.com/DerriereT0i/fortinet-security-monitor"
export DISCORD_WEBHOOK="https://discord.com/api/webhooks/..."   # ou une autre messagerie, voir section 4
security-monitor
```

Sous Windows PowerShell, écrivez `$env:DISCORD_WEBHOOK="..."` au lieu de `export`.

## 3. Choisir ce que vous surveillez

Créez ces réglages comme **Variables** sur GitHub, ou dans votre fichier `.env`.

| Réglage | Exemple | Effet |
|---|---|---|
| `VENDORS` | `fortinet,unifi` | Les éditeurs que vous utilisez, séparés par des virgules : `checkpoint`, `cisco`, `citrix`, `cohesity`, `fortinet` (par défaut), `mikrotik`, `paloalto`, `qnap`, `sophos`, `stormshield`, `synology`, `unifi`, `veeam`, `vmware`, `watchguard`, `zyxel`. |
| `WATCHED_PRODUCTS` | `FortiOS,FortiGate,FortiClient` | Les produits qui vous intéressent. Par défaut : tous les produits Check Point, Citrix et Cohesity, les principaux produits réseau et sécurité de Cisco, les principaux produits Fortinet, tous les produits MikroTik, les produits Palo Alto Networks sauf Idira, et tous les produits QNAP, Sophos, Stormshield, Synology, UniFi, Veeam, VMware, WatchGuard et Zyxel. Chaque nom compte pour son propre éditeur. |
| `INSTALLED_VERSIONS` | `FortiOS=7.4.3,UDM-Pro=5.1.20` | Vos versions. Un avis qui ne les touche pas est ignoré. |
| `MIN_SEVERITY` | `HIGH` | `LOW`, `MEDIUM`, `HIGH` ou `CRITICAL`. Les vulnérabilités exploitées (KEV) sont toujours envoyées. |
| `ALERT_LANGUAGE` | `fr` | Langue des alertes : `en` (par défaut) ou `fr`. |
| `DIGEST_THRESHOLD` | `5` | Au-delà de ce nombre de nouveaux avis d'un coup, un seul message récapitulatif (`0` = jamais). |
| `SEEN_RETENTION_DAYS` | `365` | Les identifiants notifiés depuis plus de ce nombre de jours sont oubliés, pour que le fichier mémoire reste petit (`0` = tout garder ; doit être supérieur à `DAYS_BACK`). |
| `SEND_OK_MESSAGE` | `false` | `true` ajoute un message « scan OK » quand il n'y a rien de nouveau (signe de vie). |

Chaque alerte indique **que faire** : si votre version est renseignée, elle donne la version corrigée exacte
pour votre branche (par exemple *Mettre à jour FortiOS 7.4.3 → 7.4.13 ou plus récent*).

**Trouver votre version.** Sur un FortiGate, la version est sur le tableau de bord (*System Information → Firmware*),
ou en ligne de commande avec `get system status`. Un FortiGate fonctionne sous **FortiOS** : écrivez `FortiOS=7.4.3`
(`FortiGate=7.4.3` est aussi accepté). Même principe pour FortiManager, FortiAnalyzer, FortiProxy, FortiWeb…

**Check Point.** Ajoutez `checkpoint` à `VENDORS`. Écrivez la version et le numéro de Jumbo Hotfix (take) :
`Check Point Quantum Security Gateway=R81.20-99`.

**Cisco.** Ajoutez `cisco` à `VENDORS` (par exemple `VENDORS=fortinet,cisco`). Écrivez chaque version exactement comme
Cisco, telle que l'affiche `show version` : `IOS XE=17.9.4a`, `IOS=15.2(4)M3`, `NX-OS=10.3(4a)`, `ASA=9.18.4.5`,
`FTD=7.4.1.1`, `ISE=3.3 Patch 5`. Le bot la compare à la liste exacte des versions touchées de chaque avis. Pour
obtenir la version corrigée d'IOS, IOS XE, NX-OS, ASA, FTD, FMC et FXOS, créez une application gratuite sur
l'[API openVuln du PSIRT Cisco](https://developer.cisco.com/psirt/) et ajoutez ses deux clés en secrets
`CISCO_CLIENT_ID` et `CISCO_CLIENT_SECRET` (facultatif : sans elles, l'alerte renvoie vers l'avis).

**Citrix.** Ajoutez `citrix` à `VENDORS` (par exemple `VENDORS=fortinet,citrix`). Pour NetScaler, écrivez la version
et le build affichés par `show version`, séparés par un tiret : `NetScaler ADC=14.1-47.40`,
`NetScaler Gateway=13.1-59.18`.

**Cohesity.** Ajoutez `cohesity` à `VENDORS` (par exemple `VENDORS=fortinet,cohesity`). NetBackup est inclus (Cohesity
l'a racheté à Veritas) : écrivez `NetBackup=11.0.0.1`, `DataProtect=7.1.2_u3` (Cohesity DataPlatform)… Le bot lit les
avis publics que Cohesity publie sur GitHub.

**MikroTik.** Ajoutez `mikrotik` à `VENDORS` (par exemple `VENDORS=fortinet,mikrotik`). Écrivez la version de
RouterOS affichée dans *System → Packages* ou par `/system resource print` : `RouterOS=7.24.1` (un CHR ou un
RouterBOARD fonctionne sous RouterOS). MikroTik ne donne pas de sévérité : l'alerte reprend le score CVSS des fiches CVE.

**Palo Alto Networks.** Ajoutez `paloalto` à `VENDORS` (par exemple `VENDORS=fortinet,paloalto`). Pour un pare-feu ou
un Panorama, écrivez la version de **PAN-OS** affichée sur le tableau de bord (*General Information → Software
Version*) ou en ligne de commande avec `show system info`, correctif à chaud compris : `PAN-OS=11.1.4-h7`
(`Panorama=11.1.4-h7` est aussi accepté). Pour le client VPN, écrivez `GlobalProtect=6.3.3-h4` (version dans
*Settings → About*). Par défaut, tous les produits réseau et sécurité de Palo Alto Networks sont surveillés ; les
produits d'accès à privilèges **Idira** (ex-CyberArk) seulement si vous les nommez dans `WATCHED_PRODUCTS` (par
exemple `Idira PAM Self-Hosted`). Les bulletins d'information ne sont pas envoyés.

**QNAP.** Ajoutez `qnap` à `VENDORS` (par exemple `VENDORS=synology,qnap`). Écrivez la version du système affichée dans
*Panneau de configuration → Système → Mise à jour du microprogramme*, sans la date de build : `QTS=5.2.11.3661`,
`QuTS hero=h5.2.11.3661`. Pour une application, son nom et sa version dans l'App Center : `QuMagie=2.9.0`.

**Sophos.** Ajoutez `sophos` à `VENDORS` (par exemple `VENDORS=fortinet,sophos`). Pour un pare-feu, écrivez
`Sophos Firewall=23.0.0.371` (version affichée sur le centre de contrôle). Sophos décrit ses correctifs en toutes
lettres (correctifs à chaud) : l'alerte les cite.

**Stormshield.** Ajoutez `stormshield` à `VENDORS` (par exemple `VENDORS=fortinet,stormshield`). Écrivez le nom court
de la gamme et sa version : `SNS=4.8.12` pour un pare-feu Stormshield Network Security (version sur le tableau de
bord de l'interface d'administration), `SMC=3.9.2` pour Stormshield Management Center. Les avis où Stormshield
indique qu'aucun de ses produits n'est touché ne sont pas envoyés.

**Synology.** Ajoutez `synology` à `VENDORS` (par exemple `VENDORS=fortinet,synology`). Pour le système, écrivez la
version complète affichée dans *Panneau de configuration → Centre d'infos*, avec le numéro de mise à jour après un
tiret : « DSM 7.2.2-72806 Update 3 » s'écrit `DSM=7.2.2-72806-3` (même principe pour `SRM` et `BeeStation OS`). Pour
un paquet, écrivez son nom comme dans les avis et la version affichée dans le *Centre de paquets* :
`Hyper Backup=4.1.0-3718`, `Synology Photos=1.7.1-10015`…
Les avis où Synology indique qu'aucun de ses produits n'est touché ne sont pas envoyés.

**Ubiquiti UniFi.** Indiquez `VENDORS=fortinet,unifi` (ou `unifi` seul). Pour une console ou une passerelle (Dream Machine,
Cloud Gateway, Cloud Key…), écrivez son modèle et sa version d'**UniFi OS**, visible dans *UniFi OS Settings → Control Plane →
Updates* : par exemple `UDM-Pro=5.1.20` ou `UCG-Max=5.1.20`. Pour une application, écrivez son nom comme dans les bulletins :
`UniFi Network Application=9.0.114` (`UniFi Network=9.0.114` est aussi accepté), `UniFi Protect Application=7.1.87`…
Les bulletins qui ne citent qu'une famille (« Dream Machines », « Cloud Gateways ») concernent aussi les modèles de cette famille.

**Veeam.** Ajoutez `veeam` à `VENDORS`. Écrivez `Veeam Backup & Replication=12.3.2.4165`.

**VMware.** Ajoutez `vmware` à `VENDORS`. La lettre de mise à jour devient un troisième nombre : ESXi 8.0
Update 3m s'écrit `VMware ESXi=8.0.3m`, vCenter 8.0 U3n `vCenter=8.0.3n`.

**WatchGuard.** Ajoutez `watchguard` à `VENDORS`. Écrivez `Fireware OS=12.11.5`.

**Zyxel.** Ajoutez `zyxel` à `VENDORS`. Écrivez le modèle avec la marque et son firmware tel que Zyxel l'écrit :
`Zyxel USG FLEX 100=5.38(ABUH.0)`.

> Si un avis ne donne aucune information de version, il est quand même envoyé (mieux vaut un message de trop qu'une faille manquée).

## 4. Brancher votre messagerie

Mettez chaque valeur dans un **Secret** GitHub (ou dans `.env`). Vous pouvez combiner plusieurs applications :
`NOTIFY_URLS` accepte plusieurs adresses séparées par un espace.

### WhatsApp

**Méthode simple : CallMeBot** (gratuit, usage personnel).

1. Ouvrez la [page WhatsApp de CallMeBot](https://www.callmebot.com/blog/free-api-whatsapp-messages/) et
   ajoutez à vos contacts le numéro de téléphone indiqué.
2. Envoyez-lui le message WhatsApp indiqué sur cette page (une demande « I allow callmebot to send me messages »).
3. Vous recevez une **clé d'API** par WhatsApp.
4. Créez deux secrets : `CALLMEBOT_PHONE` = votre numéro au format international (`+33…`), et `CALLMEBOT_APIKEY` = la clé.

> CallMeBot est un service tiers, pas WhatsApp : votre numéro et le texte des alertes passent par lui,
> et la livraison n'est pas garantie. Pour des alertes importantes, ajoutez une deuxième application (ntfy ou Telegram).

**Méthode officielle : WhatsApp Cloud API (Meta).** Fiable mais lourde : un compte Meta Business, une application
développeur, un numéro dédié et un modèle de message validé. Une fois tout cela en main :
`NOTIFY_URLS=whatsapp://JETON_ACCES@ID_NUMERO/+33XXXXXXXXX`
(voir la [page WhatsApp d'Apprise](https://appriseit.com/services/whatsapp/)).

### Telegram

1. Dans Telegram, écrivez à **@BotFather**, envoyez `/newbot`, choisissez un nom : vous obtenez un **jeton** du type `123456789:AA...`.
2. Envoyez un message à votre nouveau bot, puis ouvrez `https://api.telegram.org/bot<JETON>/getUpdates` dans un navigateur
   et notez le nombre après `"chat":{"id":` : c'est votre **chat id**.
3. Secret `NOTIFY_URLS` = `tgram://<JETON>/<CHAT_ID>`

### ntfy (notifications push, sans compte)

1. Installez l'application **ntfy** (Android, iOS) ou utilisez [ntfy.sh](https://ntfy.sh) dans un navigateur.
2. Choisissez un **nom de sujet long et difficile à deviner** (quiconque le connaît peut le lire), par exemple `alertes-forti-8f3k2q9z`, et abonnez-vous.
3. Secret `NOTIFY_URLS` = `ntfys://ntfy.sh/alertes-forti-8f3k2q9z`

### E-mail

- **Gmail** : activez la validation en deux étapes, créez un [mot de passe d'application](https://myaccount.google.com/apppasswords), puis
  `NOTIFY_URLS` = `mailtos://votre.nom:MOT_DE_PASSE_APPLI@gmail.com`
- **Autre fournisseur** : `mailtos://utilisateur:motdepasse@example.com?smtp=smtp.example.com&from=alertes@example.com&to=vous@example.com`

### Discord

1. *Paramètres du serveur → Intégrations → Webhooks → Nouveau webhook*, choisissez le salon, **Copier l'URL du webhook**.
2. Secret `DISCORD_WEBHOOK` = cette URL. Discord reçoit des cartes avec couleurs et liens.

### Slack

1. Ajoutez l'application **Incoming Webhooks** à votre espace et choisissez un canal.
2. Secret `NOTIFY_URLS` = l'URL donnée (`https://hooks.slack.com/services/...`).

### Microsoft Teams

1. Dans le canal, ouvrez **Workflows** et choisissez le modèle *Post to a channel when a webhook request is received*.
2. Copiez l'URL obtenue et mettez-la dans `NOTIFY_URLS`.

### Home Assistant

Nécessite l'option B ou C (GitHub n'atteint pas votre réseau local).

1. Dans Home Assistant : *Profil → Sécurité → Jetons d'accès longue durée → Créer un jeton*.
2. `NOTIFY_URLS` = `hassio://homeassistant.local:8123/<JETON>` (ou `hassios://` en HTTPS).
   Les alertes apparaissent dans les notifications de Home Assistant.

### Signal

Nécessite l'option B ou C et un serveur [signal-cli-rest-api](https://github.com/bbernhard/signal-cli-rest-api)
relié à un numéro de téléphone.
`NOTIFY_URLS` = `signal://localhost:8080/+33EXPEDITEUR/+33DESTINATAIRE`

### Autres applications

Pushover, Gotify, Matrix, Mattermost, Rocket.Chat, SMS par Twilio et une centaine d'autres passent par
[Apprise](https://appriseit.com/) : mettez leur adresse Apprise dans `NOTIFY_URLS`.

## 5. Tester votre installation

- **Sur GitHub** : ajoutez la variable `SEND_OK_MESSAGE` = `true`, lancez le workflow à la main (*Actions → Run workflow*).
  Vous devez recevoir un message « scan OK » (ou de vraies alertes). Remettez ensuite `false` ou supprimez la variable.
- **En local, sans rien envoyer** :
  `DRY_RUN=true DAYS_BACK=30 SEEN_FILE=/tmp/seen.json security-monitor` affiche les alertes qui seraient envoyées.
- **Vérifier seulement vos réglages** : `security-monitor --check` (avec Docker : `docker compose run --rm security-monitor --check`)
  affiche la configuration comprise par le bot, sans aucun secret, et dit si elle est valide. Rien n'est lu ni envoyé.

## 6. En cas de problème

| Ce que vous voyez | Signification | Que faire |
|---|---|---|
| `[CONFIG] ...` et code de sortie 2 | Un réglage manque ou est faux | Lisez le message, corrigez la variable ou le secret. |
| `[ERROR] every source failed` | FortiGuard et NVD injoignables | En général passager ; l'exécution suivante rattrape (fenêtre de 3 jours). |
| `[ERROR] notification for ...` | Votre application a refusé le message | Vérifiez le webhook, le jeton ou la clé ; recréez-le en cas de doute. |
| Aucun message | Rien de nouveau, ou tout est filtré | Normal en mode silencieux. Testez avec la section 5. |
| `[SKIP] ... product not watched` | Avis sur un autre produit | Ajoutez le produit à `WATCHED_PRODUCTS` si vous le voulez. |

## 7. Sécurité

- Adresses de webhook, jetons, numéros de téléphone et clés d'API vont dans les **Secrets** ou dans `.env` (ignoré par git), jamais dans un commit.
- Si l'un d'eux fuite, supprimez-le sur le service et créez-en un nouveau.
- Un problème de sécurité dans ce projet ? Utilisez le [signalement privé](https://github.com/DerriereT0i/fortinet-security-monitor/security/advisories/new).
