# Mercure VPN — serveur (API + panneau)

API utilisée par l'application Mercure VPN et panneau web pour l'administrateur et les revendeurs.
Le trafic VPN passe par WireGuard ; ce serveur crée un accès par appareil, compte les Go et coupe l'accès
quand le forfait est épuisé ou expiré.

## Installer ou mettre à jour (Ubuntu 22.04, WireGuard déjà installé)

    curl -fsSL https://raw.githubusercontent.com/melkiortadjuidje-design/mercure-server/main/install.sh | bash

La même commande sert pour les mises à jour (les données et réglages sont conservés).

## Fichiers sur le serveur
- `/opt/mercure/data/mercure.db` : base de données (sauvegardée chaque nuit dans `/opt/mercure/backups`)
- `/opt/mercure/mercure.env` : configuration (domaine, clé secrète) — ne pas partager
- Journaux : `journalctl -u mercure-api -f`

## Commandes utiles
- Redémarrer : `systemctl restart mercure-api`
- Mot de passe admin oublié : `cd /opt/mercure/src && set -a && . ../mercure.env && set +a && ../venv/bin/python -m app.manage reset-password admin`

## API de l'application (JSON, POST)
| Route | Corps | Rôle |
|---|---|---|
| `/api/v1/status` | `device_id` | état de l'appareil, forfait, historique |
| `/api/v1/activate` | `device_id`, `token` (DEMS-USER) | active l'appareil |
| `/api/v1/redeem` | `device_id`, `token` (DEMS-DATA) | ajoute un forfait |
| `/api/v1/connect` | `device_id` | renvoie la configuration WireGuard |
| `GET /api/v1/info` | — | annonces, lien d'aide |
