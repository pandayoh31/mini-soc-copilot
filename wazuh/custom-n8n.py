#!/usr/bin/env python3
"""Intégration Wazuh -> n8n (Mini SOC Copilot).

Wazuh (wazuh-integratord) appelle ce script pour chaque alerte qui passe le filtre
défini dans <integration> (ossec.conf), avec trois arguments :
    1. le chemin d'un fichier contenant l'alerte au format JSON
    2. la valeur de <api_key>   -> ici, le jeton partagé avec n8n
    3. la valeur de <hook_url>  -> l'URL du webhook n8n

Le script envoie l'alerte telle quelle en POST, avec le jeton dans l'en-tête X-SOC-Token.
Uniquement la bibliothèque standard : rien à installer.

Emplacement : /var/ossec/integrations/custom-n8n.py
(lancé par le wrapper /var/ossec/integrations/custom-n8n, copie du wrapper "slack" fourni par Wazuh)
"""

import json
import sys
import time
import urllib.error
import urllib.request

LOG_FILE = "/var/ossec/logs/integrations.log"
TIMEOUT_S = 10


def log(message: str) -> None:
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(f"{time.strftime('%Y/%m/%d %H:%M:%S')} custom-n8n: {message}\n")
    except OSError:
        pass  # ne jamais faire planter l'intégration pour un problème de log


def main(argv: list) -> int:
    if len(argv) < 4:
        log(f"arguments manquants : {argv}")
        return 1

    alert_file, token, hook_url = argv[1], argv[2], argv[3]

    try:
        with open(alert_file, encoding="utf-8") as f:
            alert = json.load(f)
    except (OSError, json.JSONDecodeError) as exc:
        log(f"lecture de l'alerte impossible ({alert_file}) : {exc}")
        return 1

    body = json.dumps(alert).encode("utf-8")
    request = urllib.request.Request(
        hook_url,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-SOC-Token": token,
            "User-Agent": "wazuh-custom-n8n/1.0",
        },
    )

    rule = alert.get("rule", {})
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_S) as response:
            log(f"règle {rule.get('id')} niveau {rule.get('level')} -> HTTP {response.status}")
            return 0
    except urllib.error.HTTPError as exc:
        log(f"règle {rule.get('id')} -> refus HTTP {exc.code} (jeton ou URL du webhook ?)")
    except (urllib.error.URLError, TimeoutError) as exc:
        log(f"règle {rule.get('id')} -> n8n injoignable : {exc}")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
