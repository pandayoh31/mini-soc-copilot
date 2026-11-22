#!/usr/bin/env bash
# Étape 10 — peut-on falsifier une décision en modifiant le lien Telegram ?
# Usage : copie un vrai lien "Escalader" depuis Telegram, puis :
#   bash 06-lien-falsifie.sh 'http://192.168.56.10:5678/webhook/soc-decision?id=...&d=escalade&t=...'
# Le script remplace la décision par "faux_positif" sans changer la signature.
# Résultat attendu : "Lien invalide" (HTTP 403), et rien ne change en base.

set -euo pipefail
LIEN="${1:-}"
[[ -n "$LIEN" ]] || { echo "Usage : bash $0 '<lien Escalader copié depuis Telegram>'" >&2; exit 1; }

FAUX="$(printf '%s' "$LIEN" | sed 's/d=escalade/d=faux_positif/')"
echo "Lien falsifié : $FAUX"
curl -s -w "\nHTTP %{http_code}\n" "$FAUX"
