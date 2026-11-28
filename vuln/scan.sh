#!/usr/bin/env bash
# Module 2 — lance un scan, garde le rapport JSON, puis l'envoie au webhook n8n.
# Depuis Windows :
#   vagrant ssh soc-lab -c "sudo bash /vagrant/vuln/scan.sh semgrep"        # SAST sur le code (3 à 8 min)
#   vagrant ssh soc-lab -c "sudo bash /vagrant/vuln/scan.sh zap"            # DAST passif, baseline (5 à 10 min)
#   vagrant ssh soc-lab -c "sudo bash /vagrant/vuln/scan.sh zap-full"       # DAST actif, attaque la cible (≤ 30 min)
#   vagrant ssh soc-lab -c "sudo bash /vagrant/vuln/scan.sh trivy"          # SCA sur l'image (2 à 5 min)
# 2e argument : prod (défaut), test (URL de test n8n) ou aucun (scan sans envoi).
set -euo pipefail
OUTIL="${1:?outil : semgrep | zap | zap-full | trivy}"
MODE="${2:-prod}"
ICI=/vagrant/vuln
SRC=/opt/juice-shop-src
RES="$ICI/resultats"
STAMP=$(date +%Y%m%d-%H%M%S)
# shellcheck disable=SC1091
source "$ICI/versions.env"
mkdir -p "$RES"

digest() { docker image inspect --format '{{index .RepoDigests 0}}' "$1" 2>/dev/null || echo "$1 (digest inconnu)"; }

case "$OUTIL" in
  semgrep)
    # Le code n'est jamais exécuté : lecture seule. --metrics=off : rien n'est envoyé à Semgrep.
    FICHIER="$RES/semgrep-$STAMP.json"; CIBLE=juice-shop-code; IMG="$SEMGREP_IMAGE"; ENVOI=semgrep
    WRK=$(mktemp -d); chmod 777 "$WRK"   # l'image Semgrep peut tourner sans les droits root
    docker run --rm -v "$SRC:/src:ro" -v "$WRK:/out" -w /src "$IMG" \
      semgrep scan --config p/javascript --config p/typescript --config p/owasp-top-ten \
      --metrics=off --json --output /out/rapport.json routes lib models server.ts || true
    [[ -f "$WRK/rapport.json" ]] && cp "$WRK/rapport.json" "$FICHIER"; rm -rf "$WRK"
    ;;
  zap|zap-full)
    FICHIER="$RES/$OUTIL-$STAMP.json"; IMG="$ZAP_IMAGE"; ENVOI=zap
    # Garde-fou de périmètre : ZAP ne part que si le réseau des scans est bien isolé d'Internet
    if [[ "$(docker network inspect -f '{{.Internal}}' vuln-scan 2>/dev/null)" != true ]]; then
      echo "Réseau vuln-scan absent ou non isolé : relance 00-preparer.sh (ZAP ne doit pas pouvoir sortir du lab)." >&2; exit 1
    fi
    WRK=$(mktemp -d); chmod 777 "$WRK"
    if [[ "$OUTIL" == zap ]]; then
      CIBLE=juice-shop-web
      docker run --rm --network vuln-scan -v "$WRK:/zap/wrk:rw" "$IMG" \
        zap-baseline.py -t http://juice-shop:3000 -j -m 3 -J rapport.json -I || true
    else
      CIBLE=juice-shop-web:full
      docker run --rm --network vuln-scan -v "$WRK:/zap/wrk:rw" "$IMG" \
        zap-full-scan.py -t http://juice-shop:3000 -j -m 3 -J rapport.json -I \
        -z "-config scanner.maxScanDurationInMins=20" || true
    fi
    [[ -f "$WRK/rapport.json" ]] && cp "$WRK/rapport.json" "$FICHIER"; rm -rf "$WRK"
    ;;
  trivy)
    # Pas de montage du socket Docker (il donnerait à Trivy les droits root sur la VM) :
    # l'image est exportée en archive et Trivy la lit en lecture seule.
    FICHIER="$RES/trivy-$STAMP.json"; CIBLE=juice-shop-image; IMG="$TRIVY_IMAGE"; ENVOI=trivy
    docker save "$JUICE_IMAGE" -o /tmp/juice-shop.tar
    docker run --rm -v /tmp/juice-shop.tar:/in/juice-shop.tar:ro -v trivy-cache:/root/.cache/trivy -v "$RES:/out" "$IMG" \
      image --input /in/juice-shop.tar --scanners vuln --severity HIGH,CRITICAL \
      --format json --output "/out/$(basename "$FICHIER")"
    rm -f /tmp/juice-shop.tar
    ;;
  *) echo "Outil inconnu : $OUTIL" >&2; exit 1 ;;
esac

[[ -s "$FICHIER" ]] || { echo "Rapport absent ou vide : $FICHIER" >&2; exit 1; }
{ echo "scan=$OUTIL date=$STAMP"; echo "scanner=$(digest "$IMG")"; echo "cible=$(digest "$JUICE_IMAGE")"; } > "$RES/versions-$OUTIL-$STAMP.txt"
echo "Rapport : $FICHIER ($(du -h "$FICHIER" | cut -f1))"

if [[ "$MODE" != aucun ]]; then
  bash "$ICI/envoyer-scan.sh" "$ENVOI" "$FICHIER" "$CIBLE" "$MODE"
fi
