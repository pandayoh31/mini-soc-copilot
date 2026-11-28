#!/usr/bin/env bash
# Charge mesures/chrono-tri.csv dans la table chrono_tri (la table est vidée puis rechargée : rejouable).
# Depuis Windows :  vagrant ssh soc-lab -c "sudo bash /vagrant/outils/charger-chrono.sh"
set -euo pipefail
CSV=/vagrant/mesures/chrono-tri.csv
[[ -f "$CSV" ]] || { echo "Introuvable : $CSV" >&2; exit 1; }

# Fins de ligne Windows retirées avant import
sed 's/\r$//' "$CSV" > /tmp/chrono-tri.csv
docker cp /tmp/chrono-tri.csv soc-postgres:/tmp/chrono-tri.csv
docker exec -i soc-postgres psql -q -U soc -d soc < /vagrant/sql/03-chrono.sql
docker exec soc-postgres psql -q -U soc -d soc \
  -c "TRUNCATE chrono_tri" \
  -c "\copy chrono_tri FROM '/tmp/chrono-tri.csv' WITH (FORMAT csv, HEADER true)"
docker exec soc-postgres psql -U soc -d soc -c "SELECT mode, count(*) AS lignes FROM chrono_tri GROUP BY mode"
