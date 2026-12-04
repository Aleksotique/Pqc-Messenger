#!/usr/bin/env bash
# Fonctions communes aux scripts de démo. À sourcer, pas à exécuter.
#
# Variables utiles :
#   NO_PAUSE=1   enchaîne sans attendre Entrée (répétition rapide)
#   YES=1        ne demande pas de confirmation avant la réinitialisation
#   SERVER=...   URL de l'API (défaut : http://127.0.0.1:5000)

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

# DATABASE_URL et JWT_SECRET_KEY
set -a
source .env
set +a

# Profils de démo isolés des profils habituels
export PQC_HOME="${PQC_HOME:-/tmp/pqc-demo}"
# Mot de passe des comptes de démo (lu par le client à la place de la saisie)
export PQC_PASSWORD="demo-password"

SERVER="${SERVER:-http://127.0.0.1:5000}"
# psql ne comprend pas le préfixe SQLAlchemy "+psycopg"
PSQL_URL="${DATABASE_URL/+psycopg/}"

BOLD=$'\e[1m'; BLUE=$'\e[34m'; GREEN=$'\e[32m'; RED=$'\e[31m'; DIM=$'\e[2m'; RESET=$'\e[0m'

step()  { echo; echo "${BOLD}${BLUE}==> $*${RESET}"; }
say()   { echo "${GREEN}$*${RESET}"; }
warn()  { echo "${RED}$*${RESET}"; }
pause() { [[ "${NO_PAUSE:-}" == 1 ]] || read -rp "${DIM}  [Entrée pour continuer]${RESET} " _; }

# run_as alice connect bob  ->  lance le client avec le profil et la phrase de passe d'alice
run_as() {
    local who=$1; shift
    echo "${BOLD}${who}\$${RESET} pqc $*"
    PQC_PASSPHRASE="phrase-${who}" python -m client.cli --profile "$who" "$@"
}

sql() { psql "$PSQL_URL" -c "$1"; }
sql_value() { psql "$PSQL_URL" -tAc "$1"; }

check_server() {
    if ! curl -fs "$SERVER/api/health" > /dev/null; then
        warn "Le serveur ne répond pas sur $SERVER."
        echo "Lancez-le dans un autre terminal : flask --app run run"
        exit 1
    fi
}
