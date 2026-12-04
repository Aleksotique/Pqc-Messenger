#!/usr/bin/env bash
# Repart d'une base vide et de profils vides.
source "$(dirname "$0")/common.sh"

check_server

step "Réinitialisation de la base et des profils de démo"
warn "Toutes les données de la base suivante vont être effacées :"
echo "  $PSQL_URL"
if [[ "${YES:-}" != 1 ]]; then
    read -rp "Continuer ? [o/N] " answer
    [[ "$answer" == "o" ]] || { echo "Annulé."; exit 1; }
fi

sql "DROP SCHEMA public CASCADE; CREATE SCHEMA public;" > /dev/null
flask --app run db upgrade
rm -rf "$PQC_HOME"

say "Base et profils réinitialisés."
echo "Rappel : l'inscription est limitée à 10 par heure (compteur en mémoire)."
echo "Si vous relancez la démo plusieurs fois, redémarrez le serveur entre deux."
