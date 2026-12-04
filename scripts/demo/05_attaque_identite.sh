#!/usr/bin/env bash
# Attaque 2 : le serveur remplace aussi la clé d'identité de Bob, pour que
# ses fausses signatures soient valides. Détectée par le TOFU d'Alice.
source "$(dirname "$0")/common.sh"

check_server

step "Attaque 2 : le serveur remplace la clé d'identité de Bob"
echo "Plus habile : avec sa propre clé d'identité, le serveur peut produire"
echo "des signatures valides. Mais Alice a épinglé la vraie clé de Bob."
pause

ORIGINAL=$(sql_value "SELECT identity_public_key FROM users WHERE username = 'bob';")
FAKE_IDENTITY=$(python -c "
import base64
from app.services.pqc_service import generate_mldsa_keypair
print(base64.b64encode(generate_mldsa_keypair()[0]).decode())
" | tail -n 1)

sql "UPDATE users SET identity_public_key = '${FAKE_IDENTITY}' WHERE username = 'bob';"

step "Alice tente d'ouvrir une nouvelle conversation avec Bob"
pause
set +e
run_as alice connect bob
code=$?
set -e
echo "Code de sortie : ${code} (2 = alerte de sécurité)"
say "Le changement de clé est détecté : l'opération est annulée."

step "Restauration de la vraie clé de Bob"
sql "UPDATE users SET identity_public_key = '${ORIGINAL}' WHERE username = 'bob';" > /dev/null
say "Clé restaurée."
