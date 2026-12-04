#!/usr/bin/env bash
# Attaque 1 : le serveur remplace les PreKeys de Bob par les siennes.
# Détectée par la signature ML-DSA de la PreKey.
source "$(dirname "$0")/common.sh"

check_server

step "Attaque 1 : le serveur substitue les PreKeys de Bob"
echo "Un serveur compromis remplace les PreKeys disponibles de Bob par une"
echo "clé ML-KEM qu'il contrôle, pour pouvoir déchiffrer ce qu'Alice enverra."
pause

FAKE_PREKEY=$(python -c "
import base64
from app.services.pqc_service import generate_mlkem_keypair
print(base64.b64encode(generate_mlkem_keypair()[0]).decode())
" | tail -n 1)

sql "DROP TABLE IF EXISTS demo_prekeys_backup;
     CREATE TABLE demo_prekeys_backup AS SELECT id, public_key FROM prekeys;" > /dev/null
sql "UPDATE prekeys SET public_key = '${FAKE_PREKEY}'
     WHERE used = false AND user_id = (SELECT id FROM users WHERE username = 'bob');"

step "Alice tente d'ouvrir une nouvelle conversation avec Bob"
pause
set +e
run_as alice connect bob
code=$?
set -e
echo "Code de sortie : ${code}"
say "La signature ne correspond pas : Alice refuse d'encapsuler vers la fausse clé."

step "Restauration des vraies PreKeys"
sql "UPDATE prekeys p SET public_key = b.public_key
     FROM demo_prekeys_backup b WHERE p.id = b.id;
     DROP TABLE demo_prekeys_backup;" > /dev/null
say "PreKeys restaurées."
