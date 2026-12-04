#!/usr/bin/env bash
# Démo complète : réinitialisation, mise en place, conversation, base, attaques.
#
#   ./scripts/demo/demo.sh             avec pauses (présentation)
#   NO_PAUSE=1 YES=1 ./scripts/demo/demo.sh   d'une traite (répétition)
set -euo pipefail
DIR="$(dirname "$0")"

"$DIR/00_reset.sh"
"$DIR/01_setup.sh"
"$DIR/02_conversation.sh"
"$DIR/03_database.sh"
"$DIR/04_attaque_prekey.sh"
"$DIR/05_attaque_identite.sh"

echo
echo "Fin de la démonstration."
