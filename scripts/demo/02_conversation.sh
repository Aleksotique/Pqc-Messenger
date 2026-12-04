#!/usr/bin/env bash
# Échange normal : handshake signé puis messages chiffrés dans les deux sens.
source "$(dirname "$0")/common.sh"

check_server

step "Alice initie une conversation avec Bob"
echo "Elle épingle la clé d'identité de Bob (premier contact), vérifie la"
echo "signature de sa PreKey, puis envoie un handshake signé."
pause
run_as alice connect bob

step "Bob synchronise"
echo "Il épingle la clé d'Alice, vérifie la signature du handshake et répond."
pause
run_as bob sync

step "Alice synchronise : la session est établie"
pause
run_as alice sync

step "Échange de messages"
echo "Une clé AES-256-GCM différente pour chaque message (ratchet)."
pause
run_as alice send bob "Bonjour Bob, ce message est chiffré post-quantique !"
run_as bob sync
run_as bob send alice "Bien reçu Alice, le serveur n'a vu que du chiffré."
run_as alice sync

step "Vérification des empreintes (à comparer hors serveur)"
pause
run_as alice fingerprint
run_as bob fingerprint alice

say "Conversation terminée."
