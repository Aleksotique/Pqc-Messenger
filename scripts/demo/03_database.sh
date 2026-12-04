#!/usr/bin/env bash
# Ce que voit le serveur : uniquement des clés publiques, des signatures et du chiffré.
source "$(dirname "$0")/common.sh"

step "Clés d'identité publiques (ML-DSA-65)"
pause
sql "SELECT id, username, left(identity_public_key, 32) || '…' AS cle_identite FROM users;"

step "PreKeys : clé publique et signature, rien de secret"
pause
sql "SELECT id, user_id, used, left(signature, 32) || '…' AS signature FROM prekeys ORDER BY id;"

step "Handshakes signés"
pause
sql "SELECT id, initiator_id, recipient_id, status, left(signature, 32) || '…' AS signature FROM handshakes;"

step "Messages : uniquement du chiffré"
pause
sql "SELECT sender_id, recipient_id, counter, left(ciphertext, 40) || '…' AS ciphertext FROM messages ORDER BY id;"

step "Le texte des messages apparaît-il quelque part dans la table ?"
pause
sql "SELECT count(*) AS lignes_contenant_bonjour FROM messages WHERE ciphertext ILIKE '%bonjour%';"

say "Le serveur ne détient aucune clé privée ni aucun message en clair."
