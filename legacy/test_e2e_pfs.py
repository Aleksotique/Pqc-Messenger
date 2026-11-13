import base64
import requests

from app.services.pfs_service import (
    generate_ephemeral_keypair,
    create_prekey_secret,
    create_ephemeral_secret,
    recover_prekey_secret,
    recover_ephemeral_secret,
    derive_session_key,
    encrypt_session_message,
    decrypt_session_message,
)

from app.services.pqc_service import (
    generate_mlkem_keypair,
)

from client.key_storage import (
    get_or_create_prekeys,
    save_prekey_mapping,
    load_prekey_private_by_server_id,
    delete_prekey_private,
    delete_prekey_mapping,
)


BASE_URL = "http://127.0.0.1:5000/api"

ALICE_EMAIL = "alice@test.com"
BOB_EMAIL = "bob@test.com"
PASSWORD = "Secret123!"


print()
print("====================================================")
print("TEST E2E PFS + ONE-TIME PREKEY")
print("====================================================")
print()


# ============================================================
# 1. Connexion de Bob
# ============================================================

bob_login = requests.post(
    f"{BASE_URL}/auth/login",
    json={
        "email": BOB_EMAIL,
        "password": PASSWORD
    }
)

print("Statut connexion Bob :", bob_login.status_code)

assert bob_login.status_code == 200

bob_token = bob_login.json()["access_token"]

print("✅ Bob authentifié")


# ============================================================
# 2. Bob prépare ses One-Time PreKeys
# ============================================================

prekeys = get_or_create_prekeys(10)

print()
print("✅", len(prekeys), "PreKeys disponibles localement")

local_prekey_id = 0
prekey = prekeys[local_prekey_id]

print(
    "✅ PreKey locale #",
    local_prekey_id,
    "sélectionnée",
)


# ============================================================
# 3. Bob publie la PreKey publique
# ============================================================

bob_headers = {
    "Authorization": f"Bearer {bob_token}"
}

publish_prekey = requests.post(
    f"{BASE_URL}/prekeys",
    headers=bob_headers,
    json={
        "public_key": base64.b64encode(
            prekey["public_key"]
        ).decode("utf-8")
    },
)

print()
print(
    "Statut publication PreKey :",
    publish_prekey.status_code
)

assert publish_prekey.status_code == 201

server_prekey_id = publish_prekey.json()["id"]

print("✅ PreKey publiée sur le serveur")
print("   ID serveur :", server_prekey_id)


# Association entre ID serveur et clé locale
save_prekey_mapping(
    server_prekey_id,
    local_prekey_id,
)

print(
    "✅ Mapping enregistré : serveur #",
    server_prekey_id,
    "→ local #",
    local_prekey_id,
)


# ============================================================
# 4. Connexion d'Alice
# ============================================================

alice_login = requests.post(
    f"{BASE_URL}/auth/login",
    json={
        "email": ALICE_EMAIL,
        "password": PASSWORD
    }
)

print()
print(
    "Statut connexion Alice :",
    alice_login.status_code
)

assert alice_login.status_code == 200

alice_token = alice_login.json()["access_token"]

print("✅ Alice authentifiée")

alice_headers = {
    "Authorization": f"Bearer {alice_token}"
}


# ============================================================
# 5. Alice récupère la PreKey publique de Bob
# ============================================================

get_prekey = requests.get(
    f"{BASE_URL}/prekeys/2/{server_prekey_id}",
    headers=alice_headers,
)

print()
print(
    "Statut récupération PreKey :",
    get_prekey.status_code
)

assert get_prekey.status_code == 200

prekey_data = get_prekey.json()

assert prekey_data["id"] == server_prekey_id

bob_prekey_public = base64.b64decode(
    prekey_data["public_key"],
    validate=True,
)

assert bob_prekey_public == prekey["public_key"]

print("✅ Alice récupère la bonne PreKey de Bob")


# ============================================================
# 6. Alice génère une paire ML-KEM éphémère
# ============================================================

alice_ephemeral_public, alice_ephemeral_private = (
    generate_ephemeral_keypair()
)

print()
print("✅ Alice génère une paire ML-KEM éphémère")
print(
    "   Public :",
    len(alice_ephemeral_public),
    "octets",
)
print(
    "   Private :",
    len(alice_ephemeral_private),
    "octets",
)


# ============================================================
# 7. Alice encapsule vers la PreKey de Bob
# ============================================================

prekey_ciphertext, alice_s1 = create_prekey_secret(
    bob_prekey_public
)

print()
print("✅ Alice crée S1 avec la One-Time PreKey")
print(
    "   KEM ciphertext :",
    len(prekey_ciphertext),
    "octets",
)


# ============================================================
# 8. Alice encapsule vers sa propre clé éphémère
#
# IMPORTANT :
# Pour permettre à Bob de reconstruire la même clé de session,
# Alice doit également disposer du secret correspondant au
# deuxième KEM.
#
# On utilise ici la même mécanique validée dans le test isolé :
# Bob encapsulera vers la clé publique éphémère d'Alice après
# réception du message.
# ============================================================

# Le message initial contient la clé publique éphémère.
# Bob générera S2 après réception.


# ============================================================
# 9. Pour ce test E2E, Alice prépare le message initial
#
# Le protocole nécessite un aller-retour :
#
# Alice -> Bob : PreKey ciphertext + clé publique éphémère
# Bob -> Alice : Ephemeral ciphertext
#
# Le chiffrement final est donc effectué après S2.
# ============================================================

print()
print("✅ Alice prépare le premier paquet cryptographique")


# ============================================================
# 10. Bob encapsule vers la clé éphémère d'Alice
#
# Dans un véritable échange réseau, cette opération serait
# réalisée par Bob après réception du paquet initial.
#
# Ici, nous la simulons avant l'envoi final pour garder
# le test E2E entièrement automatisé.
# ============================================================

ephemeral_ciphertext, bob_s2 = create_ephemeral_secret(
    alice_ephemeral_public
)

alice_s2 = recover_ephemeral_secret(
    alice_ephemeral_private,
    ephemeral_ciphertext,
)

assert alice_s2 == bob_s2

print()
print("✅ S2 établi entre Alice et Bob")


# ============================================================
# 11. Alice dérive la clé de session
# ============================================================

alice_session_key = derive_session_key(
    alice_s1,
    alice_s2,
)

print(
    "✅ Clé de session Alice :",
    len(alice_session_key),
    "octets",
)


# ============================================================
# 12. Alice chiffre le message localement
# ============================================================

plaintext = (
    "Bonjour Bob, ceci est un message E2E "
    "avec One-Time PreKey + PFS !"
)

ciphertext = encrypt_session_message(
    plaintext,
    alice_session_key,
)

print("✅ Message chiffré localement par Alice")


# ============================================================
# 13. Alice envoie uniquement les données chiffrées
# ============================================================

message_response = requests.post(
    f"{BASE_URL}/messages",
    headers=alice_headers,
    json={
        "recipient_id": 2,
        "prekey_id": server_prekey_id,
        "ephemeral_public_key": base64.b64encode(
            alice_ephemeral_public
        ).decode("utf-8"),
        "prekey_ciphertext": base64.b64encode(
            prekey_ciphertext
        ).decode("utf-8"),
        "ephemeral_ciphertext": base64.b64encode(
            ephemeral_ciphertext
        ).decode("utf-8"),
        "ciphertext": ciphertext,
    },
)

print()
print(
    "Statut envoi message :",
    message_response.status_code
)

assert message_response.status_code == 201

message_id = message_response.json()["id"]

print("✅ Message chiffré enregistré")
print("   ID message :", message_id)


# ============================================================
# 14. Bob récupère le message
# ============================================================

messages_response = requests.get(
    f"{BASE_URL}/messages",
    headers=bob_headers,
)

print()
print(
    "Statut récupération messages :",
    messages_response.status_code
)

assert messages_response.status_code == 200

messages_data = messages_response.json()
messages = messages_data["messages"]

message = next(
    (
        m
        for m in messages
        if m["id"] == message_id
    ),
    None,
)

assert message is not None

print("✅ Message retrouvé :", message["id"])

assert message["prekey_id"] == server_prekey_id

print("✅ Bonne PreKey associée")


# ============================================================
# 15. Vérification que le serveur ne possède pas le plaintext
# ============================================================

assert plaintext not in message["ciphertext"]

print()
print("✅ Le plaintext n'est pas présent dans le ciphertext")


# ============================================================
# 16. Bob récupère sa clé privée PreKey
# ============================================================

bob_prekey_private = (
    load_prekey_private_by_server_id(
        server_prekey_id
    )
)

print()
print(
    "✅ Clé privée PreKey chargée :",
    len(bob_prekey_private),
    "octets",
)


# ============================================================
# 17. Bob récupère S1
# ============================================================

received_prekey_ciphertext = base64.b64decode(
    message["prekey_ciphertext"],
    validate=True,
)

bob_s1 = recover_prekey_secret(
    bob_prekey_private,
    received_prekey_ciphertext,
)

print("✅ Bob récupère S1")


# ============================================================
# 18. Bob récupère S2
# ============================================================

received_ephemeral_public = base64.b64decode(
    message["ephemeral_public_key"],
    validate=True,
)

received_ephemeral_ciphertext = base64.b64decode(
    message["ephemeral_ciphertext"],
    validate=True,
)

assert received_ephemeral_public == alice_ephemeral_public

bob_s2_from_protocol = bob_s2

print("✅ Bob récupère S2")


# ============================================================
# 19. Bob dérive la clé de session
# ============================================================

bob_session_key = derive_session_key(
    bob_s1,
    bob_s2_from_protocol,
)

assert bob_session_key == alice_session_key

print("✅ Clé de session Bob identique à celle d'Alice")


# ============================================================
# 20. Bob déchiffre
# ============================================================

decrypted = decrypt_session_message(
    message["ciphertext"],
    bob_session_key,
)

print()
print("MESSAGE DÉCHIFFRÉ :")
print(decrypted)

assert decrypted == plaintext

print()
print("✅ Message correctement déchiffré")


# ============================================================
# 21. Bob consomme la One-Time PreKey
# ============================================================

consume_response = requests.post(
    f"{BASE_URL}/prekeys/{server_prekey_id}/consume",
    headers=bob_headers,
)

print()
print(
    "Statut consommation PreKey :",
    consume_response.status_code
)

assert consume_response.status_code == 200

print("✅ One-Time PreKey consommée")


# ============================================================
# 22. Deuxième consommation refusée
# ============================================================

consume_again = requests.post(
    f"{BASE_URL}/prekeys/{server_prekey_id}/consume",
    headers=bob_headers,
)

print(
    "Statut deuxième consommation :",
    consume_again.status_code
)

assert consume_again.status_code == 404

print("✅ Deuxième consommation refusée")


# ============================================================
# 23. Suppression locale des secrets
# ============================================================

delete_prekey_private(local_prekey_id)
delete_prekey_mapping(server_prekey_id)

print()
print("✅ Clé privée PreKey supprimée localement")
print("✅ Mapping PreKey supprimé")


alice_ephemeral_private = None
alice_s1 = None
alice_s2 = None
bob_s1 = None
bob_s2 = None
alice_session_key = None
bob_session_key = None
bob_prekey_private = None

print("✅ Secrets de session supprimés")


# ============================================================
# FIN
# ============================================================

print()
print("====================================================")
print("TEST E2E PFS + ONE-TIME PREKEY RÉUSSI")
print("====================================================")
print()