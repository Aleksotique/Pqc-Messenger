import base64
import requests

from client.key_storage import (
    get_or_create_prekeys,
    load_prekey_private_by_server_id,
    get_local_prekey_id,
    save_prekey_mapping,
    delete_prekey_private,
    delete_prekey_mapping,
)

from client.messaging_client import (
    encrypt_for_recipient,
    decrypt_from_sender,
)


BASE_URL = "http://127.0.0.1:5000"


# ============================================================
# 1. BOB - AUTHENTIFICATION
# ============================================================

bob_login = requests.post(
    f"{BASE_URL}/api/auth/login",
    json={
        "email": "bob@test.com",
        "password": "Secret123!"
    },
)

print("Statut connexion Bob :", bob_login.status_code)

if bob_login.status_code != 200:
    print(bob_login.text)
    raise SystemExit()

bob_token = bob_login.json()["access_token"]

print("✅ Bob authentifié")


# ============================================================
# 2. BOB - CHARGEMENT DES PREKEYS LOCALES
# ============================================================

prekeys = get_or_create_prekeys(10)

print(f"✅ {len(prekeys)} PreKeys disponibles localement")


# Pour ce test, nous utilisons la PreKey locale #0
local_prekey_id = 0
prekey = prekeys[local_prekey_id]

print(
    f"✅ PreKey locale #{local_prekey_id} sélectionnée"
)


# ============================================================
# 3. BOB - PUBLICATION DE LA PREKEY PUBLIQUE
# ============================================================

public_key_base64 = base64.b64encode(
    prekey["public_key"]
).decode("utf-8")

bob_headers = {
    "Authorization": f"Bearer {bob_token}"
}

publish_response = requests.post(
    f"{BASE_URL}/api/prekeys",
    headers=bob_headers,
    json={
        "public_key": public_key_base64
    },
)

print(
    "Statut publication PreKey :",
    publish_response.status_code
)

if publish_response.status_code != 201:
    print(publish_response.text)
    raise SystemExit()

server_prekey_id = publish_response.json()["id"]

print("✅ PreKey publiée sur le serveur")
print("   ID serveur :", server_prekey_id)

save_prekey_mapping(
    server_prekey_id,
    local_prekey_id
)

print(
    "✅ Mapping PreKey enregistré :",
    f"serveur #{server_prekey_id}",
    "→",
    f"local #{local_prekey_id}"
)

# ============================================================
# 4. ALICE - AUTHENTIFICATION
# ============================================================

alice_login = requests.post(
    f"{BASE_URL}/api/auth/login",
    json={
        "email": "alice@test.com",
        "password": "Secret123!"
    },
)

print(
    "Statut connexion Alice :",
    alice_login.status_code
)

if alice_login.status_code != 200:
    print(alice_login.text)
    raise SystemExit()

alice_token = alice_login.json()["access_token"]

print("✅ Alice authentifiée")

alice_headers = {
    "Authorization": f"Bearer {alice_token}"
}


# ============================================================
# 5. ALICE - RÉCUPÉRATION DE LA PREKEY SPÉCIFIQUE
# ============================================================

prekey_response = requests.get(
    f"{BASE_URL}/api/prekeys/2/{server_prekey_id}",
    headers=alice_headers,
)

print(
    "Statut récupération PreKey :",
    prekey_response.status_code
)

if prekey_response.status_code != 200:
    print(prekey_response.text)
    raise SystemExit()

prekey_data = prekey_response.json()

received_prekey_id = prekey_data["id"]

received_public_key = base64.b64decode(
    prekey_data["public_key"],
    validate=True
)

print("✅ Alice a récupéré une PreKey")
print("   ID serveur :", received_prekey_id)
print(
    "   Clé publique :",
    len(received_public_key),
    "octets"
)


# ============================================================
# 6. VÉRIFICATION DE LA PREKEY
# ============================================================

if received_prekey_id != server_prekey_id:

    print("⚠️ Mauvais ID de PreKey")

    print(
        "   Publiée :",
        server_prekey_id
    )

    print(
        "   Récupérée :",
        received_prekey_id
    )

    raise SystemExit()


if received_public_key != prekey["public_key"]:

    print(
        "⚠️ La clé publique récupérée "
        "ne correspond pas à celle publiée"
    )

    raise SystemExit()


print("✅ Correspondance PreKey vérifiée")
print("✅ Clé publique identique à celle publiée")


# ============================================================
# 7. ALICE - CHIFFREMENT LOCAL
# ============================================================

plaintext = (
    "Bonjour Bob, message avec One-Time PreKey !"
)

kem_ciphertext, ciphertext = encrypt_for_recipient(
    plaintext,
    received_public_key,
)

print("✅ Message chiffré localement")


# ============================================================
# 8. ALICE - ENVOI DU MESSAGE
# ============================================================

message_response = requests.post(
    f"{BASE_URL}/api/messages",
    headers=alice_headers,
    json={
        "recipient_id": 2,
        "prekey_id": received_prekey_id,
        "kem_ciphertext": kem_ciphertext,
        "ciphertext": ciphertext,
    },
)

print(
    "Statut envoi message :",
    message_response.status_code
)

if message_response.status_code != 201:
    print(message_response.text)
    raise SystemExit()

message_data = message_response.json()

message_id = message_data["id"]

print(
    "✅ Message envoyé, ID :",
    message_id
)


# ============================================================
# 9. BOB - RÉCUPÉRATION DES MESSAGES
# ============================================================

messages_response = requests.get(
    f"{BASE_URL}/api/messages",
    headers=bob_headers,
)

print(
    "Statut récupération messages :",
    messages_response.status_code
)

if messages_response.status_code != 200:
    print(messages_response.text)
    raise SystemExit()


messages_data = messages_response.json()

messages = messages_data["messages"]

print(
    "Nombre de messages récupérés :",
    len(messages)
)


# ============================================================
# 10. RECHERCHER EXACTEMENT LE MESSAGE ENVOYÉ
# ============================================================

message = next(
    (
        m for m in messages
        if m["id"] == message_id
    ),
    None
)

if message is None:

    print(
        "⚠️ Message envoyé introuvable "
        "dans la liste des messages"
    )

    raise SystemExit()


print(
    "✅ Message récupéré :",
    message["id"]
)

print(
    "   PreKey ID :",
    message["prekey_id"]
)


# ============================================================
# 11. VÉRIFIER QUE LE MESSAGE UTILISE LA BONNE PREKEY
# ============================================================

if message["prekey_id"] != server_prekey_id:

    print("⚠️ Mauvais ID de PreKey dans le message")

    print(
        "   Attendu :",
        server_prekey_id
    )

    print(
        "   Reçu :",
        message["prekey_id"]
    )

    raise SystemExit()


print("✅ Le message utilise la bonne PreKey")


# ============================================================
# 12. BOB - CHARGEMENT DE LA CLÉ PRIVÉE
# ============================================================

private_key = load_prekey_private_by_server_id(
    received_prekey_id
)
print(
    "✅ Mapping retrouvé :",
    f"serveur #{received_prekey_id}",
    "→",
    f"local #{local_prekey_id}"
)

print(
    "✅ Clé privée PreKey chargée :",
    len(private_key),
    "octets"
)

# ============================================================
# 13. BOB - DÉCHIFFREMENT LOCAL
# ============================================================

decrypted = decrypt_from_sender(
    message["kem_ciphertext"],
    message["ciphertext"],
    private_key,
)


print()
print("======================================")
print("MESSAGE DÉCHIFFRÉ :")
print(decrypted)
print("======================================")
print()


# ============================================================
# 14. VÉRIFICATION DU PLAINTEXT
# ============================================================

assert decrypted == plaintext

print(
    "✅ Le plaintext correspond "
    "au message original"
)


# ============================================================
# 15. CONSOMMATION DE LA PREKEY CÔTÉ SERVEUR
# ============================================================

consume_response = requests.post(
    f"{BASE_URL}/api/prekeys/"
    f"{received_prekey_id}/consume",
    headers=bob_headers,
)

print(
    "Statut consommation PreKey :",
    consume_response.status_code
)

if consume_response.status_code != 200:

    print(consume_response.text)
    raise SystemExit()


print("✅ PreKey consommée côté serveur")


# ============================================================
# 16. VÉRIFIER QU'UNE DEUXIÈME CONSOMMATION EST REFUSÉE
# ============================================================

second_consume_response = requests.post(
    f"{BASE_URL}/api/prekeys/"
    f"{received_prekey_id}/consume",
    headers=bob_headers,
)

print(
    "Statut deuxième consommation :",
    second_consume_response.status_code
)

if second_consume_response.status_code != 404:

    print(
        "⚠️ La PreKey peut encore être consommée !"
    )

    print(
        second_consume_response.text
    )

    raise SystemExit()


print("✅ Deuxième consommation refusée")


# ============================================================
# 17. SUPPRESSION DE LA CLÉ PRIVÉE LOCALE
# ============================================================

delete_prekey_private(
    local_prekey_id
)

print(
    "✅ Clé privée de la PreKey supprimée localement"
)

delete_prekey_mapping(
    received_prekey_id
)

print(
    "✅ Mapping de la PreKey supprimé"
)

# ============================================================
# 18. VÉRIFICATION FINALE
# ============================================================

try:
    load_prekey_private_by_server_id(
        received_prekey_id
    )

    print(
        "⚠️ La clé privée existe encore !"
    )

    raise SystemExit()

except (FileNotFoundError, KeyError):

    print(
        "✅ La clé privée n'existe plus localement"
    )


# ============================================================
# TEST FINAL
# ============================================================

print()
print("======================================")
print("TEST E2E ONE-TIME PREKEY RÉUSSI")
print("======================================")