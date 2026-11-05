import base64
import requests

from client.key_storage import (
    get_or_create_prekeys,
    save_prekey_mapping,
    load_prekey_private_by_server_id,
    delete_prekey_private,
    delete_prekey_mapping,
)

from app.services.pfs_service import (
    generate_ephemeral_keypair,
    create_prekey_secret,
    recover_prekey_secret,
    create_ephemeral_secret,
    recover_ephemeral_secret,
    derive_session_key,
    encrypt_session_message,
    decrypt_session_message,
)


BASE_URL = "http://127.0.0.1:5000/api"


def login(email, password):
    response = requests.post(
        f"{BASE_URL}/auth/login",
        json={
            "email": email,
            "password": password,
        },
    )

    print(f"Login {email} :", response.status_code)

    assert response.status_code == 200, response.text

    return response.json()["access_token"]


# ============================================================
# 1. Connexion Alice / Bob
# ============================================================

alice_token = login(
    "alice@test.com",
    "Secret123!"
)

bob_token = login(
    "bob@test.com",
    "Secret123!"
)

alice_headers = {
    "Authorization": f"Bearer {alice_token}"
}

bob_headers = {
    "Authorization": f"Bearer {bob_token}"
}


# ============================================================
# 2. Bob prépare une One-Time PreKey
# ============================================================

bob_prekeys = get_or_create_prekeys(10)

bob_prekey = bob_prekeys[0]

bob_prekey_public = bob_prekey["public_key"]

print("PreKey locale de Bob générée.")


# ============================================================
# 3. Bob publie la PreKey publique
# ============================================================

response = requests.post(
    f"{BASE_URL}/prekeys",
    headers=bob_headers,
    json={
        "public_key": base64.b64encode(
            bob_prekey_public
        ).decode("utf-8")
    },
)

print("Publication PreKey :", response.status_code)

assert response.status_code == 201, response.text

server_prekey_id = response.json()["id"]

print("PreKey serveur :", server_prekey_id)

save_prekey_mapping(
    server_prekey_id,
    bob_prekey["id"]
)


# ============================================================
# 4. Alice récupère la PreKey de Bob
# ============================================================

response = requests.get(
    f"{BASE_URL}/prekeys/2/{server_prekey_id}",
    headers=alice_headers,
)

print(
    "Récupération PreKey :",
    response.status_code
)

assert response.status_code == 200, response.text

prekey_data = response.json()

bob_prekey_public_from_server = base64.b64decode(
    prekey_data["public_key"],
    validate=True,
)

assert (
    bob_prekey_public_from_server
    == bob_prekey_public
)


# ============================================================
# 5. Alice génère sa clé éphémère
# ============================================================

alice_ephemeral_public, alice_ephemeral_private = (
    generate_ephemeral_keypair()
)

print("Clé éphémère Alice générée.")


# ============================================================
# 6. Alice génère S1
# ============================================================

prekey_ciphertext, alice_s1 = (
    create_prekey_secret(
        bob_prekey_public_from_server
    )
)

print("S1 généré côté Alice.")


# ============================================================
# 7. Alice crée le handshake HTTP
# ============================================================

response = requests.post(
    f"{BASE_URL}/handshakes",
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
    },
)

print(
    "Création handshake :",
    response.status_code
)

assert response.status_code == 201, response.text

handshake_id = response.json()["id"]

print("Handshake ID :", handshake_id)


# ============================================================
# 8. Bob récupère le handshake
# ============================================================

response = requests.get(
    f"{BASE_URL}/handshakes",
    headers=bob_headers,
)

print(
    "Bob récupère les handshakes :",
    response.status_code
)

assert response.status_code == 200, response.text

handshakes = response.json()["handshakes"]

handshake = next(
    h for h in handshakes
    if h["id"] == handshake_id
)

assert handshake["status"] == "pending"


# ============================================================
# 9. Bob récupère sa clé privée localement
# ============================================================

bob_prekey_private = (
    load_prekey_private_by_server_id(
        server_prekey_id
    )
)

print(
    "Clé privée PreKey récupérée "
    "localement par Bob."
)


# ============================================================
# 10. Bob récupère S1
# ============================================================

bob_s1 = recover_prekey_secret(
    bob_prekey_private,
    base64.b64decode(
        handshake["prekey_ciphertext"],
        validate=True,
    ),
)

assert bob_s1 == alice_s1

print(
    "S1 identique chez Alice et Bob."
)


# ============================================================
# 11. Bob génère S2 LOCALLEMENT
# ============================================================

alice_ephemeral_public_from_server = (
    base64.b64decode(
        handshake["ephemeral_public_key"],
        validate=True,
    )
)

ephemeral_ciphertext, bob_s2 = (
    create_ephemeral_secret(
        alice_ephemeral_public_from_server
    )
)

print(
    "S2 généré LOCALLEMENT par Bob."
)


# ============================================================
# 12. Bob répond au handshake
# ============================================================

response = requests.post(
    f"{BASE_URL}/handshakes/"
    f"{handshake_id}/respond",
    headers=bob_headers,
    json={
        "ephemeral_ciphertext": base64.b64encode(
            ephemeral_ciphertext
        ).decode("utf-8"),
    },
)

print(
    "Réponse handshake Bob :",
    response.status_code
)

assert response.status_code == 200, response.text


# ============================================================
# 13. Alice récupère la réponse
# ============================================================

response = requests.get(
    f"{BASE_URL}/handshakes/{handshake_id}",
    headers=alice_headers,
)

print(
    "Alice récupère la réponse :",
    response.status_code
)

assert response.status_code == 200, response.text

completed_handshake = response.json()

assert (
    completed_handshake["status"]
    == "responded"
)

server_ephemeral_ciphertext = (
    base64.b64decode(
        completed_handshake[
            "ephemeral_ciphertext"
        ],
        validate=True,
    )
)

assert (
    server_ephemeral_ciphertext
    == ephemeral_ciphertext
)


# ============================================================
# 14. Alice récupère S2
# ============================================================

alice_s2 = recover_ephemeral_secret(
    alice_ephemeral_private,
    server_ephemeral_ciphertext,
)

assert alice_s2 == bob_s2

print(
    "S2 identique chez Alice et Bob."
)


# ============================================================
# 15. Clé de session
# ============================================================

alice_session_key = derive_session_key(
    alice_s1,
    alice_s2,
)

bob_session_key = derive_session_key(
    bob_s1,
    bob_s2,
)

assert (
    alice_session_key
    == bob_session_key
)

print(
    "Clé de session identique."
)


# ============================================================
# 16. Alice chiffre le vrai message
# ============================================================

plaintext = (
    "Bonjour Bob, ceci est le vrai message "
    "E2E avec ML-KEM-768 + PFS !"
)

ciphertext = encrypt_session_message(
    plaintext,
    alice_session_key,
)

print(
    "Message chiffré côté Alice."
)


# ============================================================
# 17. Alice envoie le ciphertext au serveur
# ============================================================

response = requests.post(
    f"{BASE_URL}/messages",
    headers=alice_headers,
    json={
        "recipient_id": 2,
        "handshake_id": handshake_id,
        "ciphertext": ciphertext,
    },
)

print(
    "Envoi message :",
    response.status_code
)

assert response.status_code == 201, response.text

message_id = response.json()["id"]

print(
    "Message ID :",
    message_id
)


# ============================================================
# 18. Bob récupère le message
# ============================================================

response = requests.get(
    f"{BASE_URL}/messages",
    headers=bob_headers,
)

print(
    "Bob récupère les messages :",
    response.status_code
)

assert response.status_code == 200, response.text

messages = response.json()["messages"]

message = next(
    m for m in messages
    if m["id"] == message_id
)

assert (
    message["handshake_id"]
    == handshake_id
)

server_ciphertext = message["ciphertext"]

print(
    "Ciphertext récupéré par Bob."
)


# ============================================================
# 19. Bob déchiffre LOCALLEMENT
# ============================================================

decrypted = decrypt_session_message(
    server_ciphertext,
    bob_session_key,
)

print()
print("MESSAGE DÉCHIFFRÉ :")
print(decrypted)

assert decrypted == plaintext


# ============================================================
# 20. Vérification importante :
#     le plaintext n'est pas envoyé au serveur
# ============================================================

assert plaintext not in ciphertext
assert plaintext not in server_ciphertext

print()
print(
    "Le plaintext n'est pas présent "
    "dans le ciphertext."
)


# ============================================================
# 21. Nettoyage
# ============================================================

alice_s1 = None
alice_s2 = None
bob_s1 = None
bob_s2 = None

alice_session_key = None
bob_session_key = None

alice_ephemeral_private = None
bob_prekey_private = None

delete_prekey_private(
    bob_prekey["id"]
)

delete_prekey_mapping(
    server_prekey_id
)

print(
    "Clés privées temporaires supprimées."
)


# ============================================================
# 22. Vérification One-Time PreKey
# ============================================================

response = requests.get(
    f"{BASE_URL}/prekeys/2/{server_prekey_id}",
    headers=alice_headers,
)

print(
    "Réutilisation PreKey :",
    response.status_code
)

assert response.status_code == 404


print()
print("==========================================")
print("TEST E2E PFS + MESSAGE HTTP RÉUSSI")
print("==========================================")