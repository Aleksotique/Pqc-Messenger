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



bob_prekeys = get_or_create_prekeys(10)

bob_prekey = bob_prekeys[0]

bob_prekey_public = bob_prekey["public_key"]

print("PreKey locale de Bob générée.")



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




alice_ephemeral_public, alice_ephemeral_private = (
    generate_ephemeral_keypair()
)

print("Clé éphémère Alice générée.")



prekey_ciphertext, alice_s1 = (
    create_prekey_secret(
        bob_prekey_public_from_server
    )
)

print("S1 généré côté Alice.")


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


bob_prekey_private = (
    load_prekey_private_by_server_id(
        server_prekey_id
    )
)

print(
    "Clé privée PreKey récupérée "
    "localement par Bob."
)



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


alice_s2 = recover_ephemeral_secret(
    alice_ephemeral_private,
    server_ephemeral_ciphertext,
)

assert alice_s2 == bob_s2

print(
    "S2 identique chez Alice et Bob."
)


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



decrypted = decrypt_session_message(
    server_ciphertext,
    bob_session_key,
)

print()
print("MESSAGE DÉCHIFFRÉ :")
print(decrypted)

assert decrypted == plaintext


assert plaintext not in ciphertext
assert plaintext not in server_ciphertext

print()
print(
    "Le plaintext n'est pas présent "
    "dans le ciphertext."
)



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