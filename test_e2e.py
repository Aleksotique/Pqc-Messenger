import base64
import requests
from client.key_storage import get_or_create_bob_keys
from client.messaging_client import (
    encrypt_for_recipient,
    decrypt_from_sender,
)


BASE_URL = "http://127.0.0.1:5000"

ALICE_EMAIL = "alice@test.com"
ALICE_PASSWORD = "Secret123!"

BOB_EMAIL = "bob@test.com"
BOB_PASSWORD = "Secret123!"

BOB_ID = 2

MESSAGE = "Bonjour Bob, ceci est un message E2E post-quantique !"


print("=" * 50)
print(" TEST CHIFFREMENT E2E ML-KEM + AES-GCM")
print("=" * 50)


# --------------------------------------------------
# 1. Bob génère sa paire de clés
# --------------------------------------------------

bob_public_key, bob_private_key = get_or_create_bob_keys()

print("✅ Clés Bob chargées ou générées")
print(f"   Clé publique : {len(bob_public_key)} octets")
print(f"   Clé privée   : {len(bob_private_key)} octets")


# --------------------------------------------------
# 2. Bob se connecte
# --------------------------------------------------

response = requests.post(
    f"{BASE_URL}/api/auth/login",
    json={
        "email": BOB_EMAIL,
        "password": BOB_PASSWORD,
    },
)

response.raise_for_status()

bob_token = response.json()["access_token"]

print("✅ Bob authentifié")


# --------------------------------------------------
# 3. Bob publie sa clé publique
# --------------------------------------------------

public_key_b64 = base64.b64encode(bob_public_key).decode("utf-8")

response = requests.post(
    f"{BASE_URL}/api/keys/me",
    headers={
        "Authorization": f"Bearer {bob_token}",
    },
    json={
        "public_key": public_key_b64,
    },
)

response.raise_for_status()

print("✅ Clé publique Bob publiée")


# --------------------------------------------------
# 4. Alice se connecte
# --------------------------------------------------

response = requests.post(
    f"{BASE_URL}/api/auth/login",
    json={
        "email": ALICE_EMAIL,
        "password": ALICE_PASSWORD,
    },
)

response.raise_for_status()

alice_token = response.json()["access_token"]

print("✅ Alice authentifiée")


# --------------------------------------------------
# 5. Alice récupère la clé publique de Bob
# --------------------------------------------------

response = requests.get(
    f"{BASE_URL}/api/keys/{BOB_ID}",
    headers={
        "Authorization": f"Bearer {alice_token}",
    },
)

response.raise_for_status()

bob_key_data = response.json()

bob_public_key_from_api = base64.b64decode(
    bob_key_data["public_key"]
)

print("✅ Alice récupère la clé publique de Bob")


# --------------------------------------------------
# 6. Alice chiffre LOCALLEMENT le message
# --------------------------------------------------

kem_ciphertext_b64, ciphertext = encrypt_for_recipient(
    MESSAGE,
    bob_public_key_from_api,
)

print("✅ Message chiffré côté client Alice")

print()
print(f"   Message original : {MESSAGE}")
print(f"   Ciphertext AES   : {ciphertext[:60]}...")
print(f"   KEM ciphertext   : {kem_ciphertext_b64[:60]}...")


# --------------------------------------------------
# 7. Alice envoie UNIQUEMENT le ciphertext au serveur
# --------------------------------------------------

response = requests.post(
    f"{BASE_URL}/api/messages",
    headers={
        "Authorization": f"Bearer {alice_token}",
    },
    json={
        "recipient_id": BOB_ID,
        "kem_ciphertext": kem_ciphertext_b64,
        "ciphertext": ciphertext,
    },
)

response.raise_for_status()

message_id = response.json()["id"]

print(f"✅ Ciphertext envoyé au serveur — message ID {message_id}")


# --------------------------------------------------
# 8. Bob récupère le message
# --------------------------------------------------

response = requests.get(
    f"{BASE_URL}/api/messages",
    headers={
        "Authorization": f"Bearer {bob_token}",
    },
)

response.raise_for_status()

messages = response.json()["messages"]

print("✅ Bob récupère ses messages")


# --------------------------------------------------
# 9. On récupère notre message
# --------------------------------------------------

message = next(
    msg for msg in messages
    if msg["id"] == message_id
)


# --------------------------------------------------
# 10. Bob déchiffre LOCALLEMENT
# --------------------------------------------------

decrypted_message = decrypt_from_sender(
    message["kem_ciphertext"],
    message["ciphertext"],
    bob_private_key,
)

print()
print("Message déchiffré par Bob :")
print(f"👉 {decrypted_message}")


# --------------------------------------------------
# 11. Vérification finale
# --------------------------------------------------

assert decrypted_message == MESSAGE

print()
print("=" * 50)
print("✅ TEST E2E RÉUSSI")
print("=" * 50)