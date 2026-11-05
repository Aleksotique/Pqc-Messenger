import base64
import requests
import oqs

from app.services.pqc_service import (
    derive_aes_key,
    encrypt_message,
)


API_URL = "http://127.0.0.1:5000"

ALICE_EMAIL = "alice@test.com"
ALICE_PASSWORD = "Secret123!"

BOB_ID = 2

print("======================================")
print(" TEST API — ALICE → BOB")
print("======================================")


# ============================================================
# 1. Connexion Alice
# ============================================================

print("\n[1] Connexion Alice")

response = requests.post(
    f"{API_URL}/api/auth/login",
    json={
        "email": ALICE_EMAIL,
        "password": ALICE_PASSWORD,
    },
)

response.raise_for_status()

token = response.json()["access_token"]

print("✅ Alice est authentifiée")


# ============================================================
# 2. Génération de la paire ML-KEM de Bob
# ============================================================

print("\n[2] Génération de la clé publique de Bob")

bob = oqs.KeyEncapsulation("ML-KEM-768")

bob_public_key = bob.generate_keypair()
bob_secret_key = bob.export_secret_key()

print(f"Clé publique Bob : {len(bob_public_key)} octets")
print("✅ Paire ML-KEM générée")


# ============================================================
# 3. Alice encapsule avec la clé publique de Bob
# ============================================================

print("\n[3] Alice établit le secret partagé")

alice = oqs.KeyEncapsulation("ML-KEM-768")

kem_ciphertext, shared_secret = alice.encap_secret(
    bob_public_key
)

print(f"Ciphertext ML-KEM : {len(kem_ciphertext)} octets")
print(f"Secret partagé    : {len(shared_secret)} octets")


# ============================================================
# 4. Alice dérive la clé AES
# ============================================================

print("\n[4] Alice dérive la clé AES")

aes_key = derive_aes_key(shared_secret)

print(f"Clé AES : {len(aes_key)} octets")


# ============================================================
# 5. Alice chiffre le message
# ============================================================

message = "Bonjour Bob, ceci passe par l'API PQC !"

ciphertext = encrypt_message(
    message,
    aes_key,
)

print("\n[5] Alice chiffre")
print(f"Message original : {message}")
print(f"Ciphertext AES   : {ciphertext}")


# ============================================================
# 6. Alice envoie uniquement les données chiffrées à l'API
# ============================================================

print("\n[6] Envoi à Flask")

response = requests.post(
    f"{API_URL}/api/messages",
    headers={
        "Authorization": f"Bearer {token}",
    },
    json={
        "recipient_id": BOB_ID,
        "recipient_public_key": base64.b64encode(
            bob_public_key
        ).decode("utf-8"),
        "message": message,
    },
)

print("Réponse API :")
print(response.json())

response.raise_for_status()

message_id = response.json()["id"]

print(f"✅ Message créé : ID {message_id}")


# ============================================================
# 7. Lecture depuis l'API
# ============================================================

print("\n[7] Lecture du message")

response = requests.get(
    f"{API_URL}/api/messages",
    headers={
        "Authorization": f"Bearer {token}",
    },
)

response.raise_for_status()

messages = response.json()["messages"]

for msg in messages:
    if msg["id"] == message_id:
        print("\nMessage récupéré depuis PostgreSQL :")
        print(f"ID              : {msg['id']}")
        print(f"Sender           : {msg['sender_id']}")
        print(f"Recipient        : {msg['recipient_id']}")
        print(f"KEM ciphertext   : {msg['kem_ciphertext']}")
        print(f"AES ciphertext   : {msg['ciphertext']}")

        print("\n======================================")
        print("✅ TEST API PQC RÉUSSI")
        print("======================================")

        break
else:
    print("❌ Message introuvable")