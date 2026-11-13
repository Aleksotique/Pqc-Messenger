import base64
import os

import requests

from app.services.encryption_service import encrypt_message


API_URL = "http://127.0.0.1:5000"

EMAIL = "alice@test.com"
PASSWORD = "Secret123!"

MESSAGE = "Bonjour Alice, ceci est un message chiffré."

# 1. Connexion

login_response = requests.post(
    f"{API_URL}/api/auth/login",
    json={
        "email": EMAIL,
        "password": PASSWORD
    }
)

login_response.raise_for_status()

token = login_response.json()["access_token"]

# 2. Génération de la clé AES de test

key = os.urandom(32)

# 3. Chiffrement côté client


ciphertext = encrypt_message(
    MESSAGE,
    key
)

print("Message original :")
print(MESSAGE)

print("\nCiphertext :")
print(ciphertext)

response = requests.post(
    f"{API_URL}/api/messages",
    headers={
        "Authorization": f"Bearer {token}"
    },
    json={
        "recipient_id": 1,
        "ciphertext": ciphertext
    }
)

print("\nRéponse API :")
print(response.json())