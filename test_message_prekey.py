import requests

BASE_URL = "http://127.0.0.1:5000"

# --------------------------------------------------
# 1. Connexion d'Alice
# --------------------------------------------------

login_response = requests.post(
    f"{BASE_URL}/api/auth/login",
    json={
        "email": "alice@test.com",
        "password": "Secret123!"
    }
)

print("Statut connexion Alice :", login_response.status_code)

if login_response.status_code != 200:
    print(login_response.text)
    raise SystemExit()

alice_token = login_response.json()["access_token"]

print("✅ Alice authentifiée")


# --------------------------------------------------
# 2. Envoi d'un message avec prekey_id
# --------------------------------------------------

headers = {
    "Authorization": f"Bearer {alice_token}"
}

data = {
    "recipient_id": 2,
    "prekey_id": 1,
    "kem_ciphertext": "TEST_KEM",
    "ciphertext": "TEST_CIPHERTEXT"
}

response = requests.post(
    f"{BASE_URL}/api/messages",
    headers=headers,
    json=data
)

print("Statut envoi :", response.status_code)
print("Réponse :", response.json())


# --------------------------------------------------
# 3. Vérification
# --------------------------------------------------

if response.status_code != 201:
    print("❌ Échec")
    raise SystemExit()

result = response.json()

assert result["prekey_id"] == 1

print()
print("✅ prekey_id accepté par l'API")
print("✅ Message associé à la PreKey #1")
print()
print("TEST MESSAGE PREKEY RÉUSSI")