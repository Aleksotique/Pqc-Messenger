import requests
import base64

BASE_URL = "http://127.0.0.1:5000"

# --------------------------------------------------
# 1. Connexion de Bob
# --------------------------------------------------

login_response = requests.post(
    f"{BASE_URL}/api/auth/login",
    json={
        "email": "bob@test.com",
        "password": "Secret123!"
    }
)

print("Statut connexion Bob :", login_response.status_code)

if login_response.status_code != 200:
    print(login_response.text)
    raise SystemExit()

bob_token = login_response.json()["access_token"]

print("✅ Bob authentifié")


# --------------------------------------------------
# 2. Récupération d'une PreKey de Bob
# --------------------------------------------------

headers = {
    "Authorization": f"Bearer {bob_token}"
}

response = requests.get(
    f"{BASE_URL}/api/prekeys/2",
    headers=headers
)

print("Statut récupération PreKey :", response.status_code)

if response.status_code != 200:
    print("Réponse :", response.text)
    raise SystemExit()

data = response.json()

print("✅ PreKey récupérée")
print("   ID       :", data["id"])
print("   User ID  :", data["user_id"])

public_key_base64 = data["public_key"]

public_key = base64.b64decode(
    public_key_base64,
    validate=True
)

print("   Clé publique :", len(public_key), "octets")


# --------------------------------------------------
# 3. Vérifications
# --------------------------------------------------

assert data["user_id"] == 2
assert len(public_key) == 1184

print()
print("✅ User ID correct")
print("✅ Clé publique Base64 valide")
print("✅ Taille ML-KEM-768 correcte")
print()
print("TEST USER PREKEY RÉUSSI")