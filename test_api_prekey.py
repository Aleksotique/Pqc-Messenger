import base64
import requests

from client.key_storage import load_bob_keys
from app.services.prekey_service import generate_prekey


BASE_URL = "http://127.0.0.1:5000"


# ============================================================
# 1. Connexion de Bob
# ============================================================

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
    raise SystemExit("❌ Connexion Bob échouée")

bob_token = login_response.json()["access_token"]

print("✅ Bob authentifié")


# ============================================================
# 2. Génération d'une PreKey
# ============================================================

prekey = generate_prekey()

public_key_base64 = prekey["public_key"]
private_key_base64 = prekey["private_key"]

print("✅ PreKey générée")
print("   Clé publique :", len(base64.b64decode(public_key_base64)), "octets")
print("   Clé privée   :", len(base64.b64decode(private_key_base64)), "octets")


# ============================================================
# 3. Publication de la clé publique uniquement
# ============================================================

response = requests.post(
    f"{BASE_URL}/api/prekeys",
    headers={
        "Authorization": f"Bearer {bob_token}"
    },
    json={
        "public_key": public_key_base64
    }
)

print("Statut publication :", response.status_code)
print("Réponse :", response.json())

if response.status_code != 201:
    raise SystemExit("❌ Publication de la PreKey échouée")

print("✅ PreKey publique envoyée au serveur")


# ============================================================
# 4. Vérification des PreKeys de Bob
# ============================================================

response = requests.get(
    f"{BASE_URL}/api/prekeys",
    headers={
        "Authorization": f"Bearer {bob_token}"
    }
)

print("Statut récupération :", response.status_code)

if response.status_code != 200:
    print(response.text)
    raise SystemExit("❌ Récupération des PreKeys échouée")

data = response.json()

print("✅ PreKeys récupérées :", len(data["prekeys"]))

for item in data["prekeys"]:
    print(
        f"   PreKey ID={item['id']} "
        f"| clé publique={len(base64.b64decode(item['public_key']))} octets"
    )


print()
print("=" * 50)
print("✅ TEST API PREKEY RÉUSSI")
print("=" * 50)