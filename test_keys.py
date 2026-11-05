import base64
import requests
import oqs


API_URL = "http://127.0.0.1:5000"

EMAIL = "bob@test.com"
PASSWORD = "Secret123!"

print("======================================")
print(" TEST CLÉ PUBLIQUE ML-KEM")
print("======================================")


# Connexion Bob
response = requests.post(
    f"{API_URL}/api/auth/login",
    json={
        "email": EMAIL,
        "password": PASSWORD
    }
)

response.raise_for_status()

token = response.json()["access_token"]

print("\n✅ Bob authentifié")


# Génération de la paire Bob
bob = oqs.KeyEncapsulation("ML-KEM-768")

public_key = bob.generate_keypair()

secret_key = bob.export_secret_key()

print(f"Clé publique : {len(public_key)} octets")
print(f"Clé privée   : {len(secret_key)} octets")


# Publication de la clé publique
response = requests.post(
    f"{API_URL}/api/keys/me",
    headers={
        "Authorization": f"Bearer {token}"
    },
    json={
        "public_key": base64.b64encode(
            public_key
        ).decode("utf-8")
    }
)

print("\nRéponse publication :")
print(response.json())

response.raise_for_status()


# Lecture de la clé publique
response = requests.get(
    f"{API_URL}/api/keys/2",
    headers={
        "Authorization": f"Bearer {token}"
    }
)

print("\nClé récupérée depuis l'API :")
print(response.json())

response.raise_for_status()

server_public_key = base64.b64decode(
    response.json()["public_key"]
)


# Vérification
assert server_public_key == public_key

print("\n======================================")
print("✅ TEST CLÉ PUBLIQUE RÉUSSI")
print("======================================")