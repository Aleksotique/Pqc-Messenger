import base64
import requests
import oqs


BASE_URL = "http://127.0.0.1:5000"


def login(email, password):
    response = requests.post(
        f"{BASE_URL}/api/auth/login",
        json={
            "email": email,
            "password": password,
        },
    )

    assert response.status_code == 200, response.text

    return response.json()["access_token"]


def generate_mlkem_keypair():
    kem = oqs.KeyEncapsulation("ML-KEM-768")

    public_key = kem.generate_keypair()
    secret_key = kem.export_secret_key()

    return public_key, secret_key


print("Connexion Alice...")
alice_token = login("alice@test.com", "Secret123!")

print("Connexion Bob...")
bob_token = login("bob@test.com", "Secret123!")


# ---------------------------------------------------------
# Bob génère une nouvelle PreKey
# ---------------------------------------------------------

bob_public_key, bob_private_key = generate_mlkem_keypair()

bob_public_key_b64 = base64.b64encode(
    bob_public_key
).decode("utf-8")

response = requests.post(
    f"{BASE_URL}/api/prekeys",
    headers={
        "Authorization": f"Bearer {bob_token}"
    },
    json={
        "public_key": bob_public_key_b64
    },
)

print("Publication PreKey :", response.status_code)

assert response.status_code == 201, response.text

prekey_id = response.json()["id"]

print("PreKey :", prekey_id)


# ---------------------------------------------------------
# Alice prépare les données du handshake
# ---------------------------------------------------------

alice_ephemeral_public_key, alice_ephemeral_private_key = (
    generate_mlkem_keypair()
)

kem = oqs.KeyEncapsulation(
    "ML-KEM-768"
)

prekey_ciphertext, shared_secret = kem.encap_secret(
    bob_public_key
)

ephemeral_public_key_b64 = base64.b64encode(
    alice_ephemeral_public_key
).decode("utf-8")

prekey_ciphertext_b64 = base64.b64encode(
    prekey_ciphertext
).decode("utf-8")


# ---------------------------------------------------------
# Premier handshake
# ---------------------------------------------------------

response = requests.post(
    f"{BASE_URL}/api/handshakes",
    headers={
        "Authorization": f"Bearer {alice_token}"
    },
    json={
        "recipient_id": 2,
        "prekey_id": prekey_id,
        "ephemeral_public_key": ephemeral_public_key_b64,
        "prekey_ciphertext": prekey_ciphertext_b64,
    },
)

print("Premier handshake :", response.status_code)

assert response.status_code == 201, response.text

handshake_id = response.json()["id"]

print("Handshake ID :", handshake_id)


# ---------------------------------------------------------
# Deuxième handshake avec EXACTEMENT la même PreKey
# ---------------------------------------------------------

alice_ephemeral_public_key_2, _ = generate_mlkem_keypair()

kem2 = oqs.KeyEncapsulation(
    "ML-KEM-768"
)

prekey_ciphertext_2, _ = kem2.encap_secret(
    bob_public_key
)

response = requests.post(
    f"{BASE_URL}/api/handshakes",
    headers={
        "Authorization": f"Bearer {alice_token}"
    },
    json={
        "recipient_id": 2,
        "prekey_id": prekey_id,
        "ephemeral_public_key": base64.b64encode(
            alice_ephemeral_public_key_2
        ).decode("utf-8"),
        "prekey_ciphertext": base64.b64encode(
            prekey_ciphertext_2
        ).decode("utf-8"),
    },
)

print("Deuxième handshake :", response.status_code)
print(response.text)

assert response.status_code == 409, response.text

print()
print("La PreKey ne peut pas être réservée deux fois.")
print()
print("==========================================")
print("TEST RÉSERVATION PREKEY RÉUSSI")
print("==========================================")