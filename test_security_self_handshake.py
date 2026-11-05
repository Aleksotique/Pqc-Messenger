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

    response.raise_for_status()
    return response.json()["access_token"]


def generate_keypair():
    kem = oqs.KeyEncapsulation("ML-KEM-768")

    public_key = kem.generate_keypair()
    private_key = kem.export_secret_key()

    return public_key, private_key


def create_prekey(token):
    public_key, private_key = generate_keypair()

    response = requests.post(
        f"{BASE_URL}/api/prekeys",
        headers={
            "Authorization": f"Bearer {token}"
        },
        json={
            "public_key": base64.b64encode(
                public_key
            ).decode("utf-8")
        },
    )

    assert response.status_code == 201, response.text

    return response.json()["id"], public_key, private_key


def main():

    print("Connexion Alice...")

    alice_token = login(
        "alice@test.com",
        "Secret123!"
    )

    print()
    print("Création d'une PreKey Alice...")

    prekey_id, alice_public_key, _ = create_prekey(
        alice_token
    )

    print("PreKey Alice :", prekey_id)

    print()
    print("Alice génère une clé éphémère...")

    ephemeral_public_key, _ = generate_keypair()

    kem = oqs.KeyEncapsulation(
        "ML-KEM-768"
    )

    prekey_ciphertext, _ = (
        kem.encap_secret(alice_public_key)
    )

    print()
    print("Alice tente de créer un handshake vers elle-même...")

    response = requests.post(
        f"{BASE_URL}/api/handshakes",
        headers={
            "Authorization": f"Bearer {alice_token}"
        },
        json={
            "recipient_id": 1,
            "prekey_id": prekey_id,
            "ephemeral_public_key": base64.b64encode(
                ephemeral_public_key
            ).decode("utf-8"),
            "prekey_ciphertext": base64.b64encode(
                prekey_ciphertext
            ).decode("utf-8"),
        },
    )

    print(
        "Réponse serveur :",
        response.status_code,
        response.json(),
    )

    assert response.status_code == 400, (
        "Alice ne devrait pas pouvoir créer "
        "un handshake vers elle-même."
    )

    print()
    print("Handshake vers soi-même correctement bloqué.")

    print()
    print("==========================================")
    print("TEST SELF-HANDSHAKE RÉUSSI")
    print("==========================================")


if __name__ == "__main__":
    main()