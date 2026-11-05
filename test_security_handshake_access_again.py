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


def main():

    print("Connexion Alice...")
    alice_token = login(
        "alice@test.com",
        "Secret123!"
    )

    print("Connexion Bob...")
    bob_token = login(
        "bob@test.com",
        "Secret123!"
    )

    print("Connexion Mallory...")
    mallory_token = login(
        "mallory@test.com",
        "Secret123!"
    )

    print()
    print("Création d'une PreKey Bob...")

    bob_public_key, bob_private_key = (
        generate_keypair()
    )

    response = requests.post(
        f"{BASE_URL}/api/prekeys",
        headers={
            "Authorization": f"Bearer {bob_token}"
        },
        json={
            "public_key": base64.b64encode(
                bob_public_key
            ).decode("utf-8")
        },
    )

    assert response.status_code == 201, response.text

    prekey_id = response.json()["id"]

    print("PreKey Bob :", prekey_id)

    print()
    print("Alice crée un handshake vers Bob...")

    alice_ephemeral_public, alice_ephemeral_private = (
        generate_keypair()
    )

    kem = oqs.KeyEncapsulation(
        "ML-KEM-768"
    )

    prekey_ciphertext, _ = (
        kem.encap_secret(
            bob_public_key
        )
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
                alice_ephemeral_public
            ).decode("utf-8"),
            "prekey_ciphertext": base64.b64encode(
                prekey_ciphertext
            ).decode("utf-8"),
        },
    )

    assert response.status_code == 201, response.text

    handshake_id = response.json()["id"]

    print("Handshake :", handshake_id)

    print()
    print("Alice consulte le handshake...")

    response = requests.get(
        f"{BASE_URL}/api/handshakes/{handshake_id}",
        headers={
            "Authorization": f"Bearer {alice_token}"
        },
    )

    print(
        "Alice :",
        response.status_code,
        response.json(),
    )

    assert response.status_code == 200

    print()
    print("Bob consulte le handshake...")

    response = requests.get(
        f"{BASE_URL}/api/handshakes/{handshake_id}",
        headers={
            "Authorization": f"Bearer {bob_token}"
        },
    )

    print(
        "Bob :",
        response.status_code,
        response.json(),
    )

    assert response.status_code == 200

    print()
    print("Mallory tente de consulter le handshake...")

    response = requests.get(
        f"{BASE_URL}/api/handshakes/{handshake_id}",
        headers={
            "Authorization": f"Bearer {mallory_token}"
        },
    )

    print(
        "Mallory :",
        response.status_code,
        response.json(),
    )

    assert response.status_code == 404, (
        "Mallory ne doit pas pouvoir consulter "
        "le handshake Alice-Bob."
    )

    print()
    print(
        "Mallory correctement bloquée."
    )

    print()
    print("==========================================")
    print("TEST ISOLATION HANDSHAKES RÉUSSI")
    print("==========================================")


if __name__ == "__main__":
    main()