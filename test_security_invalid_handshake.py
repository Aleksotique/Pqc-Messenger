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


def create_prekey(token):
    kem = oqs.KeyEncapsulation("ML-KEM-768")

    public_key = kem.generate_keypair()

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

    return response.json()["id"], public_key


def test_invalid_base64(
    alice_token,
    prekey_id,
):
    print()
    print("Test handshake avec Base64 invalide...")

    response = requests.post(
        f"{BASE_URL}/api/handshakes",
        headers={
            "Authorization": f"Bearer {alice_token}"
        },
        json={
            "recipient_id": 2,
            "prekey_id": prekey_id,
            "ephemeral_public_key": "INVALID!!!",
            "prekey_ciphertext": "INVALID!!!",
        },
    )

    print(
        "Réponse :",
        response.status_code,
        response.json(),
    )

    assert response.status_code == 400


def test_invalid_ephemeral_key(
    alice_token,
    prekey_id,
):
    print()
    print("Test clé éphémère trop courte...")

    invalid_key = base64.b64encode(
        b"A" * 100
    ).decode("utf-8")

    kem = oqs.KeyEncapsulation(
        "ML-KEM-768"
    )

    # Ciphertext valide uniquement pour que
    # la validation de la clé éphémère soit testée.
    dummy_public_key = kem.generate_keypair()

    ciphertext, _ = kem.encap_secret(
        dummy_public_key
    )

    response = requests.post(
        f"{BASE_URL}/api/handshakes",
        headers={
            "Authorization": f"Bearer {alice_token}"
        },
        json={
            "recipient_id": 2,
            "prekey_id": prekey_id,
            "ephemeral_public_key": invalid_key,
            "prekey_ciphertext": base64.b64encode(
                ciphertext
            ).decode("utf-8"),
        },
    )

    print(
        "Réponse :",
        response.status_code,
        response.json(),
    )

    assert response.status_code == 400


def test_invalid_prekey_ciphertext(
    alice_token,
    prekey_id,
):
    print()
    print("Test PreKey ciphertext trop court...")

    kem = oqs.KeyEncapsulation(
        "ML-KEM-768"
    )

    ephemeral_public_key = kem.generate_keypair()

    invalid_ciphertext = base64.b64encode(
        b"A" * 100
    ).decode("utf-8")

    response = requests.post(
        f"{BASE_URL}/api/handshakes",
        headers={
            "Authorization": f"Bearer {alice_token}"
        },
        json={
            "recipient_id": 2,
            "prekey_id": prekey_id,
            "ephemeral_public_key": base64.b64encode(
                ephemeral_public_key
            ).decode("utf-8"),
            "prekey_ciphertext": invalid_ciphertext,
        },
    )

    print(
        "Réponse :",
        response.status_code,
        response.json(),
    )

    assert response.status_code == 400


def test_valid_handshake(
    alice_token,
    prekey_id,
    bob_public_key,
):
    print()
    print("Test handshake cryptographiquement valide...")

    kem = oqs.KeyEncapsulation(
        "ML-KEM-768"
    )

    ephemeral_public_key = kem.generate_keypair()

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
                ephemeral_public_key
            ).decode("utf-8"),
            "prekey_ciphertext": base64.b64encode(
                prekey_ciphertext
            ).decode("utf-8"),
        },
    )

    print(
        "Réponse :",
        response.status_code,
        response.json(),
    )

    assert response.status_code == 201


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

    print()
    print("Création d'une PreKey Bob...")

    prekey_id, bob_public_key = create_prekey(
        bob_token
    )

    print("PreKey Bob :", prekey_id)

    test_invalid_base64(
        alice_token,
        prekey_id,
    )

    test_invalid_ephemeral_key(
        alice_token,
        prekey_id,
    )

    test_invalid_prekey_ciphertext(
        alice_token,
        prekey_id,
    )

    test_valid_handshake(
        alice_token,
        prekey_id,
        bob_public_key,
    )

    print()
    print("==========================================")
    print("TEST HANDSHAKE CRYPTOGRAPHIQUE RÉUSSI")
    print("==========================================")


if __name__ == "__main__":
    main()