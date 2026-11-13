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


def test_invalid_base64(token):
    print()
    print("Test Base64 invalide...")

    response = requests.post(
        f"{BASE_URL}/api/prekeys",
        headers={
            "Authorization": f"Bearer {token}"
        },
        json={
            "public_key": "ceci-n-est-pas-du-base64!!!"
        },
    )

    print(
        "Réponse :",
        response.status_code,
        response.json(),
    )

    assert response.status_code == 400


def test_short_key(token):
    print()
    print("Test clé publique trop courte...")

    invalid_key = base64.b64encode(
        b"A" * 100
    ).decode("utf-8")

    response = requests.post(
        f"{BASE_URL}/api/prekeys",
        headers={
            "Authorization": f"Bearer {token}"
        },
        json={
            "public_key": invalid_key
        },
    )

    print(
        "Réponse :",
        response.status_code,
        response.json(),
    )

    assert response.status_code == 400


def test_long_key(token):
    print()
    print("Test clé publique trop longue...")

    invalid_key = base64.b64encode(
        b"A" * 2000
    ).decode("utf-8")

    response = requests.post(
        f"{BASE_URL}/api/prekeys",
        headers={
            "Authorization": f"Bearer {token}"
        },
        json={
            "public_key": invalid_key
        },
    )

    print(
        "Réponse :",
        response.status_code,
        response.json(),
    )

    assert response.status_code == 400


def test_valid_key(token):
    print()
    print("Test clé ML-KEM-768 valide...")

    kem = oqs.KeyEncapsulation(
        "ML-KEM-768"
    )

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

    print(
        "Réponse :",
        response.status_code,
        response.json(),
    )

    assert response.status_code == 201


def main():

    print("Connexion Bob...")

    bob_token = login(
        "bob@test.com",
        "Secret123!"
    )

    test_invalid_base64(bob_token)

    test_short_key(bob_token)

    test_long_key(bob_token)

    test_valid_key(bob_token)

    print()
    print("==========================================")
    print("TEST DONNÉES CRYPTOGRAPHIQUES RÉUSSI")
    print("==========================================")


if __name__ == "__main__":
    main()