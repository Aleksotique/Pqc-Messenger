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


def generate_prekey():
    kem = oqs.KeyEncapsulation("ML-KEM-768")
    public_key = kem.generate_keypair()
    private_key = kem.export_secret_key()

    return public_key, private_key


def generate_ephemeral_keypair():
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

    print("Connexion avec le troisième utilisateur...")

    register_response = requests.post(
        f"{BASE_URL}/api/auth/register",
        json={
            "username": "mallory",
            "email": "mallory@test.com",
            "password": "Secret123!",
        },
    )

    if register_response.status_code == 201:
        print("Utilisateur Mallory créé.")
    elif register_response.status_code == 409:
        print("Mallory existe déjà.")
    else:
        print(
            "Erreur création Mallory :",
            register_response.status_code,
            register_response.text,
        )
        raise RuntimeError("Impossible de créer Mallory")

    mallory_token = login(
        "mallory@test.com",
        "Secret123!"
    )

    print()
    print("Génération de la PreKey Bob...")

    bob_public_key, bob_private_key = generate_prekey()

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

    ephemeral_public_key, ephemeral_private_key = (
        generate_ephemeral_keypair()
    )

    kem = oqs.KeyEncapsulation(
        "ML-KEM-768"
    )

    prekey_ciphertext, alice_s1 = (
        kem.encap_secret(bob_public_key)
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

    assert response.status_code == 201, response.text

    handshake_id = response.json()["id"]

    print("Handshake :", handshake_id)

    print()
    print("Mallory tente de répondre au handshake de Bob...")

    ephemeral_kem = oqs.KeyEncapsulation(
        "ML-KEM-768"
    )

    ephemeral_ciphertext, _ = (
        ephemeral_kem.encap_secret(
            ephemeral_public_key
        )
    )

    response = requests.post(
        f"{BASE_URL}/api/handshakes/"
        f"{handshake_id}/respond",
        headers={
            "Authorization": f"Bearer {mallory_token}"
        },
        json={
            "ephemeral_ciphertext": base64.b64encode(
                ephemeral_ciphertext
            ).decode("utf-8")
        },
    )

    print(
        "Réponse Mallory :",
        response.status_code,
        response.json(),
    )

    assert response.status_code == 404, (
        "Mallory ne devrait pas pouvoir répondre "
        "à un handshake destiné à Bob."
    )

    print()
    print("Mallory correctement bloquée.")

    print()
    print("==========================================")
    print("TEST ACCÈS HANDSHAKE NON AUTORISÉ RÉUSSI")
    print("==========================================")


if __name__ == "__main__":
    main()