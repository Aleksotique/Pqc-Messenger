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

    print()
    print("Création d'une nouvelle PreKey Bob...")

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
    print("Alice génère sa clé éphémère...")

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

    print()
    print("Alice crée le handshake...")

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
    print("Bob génère la réponse cryptographique...")

    ephemeral_ciphertext, _ = (
        kem.encap_secret(
            alice_ephemeral_public
        )
    )

    payload = {
        "ephemeral_ciphertext": base64.b64encode(
            ephemeral_ciphertext
        ).decode("utf-8")
    }

    print()
    print("Première réponse de Bob...")

    response = requests.post(
        f"{BASE_URL}/api/handshakes/"
        f"{handshake_id}/respond",
        headers={
            "Authorization": f"Bearer {bob_token}"
        },
        json=payload,
    )

    print(
        "Première réponse :",
        response.status_code,
        response.json(),
    )

    assert response.status_code == 200, response.text

    print()
    print("Deuxième réponse identique de Bob...")

    response = requests.post(
        f"{BASE_URL}/api/handshakes/"
        f"{handshake_id}/respond",
        headers={
            "Authorization": f"Bearer {bob_token}"
        },
        json=payload,
    )

    print(
        "Deuxième réponse :",
        response.status_code,
        response.json(),
    )

    assert response.status_code == 404, (
        "Un handshake déjà traité ne doit pas "
        "pouvoir être réutilisé."
    )

    print()
    print("Réutilisation du handshake correctement bloquée.")

    print()
    print("==========================================")
    print("TEST ANTI-REPLAY HANDSHAKE RÉUSSI")
    print("==========================================")


if __name__ == "__main__":
    main()