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


def create_handshake(
    token,
    prekey_id,
    recipient_id,
    recipient_public_key,
):
    ephemeral_public_key, ephemeral_private_key = (
        generate_keypair()
    )

    kem = oqs.KeyEncapsulation(
        "ML-KEM-768"
    )

    prekey_ciphertext, _ = (
        kem.encap_secret(
            recipient_public_key
        )
    )

    response = requests.post(
        f"{BASE_URL}/api/handshakes",
        headers={
            "Authorization": f"Bearer {token}"
        },
        json={
            "recipient_id": recipient_id,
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

    return response.json()["id"]


def respond_handshake(
    token,
    handshake_id,
    alice_ephemeral_public_key,
):
    kem = oqs.KeyEncapsulation(
        "ML-KEM-768"
    )

    ephemeral_ciphertext, _ = (
        kem.encap_secret(
            alice_ephemeral_public_key
        )
    )

    response = requests.post(
        f"{BASE_URL}/api/handshakes/"
        f"{handshake_id}/respond",
        headers={
            "Authorization": f"Bearer {token}"
        },
        json={
            "ephemeral_ciphertext": base64.b64encode(
                ephemeral_ciphertext
            ).decode("utf-8")
        },
    )

    return response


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

    prekey_id, bob_public_key, bob_private_key = (
        create_prekey(bob_token)
    )

    print("PreKey Bob :", prekey_id)

    print()
    print("Mallory crée un handshake vers Bob...")

    mallory_ephemeral_public, mallory_ephemeral_private = (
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
            "Authorization": f"Bearer {mallory_token}"
        },
        json={
            "recipient_id": 2,
            "prekey_id": prekey_id,
            "ephemeral_public_key": base64.b64encode(
                mallory_ephemeral_public
            ).decode("utf-8"),
            "prekey_ciphertext": base64.b64encode(
                prekey_ciphertext
            ).decode("utf-8"),
        },
    )

    assert response.status_code == 201, response.text

    handshake_id = response.json()["id"]

    print("Handshake Mallory :", handshake_id)

    print()
    print("Bob répond au handshake de Mallory...")

    ephemeral_ciphertext, _ = (
        kem.encap_secret(
            mallory_ephemeral_public
        )
    )

    response = requests.post(
        f"{BASE_URL}/api/handshakes/"
        f"{handshake_id}/respond",
        headers={
            "Authorization": f"Bearer {bob_token}"
        },
        json={
            "ephemeral_ciphertext": base64.b64encode(
                ephemeral_ciphertext
            ).decode("utf-8"),
        },
    )

    assert response.status_code == 200, response.text

    print("Handshake :", handshake_id)
    print("État : responded")

    print()
    print("Alice tente d'utiliser le handshake de Mallory...")

    response = requests.post(
        f"{BASE_URL}/api/messages",
        headers={
            "Authorization": f"Bearer {alice_token}"
        },
        json={
            "recipient_id": 2,
            "handshake_id": handshake_id,
            "ciphertext": base64.b64encode(
                b"message-test"
            ).decode("utf-8"),
        },
    )

    print(
        "Réponse serveur :",
        response.status_code,
        response.json(),
    )

    assert response.status_code == 403, (
        "Alice ne devrait pas pouvoir utiliser "
        "le handshake initié par Mallory."
    )

    print()
    print(
        "Alice correctement empêchée "
        "d'utiliser le handshake de Mallory."
    )

    print()
    print("==========================================")
    print("TEST PROPRIÉTÉ HANDSHAKE MESSAGE RÉUSSI")
    print("==========================================")


if __name__ == "__main__":
    main()