import requests
import sys


BASE_URL = "http://127.0.0.1:5000/api"

ALICE_EMAIL = "alice@test.com"
BOB_EMAIL = "bob@test.com"
PASSWORD = "Secret123!"


def login(email, password):
    response = requests.post(
        f"{BASE_URL}/auth/login",
        json={
            "email": email,
            "password": password,
        },
    )

    print(f"Login {email} : {response.status_code}")

    if response.status_code != 200:
        print(response.text)
        sys.exit(1)

    return response.json()["access_token"]


def main():
    print("=" * 60)
    print("TEST SECURITY - HANDSHAKE REPLAY")
    print("=" * 60)

    # ---------------------------------------------------------
    # 1. Connexion Alice et Bob
    # ---------------------------------------------------------
    alice_token = login(ALICE_EMAIL, PASSWORD)
    bob_token = login(BOB_EMAIL, PASSWORD)

    alice_headers = {
        "Authorization": f"Bearer {alice_token}"
    }

    bob_headers = {
        "Authorization": f"Bearer {bob_token}"
    }

    # ---------------------------------------------------------
    # 2. Bob publie une nouvelle PreKey
    # ---------------------------------------------------------
    print("\nGénération d'une nouvelle PreKey Bob...")

    # Import local pour générer une vraie clé ML-KEM
    from app.services.pqc_service import generate_keypair

    public_key, private_key = generate_keypair()

    import base64

    public_key_b64 = base64.b64encode(public_key).decode()

    response = requests.post(
        f"{BASE_URL}/prekeys",
        headers=bob_headers,
        json={
            "public_key": public_key_b64
        },
    )

    print(f"Publication PreKey : {response.status_code}")

    if response.status_code != 201:
        print(response.text)
        sys.exit(1)

    prekey_id = response.json()["id"]

    print(f"PreKey ID : {prekey_id}")

    # ---------------------------------------------------------
    # 3. Alice génère une clé éphémère ML-KEM
    # ---------------------------------------------------------
    print("\nAlice génère une clé éphémère...")

    ephemeral_public_key, ephemeral_private_key = generate_keypair()

    # ---------------------------------------------------------
    # 4. Alice encapsule un secret avec la PreKey de Bob
    # ---------------------------------------------------------
    from app.services.pqc_service import encapsulate

    prekey_ciphertext, _ = encapsulate(public_key)

    ephemeral_public_key_b64 = base64.b64encode(
        ephemeral_public_key
    ).decode()

    prekey_ciphertext_b64 = base64.b64encode(
        prekey_ciphertext
    ).decode()

    # ---------------------------------------------------------
    # 5. Alice crée le handshake
    # ---------------------------------------------------------
    print("\nAlice crée le handshake...")

    response = requests.post(
        f"{BASE_URL}/handshakes",
        headers=alice_headers,
        json={
            "recipient_id": 2,
            "prekey_id": prekey_id,
            "ephemeral_public_key": ephemeral_public_key_b64,
            "prekey_ciphertext": prekey_ciphertext_b64,
        },
    )

    print(f"Création handshake : {response.status_code}")

    if response.status_code != 201:
        print(response.text)
        sys.exit(1)

    handshake_id = response.json()["id"]

    print(f"Handshake ID : {handshake_id}")

    # ---------------------------------------------------------
    # 6. Bob prépare un ephemeral_ciphertext valide
    # ---------------------------------------------------------
    print("\nBob prépare la réponse cryptographique...")

    ephemeral_ciphertext, _ = encapsulate(ephemeral_public_key)

    ephemeral_ciphertext_b64 = base64.b64encode(
        ephemeral_ciphertext
    ).decode()

    # ---------------------------------------------------------
    # 7. PREMIÈRE réponse de Bob
    # ---------------------------------------------------------
    print("\nPremière réponse de Bob...")

    response1 = requests.post(
        f"{BASE_URL}/handshakes/{handshake_id}/respond",
        headers=bob_headers,
        json={
            "ephemeral_ciphertext": ephemeral_ciphertext_b64
        },
    )

    print(f"Première réponse : {response1.status_code}")

    if response1.status_code != 200:
        print(response1.text)
        print("❌ La première réponse aurait dû être acceptée.")
        sys.exit(1)

    print("✅ Première réponse acceptée.")

    # ---------------------------------------------------------
    # 8. DEUXIÈME réponse : tentative de replay
    # ---------------------------------------------------------
    print("\nDeuxième réponse avec le même handshake...")

    response2 = requests.post(
        f"{BASE_URL}/handshakes/{handshake_id}/respond",
        headers=bob_headers,
        json={
            "ephemeral_ciphertext": ephemeral_ciphertext_b64
        },
    )

    print(f"Deuxième réponse : {response2.status_code}")

    # ---------------------------------------------------------
    # 9. Vérification
    # ---------------------------------------------------------
    if response2.status_code != 404:
        print(response2.text)
        print("❌ ÉCHEC : le handshake a pu être rejoué.")
        sys.exit(1)

    print("✅ Replay correctement bloqué.")
    print("   Le handshake n'est plus en état 'pending'.")

    print("\n" + "=" * 60)
    print("TEST SECURITY HANDSHAKE REPLAY RÉUSSI")
    print("=" * 60)


if __name__ == "__main__":
    main()