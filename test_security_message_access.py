import base64
import requests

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
    print("Alice récupère ses messages...")

    response = requests.get(
        f"{BASE_URL}/api/messages",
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

    alice_messages = response.json()["messages"]

    print(
        "Nombre de messages visibles par Alice :",
        len(alice_messages),
    )

    print()
    print("Mallory récupère ses messages...")

    response = requests.get(
        f"{BASE_URL}/api/messages",
        headers={
            "Authorization": f"Bearer {mallory_token}"
        },
    )

    print(
        "Mallory :",
        response.status_code,
        response.json(),
    )

    assert response.status_code == 200

    mallory_messages = response.json()["messages"]

    print(
        "Nombre de messages visibles par Mallory :",
        len(mallory_messages),
    )

    print()
    print("Vérification de l'isolation...")

    for message in mallory_messages:
        assert message["sender_id"] == 3 or message["recipient_id"] == 3, (
            "Mallory voit un message qui ne lui appartient pas."
        )

    print(
        "Mallory ne voit que les messages "
        "qui lui appartiennent."
    )

    print()
    print("==========================================")
    print("TEST ISOLATION MESSAGES RÉUSSI")
    print("==========================================")


if __name__ == "__main__":
    main()