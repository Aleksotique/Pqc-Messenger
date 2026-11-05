import threading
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


def create_prekey(token):
    import base64
    import oqs

    kem = oqs.KeyEncapsulation("ML-KEM-768")
    public_key = kem.generate_keypair()

    response = requests.post(
        f"{BASE_URL}/api/prekeys",
        headers={
            "Authorization": f"Bearer {token}"
        },
        json={
            "public_key": base64.b64encode(public_key).decode("utf-8")
        },
    )

    response.raise_for_status()

    return response.json()["id"], public_key


def generate_ephemeral_keypair():
    import oqs

    kem = oqs.KeyEncapsulation("ML-KEM-768")
    public_key = kem.generate_keypair()

    return public_key


def create_handshake(
    token,
    prekey_id,
    ephemeral_public_key,
    prekey_ciphertext,
):
    import base64

    response = requests.post(
        f"{BASE_URL}/api/handshakes",
        headers={
            "Authorization": f"Bearer {token}"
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

    return response


def main():
    print("Connexion Alice...")
    alice_token = login("alice@test.com", "Secret123!")

    print("Connexion Bob...")
    bob_token = login("bob@test.com", "Secret123!")

    print("Génération d'une nouvelle PreKey Bob...")

    prekey_id, bob_public_key = create_prekey(bob_token)

    print("PreKey :", prekey_id)

    import oqs

    results = []
    lock = threading.Lock()
    barrier = threading.Barrier(2)

    def worker(worker_id):
        kem = oqs.KeyEncapsulation("ML-KEM-768")

        ephemeral_public_key = generate_ephemeral_keypair()

        prekey_ciphertext, _ = kem.encap_secret(bob_public_key)

        barrier.wait()

        response = create_handshake(
            alice_token,
            prekey_id,
            ephemeral_public_key,
            prekey_ciphertext,
        )

        with lock:
            results.append(
                (
                    worker_id,
                    response.status_code,
                    response.json(),
                )
            )

    thread1 = threading.Thread(
        target=worker,
        args=(1,),
    )

    thread2 = threading.Thread(
        target=worker,
        args=(2,),
    )

    thread1.start()
    thread2.start()

    thread1.join()
    thread2.join()

    print()
    print("Résultats concurrents :")

    for result in sorted(results):
        print(
            f"Worker {result[0]} : "
            f"{result[1]} -> {result[2]}"
        )

    status_codes = [result[1] for result in results]

    success_count = status_codes.count(201)
    conflict_count = status_codes.count(409)

    print()
    print("201 :", success_count)
    print("409 :", conflict_count)

    assert success_count == 1, (
        "Il devrait y avoir exactement un handshake créé."
    )

    assert conflict_count == 1, (
        "La deuxième requête concurrente devrait être refusée avec 409."
    )

    print()
    print("==========================================")
    print("TEST CONCURRENCE PREKEY RÉUSSI")
    print("==========================================")


if __name__ == "__main__":
    main()