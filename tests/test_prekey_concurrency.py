import threading

from app.services.pfs_service import (
    generate_ephemeral_keypair,
    create_prekey_secret,
)
from helpers import b64, publish_prekey
from app.services.pqc_service import handshake_signature_message, sign
from helpers import b64, ensure_identity, publish_prekey

ROUNDS = 10
WORKERS = 2


def race_once(client, alice, bob):
    """Deux handshakes simultanés sur la même PreKey. Retourne les codes HTTP."""
    prekey_id, prekey_public, _ = publish_prekey(client, bob)
    ensure_identity(client, alice)  # avant les threads, une seule fois

    barrier = threading.Barrier(WORKERS)
    lock = threading.Lock()
    results = []

    def worker():
        eph_public, _ = generate_ephemeral_keypair()
        prekey_ct, _ = create_prekey_secret(prekey_public)
        signature = sign(
            alice.identity_secret_key,
            handshake_signature_message(
                alice.id, bob.id, prekey_id, eph_public, prekey_ct
            ),
        )

        try:
            barrier.wait()
            r = client.post(
                "/api/handshakes",
                headers=alice.headers,
                json={
                    "recipient_id": bob.id,
                    "prekey_id": prekey_id,
                    "ephemeral_public_key": b64(eph_public),
                    "prekey_ciphertext": b64(prekey_ct),
                    "signature": b64(signature),
                },
            )
            with lock:
                results.append(r.status_code)
        except Exception as exc:  # une erreur dans un thread ne doit pas passer inaperçue
            with lock:
                results.append(f"erreur: {exc!r}")

    threads = [threading.Thread(target=worker) for _ in range(WORKERS)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    return sorted(results, key=str)


def test_une_seule_reservation_de_prekey_par_course(client, alice, bob):
    for round_number in range(ROUNDS):
        statuses = race_once(client, alice, bob)

        assert statuses == [201, 409], (
            f"Tour {round_number + 1} : {statuses}. "
            "Attendu exactement un 201 et un 409."
        )
