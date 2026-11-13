import base64

from app.services.ratchet_service import RatchetChain, derive_chains
from helpers import complete_handshake


def chains(session, alice, bob):
    """Retourne (chaîne d'envoi d'Alice, chaîne de réception de Bob)."""
    hs = session.handshake_id

    alice_to_bob_sender, _ = derive_chains(session.alice_key, hs)
    alice_to_bob_receiver, _ = derive_chains(session.bob_key, hs)

    return (
        RatchetChain(alice_to_bob_sender, alice.id, bob.id, hs),
        RatchetChain(alice_to_bob_receiver, alice.id, bob.id, hs),
    )


def send(client, alice, bob, handshake_id, counter, wire):
    return client.post(
        "/api/messages",
        headers=alice.headers,
        json={
            "recipient_id": bob.id,
            "handshake_id": handshake_id,
            "ciphertext": base64.b64encode(wire).decode("utf-8"),
            "counter": counter,
        },
    )


def test_trois_messages_ratchet_dans_l_ordre(client, alice, bob):
    session = complete_handshake(client, alice, bob)
    sender, receiver = chains(session, alice, bob)

    plaintexts = [b"un", b"deux", b"trois"]

    for plaintext in plaintexts:
        counter = sender.counter
        wire = sender.encrypt(plaintext)
        r = send(client, alice, bob, session.handshake_id, counter, wire)
        assert r.status_code == 201, r.get_data(as_text=True)

    r = client.get("/api/messages", headers=bob.headers)
    assert r.status_code == 200, r.get_data(as_text=True)

    messages = sorted(r.get_json()["messages"], key=lambda m: m["id"])
    received = [
        receiver.decrypt(base64.b64decode(m["ciphertext"]))
        for m in messages
    ]

    assert received == plaintexts


def test_compteur_duplique_refuse(client, alice, bob):
    session = complete_handshake(client, alice, bob)
    sender, _ = chains(session, alice, bob)

    wire = sender.encrypt(b"premier")

    assert send(client, alice, bob, session.handshake_id, 0, wire).status_code == 201

    r = send(client, alice, bob, session.handshake_id, 0, wire)
    assert r.status_code == 409, r.get_data(as_text=True)


def test_compteur_absent_refuse(client, alice, bob):
    session = complete_handshake(client, alice, bob)
    sender, _ = chains(session, alice, bob)
    wire = sender.encrypt(b"sans compteur")

    r = client.post(
        "/api/messages",
        headers=alice.headers,
        json={
            "recipient_id": bob.id,
            "handshake_id": session.handshake_id,
            "ciphertext": base64.b64encode(wire).decode("utf-8"),
        },
    )
    assert r.status_code == 400


def test_compteur_negatif_refuse(client, alice, bob):
    session = complete_handshake(client, alice, bob)
    sender, _ = chains(session, alice, bob)
    wire = sender.encrypt(b"negatif")

    r = send(client, alice, bob, session.handshake_id, -1, wire)
    assert r.status_code == 400