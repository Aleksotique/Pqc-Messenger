import base64
from types import SimpleNamespace

import pytest
from cryptography.exceptions import InvalidTag

from app.services.ratchet_service import RatchetChain, derive_chains
from helpers import complete_handshake


def make_channel(session, alice, bob):
    """Les quatre extrémités des deux chaînes (une par sens)."""
    hs = session.handshake_id

    a2b_alice, b2a_alice = derive_chains(session.alice_key, hs)
    a2b_bob, b2a_bob = derive_chains(session.bob_key, hs)

    return SimpleNamespace(
        alice_send=RatchetChain(a2b_alice, alice.id, bob.id, hs),
        bob_recv=RatchetChain(a2b_bob, alice.id, bob.id, hs),
        bob_send=RatchetChain(b2a_bob, bob.id, alice.id, hs),
        alice_recv=RatchetChain(b2a_alice, bob.id, alice.id, hs),
    )


def send(client, sender, recipient, handshake_id, chain, plaintext):
    counter = chain.counter
    wire = chain.encrypt(plaintext)
    return client.post(
        "/api/messages",
        headers=sender.headers,
        json={
            "recipient_id": recipient.id,
            "handshake_id": handshake_id,
            "ciphertext": base64.b64encode(wire).decode("utf-8"),
            "counter": counter,
        },
    )


def inbox(client, me, other):
    """Messages reçus de `other`, dans l'ordre des compteurs."""
    r = client.get("/api/messages", headers=me.headers)
    assert r.status_code == 200, r.get_data(as_text=True)

    mine = [
        m for m in r.get_json()["messages"]
        if m["recipient_id"] == me.id and m["sender_id"] == other.id
    ]
    mine.sort(key=lambda m: m["counter"])

    return [base64.b64decode(m["ciphertext"]) for m in mine]


def test_bob_repond_a_alice(client, alice, bob):
    session = complete_handshake(client, alice, bob)
    ch = make_channel(session, alice, bob)

    r = send(client, alice, bob, session.handshake_id,
             ch.alice_send, b"Salut Bob")
    assert r.status_code == 201, r.get_data(as_text=True)

    [wire] = inbox(client, bob, alice)
    assert ch.bob_recv.decrypt(wire) == b"Salut Bob"

    # Bob répond : son compteur repart de 0, sur sa propre chaîne
    r = send(client, bob, alice, session.handshake_id,
             ch.bob_send, b"Salut Alice")
    assert r.status_code == 201, r.get_data(as_text=True)
    assert r.get_json()["counter"] == 0

    [wire] = inbox(client, alice, bob)
    assert ch.alice_recv.decrypt(wire) == b"Salut Alice"


def test_conversation_alternee(client, alice, bob):
    session = complete_handshake(client, alice, bob)
    ch = make_channel(session, alice, bob)
    hs = session.handshake_id

    alice_texts = [f"alice {i}".encode() for i in range(3)]
    bob_texts = [f"bob {i}".encode() for i in range(3)]

    for a_text, b_text in zip(alice_texts, bob_texts):
        assert send(client, alice, bob, hs, ch.alice_send, a_text).status_code == 201
        assert send(client, bob, alice, hs, ch.bob_send, b_text).status_code == 201

    assert [ch.bob_recv.decrypt(w) for w in inbox(client, bob, alice)] == alice_texts
    assert [ch.alice_recv.decrypt(w) for w in inbox(client, alice, bob)] == bob_texts


def test_tiers_ne_peut_pas_ecrire_dans_un_handshake(
    client, alice, bob, mallory
):
    session = complete_handshake(client, alice, bob)

    r = client.post(
        "/api/messages",
        headers=mallory.headers,
        json={
            "recipient_id": bob.id,
            "handshake_id": session.handshake_id,
            "ciphertext": base64.b64encode(b"x" * 40).decode("utf-8"),
            "counter": 0,
        },
    )
    assert r.status_code == 403


def test_destinataire_incompatible_refuse(client, alice, bob, mallory):
    session = complete_handshake(client, alice, bob)
    ch = make_channel(session, alice, bob)

    # Bob écrit dans le handshake mais vise Mallory au lieu d'Alice
    r = send(client, bob, mallory, session.handshake_id,
             ch.bob_send, b"mauvais destinataire")
    assert r.status_code == 400


def test_message_d_un_sens_inutilisable_dans_l_autre(client, alice, bob):
    session = complete_handshake(client, alice, bob)
    ch = make_channel(session, alice, bob)

    send(client, bob, alice, session.handshake_id,
         ch.bob_send, b"reponse de Bob")

    [wire] = inbox(client, alice, bob)

    # Un message Bob -> Alice ne se déchiffre pas avec la chaîne Alice -> Bob
    with pytest.raises(InvalidTag):
        ch.bob_recv.decrypt(wire)