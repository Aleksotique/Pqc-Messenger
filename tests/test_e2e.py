from sqlalchemy import text

from app import db
from helpers import (
    complete_handshake,
    make_channel,
    send_message,
    fetch_messages,
    unb64,
)

PLAINTEXT = "Bonjour Bob, ceci est un vrai message E2E ML-KEM-768 !"


def test_echange_complet_alice_bob(client, alice, bob):
    session = complete_handshake(client, alice, bob)
    ch = make_channel(session, alice, bob)

    r = send_message(
        client, alice, bob, session.handshake_id,
        ch.alice_send, PLAINTEXT.encode("utf-8"),
    )
    assert r.status_code == 201, r.get_data(as_text=True)

    [message] = fetch_messages(client, bob, alice)

    assert message["handshake_id"] == session.handshake_id
    assert message["counter"] == 0

    decrypted = ch.bob_recv.decrypt(unb64(message["ciphertext"]))
    assert decrypted.decode("utf-8") == PLAINTEXT


def test_le_serveur_ne_stocke_jamais_le_clair(app, client, alice, bob):
    session = complete_handshake(client, alice, bob)
    ch = make_channel(session, alice, bob)

    send_message(
        client, alice, bob, session.handshake_id,
        ch.alice_send, PLAINTEXT.encode("utf-8"),
    )

    with app.app_context():
        rows = db.session.execute(text("SELECT * FROM messages")).fetchall()

    assert rows
    assert PLAINTEXT not in str(rows)


def test_prekey_a_usage_unique(client, alice, bob):
    session = complete_handshake(client, alice, bob)

    r = client.get(
        f"/api/prekeys/{bob.id}/{session.prekey_id}",
        headers=alice.headers,
    )
    assert r.status_code == 404