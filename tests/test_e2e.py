from sqlalchemy import text

from app import db
from app.services.pfs_service import (
    encrypt_session_message,
    decrypt_session_message,
)
from helpers import complete_handshake

PLAINTEXT = "Bonjour Bob, ceci est un vrai message E2E ML-KEM-768 !"


def send_message(client, alice, bob, session, ciphertext):
    return client.post(
        "/api/messages",
        headers=alice.headers,
        json={
            "recipient_id": bob.id,
            "handshake_id": session.handshake_id,
            "ciphertext": ciphertext,
            "counter": 0,
        },
    )


def test_echange_complet_alice_bob(client, alice, bob):
    session = complete_handshake(client, alice, bob)

    ciphertext = encrypt_session_message(PLAINTEXT, session.alice_key)
    r = send_message(client, alice, bob, session, ciphertext)
    assert r.status_code == 201, r.get_data(as_text=True)
    message_id = r.get_json()["id"]

    r = client.get("/api/messages", headers=bob.headers)
    assert r.status_code == 200
    message = next(
        m for m in r.get_json()["messages"] if m["id"] == message_id
    )

    assert message["handshake_id"] == session.handshake_id
    assert decrypt_session_message(
        message["ciphertext"], session.bob_key
    ) == PLAINTEXT


def test_le_serveur_ne_stocke_jamais_le_clair(app, client, alice, bob):
    session = complete_handshake(client, alice, bob)
    ciphertext = encrypt_session_message(PLAINTEXT, session.alice_key)
    send_message(client, alice, bob, session, ciphertext)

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