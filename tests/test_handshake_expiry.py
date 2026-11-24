from sqlalchemy import text

from app import db
from app.services.pfs_service import create_ephemeral_secret
from helpers import b64, unb64, publish_prekey, initiate_handshake


def expire(app, handshake_id):
    """Force l'expiration d'un handshake en base."""
    with app.app_context():
        db.session.execute(
            text(
                "UPDATE handshakes "
                "SET expires_at = now() - interval '1 minute' "
                "WHERE id = :id"
            ),
            {"id": handshake_id},
        )
        db.session.commit()


def new_handshake(client, initiator, bob):
    prekey_id, prekey_public, _ = publish_prekey(client, bob)
    r, _, _ = initiate_handshake(
        client, initiator, bob, prekey_id, prekey_public
    )
    assert r.status_code == 201, r.get_data(as_text=True)
    return prekey_id, prekey_public, r.get_json()["id"]


def test_handshake_non_expire_bloque_la_prekey(client, alice, bob, mallory):
    prekey_id, prekey_public, _ = new_handshake(client, mallory, bob)

    r, _, _ = initiate_handshake(
        client, alice, bob, prekey_id, prekey_public
    )
    assert r.status_code == 409


def test_prekey_liberee_apres_expiration(app, client, alice, bob, mallory):
    prekey_id, prekey_public, blocking_id = new_handshake(client, mallory, bob)

    expire(app, blocking_id)

    r, _, _ = initiate_handshake(
        client, alice, bob, prekey_id, prekey_public
    )
    assert r.status_code == 201, r.get_data(as_text=True)

    r = client.get(f"/api/handshakes/{blocking_id}", headers=mallory.headers)
    assert r.get_json()["status"] == "expired"


def test_reponse_apres_expiration_refusee(app, client, alice, bob):
    _, _, handshake_id = new_handshake(client, alice, bob)

    r = client.get("/api/handshakes", headers=bob.headers)
    handshake = next(
        h for h in r.get_json()["handshakes"] if h["id"] == handshake_id
    )
    ciphertext, _ = create_ephemeral_secret(
        unb64(handshake["ephemeral_public_key"])
    )

    expire(app, handshake_id)

    r = client.post(
        f"/api/handshakes/{handshake_id}/respond",
        headers=bob.headers,
        json={"ephemeral_ciphertext": b64(ciphertext)},
    )
    assert r.status_code == 410


def test_liste_de_bob_sans_handshakes_expires(app, client, alice, bob):
    _, _, handshake_id = new_handshake(client, alice, bob)

    expire(app, handshake_id)

    r = client.get("/api/handshakes", headers=bob.headers)
    ids = [h["id"] for h in r.get_json()["handshakes"]]
    assert handshake_id not in ids