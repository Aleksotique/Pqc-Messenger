import pytest

from helpers import publish_prekey, initiate_handshake, complete_handshake
from app.services.pfs_service import encrypt_session_message


@pytest.mark.parametrize("method, url", [
    ("get", "/api/me"),
    ("get", "/api/messages"),
    ("post", "/api/messages"),
    ("get", "/api/handshakes"),
    ("post", "/api/handshakes"),
    ("post", "/api/prekeys"),
])
def test_routes_protegees_sans_token(client, method, url):
    r = getattr(client, method)(url, json={})
    assert r.status_code == 401


def test_handshake_avec_soi_meme_refuse(client, alice):
    prekey_id, prekey_public, _ = publish_prekey(client, alice)

    r, _, _ = initiate_handshake(
        client, alice, alice, prekey_id, prekey_public
    )
    assert r.status_code == 400


def test_tiers_ne_voit_pas_les_messages_des_autres(
    client, alice, bob, mallory
):
    session = complete_handshake(client, alice, bob)
    client.post(
        "/api/messages",
        headers=alice.headers,
        json={
            "recipient_id": bob.id,
            "handshake_id": session.handshake_id,
            "ciphertext": encrypt_session_message("secret", session.alice_key),
            "counter": 0,
        },
    )

    r = client.get("/api/messages", headers=mallory.headers)
    assert r.status_code == 200
    assert r.get_json()["messages"] == []