from app.services.pfs_service import create_ephemeral_secret
from helpers import b64, unb64, publish_prekey, initiate_handshake


def pending_handshake(client, alice, bob):
    """Alice crée un handshake vers Bob. Retourne son id."""
    prekey_id, prekey_public, _ = publish_prekey(client, bob)

    r, _, _ = initiate_handshake(
        client, alice, bob, prekey_id, prekey_public
    )
    assert r.status_code == 201, r.get_data(as_text=True)
    return r.get_json()["id"]


def fetch_ephemeral_public(client, bob, handshake_id):
    """Bob lit la clé éphémère publique d'Alice depuis le serveur."""
    r = client.get("/api/handshakes", headers=bob.headers)
    assert r.status_code == 200, r.get_data(as_text=True)
    handshake = next(
        h for h in r.get_json()["handshakes"] if h["id"] == handshake_id
    )
    return unb64(handshake["ephemeral_public_key"])


def respond(client, bob, handshake_id, ephemeral_ciphertext):
    return client.post(
        f"/api/handshakes/{handshake_id}/respond",
        headers=bob.headers,
        json={"ephemeral_ciphertext": b64(ephemeral_ciphertext)},
    )


def test_premiere_reponse_acceptee(client, alice, bob):
    handshake_id = pending_handshake(client, alice, bob)
    eph_public = fetch_ephemeral_public(client, bob, handshake_id)
    ciphertext, _ = create_ephemeral_secret(eph_public)

    r = respond(client, bob, handshake_id, ciphertext)

    assert r.status_code == 200, r.get_data(as_text=True)


def test_reponse_identique_rejouee_refusee(client, alice, bob):
    handshake_id = pending_handshake(client, alice, bob)
    eph_public = fetch_ephemeral_public(client, bob, handshake_id)
    ciphertext, _ = create_ephemeral_secret(eph_public)

    assert respond(client, bob, handshake_id, ciphertext).status_code == 200

    r = respond(client, bob, handshake_id, ciphertext)
    assert r.status_code == 404, (
        "Un handshake déjà traité ne doit pas pouvoir être réutilisé."
    )


def test_reponse_differente_refusee_et_premiere_conservee(
    client, alice, bob
):
    handshake_id = pending_handshake(client, alice, bob)
    eph_public = fetch_ephemeral_public(client, bob, handshake_id)
    first_ct, _ = create_ephemeral_secret(eph_public)
    second_ct, _ = create_ephemeral_secret(eph_public)

    assert respond(client, bob, handshake_id, first_ct).status_code == 200
    assert respond(client, bob, handshake_id, second_ct).status_code == 404

    # Alice doit toujours recevoir la première réponse, pas la seconde
    r = client.get(f"/api/handshakes/{handshake_id}", headers=alice.headers)
    assert r.status_code == 200, r.get_data(as_text=True)
    assert unb64(r.get_json()["ephemeral_ciphertext"]) == first_ct