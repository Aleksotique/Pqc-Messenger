from app.services.pqc_service import generate_mldsa_keypair
from helpers import b64, unb64


def _identity_key() -> bytes:
    public_key, _ = generate_mldsa_keypair()
    return public_key


def _publish(client, user, public_key):
    return client.post(
        "/api/identity",
        headers=user.headers,
        json={"public_key": b64(public_key)},
    )


# ------------------------------------------------------------
# Publication
# ------------------------------------------------------------

def test_publication_identite(client, alice):
    r = _publish(client, alice, _identity_key())

    assert r.status_code == 201, r.get_data(as_text=True)


def test_republier_la_meme_cle_est_accepte(client, alice):
    key = _identity_key()
    _publish(client, alice, key)

    r = _publish(client, alice, key)

    assert r.status_code == 200, r.get_data(as_text=True)


def test_remplacer_l_identite_est_refuse(client, alice, bob):
    original = _identity_key()
    _publish(client, alice, original)

    r = _publish(client, alice, _identity_key())

    assert r.status_code == 409, r.get_data(as_text=True)

    # La clé d'origine est toujours celle servie aux autres
    r = client.get(f"/api/identity/{alice.id}", headers=bob.headers)
    assert unb64(r.get_json()["identity_public_key"]) == original


def test_cle_de_mauvaise_taille_refusee(client, alice):
    r = _publish(client, alice, b"\x00" * 1184)  # taille d'une clé ML-KEM

    assert r.status_code == 400


def test_base64_invalide_refuse(client, alice):
    r = client.post(
        "/api/identity",
        headers=alice.headers,
        json={"public_key": "pas du base64 !"},
    )

    assert r.status_code == 400


def test_publication_sans_authentification_refusee(client):
    r = client.post(
        "/api/identity",
        json={"public_key": b64(_identity_key())},
    )

    assert r.status_code == 401


# ------------------------------------------------------------
# Lecture
# ------------------------------------------------------------

def test_lire_l_identite_d_un_autre_utilisateur(client, alice, bob):
    key = _identity_key()
    _publish(client, bob, key)

    r = client.get(f"/api/identity/{bob.id}", headers=alice.headers)

    assert r.status_code == 200, r.get_data(as_text=True)
    body = r.get_json()
    assert body["user_id"] == bob.id
    assert unb64(body["identity_public_key"]) == key


def test_identite_non_publiee(client, alice, bob):
    r = client.get(f"/api/identity/{bob.id}", headers=alice.headers)

    assert r.status_code == 404


def test_utilisateur_inconnu(client, alice):
    r = client.get("/api/identity/999999", headers=alice.headers)

    assert r.status_code == 404
