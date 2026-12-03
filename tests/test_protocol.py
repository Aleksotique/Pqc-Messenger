import pytest

from client.api import ApiClient, ApiError
from client.keystore import Keystore
from client import protocol

FAST = {"scrypt_n": 2 ** 14}


class FlaskApi(ApiClient):
    """ApiClient qui passe par le client de test Flask au lieu du réseau."""

    def __init__(self, client, headers):
        super().__init__("", headers["Authorization"].removeprefix("Bearer "))
        self._client = client

    def _request(self, method, path, json=None):
        r = self._client.open(
            path, method=method, json=json,
            headers={"Authorization": f"Bearer {self.token}"},
        )
        body = r.get_json(silent=True) or {}
        if r.status_code >= 400:
            raise ApiError(r.status_code, str(body.get("message") or body.get("msg")))
        return body


@pytest.fixture
def setup(client, alice, bob, tmp_path):
    a_api, b_api = FlaskApi(client, alice.headers), FlaskApi(client, bob.headers)
    a_ks = Keystore.create(tmp_path / "alice.json", "phrase-a", **FAST)
    b_ks = Keystore.create(tmp_path / "bob.json", "phrase-b", **FAST)
    for api, ks, user in ((a_api, a_ks, alice), (b_api, b_ks, bob)):
        protocol.setup_identity(api, ks)
        protocol.publish_prekeys(api, ks, user.id, 2)
    return a_api, a_ks, b_api, b_ks


def test_conversation_complete(setup, alice, bob):
    a_api, a_ks, b_api, b_ks = setup

    protocol.connect(a_api, a_ks, alice.id, bob.id)
    assert protocol.accept_incoming(b_api, b_ks, bob.id) == [(alice.id, None)]
    assert protocol.finalize_outgoing(a_api, a_ks, alice.id) == [bob.id]

    protocol.send(a_api, a_ks, bob.id, "Salut Bob")
    protocol.send(a_api, a_ks, bob.id, "Ça marche ?")
    assert protocol.receive(b_api, b_ks, bob.id) == [
        (alice.id, "Salut Bob"), (alice.id, "Ça marche ?")]

    protocol.send(b_api, b_ks, alice.id, "Oui !")
    assert protocol.receive(a_api, a_ks, alice.id) == [(bob.id, "Oui !")]

    # Rien de nouveau : les messages déjà lus ne reviennent pas
    assert protocol.receive(b_api, b_ks, bob.id) == []


def test_conversation_apres_redemarrage(setup, alice, bob, tmp_path):
    a_api, a_ks, b_api, b_ks = setup
    protocol.connect(a_api, a_ks, alice.id, bob.id)
    protocol.accept_incoming(b_api, b_ks, bob.id)
    protocol.finalize_outgoing(a_api, a_ks, alice.id)
    protocol.send(a_api, a_ks, bob.id, "un")
    protocol.receive(b_api, b_ks, bob.id)

    # Les deux clients "redémarrent" : on rouvre les keystores
    a_ks = Keystore.open(tmp_path / "alice.json", "phrase-a")
    b_ks = Keystore.open(tmp_path / "bob.json", "phrase-b")

    protocol.send(a_api, a_ks, bob.id, "deux")
    assert protocol.receive(b_api, b_ks, bob.id) == [(alice.id, "deux")]


def test_changement_d_identite_bloque_connect(setup, app, alice, bob):
    from app import db
    from app.models.user import User
    from app.services.pqc_service import generate_mldsa_keypair
    a_api, a_ks, _, _ = setup

    protocol.connect(a_api, a_ks, alice.id, bob.id)  # premier contact : épinglage

    fake, _ = generate_mldsa_keypair()
    with app.app_context():
        db.session.get(User, bob.id).identity_public_key = protocol._b64(fake)
        db.session.commit()

    with pytest.raises(protocol.TrustError):
        protocol.connect(a_api, a_ks, alice.id, bob.id)


def test_envoi_sans_session_refuse(setup, alice, bob):
    a_api, a_ks, _, _ = setup

    with pytest.raises(protocol.ProtocolError):
        protocol.send(a_api, a_ks, bob.id, "trop tôt")
