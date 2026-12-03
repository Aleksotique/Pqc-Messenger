import os
import base64
import json

import pytest

from client.keystore import (
    Keystore,
    KeystoreError,
    WrongPassphrase,
    SCRYPT_N_MIN,
)

from app.services.pqc_service import generate_mldsa_keypair, verify
from app.services.ratchet_service import RatchetChain, derive_chains

PASSPHRASE = "correct horse battery staple"
SECRET = bytes(range(256)) * 9   # 2304 octets, de la taille d'une clé privée

FAST = {"scrypt_n": SCRYPT_N_MIN}   # coût scrypt minimal pour accélérer les tests


@pytest.fixture
def path(tmp_path):
    return tmp_path / "alice.keystore.json"


def read_doc(path):
    return json.loads(path.read_text(encoding="utf-8"))


def write_doc(path, doc):
    path.write_text(json.dumps(doc), encoding="utf-8")


def test_aller_retour(path):
    keystore = Keystore.create(path, PASSPHRASE, **FAST)
    keystore.add_prekey(41, SECRET)

    reopened = Keystore.open(path, PASSPHRASE)

    assert reopened.has_prekey(41)
    assert reopened.get_prekey(41) == SECRET
    assert reopened.prekey_ids() == [41]


def test_plusieurs_prekeys_triees(path):
    keystore = Keystore.create(path, PASSPHRASE, **FAST)
    for prekey_id in (12, 3, 7):
        keystore.add_prekey(prekey_id, SECRET + bytes([prekey_id]))

    assert Keystore.open(path, PASSPHRASE).prekey_ids() == [3, 7, 12]


def test_mauvaise_phrase_de_passe(path):
    Keystore.create(path, PASSPHRASE, **FAST).add_prekey(1, SECRET)

    with pytest.raises(WrongPassphrase):
        Keystore.open(path, "mauvaise phrase de passe")


def test_aucune_cle_en_clair_dans_le_fichier(path):
    Keystore.create(path, PASSPHRASE, **FAST).add_prekey(1, SECRET)

    raw = path.read_bytes()

    assert SECRET not in raw
    assert base64.b64encode(SECRET) not in raw
    assert PASSPHRASE.encode() not in raw


def test_pop_retourne_puis_supprime_la_cle(path):
    keystore = Keystore.create(path, PASSPHRASE, **FAST)
    keystore.add_prekey(5, SECRET)

    assert keystore.pop_prekey(5) == SECRET

    assert not keystore.has_prekey(5)
    assert not Keystore.open(path, PASSPHRASE).has_prekey(5)

    with pytest.raises(KeyError):
        keystore.pop_prekey(5)


def test_pop_ne_touche_pas_les_autres_cles(path):
    keystore = Keystore.create(path, PASSPHRASE, **FAST)
    keystore.add_prekey(1, SECRET)
    keystore.add_prekey(2, SECRET[::-1])

    keystore.pop_prekey(1)

    reopened = Keystore.open(path, PASSPHRASE)
    assert reopened.prekey_ids() == [2]
    assert reopened.get_prekey(2) == SECRET[::-1]


def test_get_inconnu_leve_keyerror(path):
    keystore = Keystore.create(path, PASSPHRASE, **FAST)

    with pytest.raises(KeyError):
        keystore.get_prekey(99)


def test_chaque_sauvegarde_utilise_un_nonce_neuf(path):
    keystore = Keystore.create(path, PASSPHRASE, **FAST)
    keystore.add_prekey(1, SECRET)
    first = read_doc(path)

    keystore._save()          # même contenu, nouvelle sauvegarde
    second = read_doc(path)

    assert first["nonce"] != second["nonce"]
    assert first["ciphertext"] != second["ciphertext"]


def test_ciphertext_altere_refuse(path):
    Keystore.create(path, PASSPHRASE, **FAST).add_prekey(1, SECRET)

    doc = read_doc(path)
    raw = bytearray(base64.b64decode(doc["ciphertext"]))
    raw[0] ^= 0x01
    doc["ciphertext"] = base64.b64encode(bytes(raw)).decode()
    write_doc(path, doc)

    with pytest.raises(WrongPassphrase):
        Keystore.open(path, PASSPHRASE)


def test_parametres_scrypt_altere_refuses(path):
    Keystore.create(path, PASSPHRASE, **FAST).add_prekey(1, SECRET)

    doc = read_doc(path)
    doc["n"] = doc["n"] * 2          # valide, mais différent de l'original
    write_doc(path, doc)

    with pytest.raises(WrongPassphrase):
        Keystore.open(path, PASSPHRASE)


def test_cout_scrypt_demesure_refuse_avant_derivation(path):
    Keystore.create(path, PASSPHRASE, **FAST)

    doc = read_doc(path)
    doc["n"] = 2 ** 30
    write_doc(path, doc)

    with pytest.raises(KeystoreError):
        Keystore.open(path, PASSPHRASE)


def test_version_inconnue_refusee(path):
    Keystore.create(path, PASSPHRASE, **FAST)

    doc = read_doc(path)
    doc["version"] = 99
    write_doc(path, doc)

    with pytest.raises(KeystoreError):
        Keystore.open(path, PASSPHRASE)


def test_fichier_illisible_refuse(path):
    path.write_text("ceci n'est pas du JSON", encoding="utf-8")

    with pytest.raises(KeystoreError):
        Keystore.open(path, PASSPHRASE)


def test_fichier_absent(path):
    with pytest.raises(KeystoreError):
        Keystore.open(path, PASSPHRASE)


def test_creation_refuse_d_ecraser_un_keystore(path):
    Keystore.create(path, PASSPHRASE, **FAST).add_prekey(1, SECRET)

    with pytest.raises(KeystoreError):
        Keystore.create(path, "autre phrase", **FAST)

    # Le keystore d'origine est intact
    assert Keystore.open(path, PASSPHRASE).has_prekey(1)


def test_phrase_de_passe_vide_refusee(path):
    with pytest.raises(KeystoreError):
        Keystore.create(path, "", **FAST)


def test_prekey_en_double_refusee(path):
    keystore = Keystore.create(path, PASSPHRASE, **FAST)
    keystore.add_prekey(1, SECRET)

    with pytest.raises(KeystoreError):
        keystore.add_prekey(1, SECRET)


def test_cle_privee_vide_refusee(path):
    keystore = Keystore.create(path, PASSPHRASE, **FAST)

    with pytest.raises(KeystoreError):
        keystore.add_prekey(1, b"")


def test_open_or_create(path):
    first = Keystore.open_or_create(path, PASSPHRASE, **FAST)
    first.add_prekey(8, SECRET)

    second = Keystore.open_or_create(path, PASSPHRASE, **FAST)

    assert second.get_prekey(8) == SECRET

# ------------------------------------------------------------
# Identité ML-DSA
# ------------------------------------------------------------

MESSAGE = "message à signer".encode("utf-8")

def _contact_key() -> bytes:
    """Clé publique ML-DSA d'un contact fictif."""
    public_key, _ = generate_mldsa_keypair()
    return public_key


def test_identite_generee_a_la_creation(path):
    keystore = Keystore.create(path, PASSPHRASE, **FAST)

    public_key = keystore.identity_public_key()

    assert isinstance(public_key, bytes)
    assert len(public_key) == 1952  # ML-DSA-65


def test_identite_persistee_apres_reouverture(path):
    keystore = Keystore.create(path, PASSPHRASE, **FAST)

    reopened = Keystore.open(path, PASSPHRASE)

    assert reopened.identity_public_key() == keystore.identity_public_key()


def test_deux_keystores_ont_des_identites_differentes(tmp_path):
    a = Keystore.create(tmp_path / "a.json", PASSPHRASE, **FAST)
    b = Keystore.create(tmp_path / "b.json", PASSPHRASE, **FAST)

    assert a.identity_public_key() != b.identity_public_key()


def test_signature_verifiable_avec_la_cle_publique(path):
    keystore = Keystore.create(path, PASSPHRASE, **FAST)

    signature = keystore.sign(MESSAGE)

    # Ne lève pas d'exception si la signature est valide
    verify(keystore.identity_public_key(), MESSAGE, signature)


def test_signature_toujours_valide_apres_reouverture(path):
    keystore = Keystore.create(path, PASSPHRASE, **FAST)
    public_key = keystore.identity_public_key()

    signature = Keystore.open(path, PASSPHRASE).sign(MESSAGE)

    verify(public_key, MESSAGE, signature)


# ------------------------------------------------------------
# Contacts
# ------------------------------------------------------------

def test_contact_inconnu_renvoie_none(path):
    keystore = Keystore.create(path, PASSPHRASE, **FAST)

    assert keystore.known_identity(42) is None


def test_pin_puis_known_identity(path):
    keystore = Keystore.create(path, PASSPHRASE, **FAST)
    bob_key = _contact_key()

    keystore.pin_identity(42, bob_key)

    assert keystore.known_identity(42) == bob_key
    assert Keystore.open(path, PASSPHRASE).known_identity(42) == bob_key


def test_pin_deux_fois_refuse(path):
    keystore = Keystore.create(path, PASSPHRASE, **FAST)
    original = _contact_key()
    keystore.pin_identity(42, original)

    with pytest.raises(KeystoreError):
        keystore.pin_identity(42, _contact_key())

    # La clé d'origine n'a pas été écrasée, ni en mémoire ni sur disque
    assert keystore.known_identity(42) == original
    assert Keystore.open(path, PASSPHRASE).known_identity(42) == original


def test_replace_contact_inconnu_refuse(path):
    keystore = Keystore.create(path, PASSPHRASE, **FAST)

    with pytest.raises(KeystoreError):
        keystore.replace_identity(42, _contact_key())

    assert keystore.known_identity(42) is None


def test_replace_contact_connu(path):
    keystore = Keystore.create(path, PASSPHRASE, **FAST)
    keystore.pin_identity(42, _contact_key())
    new_key = _contact_key()

    keystore.replace_identity(42, new_key)

    assert keystore.known_identity(42) == new_key
    assert Keystore.open(path, PASSPHRASE).known_identity(42) == new_key


def test_pin_conserve_une_copie_de_la_cle(path):
    keystore = Keystore.create(path, PASSPHRASE, **FAST)
    bob_key = _contact_key()
    mutable = bytearray(bob_key)

    keystore.pin_identity(42, mutable)
    mutable[0] ^= 0x01  # l'appelant modifie son buffer après coup

    assert keystore.known_identity(42) == bob_key


def test_cle_de_mauvaise_taille_refusee(path):
    keystore = Keystore.create(path, PASSPHRASE, **FAST)

    with pytest.raises(KeystoreError):
        keystore.pin_identity(42, b"\x00" * 1184)  # taille d'une clé ML-KEM

    assert keystore.known_identity(42) is None

# ------------------------------------------------------------
# Handshakes en attente et sessions
# ------------------------------------------------------------

EPHEMERAL = b"\x01" * 2400  # le keystore ne contrôle pas la taille
S1 = b"\x02" * 32


def _chains(handshake_id=17):
    """Chaînes d'Alice (id 1) avec Bob (id 2)."""
    a2b, b2a = derive_chains(os.urandom(32), handshake_id)
    send = RatchetChain(a2b, 1, 2, handshake_id)
    recv = RatchetChain(b2a, 2, 1, handshake_id)
    return send, recv, a2b


def test_handshake_en_attente_persiste(path):
    keystore = Keystore.create(path, PASSPHRASE, **FAST)
    keystore.add_pending_handshake(17, 2, EPHEMERAL, S1)

    reopened = Keystore.open(path, PASSPHRASE)

    assert reopened.pending_handshake_ids() == [17]
    pending = reopened.get_pending_handshake(17)
    assert pending == {"recipient_id": 2, "ephemeral_secret_key": EPHEMERAL, "s1": S1}


def test_handshake_en_attente_en_double_refuse(path):
    keystore = Keystore.create(path, PASSPHRASE, **FAST)
    keystore.add_pending_handshake(17, 2, EPHEMERAL, S1)

    with pytest.raises(KeystoreError):
        keystore.add_pending_handshake(17, 2, EPHEMERAL, S1)


def test_complete_handshake_remplace_l_attente_par_une_session(path):
    keystore = Keystore.create(path, PASSPHRASE, **FAST)
    keystore.add_pending_handshake(17, 2, EPHEMERAL, S1)
    send, recv, _ = _chains()

    keystore.complete_handshake(17, 2, send.to_state(), recv.to_state())

    reopened = Keystore.open(path, PASSPHRASE)
    assert reopened.pending_handshake_ids() == []
    assert reopened.get_session(2)["handshake_id"] == 17


def test_complete_handshake_inconnu_refuse(path):
    keystore = Keystore.create(path, PASSPHRASE, **FAST)
    send, recv, _ = _chains()

    with pytest.raises(KeyError):
        keystore.complete_handshake(17, 2, send.to_state(), recv.to_state())

    assert keystore.get_session(2) is None


def test_accept_handshake_consomme_la_prekey(path):
    keystore = Keystore.create(path, PASSPHRASE, **FAST)
    keystore.add_prekey(5, SECRET)
    send, recv, _ = _chains()

    keystore.accept_handshake(5, 17, 1, send.to_state(), recv.to_state())

    reopened = Keystore.open(path, PASSPHRASE)
    assert not reopened.has_prekey(5)
    assert reopened.get_session(1)["handshake_id"] == 17


def test_session_restauree_continue_la_conversation(path):
    keystore = Keystore.create(path, PASSPHRASE, **FAST)
    keystore.add_pending_handshake(17, 2, EPHEMERAL, S1)
    send, recv, a2b = _chains()
    bob_recv = RatchetChain(a2b, 1, 2, 17)  # la chaîne de réception de Bob

    assert bob_recv.decrypt(send.encrypt(b"un")) == b"un"
    keystore.complete_handshake(17, 2, send.to_state(), recv.to_state())

    # Redémarrage du client d'Alice
    session = Keystore.open(path, PASSPHRASE).get_session(2)
    restored = RatchetChain.from_state(session["send_chain"])

    assert bob_recv.decrypt(restored.encrypt(b"deux")) == b"deux"


def test_save_session_met_a_jour_le_compteur(path):
    keystore = Keystore.create(path, PASSPHRASE, **FAST)
    keystore.add_pending_handshake(17, 2, EPHEMERAL, S1)
    send, recv, _ = _chains()
    keystore.complete_handshake(17, 2, send.to_state(), recv.to_state())

    send.encrypt(b"un")
    keystore.save_session(2, send.to_state(), recv.to_state())

    session = Keystore.open(path, PASSPHRASE).get_session(2)
    assert session["send_chain"]["counter"] == 1


def test_session_inconnue_renvoie_none(path):
    keystore = Keystore.create(path, PASSPHRASE, **FAST)

    assert keystore.get_session(2) is None
