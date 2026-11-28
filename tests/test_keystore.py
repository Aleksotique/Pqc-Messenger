import base64
import json

import pytest

from client.keystore import (
    Keystore,
    KeystoreError,
    WrongPassphrase,
    SCRYPT_N_MIN,
)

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