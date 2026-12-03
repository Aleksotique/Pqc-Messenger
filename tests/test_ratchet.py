import pytest, os
from cryptography.exceptions import InvalidTag

from app.services.ratchet_service import (
    RatchetChain,
    derive_chains,
    kdf_chain,
)

SESSION_KEY = b"\x42" * 32
ALICE, BOB, HANDSHAKE = 1, 2, 7


def make_pair():
    """Alice envoie à Bob sur la chaîne Alice -> Bob."""
    alice_key, _ = derive_chains(SESSION_KEY, HANDSHAKE)
    sender = RatchetChain(alice_key, ALICE, BOB, HANDSHAKE)
    receiver = RatchetChain(alice_key, ALICE, BOB, HANDSHAKE)
    return sender, receiver


def test_derivation_des_chaines_deterministe():
    assert derive_chains(SESSION_KEY, HANDSHAKE) == derive_chains(
        SESSION_KEY, HANDSHAKE
    )


def test_les_deux_sens_ont_des_chaines_differentes():
    alice_to_bob, bob_to_alice = derive_chains(SESSION_KEY, HANDSHAKE)
    assert alice_to_bob != bob_to_alice


def test_handshake_different_donne_chaines_differentes():
    assert derive_chains(SESSION_KEY, 1) != derive_chains(SESSION_KEY, 2)


def test_chaque_pas_donne_une_cle_de_message_nouvelle():
    key = b"\x01" * 32
    seen = set()
    for _ in range(5):
        key, message_key = kdf_chain(key)
        seen.add(message_key)
    assert len(seen) == 5


def test_cle_de_message_differente_de_la_cle_de_chaine():
    next_key, message_key = kdf_chain(b"\x01" * 32)
    assert next_key != message_key


def test_messages_dans_l_ordre_dechiffres():
    sender, receiver = make_pair()
    messages = [b"un", b"deux", b"trois"]

    wire = [sender.encrypt(m) for m in messages]

    assert [receiver.decrypt(w) for w in wire] == messages


def test_meme_clair_donne_des_chiffres_differents():
    sender, _ = make_pair()
    assert sender.encrypt(b"same") != sender.encrypt(b"same")


def test_le_plaintext_n_apparait_pas_dans_le_message():
    sender, _ = make_pair()
    wire = sender.encrypt(b"message secret")
    assert b"message secret" not in wire


def test_rejeu_refuse():
    sender, receiver = make_pair()
    wire = sender.encrypt(b"une fois")

    assert receiver.decrypt(wire) == b"une fois"
    with pytest.raises(ValueError):
        receiver.decrypt(wire)


def test_message_hors_ordre_refuse():
    sender, receiver = make_pair()
    first = sender.encrypt(b"premier")
    second = sender.encrypt(b"second")

    with pytest.raises(ValueError):
        receiver.decrypt(second)

    assert receiver.decrypt(first) == b"premier"
    assert receiver.decrypt(second) == b"second"


def test_ciphertext_altere_refuse():
    sender, receiver = make_pair()
    wire = bytearray(sender.encrypt(b"intact"))
    wire[-1] ^= 0x01

    with pytest.raises(InvalidTag):
        receiver.decrypt(bytes(wire))


def test_contexte_different_refuse():
    alice_key, _ = derive_chains(SESSION_KEY, HANDSHAKE)
    sender = RatchetChain(alice_key, ALICE, BOB, HANDSHAKE)
    receiver = RatchetChain(alice_key, ALICE, BOB, HANDSHAKE + 1)

    with pytest.raises(InvalidTag):
        receiver.decrypt(sender.encrypt(b"hors contexte"))


def test_echec_de_dechiffrement_ne_fait_pas_avancer_l_etat():
    sender, receiver = make_pair()
    wire = sender.encrypt(b"valide")

    tampered = bytearray(wire)
    tampered[-1] ^= 0x01

    with pytest.raises(InvalidTag):
        receiver.decrypt(bytes(tampered))

    assert receiver.counter == 0
    assert receiver.decrypt(wire) == b"valide"


def test_message_trop_court_refuse():
    _, receiver = make_pair()
    with pytest.raises(ValueError):
        receiver.decrypt(b"\x00" * 10)


def test_cle_courante_ne_permet_pas_de_lire_le_passe():
    sender, _ = make_pair()
    old = sender.encrypt(b"ancien")
    sender.encrypt(b"recent")

    alice_key, _ = derive_chains(SESSION_KEY, HANDSHAKE)
    stolen = RatchetChain(alice_key, ALICE, BOB, HANDSHAKE)
    for _ in range(2):
        stolen._chain_key, _ = kdf_chain(stolen._chain_key)
    stolen.counter = 2

    with pytest.raises(ValueError):
        stolen.decrypt(old)

def test_chaine_restauree_continue_la_conversation():
    a2b, _ = derive_chains(os.urandom(32), 17)
    sender = RatchetChain(a2b, 1, 2, 17)
    receiver = RatchetChain(a2b, 1, 2, 17)

    for text in (b"un", b"deux"):
        assert receiver.decrypt(sender.encrypt(text)) == text

    # Simule un redémarrage du client des deux côtés
    sender = RatchetChain.from_state(sender.to_state())
    receiver = RatchetChain.from_state(receiver.to_state())

    assert receiver.decrypt(sender.encrypt(b"trois")) == b"trois"


def test_chaine_restauree_ne_reutilise_pas_de_compteur():
    a2b, _ = derive_chains(os.urandom(32), 17)
    sender = RatchetChain(a2b, 1, 2, 17)
    sender.encrypt(b"un")
    sender.encrypt(b"deux")

    restored = RatchetChain.from_state(sender.to_state())
    wire = restored.encrypt(b"trois")

    # Les 4 premiers octets du message sont le compteur
    assert int.from_bytes(wire[:4], "big") == 2
