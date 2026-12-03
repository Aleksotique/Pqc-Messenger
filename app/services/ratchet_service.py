import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

NONCE_SIZE = 12
COUNTER_SIZE = 4
HEADER_SIZE = COUNTER_SIZE + NONCE_SIZE


def _hkdf(key: bytes, length: int, info: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=None,
        info=info,
    ).derive(key)


def derive_chains(session_key: bytes, handshake_id: int) -> tuple[bytes, bytes]:
    """
    Dérive deux chaînes à partir de la clé de session :
    (chaîne Alice -> Bob, chaîne Bob -> Alice).
    """
    okm = _hkdf(
        session_key,
        64,
        b"pqc-messenger/chains/v1|" + str(handshake_id).encode(),
    )
    return okm[:32], okm[32:]


def kdf_chain(chain_key: bytes) -> tuple[bytes, bytes]:
    """
    Avance la chaîne d'un cran.
    Retourne (prochaine clé de chaîne, clé du message courant).
    """
    okm = _hkdf(chain_key, 64, b"pqc-messenger/chain-step/v1")
    return okm[:32], okm[32:]


class RatchetChain:
    """
    Une chaîne dans un seul sens. Format d'un message :

        compteur (4 octets) || nonce (12 octets) || ciphertext + tag GCM

    Le receveur n'accepte que le compteur attendu : un message rejoué
    ou reçu hors ordre est refusé. L'état n'avance qu'après un
    déchiffrement réussi.
    """

    def __init__(
        self,
        chain_key: bytes,
        sender_id: int,
        recipient_id: int,
        handshake_id: int,
    ):
        self._chain_key = chain_key
        self._sender_id = sender_id
        self._recipient_id = recipient_id
        self._handshake_id = handshake_id
        self.counter = 0

    def _aad(self, counter: int) -> bytes:
        return (
            f"pqc-messenger|{self._handshake_id}|"
            f"{self._sender_id}|{self._recipient_id}|{counter}"
        ).encode()

    def encrypt(self, plaintext: bytes) -> bytes:
        next_key, message_key = kdf_chain(self._chain_key)

        counter = self.counter
        nonce = os.urandom(NONCE_SIZE)
        ciphertext = AESGCM(message_key).encrypt(
            nonce, plaintext, self._aad(counter)
        )

        # Mise à jour de l'état seulement après succès
        self._chain_key = next_key
        self.counter += 1

        return counter.to_bytes(COUNTER_SIZE, "big") + nonce + ciphertext

    def decrypt(self, message: bytes) -> bytes:
        if len(message) <= HEADER_SIZE:
            raise ValueError("Message trop court")

        counter = int.from_bytes(message[:COUNTER_SIZE], "big")
        if counter != self.counter:
            raise ValueError("Message rejoué ou hors ordre")

        nonce = message[COUNTER_SIZE:HEADER_SIZE]
        ciphertext = message[HEADER_SIZE:]

        next_key, message_key = kdf_chain(self._chain_key)

        # Lève InvalidTag si le message ou son contexte a été modifié
        plaintext = AESGCM(message_key).decrypt(
            nonce, ciphertext, self._aad(counter)
        )

        self._chain_key = next_key
        self.counter += 1

        return plaintext

    def to_state(self) -> dict:
        """
        État complet de la chaîne, pour la sauvegarder (keystore).
        La clé de chaîne est un secret : cet état ne doit jamais être
        écrit en clair.
        """
        return {
            "chain_key": self._chain_key,
            "sender_id": self._sender_id,
            "recipient_id": self._recipient_id,
            "handshake_id": self._handshake_id,
            "counter": self.counter,
        }

    @classmethod
    def from_state(cls, state: dict) -> "RatchetChain":
        """Reconstruit une chaîne à partir de to_state()."""
        counter = int(state["counter"])
        if counter < 0:
            raise ValueError("Compteur de chaîne invalide")

        chain = cls(
            bytes(state["chain_key"]),
            int(state["sender_id"]),
            int(state["recipient_id"]),
            int(state["handshake_id"]),
        )
        chain.counter = counter
        return chain
