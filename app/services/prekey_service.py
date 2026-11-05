import base64

from app.services.pqc_service import generate_mlkem_keypair


def generate_prekey():
    """
    Génère une paire de clés ML-KEM-768 destinée
    à être utilisée une seule fois.
    """

    public_key, private_key = generate_mlkem_keypair()

    return {
        "public_key": base64.b64encode(public_key).decode("utf-8"),
        "private_key": base64.b64encode(private_key).decode("utf-8"),
    }