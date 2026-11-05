from pathlib import Path
import json

from app.services.pqc_service import generate_mlkem_keypair


KEYS_DIR = Path(__file__).parent / "keys"

PRIVATE_KEY_FILE = KEYS_DIR / "bob_mlkem_private.key"
PUBLIC_KEY_FILE = KEYS_DIR / "bob_mlkem_public.key"

PREKEY_MAPPING_FILE = KEYS_DIR / "prekey_mapping.json"


# ============================================================
# CLÉS ML-KEM PRINCIPALES DE BOB
# ============================================================

def save_bob_keys(public_key: bytes, private_key: bytes):
    KEYS_DIR.mkdir(parents=True, exist_ok=True)

    PRIVATE_KEY_FILE.write_bytes(private_key)
    PUBLIC_KEY_FILE.write_bytes(public_key)


def load_bob_keys():
    if not PRIVATE_KEY_FILE.exists() or not PUBLIC_KEY_FILE.exists():
        raise FileNotFoundError(
            "Clés de Bob introuvables"
        )

    private_key = PRIVATE_KEY_FILE.read_bytes()
    public_key = PUBLIC_KEY_FILE.read_bytes()

    return public_key, private_key


def get_or_create_bob_keys():

    if (
        PRIVATE_KEY_FILE.exists()
        and PUBLIC_KEY_FILE.exists()
    ):
        return load_bob_keys()

    public_key, private_key = generate_mlkem_keypair()

    save_bob_keys(
        public_key,
        private_key
    )

    return public_key, private_key


# ============================================================
# GÉNÉRATION DES PREKEYS
# ============================================================

def generate_bob_prekeys(count=10):

    KEYS_DIR.mkdir(parents=True, exist_ok=True)

    prekeys = []

    for i in range(count):

        public_key, private_key = generate_mlkem_keypair()

        private_file = (
            KEYS_DIR
            / f"bob_prekey_{i}_private.key"
        )

        public_file = (
            KEYS_DIR
            / f"bob_prekey_{i}_public.key"
        )

        private_file.write_bytes(private_key)
        public_file.write_bytes(public_key)

        prekeys.append({
            "id": i,
            "public_key": public_key,
            "private_key": private_key,
        })

    return prekeys


def save_prekey(
    prekey_id: int,
    public_key: bytes,
    private_key: bytes
):

    KEYS_DIR.mkdir(parents=True, exist_ok=True)

    private_file = (
        KEYS_DIR
        / f"bob_prekey_{prekey_id}_private.key"
    )

    public_file = (
        KEYS_DIR
        / f"bob_prekey_{prekey_id}_public.key"
    )

    private_file.write_bytes(private_key)
    public_file.write_bytes(public_key)


def load_prekey_private(prekey_id: int) -> bytes:

    private_file = (
        KEYS_DIR
        / f"bob_prekey_{prekey_id}_private.key"
    )

    if not private_file.exists():
        raise FileNotFoundError(
            f"Clé privée de la PreKey #{prekey_id} introuvable"
        )

    return private_file.read_bytes()


def delete_prekey_private(prekey_id: int):

    private_file = (
        KEYS_DIR
        / f"bob_prekey_{prekey_id}_private.key"
    )

    if private_file.exists():
        private_file.unlink()


# ============================================================
# PREKEYS PERSISTANTES
# ============================================================

def get_or_create_prekeys(count=10):

    KEYS_DIR.mkdir(parents=True, exist_ok=True)

    prekeys = []

    for prekey_id in range(count):

        private_file = (
            KEYS_DIR
            / f"bob_prekey_{prekey_id}_private.key"
        )

        public_file = (
            KEYS_DIR
            / f"bob_prekey_{prekey_id}_public.key"
        )

        if (
            private_file.exists()
            and public_file.exists()
        ):

            private_key = private_file.read_bytes()
            public_key = public_file.read_bytes()

        else:

            public_key, private_key = (
                generate_mlkem_keypair()
            )

            save_prekey(
                prekey_id,
                public_key,
                private_key
            )

        prekeys.append({
            "id": prekey_id,
            "public_key": public_key,
            "private_key": private_key,
        })

    return prekeys


# ============================================================
# MAPPING ID SERVEUR → ID LOCAL
# ============================================================

def save_prekey_mapping(
    server_prekey_id: int,
    local_prekey_id: int
):

    KEYS_DIR.mkdir(parents=True, exist_ok=True)

    mapping = {}

    if PREKEY_MAPPING_FILE.exists():

        try:

            mapping = json.loads(
                PREKEY_MAPPING_FILE.read_text(
                    encoding="utf-8"
                )
            )

        except json.JSONDecodeError:

            mapping = {}

    mapping[str(server_prekey_id)] = local_prekey_id

    PREKEY_MAPPING_FILE.write_text(
        json.dumps(
            mapping,
            indent=2
        ),
        encoding="utf-8"
    )


def get_local_prekey_id(
    server_prekey_id: int
) -> int:

    if not PREKEY_MAPPING_FILE.exists():

        raise KeyError(
            "Aucun mapping de PreKey disponible"
        )

    mapping = json.loads(
        PREKEY_MAPPING_FILE.read_text(
            encoding="utf-8"
        )
    )

    key = str(server_prekey_id)

    if key not in mapping:

        raise KeyError(
            f"Aucune clé locale associée "
            f"à la PreKey serveur #{server_prekey_id}"
        )

    return int(mapping[key])


def load_prekey_private_by_server_id(
    server_prekey_id: int
) -> bytes:

    local_prekey_id = get_local_prekey_id(
        server_prekey_id
    )

    return load_prekey_private(
        local_prekey_id
    )


def delete_prekey_mapping(
    server_prekey_id: int
):

    if not PREKEY_MAPPING_FILE.exists():
        return

    mapping = json.loads(
        PREKEY_MAPPING_FILE.read_text(
            encoding="utf-8"
        )
    )

    key = str(server_prekey_id)

    if key in mapping:

        del mapping[key]

        PREKEY_MAPPING_FILE.write_text(
            json.dumps(
                mapping,
                indent=2
            ),
            encoding="utf-8"
        )