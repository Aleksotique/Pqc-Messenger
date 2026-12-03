"""
Accès HTTP à l'API du serveur PQC-Messenger.
"""

import requests

DEFAULT_TIMEOUT = 10  # secondes


class ApiError(Exception):
    """Réponse HTTP d'erreur du serveur."""

    def __init__(self, status: int, message: str):
        super().__init__(f"{status} : {message}")
        self.status = status
        self.message = message


class ApiClient:

    def __init__(self, base_url: str, token: str | None = None):
        self.base_url = base_url.rstrip("/")
        self.token = token

    # ------------------------------------------------------------
    # Requête générique
    # ------------------------------------------------------------

    def _request(self, method: str, path: str, json: dict | None = None) -> dict:
        headers = {}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"

        try:
            r = requests.request(
                method,
                self.base_url + path,
                json=json,
                headers=headers,
                timeout=DEFAULT_TIMEOUT,
            )
        except requests.RequestException as exc:
            raise ApiError(0, f"Serveur injoignable : {exc}") from None

        try:
            body = r.json()
        except ValueError:
            body = {}

        if not r.ok:
            message = body.get("message") or body.get("msg") or r.reason
            raise ApiError(r.status_code, str(message))

        return body

    # ------------------------------------------------------------
    # Comptes
    # ------------------------------------------------------------

    def register(self, username: str, email: str, password: str) -> int:
        body = self._request("POST", "/api/auth/register", {
            "username": username, "email": email, "password": password,
        })
        return body["id"]

    def login(self, email: str, password: str) -> str:
        """Renvoie le JWT et le garde pour les requêtes suivantes."""
        body = self._request("POST", "/api/auth/login", {
            "email": email, "password": password,
        })
        self.token = body["access_token"]
        return self.token

    def me(self) -> dict:
        return self._request("GET", "/api/me")

    def find_user(self, username: str) -> dict:
        return self._request("GET", f"/api/users/{username}")

    # ------------------------------------------------------------
    # Identité et PreKeys
    # ------------------------------------------------------------

    def publish_identity(self, public_key_b64: str) -> None:
        self._request("POST", "/api/identity", {"public_key": public_key_b64})

    def get_identity(self, user_id: int) -> str:
        return self._request("GET", f"/api/identity/{user_id}")["identity_public_key"]

    def publish_prekey(self, public_key_b64: str, signature_b64: str) -> int:
        body = self._request("POST", "/api/prekeys", {
            "public_key": public_key_b64, "signature": signature_b64,
        })
        return body["id"]

    def get_prekey(self, user_id: int) -> dict:
        """Une PreKey disponible de user_id : {"id", "user_id", "public_key", "signature"}."""
        return self._request("GET", f"/api/prekeys/{user_id}")

    def get_username(self, user_id: int) -> str:
        return self._request("GET", f"/api/identity/{user_id}")["username"]

    # ------------------------------------------------------------
    # Handshakes
    # ------------------------------------------------------------

    def create_handshake(self, recipient_id: int, prekey_id: int,
                         ephemeral_public_key_b64: str,
                         prekey_ciphertext_b64: str,
                         signature_b64: str) -> int:
        body = self._request("POST", "/api/handshakes", {
            "recipient_id": recipient_id,
            "prekey_id": prekey_id,
            "ephemeral_public_key": ephemeral_public_key_b64,
            "prekey_ciphertext": prekey_ciphertext_b64,
            "signature": signature_b64,
        })
        return body["id"]

    def pending_handshakes(self) -> list:
        """Handshakes reçus en attente de réponse."""
        return self._request("GET", "/api/handshakes")["handshakes"]

    def respond_handshake(self, handshake_id: int, ephemeral_ciphertext_b64: str) -> None:
        self._request("POST", f"/api/handshakes/{handshake_id}/respond", {
            "ephemeral_ciphertext": ephemeral_ciphertext_b64,
        })

    def get_handshake(self, handshake_id: int) -> dict:
        return self._request("GET", f"/api/handshakes/{handshake_id}")

    # ------------------------------------------------------------
    # Messages
    # ------------------------------------------------------------

    def send_message(self, recipient_id: int, handshake_id: int,
                     ciphertext_b64: str, counter: int) -> None:
        self._request("POST", "/api/messages", {
            "recipient_id": recipient_id,
            "handshake_id": handshake_id,
            "ciphertext": ciphertext_b64,
            "counter": counter,
        })

    def messages(self) -> list:
        return self._request("GET", "/api/messages")["messages"]
