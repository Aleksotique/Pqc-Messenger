import base64
import os

from client.messaging_client import (
    encrypt_for_conversation,
    decrypt_from_conversation
)

key = os.urandom(32)

key_base64 = base64.b64encode(key).decode("utf-8")

message = "Bonjour Bob, message confidentiel."

ciphertext = encrypt_for_conversation(
    message,
    key_base64
)

print("Message d'Alice :")
print(message)

print("\nCiphertext envoyé au serveur :")
print(ciphertext)

decrypted = decrypt_from_conversation(
    ciphertext,
    key_base64
)

print("\nMessage déchiffré par Bob :")
print(decrypted)