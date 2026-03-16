import base64
import time

import requests

from .crypto import generate_user, get_public_bundle, x3dh_send, x3dh_receive, encrypt, decrypt
from .serialization import bundle_to_dict, dict_to_bundle
from . import keys as keystore


class SecureChatClient:
    def __init__(self, username: str, user_keys, server_url: str):
        self.username = username
        self.keys = user_keys
        self.server_url = server_url.rstrip("/")

    # ------------------------------------------------------------------
    # Construction
    # ------------------------------------------------------------------

    @classmethod
    def register(cls, username: str, server_url: str, keys_path: str, password: str) -> "SecureChatClient":
        """Generate keys, register with the server, save keys locally encrypted with password."""
        user_keys = generate_user()
        bundle = get_public_bundle(user_keys)

        res = requests.post(f"{server_url}/users/register", json={
            "username": username,
            "bundle": bundle_to_dict(bundle),
        })
        res.raise_for_status()

        instance = cls(username, user_keys, server_url)
        keystore.save(user_keys, keys_path, password)
        return instance

    @classmethod
    def load(cls, username: str, server_url: str, keys_path: str, password: str) -> "SecureChatClient":
        """Load an existing user by decrypting the local keys file with password."""
        user_keys = keystore.load(keys_path, password)
        return cls(username, user_keys, server_url)

    # ------------------------------------------------------------------
    # Messaging
    # ------------------------------------------------------------------

    def send(self, recipient: str, plaintext: str):
        """Fetch recipient's bundle, perform X3DH + AES-GCM locally, send sealed envelope."""
        res = requests.get(f"{self.server_url}/users/{recipient}/bundle")
        res.raise_for_status()
        recipient_bundle = dict_to_bundle(res.json())

        shared_key, ek_pub = x3dh_send(self.keys, recipient_bundle)
        nonce, ciphertext = encrypt(shared_key, plaintext.encode())

        res = requests.post(f"{self.server_url}/messages/send", json={
            "sender":        self.username,
            "recipient":     recipient,
            "sender_ik_pub": _b64(self.keys.ik_priv.public_key().public_bytes_raw()),
            "sender_ek_pub": _b64(ek_pub),
            "opk_id":        recipient_bundle.opk_id,
            "nonce":         _b64(nonce),
            "ciphertext":    _b64(ciphertext),
        })
        res.raise_for_status()

    def fetch(self) -> list[tuple[str, str]]:
        """
        Fetch all pending messages from the server, decrypt each one locally.
        Messages are deleted server-side the moment they are fetched.
        Returns a list of (sender_username, plaintext) tuples.
        """
        res = requests.get(
            f"{self.server_url}/messages/{self.username}",
            headers=self._auth_headers(),
        )
        res.raise_for_status()

        messages = []
        for env in res.json():
            shared_key = x3dh_receive(
                self.keys,
                base64.b64decode(env["sender_ik_pub"]),
                base64.b64decode(env["sender_ek_pub"]),
                env["opk_id"],
            )
            plaintext = decrypt(
                shared_key,
                base64.b64decode(env["nonce"]),
                base64.b64decode(env["ciphertext"]),
            )
            messages.append((env["sender"], plaintext.decode()))

        # Persist updated keys — OPKs are consumed on each receive
        return messages

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    def _auth_headers(self) -> dict:
        ts = str(int(time.time()))
        sig = self.keys.ik_sign_priv.sign(ts.encode())
        return {
            "x-timestamp": ts,
            "x-signature": _b64(sig),
        }


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()
