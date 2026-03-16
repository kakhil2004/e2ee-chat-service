from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os 

from dataclasses import dataclass, field

@dataclass
class UserKeys:
    ik_sign_priv: Ed25519PrivateKey   # for signing
    ik_priv: X25519PrivateKey         # identity key, used in DH
    spk_priv: X25519PrivateKey        # signed prekey, used in DH
    spk_sig: bytes                    # signature over spk_pub
    opks: dict = field(default_factory=dict)  # {id: X25519PrivateKey}

@dataclass
class PublicBundle:
    ik_pub: bytes
    ik_sign_pub: bytes
    spk_pub: bytes
    spk_sig: bytes
    opk_pub: bytes
    opk_id: int

def generate_user():
    ik_sign_priv = Ed25519PrivateKey.generate()
    ik_priv = X25519PrivateKey.generate()
    spk_priv = X25519PrivateKey.generate()
    spk_pub_bytes = spk_priv.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw
    )
    spk_sig = ik_sign_priv.sign(spk_pub_bytes)
    opks = {}
    for i in range(100):
        opks[i] = X25519PrivateKey.generate()
    
    return UserKeys(ik_sign_priv, ik_priv, spk_priv, spk_sig, opks)

def get_public_bundle(user : UserKeys):
    opk_id = list(user.opks.keys())[0]
    ret = PublicBundle(
        user.ik_priv.public_key().public_bytes_raw(),
        user.ik_sign_priv.public_key().public_bytes_raw(), 
        user.spk_priv.public_key().public_bytes_raw(), 
        user.spk_sig, user.opks[opk_id].public_key().public_bytes_raw(), 
        opk_id
        )
    return ret

def x3dh_send(sender: UserKeys, recipient_bundle: PublicBundle):
    try:
        Ed25519PublicKey.from_public_bytes(recipient_bundle.ik_sign_pub).verify(recipient_bundle.spk_sig, recipient_bundle.spk_pub)
    except:
        raise ValueError("Corrupt Bundle")
    
    ek = X25519PrivateKey.generate()

    dh1 = sender.ik_priv.exchange(X25519PublicKey.from_public_bytes(recipient_bundle.spk_pub))
    dh2 = ek.exchange(X25519PublicKey.from_public_bytes(recipient_bundle.ik_pub))
    dh3 = ek.exchange(X25519PublicKey.from_public_bytes(recipient_bundle.spk_pub))
    dh4 = ek.exchange(X25519PublicKey.from_public_bytes(recipient_bundle.opk_pub))
    shared_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"x3dh",
    ).derive(dh1 + dh2 + dh3 + dh4)

    return shared_key, ek.public_key().public_bytes_raw()

def x3dh_receive(recipient: UserKeys, sender_ik_pub: bytes, sender_ek_pub: bytes, opk_id: int):
    dh1 = recipient.spk_priv.exchange(X25519PublicKey.from_public_bytes(sender_ik_pub))
    dh2 = recipient.ik_priv.exchange(X25519PublicKey.from_public_bytes(sender_ek_pub))
    dh3 = recipient.spk_priv.exchange(X25519PublicKey.from_public_bytes(sender_ek_pub))
    dh4 = recipient.opks[opk_id].exchange(X25519PublicKey.from_public_bytes(sender_ek_pub))
    del recipient.opks[opk_id]

    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"x3dh"
    ).derive(dh1 + dh2 + dh3 + dh4)

def encrypt(shared_key: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
    aesgcm = AESGCM(shared_key)
    nonce = os.urandom(12)
    ct = aesgcm.encrypt(nonce, plaintext, None)
    return nonce, ct

def decrypt(shared_key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    aesgcm = AESGCM(shared_key)
    ct = aesgcm.decrypt(nonce, ciphertext, None)
    return ct

alice = generate_user()
bob = generate_user()
bob_pub = get_public_bundle(bob)

alice_shared, alice_ek_pub = x3dh_send(alice, bob_pub)
bob_shared = x3dh_receive(bob, alice.ik_priv.public_key().public_bytes_raw(), alice_ek_pub, bob_pub.opk_id)

assert alice_shared == bob_shared
nonce, ct = encrypt(bob_shared, b"crypto lol")
print(decrypt(alice_shared, nonce, ct))