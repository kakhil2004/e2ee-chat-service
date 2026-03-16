import base64
import time

from fastapi.testclient import TestClient

from api.main import app
from client.crypto import generate_user, get_public_bundle, x3dh_send, x3dh_receive, encrypt, decrypt
from client.serialization import bundle_to_dict, dict_to_bundle

client = TestClient(app)


def auth_headers(user_keys):
    """Sign the current timestamp with ik_sign_priv to prove identity."""
    ts = str(int(time.time()))
    sig = user_keys.ik_sign_priv.sign(ts.encode())
    return {
        "x-timestamp": ts,
        "x-signature": base64.b64encode(sig).decode(),
    }


def register(username):
    user = generate_user()
    bundle = get_public_bundle(user)
    res = client.post("/users/register", json={
        "username": username,
        "bundle": bundle_to_dict(bundle),
    })
    assert res.status_code == 200
    return user, bundle


def test_register():
    register("alice_reg")
    print("register: PASS")


def test_register_duplicate():
    user = generate_user()
    bundle = get_public_bundle(user)
    payload = {"username": "bob_dup", "bundle": bundle_to_dict(bundle)}
    client.post("/users/register", json=payload)
    res = client.post("/users/register", json=payload)
    assert res.status_code == 409
    print("duplicate username: PASS")


def test_get_bundle():
    _, original_bundle = register("carol")
    res = client.get("/users/carol/bundle")
    assert res.status_code == 200
    fetched = dict_to_bundle(res.json())
    assert fetched.ik_pub == original_bundle.ik_pub
    assert fetched.spk_pub == original_bundle.spk_pub
    print("get bundle: PASS")


def test_get_bundle_not_found():
    res = client.get("/users/nobody/bundle")
    assert res.status_code == 404
    print("get bundle 404: PASS")


def test_fetch_requires_auth():
    dave, _ = register("dave_auth")

    # No headers — should be rejected
    res = client.get("/messages/dave_auth")
    assert res.status_code == 422  # missing required headers

    # Wrong key — should be rejected
    impostor = generate_user()
    res = client.get("/messages/dave_auth", headers=auth_headers(impostor))
    assert res.status_code == 403

    # Correct key — should succeed
    res = client.get("/messages/dave_auth", headers=auth_headers(dave))
    assert res.status_code == 200
    print("fetch requires auth: PASS")


def test_send_and_fetch_message():
    alice, _ = register("alice_msg")
    bob, bob_bundle = register("bob_msg")

    # Alice fetches Bob's bundle and performs X3DH + encrypt locally
    res = client.get("/users/bob_msg/bundle")
    recipient_bundle = dict_to_bundle(res.json())
    shared_key, ek_pub = x3dh_send(alice, recipient_bundle)
    nonce, ciphertext = encrypt(shared_key, b"hello bob")

    res = client.post("/messages/send", json={
        "sender": "alice_msg",
        "recipient": "bob_msg",
        "sender_ik_pub": base64.b64encode(alice.ik_priv.public_key().public_bytes_raw()).decode(),
        "sender_ek_pub": base64.b64encode(ek_pub).decode(),
        "opk_id": recipient_bundle.opk_id,
        "nonce": base64.b64encode(nonce).decode(),
        "ciphertext": base64.b64encode(ciphertext).decode(),
    })
    assert res.status_code == 200

    # Bob fetches with valid auth
    res = client.get("/messages/bob_msg", headers=auth_headers(bob))
    assert res.status_code == 200
    envelopes = res.json()
    assert len(envelopes) == 1

    env = envelopes[0]
    bob_shared = x3dh_receive(
        bob,
        base64.b64decode(env["sender_ik_pub"]),
        base64.b64decode(env["sender_ek_pub"]),
        env["opk_id"],
    )
    plaintext = decrypt(bob_shared, base64.b64decode(env["nonce"]), base64.b64decode(env["ciphertext"]))
    assert plaintext == b"hello bob"
    print("send & fetch message (full E2E): PASS")


def test_messages_deleted_after_fetch():
    alice, _ = register("alice_del")
    dave, _ = register("dave_del")

    res = client.get("/users/dave_del/bundle")
    recipient_bundle = dict_to_bundle(res.json())
    shared_key, ek_pub = x3dh_send(alice, recipient_bundle)
    nonce, ciphertext = encrypt(shared_key, b"ephemeral")

    client.post("/messages/send", json={
        "sender": "alice_del",
        "recipient": "dave_del",
        "sender_ik_pub": base64.b64encode(alice.ik_priv.public_key().public_bytes_raw()).decode(),
        "sender_ek_pub": base64.b64encode(ek_pub).decode(),
        "opk_id": recipient_bundle.opk_id,
        "nonce": base64.b64encode(nonce).decode(),
        "ciphertext": base64.b64encode(ciphertext).decode(),
    })

    client.get("/messages/dave_del", headers=auth_headers(dave))   # consumes messages
    res = client.get("/messages/dave_del", headers=auth_headers(dave))
    assert res.json() == []
    print("messages deleted after fetch: PASS")


if __name__ == "__main__":
    test_register()
    test_register_duplicate()
    test_get_bundle()
    test_get_bundle_not_found()
    test_fetch_requires_auth()
    test_send_and_fetch_message()
    test_messages_deleted_after_fetch()
