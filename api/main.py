import base64
import time

from fastapi import FastAPI, HTTPException, Header, Depends
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from api.models import (
    RegisterRequest, RegisterResponse,
    BundleModel, SendMessageRequest, Envelope,
    ReplenishOPKsRequest,
)
import api.store as store

app = FastAPI()

TIMESTAMP_TOLERANCE_SECONDS = 30


def verify_identity(username: str, x_timestamp: str = Header(), x_signature: str = Header()):
    """
    Confirms the caller owns the private key for `username`.
    Client must sign the Unix timestamp (as a UTF-8 string) with their Ed25519 ik_sign_priv.
    Rejects requests older than TIMESTAMP_TOLERANCE_SECONDS to prevent replay attacks.
    """
    bundle = store.bundles.get(username)
    if not bundle:
        raise HTTPException(status_code=404, detail="User not found")

    try:
        ts = int(x_timestamp)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid timestamp")

    if abs(time.time() - ts) > TIMESTAMP_TOLERANCE_SECONDS:
        raise HTTPException(status_code=403, detail="Request expired")

    pub_key = Ed25519PublicKey.from_public_bytes(base64.b64decode(bundle["ik_sign_pub"]))
    try:
        pub_key.verify(base64.b64decode(x_signature), x_timestamp.encode())
    except Exception:
        raise HTTPException(status_code=403, detail="Invalid signature")


@app.post("/users/register", response_model=RegisterResponse)
def register_user(req: RegisterRequest):
    if req.username in store.bundles:
        raise HTTPException(status_code=409, detail="Username already taken")
    store.bundles[req.username] = req.bundle.model_dump()
    return RegisterResponse(status="ok")


@app.get("/users/{username}/bundle", response_model=BundleModel)
def get_bundle(username: str):
    if username not in store.bundles:
        raise HTTPException(status_code=404, detail="User not found")
    return store.bundles[username]


@app.post("/messages/send", response_model=RegisterResponse)
def send_message(req: SendMessageRequest):
    if req.recipient not in store.bundles:
        raise HTTPException(status_code=404, detail="Recipient not found")
    envelope = req.model_dump(exclude={"recipient"})
    store.messages.setdefault(req.recipient, []).append(envelope)
    return RegisterResponse(status="ok")


@app.get("/messages/{username}", response_model=list[Envelope],
         dependencies=[Depends(verify_identity)])
def fetch_messages(username: str):
    msgs = store.messages.pop(username, [])
    return msgs


@app.post("/users/{username}/opks", response_model=RegisterResponse,
          dependencies=[Depends(verify_identity)])
def replenish_opks(username: str, req: ReplenishOPKsRequest):
    store.bundles[username].setdefault("extra_opks", {}).update(req.opks)
    return RegisterResponse(status="ok")
