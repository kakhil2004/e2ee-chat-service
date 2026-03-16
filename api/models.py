from pydantic import BaseModel


class BundleModel(BaseModel):
    ik_pub: str       # base64
    ik_sign_pub: str  # base64
    spk_pub: str      # base64
    spk_sig: str      # base64
    opk_pub: str      # base64
    opk_id: int


class RegisterRequest(BaseModel):
    username: str
    bundle: BundleModel


class RegisterResponse(BaseModel):
    status: str


class SendMessageRequest(BaseModel):
    sender: str
    recipient: str
    sender_ik_pub: str   # base64 — recipient needs this to run x3dh_receive
    sender_ek_pub: str   # base64 — ephemeral public key from x3dh_send
    opk_id: int          # which OPK was consumed, so recipient knows which private key to use
    nonce: str           # base64 — AES-GCM nonce
    ciphertext: str      # base64 — encrypted message body


class Envelope(BaseModel):
    sender: str
    sender_ik_pub: str
    sender_ek_pub: str
    opk_id: int
    nonce: str
    ciphertext: str


class ReplenishOPKsRequest(BaseModel):
    opks: dict[str, str]  # {opk_id (str): base64 public key}
