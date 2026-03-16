# SecureChat

An end-to-end encrypted messaging service built on the [Signal Protocol](https://signal.org/docs/), using X3DH key exchange and AES-GCM symmetric encryption.

**Core security principle: the server is fully untrusted.** It never sees plaintext, never generates keys, and holds no private material. It is a dumb relay — a bulletin board for public bundles and a temporary drop-box for sealed envelopes.

---

## How It Works

```
CLIENT A                          SERVER                         CLIENT B
--------                          ------                         --------
generate_user()                   stores:                        generate_user()
get_public_bundle()  --bundle-->  [public bundles]  <--bundle--  get_public_bundle()
                    <--bundle B--
x3dh_send()                       stores:
encrypt()           --envelope--> [message queue]
                                  (deleted on read) --envelope--> x3dh_receive()
                                                                   decrypt()
```

**What the server knows:** public key bundles (not sensitive) + encrypted ciphertext (unreadable without keys it never has).

**What the server never knows:** any private key, any shared secret, any plaintext.

---

## Project Structure

```
securechat/
├── api/
│   ├── main.py          # FastAPI app and all endpoints
│   ├── models.py        # Pydantic request/response schemas
│   └── store.py         # In-memory storage (bundles + message queues)
├── client/
│   ├── crypto.py        # X3DH key exchange + AES-GCM encryption primitives
│   ├── serialization.py # PublicBundle <-> base64 JSON dict conversion
│   ├── keys.py          # Password-encrypted local key storage
│   └── client.py        # SecureChatClient class
├── cli.py               # Command-line interface
└── test.py              # End-to-end tests
```

---

## Cryptography

### Keys

| Key | Algorithm | Purpose |
|-----|-----------|---------|
| Identity Key (signing) | Ed25519 | Signs the signed prekey to prove ownership |
| Identity Key (DH) | X25519 | Participates in the DH handshake |
| Signed Prekey (SPK) | X25519 | Semi-static DH key, rotatable |
| One-Time Prekeys (OPKs) | X25519 | Single-use DH keys; 100 generated on register |

### X3DH Handshake

A shared secret is derived from four DH operations, concatenated and fed into HKDF-SHA256:

```
DH1 = sender_ik  ↔  recipient_spk
DH2 = sender_ek  ↔  recipient_ik
DH3 = sender_ek  ↔  recipient_spk
DH4 = sender_ek  ↔  recipient_opk
```

Both sides independently arrive at the same secret — it is never transmitted. The SPK signature is verified before the handshake proceeds, preventing bundle tampering.

### Local Key Storage

Private keys are stored in `<username>.keys.json`, encrypted with AES-GCM. The encryption key is derived from your password using **scrypt**, so the file is useless without the password.

---

## API Endpoints

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `POST` | `/users/register` | — | Upload your public bundle to the server |
| `GET` | `/users/{username}/bundle` | — | Fetch someone's public bundle to message them |
| `POST` | `/messages/send` | — | Drop an encrypted envelope for a recipient |
| `GET` | `/messages/{username}` | Ed25519 signature | Fetch your inbox — **deleted from server immediately** |
| `POST` | `/users/{username}/opks` | Ed25519 signature | Replenish one-time prekeys |

### Authentication

Protected endpoints require two headers, where the value signed is the Unix timestamp string:

```
x-timestamp: 1710000000
x-signature: <base64(Ed25519_sign(ik_sign_priv, timestamp))>
```

The server verifies the signature against the stored public key and rejects requests older than 30 seconds to prevent replay attacks.

---

## Setup

```bash
pip install fastapi uvicorn cryptography requests
```

---

## Running

**Terminal 1 — start the server:**
```bash
uvicorn api.main:app --reload
```

**Terminal 2 — use the CLI:**
```bash
# Register (prompts for a password — used to encrypt your local keys file)
python cli.py register alice
python cli.py register bob

# Send a message (prompts for your password to unlock your keys)
python cli.py send alice bob "hey bob!"

# Fetch messages (prompts for your password; messages are deleted from the server on fetch)
python cli.py fetch bob
```

To point at a different server:
```bash
set SECURECHAT_SERVER=https://yourserver.com   # Windows
export SECURECHAT_SERVER=https://yourserver.com  # macOS/Linux
```

> **Note:** `getpass` (hidden password input) works in cmd.exe and PowerShell. In Git Bash / MinTTY it falls back to visible input.

---

## Tests

```bash
python test.py
```

Covers: registration, duplicate username rejection, bundle retrieval, authentication (no headers / wrong key / correct key), full E2E send+decrypt, and message deletion on fetch.

---

## What's Next

- **Persistent storage** — replace in-memory dicts with SQLite or PostgreSQL
- **Double Ratchet** — per-message key rotation for forward secrecy after the initial handshake
- **OPK replenishment** — auto-upload fresh OPKs when supply runs low
- **Transport security** — HTTPS/TLS to prevent bundle substitution by a network attacker
