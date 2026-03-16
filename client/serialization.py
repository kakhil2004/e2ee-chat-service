import base64
from .crypto import PublicBundle


def bundle_to_dict(bundle: PublicBundle) -> dict:
    return {
        "ik_pub":      base64.b64encode(bundle.ik_pub).decode(),
        "ik_sign_pub": base64.b64encode(bundle.ik_sign_pub).decode(),
        "spk_pub":     base64.b64encode(bundle.spk_pub).decode(),
        "spk_sig":     base64.b64encode(bundle.spk_sig).decode(),
        "opk_pub":     base64.b64encode(bundle.opk_pub).decode(),
        "opk_id":      bundle.opk_id,
    }


def dict_to_bundle(d: dict) -> PublicBundle:
    return PublicBundle(
        ik_pub=      base64.b64decode(d["ik_pub"]),
        ik_sign_pub= base64.b64decode(d["ik_sign_pub"]),
        spk_pub=     base64.b64decode(d["spk_pub"]),
        spk_sig=     base64.b64decode(d["spk_sig"]),
        opk_pub=     base64.b64decode(d["opk_pub"]),
        opk_id=      d["opk_id"],
    )
