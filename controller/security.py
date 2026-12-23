"""Controller host policy and asymmetric patch manifest signatures."""
import base64
import json
import re
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

IDENTIFIER = re.compile(r"[A-Za-z0-9_.-]{1,64}\Z")
SIGNATURE_FIELDS = ("patch_id", "shim_sha256", "source_sha256", "sample_id",
                    "image_name", "handoff_routine", "health_line")


def manifest_body(manifest):
    return ("\n".join(str(manifest[key]) for key in SIGNATURE_FIELDS) + "\n").encode("utf-8")


def sign_manifest(private_key_path, manifest):
    key = serialization.load_pem_private_key(Path(private_key_path).read_bytes(), password=None)
    if not isinstance(key, rsa.RSAPrivateKey) or key.key_size < 3072:
        raise ValueError("Patch signing requires an RSA key of at least 3072 bits")
    signature = key.sign(manifest_body(manifest), padding.PKCS1v15(), hashes.SHA256())
    return {"signature_alg": "rsa-pkcs1-sha256",
            "signature_base64": base64.b64encode(signature).decode("ascii")}


def verify_manifest(public_key_path, manifest, wrapper):
    if wrapper.get("signature_alg") != "rsa-pkcs1-sha256":
        raise ValueError("Unsupported patch signature")
    certificate = Path(public_key_path).read_bytes()
    if b"BEGIN CERTIFICATE" in certificate:
        from cryptography import x509
        key = x509.load_pem_x509_certificate(certificate).public_key()
    else:
        key = serialization.load_pem_public_key(certificate)
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 3072:
        raise ValueError("Invalid patch signing public key")
    key.verify(base64.b64decode(wrapper["signature_base64"], validate=True),
               manifest_body(manifest), padding.PKCS1v15(), hashes.SHA256())
    return True


def load_hosts(path):
    document = json.loads(Path(path).read_text(encoding="utf-8"))
    hosts = document.get("hosts")
    if not isinstance(hosts, dict) or not hosts:
        raise ValueError("Host policy requires at least one host")
    for host_id, policy in hosts.items():
        if (not IDENTIFIER.fullmatch(host_id) or not isinstance(policy, dict) or
                not isinstance(policy.get("token"), str) or len(policy["token"]) < 32 or
                not isinstance(policy.get("samples"), list) or not policy["samples"] or
                any(not isinstance(sample, str) or not IDENTIFIER.fullmatch(sample)
                    for sample in policy["samples"])):
            raise ValueError("Invalid host policy")
        validators = policy.get("validators", [])
        if not isinstance(validators, list) or any(not isinstance(value, str) or value not in hosts for value in validators):
            raise ValueError("Validation workers must be enrolled host IDs")
    return hosts
