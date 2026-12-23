"""Production host policy and patch signature checks."""
import json
import ipaddress
import ssl
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from controller.server import Controller
from controller.security import load_hosts, sign_manifest, verify_manifest


class SecurityTests(unittest.TestCase):
    def test_manifest_signature_rejects_changed_binding(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
            private = root / "signing.key"
            public = root / "signing.pub"
            private.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                                  serialization.PrivateFormat.PKCS8,
                                                  serialization.NoEncryption()))
            public.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                              serialization.PublicFormat.SubjectPublicKeyInfo))
            manifest = {"patch_id": "a" * 64, "shim_sha256": "a" * 64,
                        "source_sha256": "b" * 64, "sample_id": "sample",
                        "image_name": "fix.dll", "handoff_routine": "Ready", "health_line": "healthy"}
            wrapper = sign_manifest(private, manifest)
            self.assertTrue(verify_manifest(public, manifest, wrapper))
            with self.assertRaises(InvalidSignature):
                verify_manifest(public, {**manifest, "source_sha256": "c" * 64}, wrapper)

    def test_host_policy_validation(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "hosts.json"
            path.write_text(json.dumps({"hosts": {"host-a": {"token": "x" * 32,
                                                               "samples": ["sample"]}}}))
            self.assertEqual(load_hosts(path)["host-a"]["samples"], ["sample"])
            path.write_text(json.dumps({"hosts": {"host-a": {"token": "short",
                                                               "samples": ["sample"]}}}))
            with self.assertRaises(ValueError):
                load_hosts(path)

    def test_tls_and_host_token(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
            now = datetime.now(timezone.utc)
            certificate = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
                           .public_key(key.public_key()).serial_number(x509.random_serial_number())
                           .not_valid_before(now - timedelta(days=1))
                           .not_valid_after(now + timedelta(days=1))
                           .add_extension(x509.SubjectAlternativeName([
                               x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
                           .sign(key, hashes.SHA256()))
            cert_file = root / "tls.crt"
            key_file = root / "tls.key"
            cert_file.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
            key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                                   serialization.PrivateFormat.PKCS8,
                                                   serialization.NoEncryption()))
            server = ThreadingHTTPServer(("127.0.0.1", 0), Controller)
            server.root = root
            server.token = None
            server.hosts = {"host-a": {"token": "x" * 32, "samples": ["sample"]}}
            server.max_dump = 1024
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(cert_file, key_file)
            server.socket = context.wrap_socket(server.socket, server_side=True)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                client = ssl.create_default_context(cafile=str(cert_file))
                url = f"https://127.0.0.1:{server.server_port}/v1/incidents"
                request = Request(url, headers={"Authorization": "Bearer " + "x" * 32,
                                                "X-Mender-Host": "host-a"})
                with urlopen(request, context=client) as response:
                    self.assertEqual(json.load(response)["incidents"], [])
                request = Request(url, headers={"Authorization": "Bearer wrong",
                                                "X-Mender-Host": "host-a"})
                with self.assertRaises(HTTPError) as failure:
                    urlopen(request, context=client)
                failure.exception.close()
                self.assertEqual(failure.exception.code, 401)
            finally:
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()
