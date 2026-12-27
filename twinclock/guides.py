"""Short, practical "how to fix it" examples. They are written by people, never by the AI.

The Python examples are executed by the tests, so they are known to run.
"""
import shlex

ENV_PYTHON = '''import os

API_KEY = os.environ["API_KEY"]   # stops with a clear error if it is missing
'''
ENV_JS = '''const apiKey = process.env.API_KEY;
if (!apiKey) throw new Error("API_KEY is missing");
'''
NEW_KEY = '''# Make a new key outside the project folder, then get a new certificate for it
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \\
  -keyout server.key -out server.csr -subj "/CN=your-domain.example"
'''
PASSWORD_PYTHON = '''import hashlib
import hmac
import os


def _scrypt(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=5)


def hash_password(password: str) -> bytes:
    salt = os.urandom(16)
    return salt + _scrypt(password, salt)


def check_password(password: str, stored: bytes) -> bool:
    return hmac.compare_digest(_scrypt(password, stored[:16]), stored[16:])
'''
CIPHER_PYTHON = '''import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

key = AESGCM.generate_key(bit_length=256)      # keep this in a key store


def encrypt(data: bytes) -> bytes:
    nonce = os.urandom(12)                     # a new one for every message
    return nonce + AESGCM(key).encrypt(nonce, data, None)


def decrypt(blob: bytes) -> bytes:
    return AESGCM(key).decrypt(blob[:12], blob[12:], None)
'''
HYBRID_PYTHON = '''import os
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519   # needs a recent version: pip install -U cryptography
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# The receiver's two private keys (keep them safe). Both must be broken to read the data.
classic_key = x25519.X25519PrivateKey.generate()
quantum_key = mlkem.MLKEM768PrivateKey.generate()


def _data_key(quantum_secret, classic_secret, context):
    hkdf = HKDF(hashes.SHA256(), 32, None, b"my-app hybrid v1" + context)
    return hkdf.derive(quantum_secret + classic_secret)


def encrypt(message: bytes, classic_public, quantum_public):
    temporary = x25519.X25519PrivateKey.generate()
    temporary_public = temporary.public_key().public_bytes_raw()
    quantum_secret, capsule = quantum_public.encapsulate()
    key = _data_key(quantum_secret, temporary.exchange(classic_public), temporary_public + capsule)
    nonce = os.urandom(12)
    return temporary_public, capsule, nonce, AESGCM(key).encrypt(nonce, message, None)


def decrypt(temporary_public, capsule, nonce, ciphertext):
    classic_secret = classic_key.exchange(x25519.X25519PublicKey.from_public_bytes(temporary_public))
    key = _data_key(quantum_key.decapsulate(capsule), classic_secret, temporary_public + capsule)
    return AESGCM(key).decrypt(nonce, ciphertext, None)
'''
SIGN_PYTHON = '''from cryptography.hazmat.primitives.asymmetric import mldsa   # needs a recent version: pip install -U cryptography

key = mldsa.MLDSA65PrivateKey.generate()       # FIPS 204
signature = key.sign(b"the message")
key.public_key().verify(signature, b"the message")   # raises an error if it was changed
'''
NGINX = '''ssl_protocols TLSv1.2 TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;   # needs OpenSSL 3.5 or newer
'''
APACHE = '''SSLProtocol -all +TLSv1.2 +TLSv1.3
SSLOpenSSLConfCmd Curves X25519MLKEM768:X25519:prime256v1   # needs OpenSSL 3.5 or newer
'''
SSH = '''# sshd_config or ssh_config (OpenSSH 9.9 or newer)
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com
'''

PRODUCTION = "This shows the idea. For real systems prefer a reviewed protocol (TLS 1.3 or HPKE) over your own design."


def _guide(steps, code="", note=""):
    return {"steps": steps, "code": code, "note": note}


def guide_for(f):
    """Return {"steps": [...], "code": str, "note": str}, or None."""
    path = f.path.lower()
    python = path.endswith(".py")
    javascript = path.endswith((".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"))

    if f.category == "ready":
        return None
    if f.category == "injection":
        return _guide(["Find out who added the line and why.",
                       "Remove it, and have a person review changes to this file.",
                       "Never let an AI tool act on project files without a human check."],
                      f"git blame -L {max(1, f.line)},{max(1, f.line)} -- {shlex.quote(f.path)}")
    if f.commit:
        return _guide(["Revoke the secret first. Assume it has been copied.",
                       "Make a backup of the repository.",
                       "Remove the file from all history, then ask teammates to clone again."],
                      f"pip install git-filter-repo\ngit filter-repo --invert-paths --path {shlex.quote(f.path)}",
                      "This removes the whole file from history. Read the git-filter-repo manual first.")
    if f.rule == "private-key":
        return _guide(["Create a new key pair and certificate.",
                       "Replace the old one on every server, and revoke the old certificate.",
                       "Add *.key and *.pem to .gitignore."], NEW_KEY)
    if f.category == "secret":
        code = ENV_PYTHON if python else ENV_JS if javascript else ""
        return _guide(["Revoke the old value at the service that issued it.",
                       "Put the new value in an environment variable or a secrets manager.",
                       "Add .env to .gitignore so it is never committed."], code)
    if f.category == "pii":
        return _guide(["Delete the file from the project and from git history.",
                       "Use made-up data for tests.",
                       "Encrypt real data (AES-256-GCM) and limit who can read it."])
    if f.rule in ("weak-md5", "weak-sha1"):
        if python:
            return _guide(["For passwords use a slow, salted hash (below).",
                           "For file checksums use hashlib.sha256."], PASSWORD_PYTHON)
        return _guide(["For passwords use Argon2id, scrypt or bcrypt.", "For checksums use SHA-256."])
    if f.rule in ("weak-cipher", "weak-ecb"):
        return _guide(["Use authenticated encryption, which also detects changes."],
                      CIPHER_PYTHON if python else "")
    if f.rule in ("tls-old-protocol", "tls-weak-cipher", "tls-classical-kex", "classical-kex-config", "ssh-sha1"):
        if "ssh" in path:
            code = SSH
        elif "apache" in path or "httpd" in path:
            code = APACHE
        else:
            code = NGINX
        return _guide(["Allow only TLS 1.2 and 1.3 (or modern SSH algorithms).",
                       "Offer a hybrid post-quantum key exchange first.",
                       "Reload the server and test it with the TwinClock website check."], code)
    if f.rule in ("ssh-public-key", "sshkeygen"):
        return _guide(["Use Ed25519 keys today. Keep a list of where each key is used.",
                       "Turn on post-quantum key exchange for SSH now (below).",
                       "Replace the keys when post-quantum SSH signatures are released."], SSH)
    if f.category == "quantum" and f.usage == "confidentiality":
        return _guide(["Move to hybrid key exchange: X25519 together with ML-KEM-768 (FIPS 203).",
                       "Encrypt data with AES-256-GCM.", "Re-encrypt old data that must stay secret."],
                      HYBRID_PYTHON if python else "", PRODUCTION if python else "")
    if f.category == "quantum":
        return _guide(["Make the signature algorithm a setting, not a fixed value in code.",
                       "Check that your libraries and partners support ML-DSA (FIPS 204).",
                       "Plan the change before 2030."],
                      SIGN_PYTHON if python and f.usage == "signature" else "")
    return None
