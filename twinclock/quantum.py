"""Find cryptography that a quantum computer would break, and crypto that is already weak."""
import hashlib
import re

from .leaks import redact_text, PRIVATE_BEGIN, MAX_LINE
from .models import Finding

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa, ec, dsa, ed25519, ed448, x25519, x448, dh
    HAVE_CRYPTOGRAPHY = True
except ImportError:  # certificate parsing is skipped, source scanning still works
    HAVE_CRYPTOGRAPHY = False

PY, JS = (".py",), (".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs")
JAVA, GO, CS = (".java", ".kt"), (".go",), (".cs",)
C, PHP = (".c", ".cpp", ".cc", ".h", ".hpp"), (".php",)
CONFIG = (".conf", ".cnf", ".cfg", ".ini", ".yaml", ".yml", ".toml", ".json", ".env", ".sh",
          ".ps1", ".tf", ".properties", "")
CODE = PY + JS + JAVA + GO + CS + C + PHP

FIX = {
    "confidentiality": "Move to hybrid key exchange (X25519MLKEM768) or ML-KEM-768 (FIPS 203). For "
                       "stored data, encrypt with AES-256-GCM and protect the data key with ML-KEM.",
    "signature": "Plan a move to ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205). Make the algorithm a "
                 "setting so it can be swapped without rewriting code.",
    "unknown": "Check what this key is for. Key exchange or encryption needs ML-KEM (FIPS 203); "
               "signatures need ML-DSA (FIPS 204).",
    "hash": "Use SHA-256 or SHA-3. For passwords use Argon2id, scrypt or bcrypt.",
    "cipher": "Use AES-256-GCM or ChaCha20-Poly1305.",
    "tls": "Allow only TLS 1.2 and TLS 1.3, and remove old cipher suites.",
}

_C, _S, _U = "confidentiality", "signature", "unknown"

# (rule, extensions, regex, algorithm, usage, title)
QUANTUM_RULES = [
    ("py-rsa-keygen", PY, r"\brsa\.generate_private_key\s*\(|\bRSA\.generate\s*\(", "RSA", _U, "RSA key generation"),
    ("py-rsa-encrypt", PY, r"\bPKCS1_OAEP\b|\bpadding\.OAEP\s*\(|\bPKCS1_v1_5\.new", "RSA", _C, "RSA encryption"),
    ("py-ecc-keygen", PY, r"\bec\.generate_private_key\s*\(|\bECC\.generate\s*\(", "ECC", _U, "Elliptic-curve key generation"),
    ("py-ecdsa", PY, r"\bec\.ECDSA\s*\(|\bDSS\.new\s*\(", "ECDSA", _S, "ECDSA signature"),
    ("py-ecdh", PY, r"\bec\.ECDH\s*\(|\bX(?:25519|448)PrivateKey\.generate", "ECDH", _C, "Elliptic-curve key exchange"),
    ("py-eddsa", PY, r"\bEd(?:25519|448)PrivateKey\.generate", "EdDSA", _S, "EdDSA signature key"),
    ("py-dh", PY, r"\bdh\.generate_parameters\s*\(", "DH", _C, "Diffie-Hellman key exchange"),
    ("py-dsa", PY, r"\bdsa\.generate_private_key\s*\(", "DSA", _S, "DSA signature key"),
    ("js-rsa-keygen", JS, r"generateKeyPair(?:Sync)?\s*\(\s*['\"]rsa(?:-pss)?['\"]", "RSA", _U, "RSA key generation"),
    ("js-rsa-encrypt", JS, r"\bpublicEncrypt\s*\(|\bRSA-OAEP\b", "RSA", _C, "RSA encryption"),
    ("js-rsa-sign", JS, r"\bRSA-PSS\b|\bRSASSA-PKCS1-v1_5\b", "RSA", _S, "RSA signature"),
    ("js-ecc", JS, r"generateKeyPair(?:Sync)?\s*\(\s*['\"]ec['\"]", "ECC", _U, "Elliptic-curve key generation"),
    ("js-ecdh", JS, r"\bcreateECDH\s*\(|['\"]ECDH['\"]|generateKeyPair(?:Sync)?\s*\(\s*['\"]x(?:25519|448)['\"]", "ECDH", _C, "Elliptic-curve key exchange"),
    ("js-dh", JS, r"\bcreateDiffieHellman(?:Group)?\s*\(", "DH", _C, "Diffie-Hellman key exchange"),
    ("js-eddsa", JS, r"generateKeyPair(?:Sync)?\s*\(\s*['\"]ed(?:25519|448)['\"]", "EdDSA", _S, "EdDSA signature key"),
    ("js-ecdsa", JS, r"['\"]ECDSA['\"]", "ECDSA", _S, "ECDSA signature"),
    ("java-keypair", JAVA, r"KeyPairGenerator\.getInstance\(\s*\"(?:RSA|EC|DSA|DH|XDH|EdDSA|Ed25519|X25519)\"", "public-key", _U, "Public-key pair generation"),
    ("java-rsa-encrypt", JAVA, r"Cipher\.getInstance\(\s*\"RSA", "RSA", _C, "RSA encryption"),
    ("java-sign", JAVA, r"Signature\.getInstance\(\s*\"[^\"]{0,30}with(?:RSA|ECDSA|DSA)", "RSA/ECDSA", _S, "Classical digital signature"),
    ("java-agree", JAVA, r"KeyAgreement\.getInstance\(\s*\"(?:ECDH|DH|X25519|XDH)\"", "ECDH/DH", _C, "Classical key agreement"),
    ("go-rsa-keygen", GO, r"\brsa\.GenerateKey\s*\(", "RSA", _U, "RSA key generation"),
    ("go-rsa-encrypt", GO, r"\brsa\.Encrypt(?:OAEP|PKCS1v15)\s*\(", "RSA", _C, "RSA encryption"),
    ("go-rsa-sign", GO, r"\brsa\.Sign(?:PKCS1v15|PSS)\s*\(", "RSA", _S, "RSA signature"),
    ("go-ecdsa", GO, r"\becdsa\.(?:GenerateKey|Sign|SignASN1)\s*\(", "ECDSA", _S, "ECDSA signature"),
    ("go-ecdh", GO, r"\becdh\.(?:P256|P384|P521|X25519)\s*\(", "ECDH", _C, "Elliptic-curve key exchange"),
    ("go-eddsa", GO, r"\bed25519\.(?:GenerateKey|Sign)\s*\(", "EdDSA", _S, "EdDSA signature"),
    ("cs-rsa", CS, r"\bRSA\.Create\s*\(|new\s+RSACryptoServiceProvider", "RSA", _U, "RSA key"),
    ("cs-ecc", CS, r"\bECDsa\.Create\s*\(", "ECDSA", _S, "ECDSA signature"),
    ("cs-ecdh", CS, r"\bECDiffieHellman\.Create\s*\(", "ECDH", _C, "Elliptic-curve key exchange"),
    ("c-rsa", C, r"\bRSA_generate_key(?:_ex)?\s*\(|EVP_PKEY_CTX_new_id\s*\(\s*EVP_PKEY_RSA", "RSA", _U, "RSA key generation"),
    ("c-ecc", C, r"\bEC_KEY_generate_key\s*\(|EVP_PKEY_CTX_new_id\s*\(\s*EVP_PKEY_EC\b", "ECC", _U, "Elliptic-curve key generation"),
    ("php-rsa", PHP, r"\bopenssl_public_encrypt\s*\(", "RSA", _C, "RSA encryption"),
    ("php-keytype", PHP, r"\bOPENSSL_KEYTYPE_(?:RSA|EC|DSA|DH)\b", "public-key", _U, "Public-key pair generation"),
    ("jwt-alg", CODE + CONFIG, r"['\"](?:RS|PS|ES)(?:256|384|512)['\"]|\balg(?:orithm)?\s*[:=]\s*(?:RS|PS|ES)(?:256|384|512)\b", "RSA/ECDSA", _S, "JWT signed with a classical algorithm"),
    ("sshkeygen", CODE + CONFIG, r"\bssh-keygen\b[^\n]{0,80}-t\s+(?:rsa|ecdsa|ed25519|dsa)\b", "SSH key", _S, "Classical SSH key created by script"),
]

# (rule, extensions, regex, algorithm, title, fix, severity)
WEAK_RULES = [
    ("weak-md5", CODE, r"\bhashlib\.md5\s*\(|createHash\(\s*['\"]md5['\"]|MessageDigest\.getInstance\(\s*\"MD5\"|\bMD5\.Create\s*\(|\bmd5\.(?:New|Sum)\s*\(", "MD5", "MD5 hash (broken)", "hash", "high"),
    ("weak-sha1", CODE, r"\bhashlib\.sha1\s*\(|createHash\(\s*['\"]sha1['\"]|MessageDigest\.getInstance\(\s*\"SHA-?1\"|\bSHA1\.Create\s*\(|\bsha1\.(?:New|Sum)\s*\(", "SHA-1", "SHA-1 hash (deprecated)", "hash", "medium"),
    ("weak-cipher", CODE, r"\bDES3?\.new\s*\(|\bARC4\.new\s*\(|algorithms\.(?:TripleDES|ARC4|Blowfish)\b|Cipher\.getInstance\(\s*\"(?:DES|DESede|RC4|Blowfish)\b|createCipher(?:iv)?\(\s*['\"](?:des|des-ede3|rc4|bf)\b", "DES/3DES/RC4", "Old, unsafe cipher", "cipher", "high"),
    ("weak-ecb", CODE, r"\bMODE_ECB\b|modes\.ECB\s*\(|/ECB/|['\"]aes-(?:128|192|256)-ecb['\"]|CipherMode\.ECB", "ECB mode", "ECB mode leaks patterns in data", "cipher", "high"),
]

PQC = re.compile(r"(?i)(?<![A-Za-z])(X25519MLKEM768|SecP256r1MLKEM768|mlkem768x25519|sntrup761x25519|ML[-_]?KEM(?:[-_]?\d{3,4})?|ML[-_]?DSA(?:[-_]?\d{2})?|SLH[-_]?DSA|Kyber(?:512|768|1024)?|Dilithium[235]?)")

QUANTUM_RULES = [(r, e, re.compile(p), a, u, t) for r, e, p, a, u, t in QUANTUM_RULES]
WEAK_RULES = [(r, e, re.compile(p), a, t, f, s) for r, e, p, a, t, f, s in WEAK_RULES]

KEY_BITS = re.compile(r"(?:key_size\s*=\s*|modulusLength\s*:\s*|initialize\(\s*|GenerateKey\([^,]{1,40},\s*|RSA\.generate\(\s*|RSA\.Create\(\s*)(\d{3,5})")


def _comment(line: str, ext: str) -> bool:
    stripped = line.lstrip()
    if ext in PY or ext in CONFIG:
        return stripped.startswith("#")
    return stripped.startswith(("//", "/*", "*"))


def _finding(category, rule, title, severity, path, number, line, algorithm, usage, fix, bits=0, note=""):
    evidence = redact_text(line.strip())[:220]
    return Finding(category, rule, title, severity, path, number, evidence, fix, algorithm=algorithm,
                   usage=usage, key_bits=bits, note=note, fingerprint=f"{rule}:{evidence}")


def check_config_line(line: str) -> list:
    """TLS and SSH settings. Returns (rule, category, algorithm, usage, title, fix, severity)."""
    results = []
    words = line.strip().rstrip(";").replace("=", " ", 1).split()
    if len(words) < 2:
        return results
    name = words[0].lower().rstrip(":")
    values = [w for chunk in words[1:] for w in re.split(r"[:,\s\"']+", chunk) if w]
    enabled = [v for v in values if not v.startswith(("-", "!"))]
    if name in ("ssl_protocols", "sslprotocol", "minprotocol"):
        old = [v for v in enabled if re.fullmatch(r"\+?(SSLv2|SSLv3|TLSv1|TLSv1\.0|TLSv1\.1)", v)]
        if old:
            results.append(("tls-old-protocol", "weak", ", ".join(old), "unknown",
                            "Old TLS/SSL versions are enabled", FIX["tls"], "high"))
    if name in ("ssl_ciphers", "sslciphersuite", "ciphers"):
        bad = [v for v in enabled if re.search(r"(?i)(RC4|3DES|DES-CBC|\bMD5\b|-MD5|NULL|EXPORT)", v)
               and not v.lower().startswith(("anull", "enull"))]
        if bad:
            results.append(("tls-weak-cipher", "weak", bad[0], "confidentiality",
                            "Weak TLS or SSH cipher is enabled", FIX["tls"], "high"))
        if any(v.upper().startswith(("ECDHE-", "DHE-", "ECDH+", "DH+")) for v in enabled):
            results.append(("tls-classical-kex", "quantum", "ECDHE/DHE", "confidentiality",
                            "Cipher list uses classical key exchange", FIX["confidentiality"], "medium"))
    if name in ("ssl_ecdh_curve", "kexalgorithms", "curves", "groups"):
        known = re.search(r"(?i)(x25519|x448|prime256v1|secp\d{3}|p-?(?:256|384|521)|ffdhe|ecdh|diffie)", line)
        if known and not re.search(r"(?i)mlkem|sntrup", line):
            results.append(("classical-kex-config", "quantum", "ECDH/DH", "confidentiality",
                            "Server offers only classical key exchange", FIX["confidentiality"], "medium"))
    if name in ("hostkeyalgorithms", "pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes"):
        if "ssh-rsa" in enabled or "+ssh-rsa" in enabled or "ssh-dss" in enabled:
            results.append(("ssh-sha1", "weak", "ssh-rsa (SHA-1)", "signature",
                            "Old SSH signature algorithm is enabled", FIX["signature"], "medium"))
    return results


def scan_code(path: str, text: str, ext: str) -> list:
    if ext not in CODE and ext not in CONFIG:
        return []
    findings = []
    lines = text.split("\n")
    for number, raw in enumerate(lines, 1):
        line = raw[:MAX_LINE]
        pqc = PQC.search(line)
        if pqc:
            findings.append(_finding("ready", "pqc", f"Post-quantum algorithm in use or configured: {pqc.group(1)}",
                                     "info", path, number, line, pqc.group(1), "", "Already quantum-ready. Keep it."))
        if _comment(line, ext):
            continue
        for rule, exts, pattern, algorithm, usage, title in QUANTUM_RULES:
            if ext not in exts or not pattern.search(line):
                continue
            nearby = "\n".join(lines[number - 1:number + 3])
            bits_match = KEY_BITS.search(nearby) if "RSA" in algorithm else None
            bits = int(bits_match.group(1)) if bits_match else 0
            if 0 < bits < 2048:
                findings.append(_finding("weak", "weak-rsa-size", f"RSA key is only {bits} bits", "high",
                                         path, number, line, "RSA", usage,
                                         "Use at least 3072 bits now, and plan the post-quantum move.", bits))
            findings.append(_finding("quantum", rule, title, "medium", path, number, line,
                                     algorithm, usage, FIX[usage], bits))
        for rule, exts, pattern, algorithm, title, fix, severity in WEAK_RULES:
            if ext in exts and pattern.search(line):
                usage = "hash" if fix == "hash" else "unknown"
                findings.append(_finding("weak", rule, title, severity, path, number, line,
                                         algorithm, usage, FIX[fix]))
        if ext in CONFIG:
            for rule, category, algorithm, usage, title, fix, severity in check_config_line(line):
                findings.append(_finding(category, rule, title, severity, path, number, line,
                                         algorithm, usage, fix))
    return findings


# --- certificates and key files -------------------------------------------------

def describe_key(key):
    """Return (algorithm, bits, usage) for a public or private key object."""
    if isinstance(key, (rsa.RSAPublicKey, rsa.RSAPrivateKey)):
        return "RSA", key.key_size, "unknown"
    if isinstance(key, (ec.EllipticCurvePublicKey, ec.EllipticCurvePrivateKey)):
        return f"ECC {key.curve.name}", key.key_size, "unknown"
    if isinstance(key, (dsa.DSAPublicKey, dsa.DSAPrivateKey)):
        return "DSA", key.key_size, "signature"
    if isinstance(key, (ed25519.Ed25519PublicKey, ed25519.Ed25519PrivateKey,
                        ed448.Ed448PublicKey, ed448.Ed448PrivateKey)):
        return "EdDSA", 0, "signature"
    if isinstance(key, (x25519.X25519PublicKey, x25519.X25519PrivateKey,
                        x448.X448PublicKey, x448.X448PrivateKey)):
        return "X25519/X448", 0, "confidentiality"
    if isinstance(key, (dh.DHPublicKey, dh.DHPrivateKey)):
        return "DH", key.key_size, "confidentiality"
    name = type(key).__name__
    return (name, 0, "ready") if ("MLKEM" in name or "MLDSA" in name) else (name, 0, "unknown")


def _public_id(public_key) -> str:
    der = public_key.public_bytes(serialization.Encoding.DER,
                                  serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()


def _key_findings(path, line, label, key, rule, title, note=""):
    algorithm, bits, usage = describe_key(key)
    if usage == "ready":
        return [Finding("ready", "pqc", f"Post-quantum key: {algorithm}", "info", path, line, label,
                        "Already quantum-ready. Keep it.", algorithm=algorithm)]
    found = []
    if algorithm in ("RSA", "DSA") and 0 < bits < 2048:
        found.append(Finding("weak", "weak-key-size", f"{algorithm} key is only {bits} bits", "high",
                             path, line, label, "Replace it with a key of at least 3072 bits.",
                             algorithm=algorithm, usage=usage, key_bits=bits, fingerprint="size:" + label))
    found.append(Finding("quantum", rule, title, "medium", path, line, label, FIX[usage],
                         algorithm=algorithm, usage=usage, key_bits=bits, note=note,
                         fingerprint=f"{rule}:{label}"))
    return found


PEM_CERT = re.compile(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)
PEM_PUBLIC = re.compile(rb"-----BEGIN (?:RSA )?PUBLIC KEY-----.+?-----END (?:RSA )?PUBLIC KEY-----", re.S)
PEM_PRIVATE = re.compile(rb"-----BEGIN ([A-Z ]{0,20}PRIVATE KEY)-----.+?-----END \1-----", re.S)
SSH_PUBLIC = re.compile(rb"^(?:ssh-rsa|ssh-ed25519|ssh-dss|ecdsa-sha2-nistp\d+) [A-Za-z0-9+/=]{40,}", re.M)


def scan_key_material(path: str, data: bytes, ext: str):
    """Return (findings, key_records). key_records link private keys to certificates."""
    findings, records = [], []
    if not HAVE_CRYPTOGRAPHY:
        return findings, records

    def line_of(offset):
        return data.count(b"\n", 0, offset) + 1

    certificates = []
    for match in PEM_CERT.finditer(data):
        try:
            certificates.append((line_of(match.start()), x509.load_pem_x509_certificate(match.group(0))))
        except (ValueError, TypeError):
            pass
    if not certificates and ext in (".der", ".cer", ".crt"):
        try:
            certificates.append((1, x509.load_der_x509_certificate(data)))
        except (ValueError, TypeError):
            pass

    for line, cert in certificates:
        try:
            public = cert.public_key()
            expiry = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after
            subject = cert.subject.rfc4514_string()[:80] or "(no subject)"
            label = redact_text(f"Certificate {subject}, valid until {expiry:%Y-%m-%d}")
            note = (f"Still valid after NIST's 2030 deprecation date (expires {expiry:%Y})."
                    if expiry.year > 2030 else "")
            findings += _key_findings(path, line, label, public, "certificate",
                                      "Certificate uses quantum-vulnerable public-key cryptography", note)
            records.append(("certificate", _public_id(public), path, line))
            digest = cert.signature_hash_algorithm
            if digest is not None and digest.name in ("md5", "sha1"):
                findings.append(Finding("weak", "cert-weak-hash", f"Certificate signed with {digest.name.upper()}",
                                        "high", path, line, label, "Reissue the certificate with SHA-256.",
                                        algorithm=digest.name.upper(), usage="signature",
                                        fingerprint="certhash:" + label))
        except (ValueError, TypeError, AttributeError):
            continue

    for match in PEM_PUBLIC.finditer(data):
        try:
            key = serialization.load_pem_public_key(match.group(0))
            findings += _key_findings(path, line_of(match.start()), "Public key file", key,
                                      "public-key", "Quantum-vulnerable public key")
        except (ValueError, TypeError):
            pass

    for match in PEM_PRIVATE.finditer(data):
        line = line_of(match.start())
        key = None
        for loader in (serialization.load_pem_private_key, serialization.load_ssh_private_key):
            try:
                key = loader(match.group(0), password=None)
                break
            except Exception:  # encrypted or unsupported key: the leak detector still reports it
                continue
        if key is None:
            continue
        findings += _key_findings(path, line, "Private key file [hidden]", key, "private-key-algorithm",
                                  "Private key uses quantum-vulnerable cryptography")
        records.append(("private", _public_id(key.public_key()), path, line))

    for match in SSH_PUBLIC.finditer(data):
        try:
            key = serialization.load_ssh_public_key(match.group(0))
            findings += _key_findings(path, line_of(match.start()), "SSH public key", key,
                                      "ssh-public-key", "Quantum-vulnerable SSH key")
        except Exception:
            pass
    return findings, records
