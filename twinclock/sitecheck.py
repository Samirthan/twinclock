"""Check a live website: is its encryption ready for quantum computers?

Only ordinary TLS handshakes are made, like a browser opening the site. Nothing is attacked,
logged in to or guessed.

The post-quantum test needs no post-quantum library. It sends a TLS 1.3 hello that offers only
hybrid ML-KEM groups and no key share (allowed by RFC 8446, section 4.2.8). A server that
supports one answers with a HelloRetryRequest naming it. A server that does not sends an alert.
"""
import datetime
import ipaddress
import os
import re
import socket
import ssl
import urllib.parse
import warnings

TLS10, TLS11, TLS12, TLS13 = 0x0301, 0x0302, 0x0303, 0x0304
PQ_GROUPS = {0x11EC: "X25519MLKEM768", 0x11EB: "SecP256r1MLKEM768", 0x11ED: "SecP384r1MLKEM1024"}
CLASSICAL_GROUPS = (0x001D, 0x0017, 0x0018)
TLS13_CIPHERS = (0x1301, 0x1302, 0x1303)
OLD_CIPHERS = (0xC009, 0xC013, 0xC00A, 0xC014, 0x002F, 0x0035, 0x000A)
SIGNATURES = (0x0403, 0x0503, 0x0603, 0x0807, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601)
RETRY_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")
# handshake_failure, illegal_parameter, protocol_version, insufficient_security
REFUSED_ALERTS = (40, 47, 70, 71)
HOSTNAME = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9_]([A-Za-z0-9_\-]{0,61}[A-Za-z0-9_])?"
                      r"(\.[A-Za-z0-9_]([A-Za-z0-9_\-]{0,61}[A-Za-z0-9_])?)*\.?$")


def _is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def parse_target(text):
    """Turn 'example.com', 'https://example.com/page' or 'host:8443' into (host, port)."""
    problem = "Enter a website name, for example example.com"
    text = str(text).strip()
    if not text or len(text) > 300 or any(c.isspace() for c in text):
        raise ValueError(problem)
    try:
        parts = urllib.parse.urlsplit(text if "//" in text else "//" + text)
        host, port = parts.hostname, parts.port or 443
        if host and not _is_ip(host):
            host = host.encode("idna").decode("ascii")
    except (ValueError, UnicodeError):
        raise ValueError(problem) from None
    if not host or not (_is_ip(host) or HOSTNAME.match(host)):
        raise ValueError(problem)
    return host, port


# --- hand-made TLS hello ---------------------------------------------------------

def _u16(number):
    return number.to_bytes(2, "big")


def _vector(data, size=2):
    return len(data).to_bytes(size, "big") + data


def _extension(kind, data):
    return _u16(kind) + _vector(data)


def client_hello(host, version, groups, ciphers):
    extensions = b""
    if not _is_ip(host):
        extensions += _extension(0, _vector(b"\x00" + _vector(host.rstrip(".").encode("ascii"))))
    extensions += _extension(10, _vector(b"".join(map(_u16, groups))))
    extensions += _extension(11, b"\x01\x00")
    if version == TLS13:
        extensions += _extension(13, _vector(b"".join(map(_u16, SIGNATURES))))
        extensions += _extension(43, _vector(_u16(TLS13), 1))
        extensions += _extension(51, _vector(b""))       # no key share: "you choose"
    session = os.urandom(32) if version == TLS13 else b""
    body = (_u16(min(version, TLS12)) + os.urandom(32) + _vector(session, 1)
            + _vector(b"".join(map(_u16, ciphers))) + b"\x01\x00" + _vector(extensions))
    return b"\x16\x03\x01" + _vector(b"\x01" + _vector(body, 3))


def _read(sock, count):
    data = b""
    while len(data) < count:
        piece = sock.recv(count - len(data))
        if not piece:
            raise ConnectionError("connection closed")
        data += piece
    return data


def server_reply(sock):
    """Return ('alert', code) or ('hello', version, group)."""
    message = b""
    for _ in range(8):
        header = _read(sock, 5)
        length = int.from_bytes(header[3:5], "big")
        if not 0 < length <= 18_000:
            raise ValueError("not a TLS answer")
        payload = _read(sock, length)
        if header[0] == 21:
            return ("alert", payload[1] if len(payload) > 1 else 0)
        if header[0] != 22:
            raise ValueError("not a TLS answer")
        message += payload
        if len(message) >= 4 and len(message) >= 4 + int.from_bytes(message[1:4], "big"):
            break
    if len(message) < 4 or message[0] != 2:
        raise ValueError("not a server hello")
    body = message[4:4 + int.from_bytes(message[1:4], "big")]
    version = int.from_bytes(body[:2], "big")
    retry = body[2:34] == RETRY_RANDOM
    position = 34
    position += 1 + body[position]        # session id
    position += 3                         # cipher suite and compression
    group = None
    end = position + 2 + int.from_bytes(body[position:position + 2], "big")
    position += 2
    while position + 4 <= min(end, len(body)):
        kind = int.from_bytes(body[position:position + 2], "big")
        size = int.from_bytes(body[position + 2:position + 4], "big")
        data = body[position + 4:position + 4 + size]
        if kind == 43:
            version = int.from_bytes(data, "big")
        elif kind == 51 and (retry or len(data) > 2):
            group = int.from_bytes(data[:2], "big")
        position += 4 + size
    return ("hello", version, group)


def _exchange(host, port, hello, timeout):
    with socket.create_connection((host, port), timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(hello)
        return server_reply(sock)


def probe_post_quantum(host, port, timeout=6):
    """Return (True, group name), (False, None), or (None, None) when it could not be tested."""
    try:
        reply = _exchange(host, port, client_hello(host, TLS13, list(PQ_GROUPS), TLS13_CIPHERS), timeout)
    except (OSError, ValueError, IndexError):
        return None, None
    if reply[0] == "alert":
        return (False, None) if reply[1] in REFUSED_ALERTS else (None, None)
    _, version, group = reply
    if version == TLS13 and group in PQ_GROUPS:
        return True, PQ_GROUPS[group]
    return False, None


def probe_old_version(host, port, version, timeout=6):
    """True if the server agrees to use this old TLS version."""
    try:
        reply = _exchange(host, port, client_hello(host, version, CLASSICAL_GROUPS, OLD_CIPHERS), timeout)
    except ConnectionError:
        return False                      # many servers simply hang up
    except (OSError, ValueError, IndexError):
        return None
    return reply[0] == "hello" and reply[1] == version


# --- normal handshake and certificate --------------------------------------------

def _browser_like_context():
    context = ssl.create_default_context()
    # Python 3.13 rejects some certificates that browsers accept; match the browsers.
    context.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
    return context


def _connect(context, host, port, timeout):
    with socket.create_connection((host, port), timeout) as sock:
        with context.wrap_socket(sock, server_hostname=host) as secure:
            return secure.version(), secure.cipher()[0], secure.getpeercert(binary_form=True)


def handshake(host, port, timeout=6):
    """Return (version, cipher, certificate, problem).

    problem is '' when the certificate is trusted, and None when no modern connection was
    possible, so the certificate could not be checked.
    """
    problem = None
    try:
        return (*_connect(_browser_like_context(), host, port, timeout), "")
    except ssl.SSLCertVerificationError as error:
        problem = error.verify_message or "it could not be verified"
    except ssl.SSLError:
        pass
    # Connect again without checks, only to look at what the server offers.
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        context.minimum_version = ssl.TLSVersion.TLSv1
    context.set_ciphers("DEFAULT:@SECLEVEL=0")
    return (*_connect(context, host, port, timeout), problem)


def describe_certificate(der):
    try:
        from cryptography import x509
        from .quantum import describe_key
    except ImportError:
        return None
    try:
        cert = x509.load_der_x509_certificate(der)
        algorithm, bits, _ = describe_key(cert.public_key())
        expires = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(
            tzinfo=datetime.timezone.utc)
        return {"key": f"{algorithm}-{bits}" if algorithm == "RSA" else algorithm, "algorithm": algorithm,
                "bits": bits, "signature": getattr(cert.signature_algorithm_oid, "_name", "unknown"),
                "subject": cert.subject.rfc4514_string()[:120], "issuer": cert.issuer.rfc4514_string()[:120],
                "expires": f"{expires:%Y-%m-%d}",
                "days_left": (expires - datetime.datetime.now(datetime.timezone.utc)).days}
    except (ValueError, TypeError, AttributeError):
        return None


def check_site(target, timeout=6) -> dict:
    host, port = parse_target(target)
    try:
        version, cipher, der, problem = handshake(host, port, timeout)
    except socket.gaierror:
        raise ValueError(f"Could not find {host}. Check the spelling.") from None
    except (OSError, ssl.SSLError) as error:
        raise ValueError(f"Could not make a secure connection to {host}:{port} "
                         f"({type(error).__name__}).") from None

    post_quantum, group = probe_post_quantum(host, port, timeout)
    old = [name for number, name in ((TLS10, "TLS 1.0"), (TLS11, "TLS 1.1"))
           if probe_old_version(host, port, number, timeout)]
    certificate = describe_certificate(der) if der else None

    issues, good = [], []

    def issue(severity, clock, title, fix):
        issues.append({"severity": severity, "clock": clock, "title": title, "fix": fix})

    if problem is None:
        issue("high", "today", "A modern secure connection failed, so the certificate could not be checked",
              "Turn on TLS 1.2 and TLS 1.3 with modern ciphers.")
    elif "unable to get local issuer" in problem:
        issue("medium", "today", "This computer could not verify the certificate chain",
              "The server may be missing an intermediate certificate. On Windows this can also happen "
              "for a good site: open it once in your browser, then check again.")
    elif problem:
        issue("high", "today", f"The certificate is not trusted: {problem}",
              "Install a certificate from a trusted authority (for example Let's Encrypt) and check "
              "the name and the end date.")
    else:
        good.append("The certificate is trusted and matches the name.")
    if certificate:
        if 0 <= certificate["days_left"] <= 21:
            issue("medium", "today", f"The certificate ends in {certificate['days_left']} days",
                  "Renew it now and turn on automatic renewal.")
        if certificate["algorithm"] == "RSA" and certificate["bits"] < 2048:
            issue("high", "today", f"The certificate key is only {certificate['bits']} bits",
                  "Use an RSA key of at least 2048 bits, or ECDSA P-256.")
    if old:
        issue("high", "today", f"Old, unsafe versions are still accepted: {', '.join(old)}",
              "Turn off TLS 1.0 and 1.1. Allow only TLS 1.2 and TLS 1.3.")
    else:
        good.append("Old TLS 1.0 and 1.1 are refused.")
    if version != "TLSv1.3":
        issue("medium", "today", f"The newest TLS 1.3 was not used (got {version})", "Turn on TLS 1.3.")
    if post_quantum:
        good.append(f"Post-quantum key exchange is supported ({group}).")
    elif post_quantum is False:
        issue("medium", "tomorrow", "No post-quantum key exchange",
              "Someone can record traffic today and decrypt it when a large quantum computer exists. "
              "Turn on X25519MLKEM768 (for example nginx with OpenSSL 3.5 or newer), or use a CDN that has it.")
    if certificate and certificate["algorithm"] not in ("unknown",):
        good_note = "quantum-vulnerable, like almost every website certificate today"
        issue("info", "tomorrow", f"The certificate uses {certificate['key']} ({good_note})",
              "Post-quantum website certificates are not generally available yet. Keep certificate "
              "renewal automatic so you can switch quickly later.")

    severities = {i["severity"] for i in issues}
    grade = next((g for g, s in (("F", "critical"), ("D", "high"), ("C", "medium"), ("B", "low"))
                  if s in severities), "A")
    if post_quantum:
        summary = "Traffic recorded today is protected against future quantum computers."
    elif post_quantum is False:
        summary = "Traffic to this site could be recorded now and decrypted later."
    else:
        summary = "The post-quantum test did not get a clear answer, so treat that result as unknown."
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    issues.sort(key=lambda i: order[i["severity"]])
    return {"host": host, "port": port, "grade": grade, "summary": summary, "tls_version": version,
            "cipher": cipher, "post_quantum": post_quantum, "group": group, "old_versions": old,
            "certificate": certificate, "issues": issues, "good": good,
            "checked_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")}
