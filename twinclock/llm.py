"""Small client for any OpenAI-compatible chat API (Gemini, OpenAI, Ollama...). Standard library only."""
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/openai/"
DEFAULT_MODEL = "gemini-3.8-flash"
LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")
ENV_NAMES = ("GEMINI_API_KEY", "TWINCLOCK_API_KEY", "TWINCLOCK_BASE_URL", "TWINCLOCK_MODEL")
ENV_PATH = Path(__file__).resolve().parent.parent / ".env"
KEY_FORMAT = re.compile(r"^(?!.*[\"'#=])[!-~]{10,300}$")


class LLMError(Exception):
    pass


def load_env_file():
    """Read .env from the TwinClock folder only.

    Never from the current folder: a scanned project could plant a .env that sends your
    API key to an attacker's server.
    """
    path = ENV_PATH
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        name, separator, value = line.partition("=")
        name, value = name.strip(), value.strip().strip('"').strip("'")
        if separator and name in ENV_NAMES and value and not os.environ.get(name):
            os.environ[name] = value


def _write_key_line(key):
    """Set GEMINI_API_KEY in .env, keeping every other line."""
    lines = []
    if ENV_PATH.is_file():
        lines = ENV_PATH.read_text(encoding="utf-8-sig", errors="replace").splitlines()
    others = [line for line in lines if line.partition("=")[0].strip() != "GEMINI_API_KEY"]
    temporary = ENV_PATH.with_name(".env.tmp")
    temporary.write_text("\n".join(others + [f"GEMINI_API_KEY={key}"]) + "\n", encoding="utf-8")
    os.chmod(temporary, 0o600)
    os.replace(temporary, ENV_PATH)


def save_key(key):
    key = key.strip()
    if not KEY_FORMAT.match(key):   # also refuses line breaks, which could add other settings
        raise ValueError("That does not look like an API key. Copy only the key, with no spaces.")
    _write_key_line(key)
    os.environ["GEMINI_API_KEY"] = key


def remove_key():
    _write_key_line("")
    os.environ.pop("GEMINI_API_KEY", None)


def why_no_key() -> str:
    """Explain what is wrong with the .env file, without ever showing a key."""
    if not ENV_PATH.is_file():
        return f"There is no .env file at {ENV_PATH}."
    lines = ENV_PATH.read_text(encoding="utf-8-sig", errors="replace").splitlines()
    values = [line.partition("=")[2].strip() for line in lines if line.partition("=")[0].strip() == "GEMINI_API_KEY"]
    if not values:
        return f"{ENV_PATH} has no line that starts with GEMINI_API_KEY="
    if not any(values):
        return f"{ENV_PATH} has 'GEMINI_API_KEY=' with nothing after it. Paste the key there and save (Ctrl+S)."
    return f"{ENV_PATH} has a key, but it is not used with this provider address."


def test_connection() -> str:
    client = LLMClient.from_environment()
    if client is None:
        raise LLMError("No AI key is saved yet.")
    client.retries, client.timeout = 0, 40
    reply = client.chat([{"role": "user", "content": "Reply with the single word OK."}])
    return f"AI connection works. Model {client.model} replied: {str(reply.get('content'))[:60]!r}"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # a redirect could carry the API key to another host


class LLMClient:
    def __init__(self, base_url, api_key, model, timeout=120, retries=4):
        parts = urllib.parse.urlsplit(base_url)
        self.local = parts.hostname in LOCAL_HOSTS
        if parts.scheme != "https" and not self.local:
            raise LLMError("The AI address must use https (http is allowed only for localhost).")
        self.url = base_url.rstrip("/") + "/chat/completions"
        self.api_key, self.model, self.timeout, self.retries = api_key, model, timeout, retries
        handlers = [_NoRedirect()]
        if self.local:
            handlers.append(urllib.request.ProxyHandler({}))
        self.opener = urllib.request.build_opener(*handlers)

    @classmethod
    def from_environment(cls):
        """Return a client, or None when no AI is configured."""
        load_env_file()
        base = os.environ.get("TWINCLOCK_BASE_URL") or GEMINI_URL
        key = os.environ.get("TWINCLOCK_API_KEY", "")
        if not key and base == GEMINI_URL:   # never send a Gemini key to another provider
            key = os.environ.get("GEMINI_API_KEY", "")
        model = os.environ.get("TWINCLOCK_MODEL") or DEFAULT_MODEL
        if not key and urllib.parse.urlsplit(base).hostname not in LOCAL_HOSTS:
            return None
        return cls(base, key, model)

    def chat(self, messages, tools=None) -> dict:
        body = {"model": self.model, "messages": messages}
        if tools:
            body["tools"] = tools
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        request = urllib.request.Request(self.url, json.dumps(body).encode(), headers)
        for attempt in range(self.retries + 1):
            try:
                with self.opener.open(request, timeout=self.timeout) as response:
                    return json.load(response)["choices"][0]["message"]
            except urllib.error.HTTPError as error:
                detail = error.read().decode("utf-8", "replace")[:300]
                if self.api_key:
                    detail = detail.replace(self.api_key, "[key]")
                if error.code in (429, 500, 502, 503, 504) and attempt < self.retries:
                    time.sleep(min(60, 5 * 2 ** attempt))
                    continue
                raise LLMError(f"AI service returned HTTP {error.code}: {detail}") from None
            except (urllib.error.URLError, TimeoutError, ConnectionError) as error:
                if attempt < self.retries:
                    time.sleep(2 * (attempt + 1))
                    continue
                raise LLMError(f"Could not reach the AI service: {getattr(error, 'reason', error)}") from None
            except (ValueError, KeyError, IndexError, TypeError):
                raise LLMError("The AI service returned an answer in an unexpected format.") from None
