"""Shared helpers: a small HTTPS client, lab guard, evidence writer.

Standard library only, so the lab runs on any host with Python 3.8+.
"""
import base64
import datetime as dt
import json
import os
import pathlib
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

EVIDENCE = pathlib.Path(os.environ.get("LAB_EVIDENCE_DIR", "evidence"))
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
POLL_INTERVAL = float(os.environ.get("LAB_POLL_SECONDS", "3"))
DATE_SUFFIX = re.compile(r"(\d{4})\.(\d{2})\.(\d{2})$")


class ApiError(Exception):
    def __init__(self, status, body, url):
        super().__init__(f"HTTP {status} from {url}: {str(body)[:400]}")
        self.status = status
        self.body = body
        self.url = url


def _ssl_context(ca_file):
    """Verify the chain against the lab CA when it is readable.

    The lab certificates are issued for the container host names
    (wazuh1.indexer ...), and we connect through a published port on
    localhost, so the host name check is switched off on purpose.
    """
    if ca_file:
        try:
            ctx = ssl.create_default_context(cafile=ca_file)
            ctx.check_hostname = False
            return ctx, True
        except (OSError, ssl.SSLError):
            pass
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx, False


class Client:
    def __init__(self, base, user=None, password=None, ca_file=None, token=None, timeout=30):
        self.base = base.rstrip("/")
        self.user = user
        self.password = password
        self.token = token
        self.timeout = timeout
        self.ctx, self.verified = _ssl_context(ca_file)

    def call(self, method, path, body=None, ndjson=None, allow=()):
        """Return (status, parsed_body). Raise ApiError on an error status
        unless that status is listed in `allow`."""
        url = self.base + path
        data = None
        headers = {"Accept": "application/json"}
        if ndjson is not None:
            data = ndjson.encode()
            headers["Content-Type"] = "application/x-ndjson"
        elif body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        elif self.user is not None:
            raw = f"{self.user}:{self.password}".encode()
            headers["Authorization"] = "Basic " + base64.b64encode(raw).decode()
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        kwargs = {"timeout": self.timeout}
        if url.startswith("https"):
            kwargs["context"] = self.ctx
        try:
            with urllib.request.urlopen(req, **kwargs) as resp:
                return resp.status, _parse(resp.read())
        except urllib.error.HTTPError as err:
            parsed = _parse(err.read())
            if err.code in allow:
                return err.code, parsed
            raise ApiError(err.code, parsed, url) from None


def _parse(raw):
    text = raw.decode("utf-8", "replace")
    try:
        return json.loads(text)
    except ValueError:
        return text


def indexer_client():
    return Client(
        os.environ.get("INDEXER_URL", "https://localhost:9200"),
        os.environ.get("INDEXER_USER", "admin"),
        os.environ.get("INDEXER_PASS", "SecretPassword"),
        ca_file=os.environ.get("INDEXER_CA"),
    )


def wazuh_api_client():
    """Log in to the Wazuh server API and return a client holding the token."""
    base = os.environ.get("WAZUH_API_URL", "https://localhost:55000")
    login = Client(
        base,
        os.environ.get("WAZUH_API_USER", "wazuh-wui"),
        os.environ.get("WAZUH_API_PASS", "MyS3cr37P450r.*-"),
        ca_file=os.environ.get("WAZUH_API_CA"),
    )
    _, body = login.call("POST", "/security/user/authenticate")
    token = body["data"]["token"]
    return Client(base, token=token, ca_file=os.environ.get("WAZUH_API_CA"))


def guard_lab(url, force=False):
    """These scripts lower limits and delete indices. Refuse anything that
    does not look like the local lab unless the caller insists."""
    host = urllib.parse.urlparse(url).hostname or ""
    if host in LOCAL_HOSTS or force or os.environ.get("LAB_FORCE") == "1":
        return
    sys.exit(
        f"Refusing to run against {host}: this script changes cluster limits and "
        "deletes indices. It is meant for the local lab. Use --force only on a "
        "cluster you are allowed to break."
    )


def index_date(name):
    m = DATE_SUFFIX.search(name)
    if not m:
        return None
    try:
        return dt.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError:
        return None


def utc_now():
    return dt.datetime.now(dt.timezone.utc)


def stamp():
    return utc_now().strftime("%Y-%m-%dT%H:%M:%SZ")


def write_evidence(name, payload):
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    path = EVIDENCE / name
    payload = dict(payload)
    payload.setdefault("recorded_at", stamp())
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    print(f"evidence written: {path}")
    return path


def wait_for(predicate, timeout, interval=None, what="condition"):
    """Poll until predicate() returns a truthy value. Return (value, seconds)."""
    interval = POLL_INTERVAL if interval is None else interval
    start = time.monotonic()
    last_error = None
    while time.monotonic() - start < timeout:
        try:
            value = predicate()
            if value:
                return value, round(time.monotonic() - start, 1)
        except (ApiError, OSError, KeyError, ValueError) as err:
            last_error = err
        time.sleep(interval)
    raise TimeoutError(f"timed out after {timeout}s waiting for {what} (last error: {last_error})")
