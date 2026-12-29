"""One bounded HTTPS POST. No redirects, ambient proxies, cookies or command channel."""
import base64
from dataclasses import dataclass
import http.client
import json
import re
import ssl
from urllib.parse import urlsplit

from . import MAX_BATCH, VERSION, private_read


@dataclass(frozen=True)
class Receipt:
    status: str
    retry_after: int = 0


def _authorization(config):
    value = private_read(config.credential_file, 128, secret=True).decode("ascii").strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", value):
        raise ValueError("invalid_credential")
    if base64.urlsafe_b64encode(base64.urlsafe_b64decode(value + "=")).decode().rstrip("=") != value:
        raise ValueError("invalid_credential")
    return "Bearer " + value


def deliver(config, body, *, timeout=5):
    """Only acknowledge a matching durable receipt. Never print raw response text."""
    if not 0 < len(body) <= MAX_BATCH:
        return Receipt("rejected")
    endpoint = urlsplit(config.endpoint)
    try:
        auth = _authorization(config)
        context = ssl.create_default_context(cafile=config.ca_file)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
    except (ValueError, OSError):
        return Receipt("retry", 300)
    connection = http.client.HTTPSConnection(endpoint.hostname, endpoint.port or 443,
                                             context=context, timeout=timeout)
    try:
        connection.request("POST", endpoint.path, body, {"Authorization": auth, "Content-Type": "application/json",
                           "User-Agent": f"NodeCore-Agent/{VERSION}", "Connection": "close"})
        with connection.getresponse() as response:
            if response.status == 200:
                data = response.read(2049)
                if len(data) > 2048:
                    return Receipt("retry")
                ack, expected = json.loads(data), json.loads(body)
                if (isinstance(ack, dict) and type(ack.get("sequence")) is int
                        and ack.get("batch_id") == expected["batch_id"] and ack["sequence"] == expected["sequence"]):
                    return Receipt("accepted")
                return Receipt("retry")
            if response.status in (400, 409, 410, 413, 415, 422):
                return Receipt("rejected")
            after = response.getheader("Retry-After", "")
            wait = int(after) if re.fullmatch("[0-9]{1,9}", after) else 0
            if response.status in (401, 403, 404) or 300 <= response.status < 400:
                wait = max(wait, 300)
            return Receipt("retry", wait)
    except (OSError, ValueError, http.client.HTTPException, RecursionError):
        return Receipt("retry")
    finally:
        connection.close()
