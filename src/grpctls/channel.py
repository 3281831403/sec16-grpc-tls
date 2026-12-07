"""gRPC TLS channel admission.

Six ordered stages: config, handshake, identity, method, deadline, invoke.
A refusal must stop at the stage that produced it and must not carry any
handle or ticket field, so a retry can start from a clean state.
"""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid channel request"
STAGES = ("config", "handshake", "identity", "method", "deadline", "invoke")
VERSIONS = ("1.3",)
SUITES = (
    "TLS_AES_128_GCM_SHA256",
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
    "TLS_AES_128_CCM_SHA256",
    "TLS_AES_128_CCM_8_SHA256",
)
MIN_DEADLINE = 50
MAX_DEADLINE = 5000
MIN_MESSAGE = 256
MAX_MESSAGE = 4096
MAX_SUITES = 3
MAX_SERVICES = 3
MAX_METHODS = 4
AUTHORITY = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}(\.[a-z0-9][a-z0-9-]{0,62})+$")
IDENTITY = re.compile(r"^spiffe://[a-z0-9][a-z0-9.-]*[a-z0-9]/[a-z0-9][a-z0-9/_.-]{0,63}$")
SERVICE = re.compile(r"^/[a-z][a-z0-9.]{1,31}$")
METHOD = re.compile(r"^/[a-z][a-z0-9.]{1,31}/[A-Z][A-Za-z0-9]{1,31}$")


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def profile():
    """Report the stage order, suite table and numeric bounds."""
    return {
        "stages": list(STAGES),
        "versions": list(VERSIONS),
        "suites": list(SUITES),
        "deadline": [MIN_DEADLINE, MAX_DEADLINE],
        "message": [MIN_MESSAGE, MAX_MESSAGE],
        "services": [1, MAX_SERVICES],
    }


def compile_channel(document):
    """Validate one channel document and freeze its server-side tables."""
    raw = _exact(
        document,
        (
            "authority",
            "versions",
            "suites",
            "trust_domain",
            "require_client",
            "services",
            "max_deadline",
            "max_message",
        ),
    )
    authority = _text(raw["authority"], 128)
    if AUTHORITY.match(authority) is None or authority != authority.lower():
        _fail()
    versions = []
    for item in _items(raw["versions"], 1, len(VERSIONS)):
        if item not in VERSIONS or item in versions:
            _fail()
        versions.append(item)
    suites = []
    for item in _items(raw["suites"], 1, MAX_SUITES):
        if item not in SUITES:
            _fail()
        if item in suites:
            _fail()
        suites.append(item)
    domain = _text(raw["trust_domain"], 64)
    if AUTHORITY.match(domain) is None:
        _fail()
    if not isinstance(raw["require_client"], bool):
        _fail()
    services = []
    for item in _items(raw["services"], 1, MAX_SERVICES):
        entry = _exact(item, ("name", "methods"))
        name = _text(entry["name"], 64)
        if SERVICE.match(name) is None:
            _fail()
        methods = []
        for verb in _items(entry["methods"], 1, MAX_METHODS):
            method = _text(verb, 96)
            if METHOD.match(method) is None:
                _fail()
            if not method.startswith(name + "/"):
                _fail()
            if method in methods:
                _fail()
            methods.append(method)
        if any(seen["name"] == name for seen in services):
            _fail()
        services.append({"name": name, "methods": methods})
    deadline = _int(raw["max_deadline"], MIN_DEADLINE, MAX_DEADLINE)
    message = _int(raw["max_message"], MIN_MESSAGE, MAX_MESSAGE)
    return {
        "state": "configured",
        "stage": "config",
        "stages": list(STAGES[:1]),
        "authority": authority,
        "versions": versions,
        "suites": suites,
        "trust_domain": domain,
        "require_client": raw["require_client"],
        "services": services,
        "max_deadline": deadline,
        "max_message": message,
    }


def start_handshake(config, hello):
    """Check version and authority, then pick a suite by server preference."""
    if config.get("state") != "configured":
        return config
    body = _exact(hello, ("version", "authority", "suites"))
    if body["version"] not in config["versions"]:
        return _skip("handshake", "version")
    authority = _text(body["authority"], 128)
    if authority != config["authority"]:
        return _skip("handshake", "authority")
    offers = []
    for item in _items(body["suites"], 1, MAX_SUITES):
        if item not in config["suites"]:
            return _skip("handshake", "suite")
        if item in offers:
            return _skip("handshake", "suite")
        offers.append(item)
    preferred = [item for item in config["suites"] if item in offers]
    if offers != preferred:
        return _skip("handshake", "order")
    state = dict(config)
    state.update(
        {
            "state": "handshaked",
            "stage": "handshake",
            "stages": list(STAGES[:2]),
            "offers": offers,
            "selected": offers[0],
        }
    )
    return state


def verify_identity(handshaken, identity):
    """Check the peer workload identity against the configured trust domain."""
    if handshaken.get("state") != "handshaked":
        return handshaken
    if identity is None:
        if handshaken["require_client"]:
            return _skip("identity", "missing")
        peer = None
    else:
        value = _text(identity, 128)
        if IDENTITY.match(value) is None:
            _fail()
        if value.split("/")[2] != handshaken["trust_domain"]:
            return _skip("identity", "domain")
        peer = value
    state = dict(handshaken)
    state.update(
        {
            "state": "identified",
            "stage": "identity",
            "stages": list(STAGES[:3]),
            "identity": peer,
        }
    )
    return state


def authorize_method(identified, call):
    """Resolve the RPC against the allow-list of the service it belongs to."""
    if identified.get("state") != "identified":
        return identified
    body = _exact(call, ("method", "size"))
    method = _text(body["method"], 96)
    if METHOD.match(method) is None:
        _fail()
    service = method.rsplit("/", 1)[0]
    known = None
    for item in identified["services"]:
        if item["name"] == service:
            known = item
    if known is None or method not in known["methods"]:
        return {
            "state": "skipped",
            "stage": "method",
            "stages": list(STAGES[:4]),
            "allowed": False,
            "reason": "method",
            "denied": method,
        }
    size = _int(body["size"], 0, MAX_MESSAGE)
    if size > identified["max_message"]:
        return _skip("method", "size")
    state = dict(identified)
    state.update(
        {
            "state": "authorized",
            "stage": "method",
            "stages": list(STAGES[:4]),
            "method": method,
            "size": size,
        }
    )
    return state


def settle_deadline(authorized, budget):
    """Bound the granted deadline by the channel budget."""
    if authorized.get("state") != "authorized":
        return authorized
    requested = _int(budget, MIN_DEADLINE, MAX_DEADLINE)
    granted = min(requested, authorized["max_deadline"])
    state = dict(authorized)
    state.update(
        {
            "state": "settled",
            "stage": "deadline",
            "stages": list(STAGES[:5]),
            "budget": granted,
        }
    )
    return state


def invoke(settled, now):
    """Derive the call handle and the absolute deadline stamp."""
    if settled.get("state") != "settled":
        return settled
    stamp = _int(now, 0, 10 ** 9)
    peer = settled["identity"] or "-"
    material = "|".join(
        [
            settled["authority"],
            peer,
            settled["method"],
            settled["selected"],
            str(settled["size"]),
        ]
    )
    handle = hashlib.sha256(material.encode("ascii")).hexdigest()[:24]
    ticket = hashlib.sha256(
        "{}:{}".format(handle, settled["budget"]).encode("ascii")
    ).hexdigest()[:32]
    return {
        "state": "invoked",
        "stage": "invoke",
        "stages": list(STAGES),
        "allowed": True,
        "handle": handle,
        "token": "grpc_" + ticket,
        "suite": settled["selected"],
        "method": settled["method"],
        "deadline": settled["budget"],
        "expires_at": stamp + settled["budget"],
    }


def run_call(document, hello, identity, call, budget, now):
    """Drive config, handshake, identity, method, deadline and invoke."""
    try:
        config = compile_channel(document)
    except (ValueError, TypeError, KeyError):
        return _rejected("config", "malformed_config")
    try:
        handshaken = start_handshake(config, hello)
    except (ValueError, TypeError, KeyError):
        return _rejected("handshake", "malformed_hello")
    if handshaken["state"] != "handshaked":
        return handshaken
    try:
        identified = verify_identity(handshaken, identity)
    except (ValueError, TypeError, KeyError):
        return _rejected("identity", "malformed_identity")
    if identified["state"] != "identified":
        return identified
    try:
        authorized = authorize_method(identified, call)
    except (ValueError, TypeError, KeyError):
        return _rejected("method", "malformed_call")
    if authorized["state"] != "authorized":
        return authorized
    try:
        settled = settle_deadline(authorized, budget)
    except (ValueError, TypeError, KeyError):
        return _rejected("deadline", "malformed_budget")
    if settled["state"] != "settled":
        return settled
    try:
        return invoke(settled, now)
    except (ValueError, TypeError, KeyError):
        return _rejected("invoke", "malformed_clock")