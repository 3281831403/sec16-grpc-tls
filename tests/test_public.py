"""Public acceptance tests for gRPC TLS channel admission."""

from __future__ import annotations

import pytest

from grpctls import (
    STAGES,
    authorize_method,
    compile_channel,
    invoke,
    profile,
    run_call,
    settle_deadline,
    start_handshake,
    verify_identity,
)

AUTH = "svc.example"
ALPHA = "/svc.alpha"
BETA = "/svc.beta"


def doc(**over):
    raw = {
        "authority": AUTH,
        "versions": ["1.3"],
        "suites": ["TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256"],
        "trust_domain": AUTH,
        "require_client": True,
        "services": [
            {"name": ALPHA, "methods": [ALPHA + "/Ping", ALPHA + "/Info"]},
            {"name": BETA, "methods": [BETA + "/Pong"]},
        ],
        "max_deadline": 200,
        "max_message": 1024,
    }
    raw.update(over)
    return raw


def hello(**over):
    raw = {"version": "1.3", "authority": AUTH, "suites": ["TLS_AES_128_GCM_SHA256"]}
    raw.update(over)
    return raw


def call(**over):
    raw = {"method": ALPHA + "/Ping", "size": 16}
    raw.update(over)
    return raw


def configured(**over):
    return compile_channel(doc(**over))


def handshaken(**over):
    return start_handshake(configured(**over), hello())


def identified(identity="spiffe://svc.example/workload-a", **over):
    return verify_identity(handshaken(**over), identity)


def authorized(identity="spiffe://svc.example/workload-a", call_over=None, **over):
    return authorize_method(identified(identity, **over), call(**(call_over or {})))


def settled(identity="spiffe://svc.example/workload-a", call_over=None, **over):
    return settle_deadline(authorized(identity, call_over, **over), 900)


def test_channel_table_and_suite_bounds():
    front = profile()
    assert front["stages"] == list(STAGES) and len(front["stages"]) == 6
    assert front["deadline"] == [50, 5000]
    assert front["services"] == [1, 3]
    assert configured()["state"] == "configured"

    four = list(doc()["suites"]) + ["TLS_CHACHA20_POLY1305_SHA256", "TLS_AES_128_CCM_SHA256"]
    with pytest.raises(ValueError):
        compile_channel(doc(suites=four))

    with pytest.raises(ValueError):
        compile_channel(doc(suites=["TLS_AES_128_GCM_SHA256", "TLS_AES_128_GCM_SHA256"]))


def test_authority_must_match_character_for_character():
    state = start_handshake(configured(), hello(authority=AUTH + ".evil"))
    assert state["state"] == "skipped"
    assert state["stage"] == "handshake" and state["reason"] == "authority"
    assert state["stages"] == list(STAGES[:2])


def test_client_identity_is_mandatory_when_required():
    state = verify_identity(handshaken(), None)
    assert state["state"] == "skipped" and state["reason"] == "missing"
    assert state["stages"] == list(STAGES[:3])


def test_method_is_resolved_in_its_own_service():
    state = authorize_method(identified(), call(method=BETA + "/Ping"))
    assert state["state"] == "skipped" and state["reason"] == "method"
    assert state["stages"] == list(STAGES[:4])
    assert "handle" not in state and "token" not in state


def test_granted_deadline_is_capped_by_the_channel():
    state = settled()
    assert state["state"] == "settled" and state["budget"] == 200
    done = invoke(state, 1000)
    assert done["state"] == "invoked" and done["stages"] == list(STAGES)
    assert done["expires_at"] == 1200 and done["token"].startswith("grpc_")
    assert len(done["handle"]) == 24
    assert invoke(state, 1000) == done
    whole = run_call(doc(), hello(), "spiffe://svc.example/workload-a", call(), 900, 1000)
    assert whole["state"] == "invoked" and whole["deadline"] == 200