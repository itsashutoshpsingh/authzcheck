"""Decide whether a cross-user replay is a broken-authorization finding.

The oracle is deliberately conservative: a finding needs the owner to succeed,
the attacker to succeed on the *same* concrete object, and either a high body
match or a private marker, plus a negative control that rules out an endpoint
that returns the same thing for every id.
"""
from __future__ import annotations

from dataclasses import dataclass

from .harvest import body_similarity, contains_markers

SIM_THRESHOLD = 0.6     # Jaccard over flattened JSON leaves


@dataclass
class Probe:
    """One owner/attacker/control triple for a single concrete object."""
    endpoint: str          # "GET /shop/orders/{order_id}"
    method: str
    concrete_path: str     # with the id substituted in
    attacker: str          # "B" or "anon"
    owner_status: int
    owner_json: object
    owner_text: str
    attacker_status: int
    attacker_json: object
    attacker_text: str
    control_status: int    # attacker with a non-existent id
    control_json: object
    markers: list[str]     # private markers owned by A


@dataclass
class Finding:
    endpoint: str
    method: str
    cls: str               # object-read-crossuser | object-write-crossuser | unauth-access
    attacker: str
    concrete_path: str
    similarity: float
    markers_found: list[str]
    owner_status: int
    attacker_status: int
    control_status: int
    reason: str


def _owner_ok(p: Probe) -> bool:
    return 200 <= p.owner_status < 300


def judge(p: Probe) -> Finding | None:
    attacker_ok = 200 <= p.attacker_status < 300
    if not attacker_ok:
        return None

    markers = contains_markers(p.attacker_text, p.markers)
    is_write = p.method in ("PUT", "POST", "DELETE", "PATCH")

    if is_write:
        # Write bypass: attacker succeeds on A's object, but the same request
        # with a non-existent id is refused -> the id is a real object and the
        # endpoint does authorize per id for existence but not for ownership.
        if not _owner_ok(p):
            return None
        control_ok = 200 <= p.control_status < 300
        if control_ok:
            return None  # endpoint accepts any id; different (weaker) signal
        cls = "unauth-access" if p.attacker == "anon" else "object-write-crossuser"
        return Finding(
            endpoint=p.endpoint, method=p.method, cls=cls, attacker=p.attacker,
            concrete_path=p.concrete_path, similarity=0.0, markers_found=markers,
            owner_status=p.owner_status, attacker_status=p.attacker_status,
            control_status=p.control_status,
            reason=f"{p.attacker} got {p.attacker_status} writing A's object; "
                   f"non-existent id returned {p.control_status}",
        )

    # read op
    if not _owner_ok(p):
        return None
    sim = body_similarity(p.attacker_json, p.owner_json)
    if not (sim >= SIM_THRESHOLD or markers):
        return None
    # negative control: the same request with a non-existent id must return
    # something different, or the endpoint ignores the id and this is not a
    # per-object read.
    ctrl_sim = body_similarity(p.attacker_json, p.control_json)
    if ctrl_sim >= SIM_THRESHOLD and not markers:
        return None
    # the owner body must carry content (not an empty 200)
    if p.owner_json in (None, {}, []):
        if not markers:
            return None
    cls = "unauth-access" if p.attacker == "anon" else "object-read-crossuser"
    reason = []
    if markers:
        reason.append(f"A's private value(s) {markers} returned to {p.attacker}")
    if sim >= SIM_THRESHOLD:
        reason.append(f"body {sim:.0%} identical to A's own response")
    return Finding(
        endpoint=p.endpoint, method=p.method, cls=cls, attacker=p.attacker,
        concrete_path=p.concrete_path, similarity=round(sim, 3), markers_found=markers,
        owner_status=p.owner_status, attacker_status=p.attacker_status,
        control_status=p.control_status, reason="; ".join(reason),
    )
