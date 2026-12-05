"""Oracle logic: the decision that turns a replay into a finding."""
from authzcheck.oracle import Probe, judge


def _probe(**kw):
    base = dict(endpoint="GET /x/{id}", method="GET", concrete_path="/x/1", attacker="B",
                owner_status=200, owner_json={"id": 1, "secret": "s"}, owner_text='{"secret":"s"}',
                attacker_status=200, attacker_json={"id": 1, "secret": "s"}, attacker_text='{"secret":"s"}',
                control_status=404, control_json=None, markers=[])
    base.update(kw)
    return Probe(**base)


def test_read_bola_by_similarity():
    f = judge(_probe())
    assert f and f.cls == "object-read-crossuser"


def test_read_bola_anon_is_unauth():
    f = judge(_probe(attacker="anon"))
    assert f and f.cls == "unauth-access"


def test_attacker_denied_is_not_a_finding():
    assert judge(_probe(attacker_status=403)) is None


def test_owner_denied_is_not_a_finding():
    # if A itself cannot read the object, we cannot call it A's object
    assert judge(_probe(owner_status=404)) is None


def test_marker_triggers_even_on_low_similarity():
    f = judge(_probe(attacker_json={"other": "data"}, attacker_text="...A-PRIVATE...",
                     markers=["A-PRIVATE"]))
    assert f and "A-PRIVATE" in f.markers_found


def test_dissimilar_without_marker_is_not_a_finding():
    f = judge(_probe(attacker_json={"id": 2, "name": "someone else"},
                     attacker_text='{"id":2}'))
    assert f is None


def test_control_identical_means_endpoint_ignores_id():
    # endpoint returns the same for every id -> not a per-object read
    f = judge(_probe(control_status=200, control_json={"id": 1, "secret": "s"}))
    assert f is None


def test_write_bypass_requires_control_denied():
    f = judge(_probe(method="DELETE", owner_json=None, attacker_json=None,
                     control_status=404))
    assert f and f.cls == "object-write-crossuser"


def test_write_bypass_not_flagged_when_control_also_succeeds():
    f = judge(_probe(method="DELETE", attacker_json=None, control_status=200))
    assert f is None
