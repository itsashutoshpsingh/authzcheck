"""Replay engine: log in A/B/anon, learn A- and B-owned object ids, replay every
object operation cross-user, and judge each replay with the oracle."""
from __future__ import annotations

import json
import random
import re
import string
from dataclasses import asdict, dataclass, field
from pathlib import Path

import yaml

from . import oracle
from .harvest import harvest_values, id_candidates
from .session import Actor, Response, login, make_client
from .spec import Operation, load_spec

_RAND = random.Random(1337)


def _bogus_id() -> str:
    return "zzz" + "".join(_RAND.choices(string.ascii_lowercase + string.digits, k=9))


@dataclass
class Scenario:
    name: str
    base_url: str
    spec_path: str
    actors: dict          # {"A": {"login": {...}}, "B": {...}}
    setup: list = field(default_factory=list)
    markers: dict = field(default_factory=dict)       # {"A": [...], "B": [...]}
    param_sources: dict = field(default_factory=dict) # {"order_id": {"actor":"A","field":"id"}}
    state_file: str | None = None                      # json of runtime-discovered values
    include: list = field(default_factory=list)        # restrict to these "METHOD /path"
    exclude: list = field(default_factory=list)
    anon: bool = True
    verify: bool = True

    @classmethod
    def load(cls, path: str | Path) -> Scenario:
        d = yaml.safe_load(Path(path).read_text())
        base = Path(path).parent
        d["spec_path"] = str(base / d["spec"])
        d.pop("spec")
        state = {}
        if d.get("state_file"):
            sf = base / d["state_file"]
            if sf.exists():
                state = json.loads(sf.read_text())
        def resolve(v):
            if isinstance(v, str) and v.startswith("$"):
                return state.get(v[1:], v)
            if isinstance(v, dict):
                return {k: resolve(x) for k, x in v.items()}
            if isinstance(v, list):
                return [resolve(x) for x in v]
            return v
        for key in ("param_sources", "markers", "setup"):
            if key in d:
                d[key] = resolve(d[key])
        return cls(**d)


def _fill_param(param: str, pool: dict[str, list[str]], ids: dict[str, list[str]],
                override: dict | None) -> str | None:
    if override:
        if override.get("value") is not None:
            return str(override["value"])
        if override.get("field"):
            vals = pool.get(override["field"])
            if vals:
                return vals[0]
    # exact field name match
    if param in pool:
        return pool[param][0]
    base = re.sub(r"(_id|_no|id|No)$", "", param)
    for cand in (base, base.lower(), base + "s"):
        if cand in pool:
            return pool[cand][0]
    # param ends with _id/Id -> look for a plain 'id'
    if param.lower().endswith("id") and "id" in pool:
        return pool["id"][0]
    # any id-looking value
    for vals in ids.values():
        if vals:
            return vals[0]
    return None


class Engine:
    def __init__(self, scenario: Scenario, verify: bool = False):
        self.sc = scenario
        _, self.ops = load_spec(scenario.spec_path)
        self.client = make_client(verify=verify)
        self.actors: dict[str, Actor] = {}
        self.pool_A: dict[str, list[str]] = {}
        self.pool_B: dict[str, list[str]] = {}
        self.ids_A: dict[str, list[str]] = {}
        self.ids_B: dict[str, list[str]] = {}
        self.transcript: list[dict] = []

    # ---- setup ---------------------------------------------------------
    def _mkactor(self, name: str, auth: dict[str, str]) -> Actor:
        return Actor(name=name, base_url=self.sc.base_url, client=self.client, auth_header=auth)

    def start(self) -> None:
        for name, cfg in self.sc.actors.items():
            auth = login(self.client, self.sc.base_url, cfg["login"]) if cfg.get("login") else {}
            self.actors[name] = self._mkactor(name, auth)
        self.actors["anon"] = self._mkactor("anon", {})
        raw_A: dict[str, set] = {}
        raw_B: dict[str, set] = {}
        for step in self.sc.setup:
            actor = self.actors[step.get("actor", "anon")]
            r = actor.request(step["method"], step["path"], json_body=step.get("json"),
                              query=step.get("query"), headers=step.get("headers"))
            tgt = raw_A if step.get("actor") == "A" else (raw_B if step.get("actor") == "B" else {})
            if r.json is not None and tgt is not None:
                harvest_values(r.json, tgt)
        self._raw_A, self._raw_B = raw_A, raw_B

    def learn(self) -> None:
        """Call every parameter-free GET as A and as B and harvest id values."""
        for op in self.ops:
            if op.method != "GET" or op.path_params:
                continue
            if self._skip(op):
                continue
            for name, raw in (("A", self._raw_A), ("B", self._raw_B)):
                r = self.actors[name].request(op.method, op.path)
                if r.json is not None:
                    harvest_values(r.json, raw)
        self.pool_A, self.pool_B = {k: sorted(v) for k, v in self._raw_A.items()}, \
                                   {k: sorted(v) for k, v in self._raw_B.items()}
        self.ids_A, self.ids_B = id_candidates(self._raw_A), id_candidates(self._raw_B)

    # ---- probing -------------------------------------------------------
    def _skip(self, op: Operation) -> bool:
        if self.sc.include:
            return op.key not in self.sc.include
        return op.key in self.sc.exclude

    def _concrete(self, op: Operation) -> str | None:
        path = op.path
        for p in op.path_params:
            val = _fill_param(p, self.pool_A, self.ids_A, self.sc.param_sources.get(p))
            if val is None:
                return None
            path = path.replace("{" + p + "}", str(val))
        return path

    def run(self) -> list[oracle.Finding]:
        findings: list[oracle.Finding] = []
        markers_A = self.sc.markers.get("A", [])
        for op in self.ops:
            if self._skip(op):
                continue
            # object ops: those with a path param (BOLA/IDOR) or security-required (unauth)
            if not op.path_params and not op.security:
                continue
            concrete = self._concrete(op) if op.path_params else op.path
            if concrete is None:
                continue
            owner = self.actors["A"].request(op.method, concrete)
            # object-level tests (user B as attacker) only make sense for endpoints
            # that take an object id; without one, B legitimately sees its own data
            # or a shared collection. Anonymous access is always worth testing.
            attackers = (["B"] if op.path_params else []) + (["anon"] if self.sc.anon else [])
            # negative control for writes / existence
            ctrl_path = op.path
            for p in op.path_params:
                ctrl_path = ctrl_path.replace("{" + p + "}", _bogus_id())
            for atk in attackers:
                ar = self.actors[atk].request(op.method, concrete)
                cr = self.actors[atk].request(op.method, ctrl_path) if op.path_params else \
                    Response(status=404, headers={}, body_text="", json=None)
                probe = oracle.Probe(
                    endpoint=op.key, method=op.method, concrete_path=concrete, attacker=atk,
                    owner_status=owner.status, owner_json=owner.json, owner_text=owner.body_text,
                    attacker_status=ar.status, attacker_json=ar.json, attacker_text=ar.body_text,
                    control_status=cr.status, control_json=cr.json, markers=markers_A,
                )
                self.transcript.append({
                    "endpoint": op.key, "attacker": atk, "concrete_path": concrete,
                    "owner_status": owner.status, "attacker_status": ar.status,
                    "control_status": cr.status,
                })
                f = oracle.judge(probe)
                if f:
                    findings.append(f)
        return findings

    def scan(self) -> list[oracle.Finding]:
        self.start()
        self.learn()
        return self.run()


def findings_to_dicts(fs: list[oracle.Finding]) -> list[dict]:
    return [asdict(f) for f in fs]
