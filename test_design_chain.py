# 설계 후보 사슬(design_chain.py) 시험 — 세 앱을 가짜로 세워 id 셈 · 시작 막이 · 걸음 · 실패 갈래 · 해석과 연구 원장을 본다(HB-RL4)
from __future__ import annotations

import asyncio
import copy
import json

import pytest

import design_chain as dc
from design_chain import ChainError, Later, Refused

SPACE = [{"name": "rib_t", "bounds": [0.5, 2.0], "baseline": 1.0, "unit": "mm", "op": "set_dimension"},
         {"name": "n_rib", "bounds": [1, 9], "integer": True, "baseline": 3}]
DECK_VAR = {"kind": "deck_param", "name": "shell_t", "target": "pid:7", "param": "shell_thickness", "bounds": [0.3, 0.9], "baseline": 0.5}


def dc_ids(io):
    return [i for b in io.batches.values() for i in b]


def run(coro):
    return asyncio.run(coro)


# ── 앱 셋의 가짜 — 답의 꼴은 StepForge · DynaForge · SmartTwin MCP 의 것이다 ─────────────────────────────────────────────
class Apps:
    def __init__(self):
        self.space = {"variables": copy.deepcopy(SPACE), "edition": 3, "retired": False}
        self.decks = [{"deck_id": "d" * 12, "main_name": "main.k", "retired": False, "source": {"session_id": "PRIOR"}}]
        self.calls, self.fail = [], {}
        self.batches, self.batch_status, self.carried = {}, "done", []
        self.row = {}                       # 설계안 id → 줄에 덮을 칸
        self.sessions = {"PRIOR": {"mine": True, "task_key": "P-1", "dev_rev": "PV", "files": []}}
        self.reports, self.jobs, self.lineage = {}, {}, {}
        self.derived, self.plan_changed = [], set()
        self.study = {"variables": [{**SPACE[0], "kind": "cad_op"}, {**SPACE[1], "kind": "cad_op"}], "objectives": ["min stress_part7"],
                      "constraints": [], "evaluator": None}
        self.ask, self.results, self.told, self.skip = [], [], [], {}
        self.runs, self.kpis, self.ready = {}, {"stress_part7": {"value": 120.5, "unit": "MPa", "criterion": {"op": "<", "value": 200}, "verdict": "pass"}}, True
        self.review: set = set()              # 부착 검토가 남은 세션

    def n(self, tool):
        return sum(1 for t, _ in self.calls if t == tool)

    async def _go(self, app, tool, args):
        self.calls.append((tool, copy.deepcopy(args)))
        q = self.fail.get(tool)
        if q:
            e = q.pop(0) if isinstance(q, list) else q
            if e is not None:
                raise e
        return json.loads(json.dumps(await getattr(self, f"{app}_{tool}")(args)))

    async def sf(self, tool, args):
        return await self._go("sf", tool, args)

    async def df(self, tool, args):
        return await self._go("df", tool, args)

    async def stmc(self, tool, args):
        return await self._go("st", tool, args)

    # StepForge
    async def sf_design_space(self, a):
        return self.space

    async def sf_list_decks(self, a):
        rows = self.decks[a["offset"]:a["offset"] + a["limit"]]
        return {"decks": rows, "more_after": a["offset"] + len(rows) < len(self.decks)}

    async def sf_run_job(self, a):
        if a["kind"] == "carryover":
            assert a["params"]["build"] is True and a["params"]["deck_id"] == "d" * 12
            vid = next(i for i in dc_ids(self) if f"v{i[:6]}" == a["params"]["other_project_id"])
            self.carried.append(vid)
            self.row[vid] = {"carryover": [{"deck_id": "d" * 12, "state": "queued"}]}
            return {"job_id": "c1"}
        assert a["kind"] == "variant_batch" and a["params"]["space"] == "main"
        job = f"b{len(self.batches) + 1}"
        self.batches[job] = [dc.candidate_id(v) for v in a["params"]["values"]]
        return {"job_id": job}

    async def sf_job_status(self, a):
        return {"status": self.batch_status}

    async def sf_variant_batch_result(self, a):
        rows = []
        for i in self.batches[a["batch_id"]]:
            r = {"candidate": i, "state": "built", "variant_project": f"v{i[:6]}", "mass_delta_g": 0.25,
                 "carryover": [{"deck_id": "d" * 12, "state": "done", "plan_key": i, "review": 0}]}
            r.update(self.row.get(i, {}))
            if r["state"] is not None:
                rows.append(r)
        if not rows:
            raise Refused("not_found", "그 일괄이 없다")
        at = a.get("cursor") or 0
        return {"rows": rows[at:at + 20], "next_cursor": at + 20 if at + 20 < len(rows) else None}

    # DynaForge
    async def session(self, sid):
        self.calls.append(("session", sid))
        return copy.deepcopy(self.sessions[sid])

    async def derive(self, **kw):
        self.calls.append(("derive", kw))
        q = self.fail.get("derive")
        if q:
            e = q.pop(0)
            if e is not None:
                raise e
        sid = f"S{kw['plan_key'][:6]}"
        self.sessions[sid] = {"mine": True, "files": [{"id": 1, "kind": "input", "filename": "main.k", "sha256": "A" * 63 + kw["plan_key"][0]}]}
        self.derived.append(sid)
        return {"session_id": sid, "created": True, "state": "final", "new_parts": 0}

    async def df_session_lineage(self, a):
        return self.lineage.get(a["session_id"], {"job": {"state": "done"}, "derived_from": {"state": "final"}, "summary": {"refusals": {}}})

    async def df_deck_variants(self, a):
        job = f"j{len(self.jobs) + 1}"
        rows = []
        s = self.sessions[a["session_id"]]
        for i, c in enumerate(a["candidates"]):
            bad = c["values"]["shell_t"] > 0.8
            sha = f"{len(s['files']) + 100:064x}"
            rows.append({"id": c["id"], "fingerprint": "f" * 12, "state": "refused" if bad else "built", **({"why": "두께를 못 준다"} if bad else {"sha256": sha})})
            if not bad:
                s["files"].append({"id": len(s["files"]) + 100, "kind": "variant", "filename": f"variants/x/{i}.k", "sha256": sha})
        rid = len(s["files"]) + 500
        s["files"].append({"id": rid, "kind": "generated", "filename": "variants/x/deck_variants.json", "origin_job_id": job})
        self.reports[rid] = {"candidates": rows}
        self.jobs[job] = {"status": "failed" if any(r["state"] == "refused" for r in rows) else "succeeded", "error_summary": "rc 1"}
        return {"id": job}

    async def df_get_job(self, a):
        return self.jobs[a["job_id"]]

    async def file_json(self, sid, fid):
        return copy.deepcopy(self.reports[fid])

    async def df_promote_variant(self, a):
        f = next(x for x in self.sessions[a["session_id"]]["files"] if x["id"] == a["file_id"])
        sid = f"C{a['session_id']}-{a['file_id']}"
        self.sessions[sid] = {"mine": True, "files": [{"id": 1, "kind": "input", "filename": "c.k", "sha256": f["sha256"]}]}
        return {"session_id": sid, "created": True}

    async def df_auto_check(self, a):
        if a["subject"]["refs"]["dynaforge"] in self.review:              # DynaForge 12-26 둘째 판 modules/sessions/attachment.hold 의 꼴
            return {"ready": False, "missing": [{"kind": "human_input", "name": "touches_changed", "why": "부착 검토가 남았습니다 — PID 8 ↔ PID 3"}]
                    + ([] if self.ready else [{"kind": "infra", "why": "stcx 가 꺼져 있다"}])}
        return {"ready": True, "missing": []} if self.ready else {"ready": False, "missing": [{"kind": "infra", "why": "stcx 가 꺼져 있다"}]}

    async def df_auto_submit(self, a):
        ref = next((r for r, x in self.runs.items() if x["idem"] == a["idem_key"]), None)
        if ref is None:
            ref = f"r{len(self.runs) + 1}"
            self.runs[ref] = {"idem": a["idem_key"], "state": "queued", "session": a["subject"]["refs"]["dynaforge"]}
        return {"run_ref": ref, "state": "queued", "created": True}

    async def df_auto_status(self, a):
        return {"state": self.runs[a["run_ref"]]["state"], "detail": "stcx"}

    async def df_auto_result(self, a):
        return {"verdict": "pass", "report_id": "R1", "kpis": self.kpis}

    # 연구
    async def st_study_status(self, a):
        return {"ok": True, "rc": 0, "result": self.study}

    async def st_study_ask(self, a):
        return {"ok": True, "result": {"candidates": self.ask[:a["n"]], "why": None if len(self.ask) >= a["n"] else "예산이 모자라다"}}

    async def st_study_result(self, a):
        at = int(a.get("cursor") or 0)
        return {"ok": True, "result": {"rows": self.results[at:at + 1], "next_cursor": str(at + 1) if at + 1 < len(self.results) else None}}

    async def st_study_tell(self, a):
        assert len(json.dumps(a)) < 131_000
        self.told.append(a["evaluations"])
        return {"ok": True, "result": {"accepted": [], "skipped": [{"id": i, "why": w} for i, w in self.skip.items()]}}


@pytest.fixture
def kit(tmp_path):
    return Apps(), dc.Store(tmp_path / "x" / "chain.sqlite")


def args(**kw):
    return {"project_id": "p1", "space": "main", "candidates": [{"values": {"rib_t": 1.2, "n_rib": 4}}], **kw}


def cand(study, values, source="optimizer"):
    v = dc.normalize(study["variables"], values)
    return {"id": dc.candidate_id(v), "values": v, "source": source}


def go(io, store, a, owner="me", steps=1):
    doc, new = run(dc.start(io, store, owner, a))
    for _ in range(steps):
        run(dc.advance(io, doc, store.save))
    return doc


# ── id 셈 — pyKooCAE tests/test_study_candidate_id_contract.py 의 고정값 그대로 ────────────────────────────────────────────
VARS = [{"name": "a_len", "bounds": [0.0, 10.0]}, {"name": "b_cnt", "bounds": [-5, 5], "integer": True}, {"name": "c_pick", "choices": [1, 2, "wide"]},
        {"name": "d_small", "bounds": [-1.0, 1.0]}, {"name": "e_big", "bounds": [0.0, 2e6]}]


@pytest.mark.parametrize("values,want", [
    ({"a_len": 5, "b_cnt": 2.5, "c_pick": 1.0, "d_small": -0.0, "e_big": 1234567}, "2fda0c76c73e"),
    ({"a_len": 0.1, "b_cnt": -2.5, "c_pick": "wide", "d_small": 1e-7, "e_big": 2e6}, "73abb5945c30"),
    ({"a_len": 10.0000000001, "b_cnt": 4.49, "c_pick": 2, "d_small": -0.123456789, "e_big": 0}, "f74ba5f861d3")])
def test_id_vectors(values, want):
    n = dc.normalize(VARS, values)
    assert dc.candidate_id(n) == want
    assert dc.candidate_id(dc.normalize(VARS, json.loads(json.dumps(n)))) == want       # 다시 고르게 해도 같다


@pytest.mark.parametrize("bad", [{"a_len": 11}, {"b_cnt": 9}, {"c_pick": 3}, {"c_pick": True}, {"a_len": "5"}, {"a_len": float("nan")}, {"a_len": True}, {"zz": 1}])
def test_id_bad_values(bad):
    with pytest.raises(ChainError) as e:
        dc.normalize(VARS, {"a_len": 5, "b_cnt": 1, "c_pick": 1, "d_small": 0, "e_big": 0, **bad})
    assert e.value.code == "bad_values"


# ── 시작 ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────
def test_values_to_ready(kit):
    io, store = kit
    doc = go(io, store, args(), steps=2)
    assert dc.settled(doc) and dc.counts(doc) == {"ready": 1}
    row = dc.view_decks(doc)["rows"][0]
    assert row["session_id"] == io.derived[0] and row["mass_delta_g"] == 0.25 and len(row["deck_sha256"]) == 12
    kw = next(a for t, a in io.calls if t == "derive")
    assert kw["prior"] == "PRIOR" and kw["variant_project"].startswith("v") and kw["deck_id"] == "d" * 12
    batch = next(a for t, a in io.calls if t == "run_job")
    assert batch["params"] == {"space": "main", "edition": 3, "values": [{"rib_t": 1.2, "n_rib": 4}]}


def test_same_args_same_chain(kit):
    io, store = kit
    a, new1 = run(dc.start(io, store, "me", args()))
    b, new2 = run(dc.start(io, store, "me", args(candidates=[{"values": {"n_rib": 4.0, "rib_t": 1.2000000001}}])))
    assert (new1, new2) == (True, False) and a["id"] == b["id"] and io.n("run_job") == 1
    other, new3 = run(dc.start(io, store, "you", args()))
    assert new3 and other["id"] != a["id"] and store.get(a["id"], "you") is None
    assert [r["chain_id"] for r in store.recent("me")] == [a["id"]]


def test_missing_values_filled_with_baseline(kit):
    io, store = kit
    doc = go(io, store, args(candidates=[{"values": {"rib_t": 1.2}}]), steps=0)
    assert doc["candidates"][0]["values"] == {"rib_t": 1.2, "n_rib": 3}
    assert "n_rib" in dc.view_decks(doc)["note"][0]


def test_store_is_private(kit):
    io, store = kit
    go(io, store, args(), steps=0)
    assert store.path.stat().st_mode & 0o077 == 0 and store.path.parent.stat().st_mode & 0o077 == 0


@pytest.mark.parametrize("code,edit,extra", [
    ("space_retired", lambda io: io.space.update(retired=True), {}),
    ("space_unreadable", lambda io: io.space.update(variables=[]), {}),
    ("deck_ambiguous", lambda io: io.decks.append({**io.decks[0], "deck_id": "e" * 12}), {}),
    ("deck_mismatch", lambda io: io.space.update(deck_id="d" * 12), {"deck_id": "e" * 12}),
    ("deck_not_registered", lambda io: io.decks.clear(), {}),
    ("deck_not_registered", lambda io: io.decks[0].update(retired=True), {}),
    ("no_source_session", lambda io: io.decks[0].update(source={"kind": "upload"}), {}),
    ("prior_not_mine", lambda io: io.sessions["PRIOR"].update(mine=False), {}),
    ("too_many", lambda io: None, {"candidates": [{"values": {"rib_t": 1.0}}] * 51}),
    ("bad_values", lambda io: None, {"candidates": [{"values": {"rib_t": 1.0}}, {"values": {"rib_t": 9}}]}),
    ("bad_values", lambda io: None, {"candidates": [{"values": {"nope": 1.0}}]}),
    ("bad_values", lambda io: None, {"candidates": [{"rib_t": 1.0}]}),
    ("id_mismatch", lambda io: None, {"candidates": [{"id": "0" * 12, "values": {"rib_t": 1.0}}]}),
    ("no_candidate", lambda io: None, {"candidates": []}),
    ("variable_clash", lambda io: None, {"deck_variables": [{**DECK_VAR, "name": "rib_t"}]}),
    ("bad_deck_variables", lambda io: None, {"deck_variables": [{"name": "shell_t", "bounds": [0, 1]}]}),
])
def test_start_refusals_build_nothing(kit, code, edit, extra):
    io, store = kit
    edit(io)
    with pytest.raises(ChainError) as e:
        run(dc.start(io, store, "me", args(**extra)))
    assert e.value.code == code
    assert io.n("run_job") == 0 and store.recent("me") == []


def test_deck_picked_by_space_or_caller(kit):
    io, store = kit
    io.decks += [{**io.decks[0], "deck_id": f"{i:012d}", "source": {"session_id": "S9"}} for i in range(120)]      # 둘째 쪽의 덱도 찾는다
    io.sessions["S9"] = {"mine": True}
    assert go(io, store, args(deck_id="000000000119"), steps=0)["deck"]["session_id"] == "S9"
    io.space["deck_id"] = "d" * 12
    assert go(io, store, args(), steps=0)["deck"]["deck_id"] == "d" * 12


# ── 연구에서 시작 ──────────────────────────────────────────────────────────────────────────────────────────────────────────
def test_study_ask_start(kit):
    io, store = kit
    io.ask = [cand(io.study, {"rib_t": 0.7, "n_rib": 2}), cand(io.study, {"rib_t": 1.9, "n_rib": 8})]
    doc = go(io, store, args(candidates=None, study_dir="/s", n=4), steps=2)
    assert {c["id"] for c in doc["candidates"]} == {c["id"] for c in io.ask} and dc.counts(doc) == {"ready": 2}
    assert any("적게" in x for x in dc.view_decks(doc)["note"])


@pytest.mark.parametrize("code,edit", [
    ("study_has_evaluator", lambda s: s.update(evaluator={"kind": "dynaforge_kcr"})),
    ("morph_basis_study", lambda s: s["variables"].append({"name": "m", "kind": "morph_basis", "bounds": [0, 1]})),
    ("not_supported", lambda s: s["variables"].append({"name": "m", "kind": "deck_param", "owner": "pykoocae", "bounds": [0, 1]})),
    ("variable_not_in_space", lambda s: s["variables"].append({"name": "m", "kind": "cad_op", "bounds": [0, 1]})),
    ("study_unreadable", lambda s: s.update(variables=None)),
    ("no_candidate", lambda s: None),
])
def test_study_refusals(kit, code, edit):
    io, store = kit
    edit(io.study)
    with pytest.raises(ChainError) as e:
        run(dc.start(io, store, "me", args(candidates=None, study_dir="/s", n=2)))
    assert e.value.code == code and io.n("run_job") == 0


def test_study_error_is_passed_on(kit):
    io, store = kit

    async def bad(a):
        return {"ok": False, "rc": 2, "result": {"error": "not_found", "why": "연구가 없다"}}
    io.st_study_status = bad
    with pytest.raises(Refused) as e:
        run(dc.start(io, store, "me", args(candidates=None, study_dir="/s", n=2)))
    assert e.value.code == "not_found" and "연구가 없다" in e.value.why


def test_study_and_space_definitions_must_agree(kit):
    io, store = kit
    io.study["variables"][1].pop("integer")
    io.ask = [cand(io.study, {"rib_t": 0.7, "n_rib": 2.4})]
    with pytest.raises(ChainError) as e:
        run(dc.start(io, store, "me", args(candidates=None, study_dir="/s", n=1)))
    assert e.value.code == "variable_mismatch" and io.n("run_job") == 0


def test_repeated_values_are_one_candidate(kit):
    io, store = kit
    doc = go(io, store, args(candidates=[{"values": {"rib_t": 1.2}}, {"values": {"rib_t": 1.20000001, "n_rib": 3}}]), steps=0)
    assert len(doc["candidates"]) == 1 and len(io.batches["b1"]) == 1


def test_study_id_checked_against_values(kit):
    io, store = kit
    io.ask = [{**cand(io.study, {"rib_t": 0.7, "n_rib": 2}), "id": "0" * 12}]
    with pytest.raises(ChainError) as e:
        run(dc.start(io, store, "me", args(candidates=None, study_dir="/s", n=1)))
    assert e.value.code == "id_mismatch"


def test_confirm_best_and_by_id(kit):
    io, store = kit
    io.study["variables"][0]["kind"] = "morph_basis"
    io.study["evaluator"] = {"kind": "dynaforge_kcr"}                          # 확인 길은 평가기가 있는 연구의 것이다
    a, b = cand(io.study, {"rib_t": 0.7, "n_rib": 2}), cand(io.study, {"rib_t": 1.9, "n_rib": 8})
    io.results = [{**a, "kpis": {"stress_part7": 100.0}}, {**b, "kpis": {"stress_part7": 130.0}}]
    doc = go(io, store, args(candidates=None, study_dir="/s", confirm="best"), steps=0)
    assert doc["candidates"][0]["id"] == a["id"] and io.n("study_ask") == 0
    doc = go(io, store, args(candidates=None, study_dir="/s", confirm=b["id"]), steps=2)
    assert doc["candidates"][0]["id"] == b["id"]
    run(dc.submit(io, doc, store.save, profile="p", campaign="C", only=[], include_draft=False, limit=4, retry_failed=False))
    io.runs["r1"]["state"] = "done"
    run(dc.poll(io, doc, store.save))
    assert dc.view_eval(doc)["rows"][0]["compare"] == {"stress_part7": {"study": 130.0, "cad": 120.5, "diff_pct": -7.31}}
    assert run(dc.tell(io, doc, store.save, tell_failed=True)) is None and io.told == []      # 끝난 평가가 이미 원장에 있다
    with pytest.raises(ChainError) as e:
        run(dc.start(io, store, "me", args(candidates=None, study_dir="/s", confirm="0" * 12)))
    assert e.value.code == "no_candidate"


def test_confirm_tells_whether_the_rebuilt_deck_is_the_one_the_study_solved(kit):
    """실물 시험(12-24) — StepForge 기저로 만든 덱과 같은 값의 CAD 설계안에서 이월한 덱이 바이트까지 같았다. 같으면 확인 해석은 헛돈다."""
    io, store = kit
    io.study["variables"][0]["kind"] = "morph_basis"
    io.study["evaluator"] = {"kind": "dynaforge_kcr"}
    a = cand(io.study, {"rib_t": 0.7, "n_rib": 2})
    ask = args(candidates=None, study_dir="/s", confirm="best")
    io.results = [{**a, "kpis": {"stress_part7": 100.0}}]
    doc = go(io, store, ask, steps=6)
    assert dc.settled(doc) and dc.same_deck(doc) is None and "same_deck" not in dc.view_decks(doc), "연구가 덱 지문을 남기지 않았으면 말하지 않는다"
    sha = dc.row_of(doc, doc["candidates"][0])["deck"]["sha256"]
    for ref, want in ((sha.upper(), True), ("f" * 64, False)):
        io.results = [{**a, "kpis": {"stress_part7": 100.0}, "deck_sha256": ref}]
        fresh, _ = run(dc.start(io, store, "me" + ref[:3], ask))
        assert dc.same_deck(fresh) is None and "same_deck" not in dc.view_decks(fresh), "덱이 아직 없다"
        for _ in range(6):
            run(dc.advance(io, fresh, store.save))
        got = dc.view_decks(fresh)
        assert dc.settled(fresh) and got["same_deck"] is want and ("다시 낼 것이 없다" in got["note"][-1]) is want
        assert ("연구가 푼 덱과 같다" in dc.view_decks(fresh, view="state")["state"]) is want


# ── 걸음 ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────
def many(n):
    return [{"values": {"rib_t": round(0.5 + i * 0.01, 3), "n_rib": 2}} for i in range(n)]


def test_derive_is_throttled(kit):
    io, store = kit
    doc, _ = run(dc.start(io, store, "me", args(candidates=many(30))))
    io.lineage = dict.fromkeys([f"S{i[:6]}" for i in doc["variants"]], {"job": {"state": "running"}})
    seen = []
    for _ in range(4):
        run(dc.advance(io, doc, store.save))
        seen.append(len(io.derived))
    assert seen == [2, 4, 4, 4]
    io.lineage = {}
    for _ in range(40):
        run(dc.advance(io, doc, store.save))
    assert dc.counts(doc) == {"ready": 30} and len(io.derived) == 30
    p1 = dc.view_decks(doc)
    p2 = dc.view_decks(doc, cursor=p1["next_cursor"])
    assert (len(p1["rows"]), len(p2["rows"]), p2["next_cursor"]) == (20, 10, None)
    assert len(dc.view_decks(doc, view="state")["state"]) <= 300


def test_batch_running_then_rows(kit):
    io, store = kit
    io.batch_status = "running"
    doc = go(io, store, args(candidates=many(2)), steps=0)
    a, b = doc["variants"]
    io.row = {a: {"state": None}, b: {"state": None}}
    run(dc.advance(io, doc, store.save))
    assert dc.counts(doc) == {"queued": 2}                       # 첫 줄이 서기 전의 거절은 실패가 아니다
    io.row = {b: {"state": None}}
    run(dc.advance(io, doc, store.save))
    assert doc["variants"][a]["state"] == "applying" and doc["variants"][b]["state"] == "queued"
    io.batch_status = "failed"
    run(dc.advance(io, doc, store.save))
    assert doc["variants"][b]["state"] == "failed" and doc["variants"][b]["fault"] == "system"


@pytest.mark.parametrize("over,state,fault,code", [
    ({"state": "failed", "why": "ValueError: 설계 편집 'rib_t'(dimension) 을 원본 정의에 다시 얹지 못했다 — failed · 면이 사라졌다"}, "failed", "design", "failed"),
    ({"state": "failed", "why": "ValueError: 설계 편집 'rib_t'(dimension) 을 원본 정의에 다시 얹지 못했다 — failed · 준 baseline 1 이 지금 형상에서 잰 값과 다르다"},
     "failed", "system", "failed"),
    ({"state": "failed", "why": "OSError: [Errno 28] No space left on device"}, "failed", "system", "failed"),
    ({"state": "failed", "why": "OSError: x", "fault": "design"}, "failed", "design", "failed"),
    ({"state": "failed", "why": "ValueError: 설계 편집 'rib_t'(dimension) 을 원본 정의에 다시 얹지 못했다", "fault": "system"}, "failed", "system", "failed"),
    ({"state": "failed", "why": "ValueError: 지은 형상이 유효하지 않다(BRepCheck)"}, "failed", "design", "failed"),
    ({"state": "failed", "why": "RuntimeError: 왕복 확인이 어긋나 저장하지 않았다"}, "failed", "system", "failed"),
    ({"state": "refused", "why": "이름이 이 바탕의 설계안이 아닌 과제가 쓴다"}, "failed", "system", "refused"),
    ({"state": "disk_low"}, "failed", "system", "disk_low"),
    ({"carryover": []}, "failed", "system", "no_carryover"),
    ({"carryover": [{"deck_id": "d" * 12, "state": "queued"}]}, "carry", None, None),
    ({"carryover": [{"deck_id": "d" * 12, "state": "failed", "why": "매칭이 깨졌다"}]}, "failed", "system", "carryover_failed"),
    ({"carryover": [{"deck_id": "d" * 12, "state": "done"}]}, "failed", "system", "carryover_done"),
    ({"carryover": [{"deck_id": "d" * 12, "state": "running", "plan_key": "a" * 12}]}, "carry", None, None),
    ({"carryover": [{"deck_id": "d" * 12, "state": "blocked", "why": "switch_off"}]}, "failed", "system", "carryover_blocked"),
])
def test_batch_row_states(kit, over, state, fault, code):
    io, store = kit
    doc = go(io, store, args(), steps=0)
    vid = next(iter(doc["variants"]))
    io.row = {vid: over}
    run(dc.advance(io, doc, store.save))
    v = doc["variants"][vid]
    assert (v["state"], v.get("fault"), v.get("code")) == (state, fault, code)


@pytest.mark.parametrize("why", ["no_trigger", "stale"])
def test_missing_or_stale_carryover_is_started_once(kit, why):
    io, store = kit
    doc = go(io, store, args(), steps=0)
    vid, v = next(iter(doc["variants"].items()))
    blocked = {"carryover": [{"deck_id": "d" * 12, "state": "blocked", "why": why}]}
    io.row = {vid: blocked}
    run(dc.advance(io, doc, store.save))
    assert v["state"] == "carry" and io.carried == [vid]
    io.row = {vid: blocked}                                                    # 건 뒤에도 막혀 있으면 되풀이하지 않는다
    run(dc.advance(io, doc, store.save))
    assert (v["state"], v["code"]) == ("failed", "carryover_blocked") and io.carried == [vid]
    run(dc.retry(io, doc, store.save))
    run(dc.advance(io, doc, store.save))
    assert io.carried == [vid, vid]
    io.row = {}
    run(dc.advance(io, doc, store.save))
    run(dc.advance(io, doc, store.save))
    assert v["state"] == "ready" and io.n("run_job") == 3


def test_failed_carryover_rerun_only_on_retry(kit):
    io, store = kit
    doc = go(io, store, args(), steps=0)
    vid, v = next(iter(doc["variants"].items()))
    io.row = {vid: {"carryover": [{"deck_id": "d" * 12, "state": "failed", "why": "대응이 깨졌다"}]}}
    run(dc.advance(io, doc, store.save))
    assert v["code"] == "carryover_failed" and io.carried == []
    run(dc.retry(io, doc, store.save))
    run(dc.advance(io, doc, store.save))
    assert v["state"] == "carry" and io.carried == [vid] and len(io.batches) == 1
    io.fail["run_job"] = [Refused("bad", "받지 않는다")]
    v.update(state="carry", again=True, kicked=False)
    io.row = {vid: {"carryover": [{"deck_id": "d" * 12, "state": "failed"}]}}
    run(dc.advance(io, doc, store.save))
    assert v["code"] == "carryover_refused"


def test_plan_changed_reads_the_row_again(kit):
    io, store = kit
    io.fail["derive"] = [Refused("plan_changed", "계획을 다시 지었다")]
    doc = go(io, store, args())
    v = next(iter(doc["variants"].values()))
    assert v["state"] == "carry"
    io.row = {v["id"]: {"carryover": [{"deck_id": "d" * 12, "state": "done", "plan_key": "b" * 12}]}}
    run(dc.advance(io, doc, store.save))
    assert v["state"] == "applying" and v["plan_key"] == "b" * 12


def test_unknown_outcome_retries_then_closes(kit):
    io, store = kit
    io.fail["derive"] = [Later("끊겼다")] * 9
    doc = go(io, store, args(), steps=4)
    v = next(iter(doc["variants"].values()))
    assert v["state"] == "planned" and v["tries"] == 4 and v["last"] == "끊겼다"
    run(dc.advance(io, doc, store.save))
    assert (v["state"], v["fault"], v["code"]) == ("failed", "system", "upstream")
    io.fail.clear()
    assert run(dc.retry(io, doc, store.save)) == 1 and io.n("run_job") == 1       # 계획이 있으니 다시 짓지 않는다
    for _ in range(2):
        run(dc.advance(io, doc, store.save))
    assert v["state"] == "ready" and "fault" not in v


def test_retry_rebuilds_failed_builds(kit):
    io, store = kit
    doc = go(io, store, args(candidates=many(2)), steps=0)
    a, b = doc["variants"]
    io.row = {a: {"state": "disk_low"}}
    run(dc.advance(io, doc, store.save))
    io.row = {}
    run(dc.retry(io, doc, store.save))
    assert io.batches["b2"] == [a]
    for _ in range(2):
        run(dc.advance(io, doc, store.save))
    assert dc.counts(doc) == {"ready": 2}


def test_step_refused_app_error_goes_up_and_saved(kit):
    io, store = kit
    doc = go(io, store, args(), steps=0)
    io.fail["job_status"] = [Later("StepForge 가 답하지 않는다")]
    with pytest.raises(Later):
        run(dc.advance(io, doc, store.save))
    assert dc.counts(store.get(doc["id"], "me")) == {"queued": 1}
    for _ in range(2):
        run(dc.advance(io, doc, store.save))
    assert dc.counts(store.get(doc["id"], "me")) == {"ready": 1}


def test_apply_states(kit):
    io, store = kit
    doc = go(io, store, args(), steps=1)
    sid = io.derived[0]
    v = next(iter(doc["variants"].values()))
    io.lineage[sid] = {"job": {"state": "running"}, "derived_from": {"state": "final"}}
    run(dc.advance(io, doc, store.save))
    assert v["state"] == "applying"
    io.lineage[sid] = {"job": {"state": "done"}, "derived_from": {"state": "draft"}, "summary": {"refusals": {"contact": {"count": 2, "pids": [1]}}}}
    run(dc.advance(io, doc, store.save))
    row = dc.view_decks(doc)
    assert v["state"] == "draft" and row["rows"][0]["refused"] == {"contact": 2} and dc.settled(doc)
    assert any("draft" in x for x in row["note"]) and any("session_lineage" in x for x in row["note"])


def test_apply_failed_and_two_decks(kit):
    io, store = kit
    doc = go(io, store, args(candidates=many(2)), steps=1)
    a, b = io.derived
    io.lineage[a] = {"job": {"state": "failed", "detail": "rc 1 — 절점이 없다"}}
    io.sessions[b]["files"].append({"id": 2, "kind": "input", "filename": "b.key", "sha256": "2" * 64})
    run(dc.advance(io, doc, store.save))
    got = {v["session_id"]: (v["state"], v["code"]) for v in doc["variants"].values()}
    assert got == {a: ("failed", "apply_failed"), b: ("failed", "deck_ambiguous")}


# ── 덱 변수 ────────────────────────────────────────────────────────────────────────────────────────────────────────────────
def deck_args(vals):
    return args(candidates=[{"values": {"rib_t": 1.2, "n_rib": 4, "shell_t": t}} for t in vals], deck_variables=[DECK_VAR])


def test_deck_variables_share_one_variant(kit):
    io, store = kit
    doc = go(io, store, deck_args([0.4, 0.6, 0.85]), steps=4)
    assert len(doc["variants"]) == 1 and io.n("deck_variants") == 1 and len(io.derived) == 1
    call = next(a for t, a in io.calls if t == "deck_variants")
    assert call["model"] == "main.k" and [c["values"] for c in call["candidates"]] == [{"shell_t": 0.4}, {"shell_t": 0.6}, {"shell_t": 0.85}]
    rows = dc.view_decks(doc)["rows"]
    assert [r["state"] for r in rows] == ["ready", "ready", "failed"] and rows[2]["fault"] == "design"      # 잡이 실패(rc 1)여도 지은 것은 쓴다
    assert len({r["session_id"] for r in rows[:2]}) == 2 and len({r["deck_sha256"] for r in rows[:2]}) == 1 or rows[0]["deck_sha256"] != rows[1]["deck_sha256"]
    assert {c["id"] for c in doc["candidates"]} == {dc.candidate_id({"n_rib": 4, "rib_t": 1.2, "shell_t": t}) for t in (0.4, 0.6, 0.85)}


def test_deck_variable_child_of_a_draft_is_draft(kit):
    io, store = kit
    doc = go(io, store, deck_args([0.4]), steps=1)
    io.lineage[io.derived[0]] = {"job": None, "derived_from": {"state": "draft"}}
    for _ in range(3):
        run(dc.advance(io, doc, store.save))
    assert dc.counts(doc) == {"draft": 1}


def test_deck_variants_refused_outright(kit):
    io, store = kit
    io.fail["deck_variants"] = [Refused("too_large", "20 GB 를 넘는다")]
    doc = go(io, store, deck_args([0.4, 0.6]), steps=2)
    assert dc.counts(doc) == {"failed": 2} and doc["candidates"][0]["fault"] == "system"
    assert run(dc.retry(io, doc, store.save)) == 2
    for _ in range(3):
        run(dc.advance(io, doc, store.save))
    assert dc.counts(doc) == {"ready": 2}


def test_sweep_waits_for_job(kit):
    io, store = kit
    doc = go(io, store, deck_args([0.4]), steps=1)
    real = io.df_get_job

    async def slow(a):
        return {"status": "running"}
    io.df_get_job = slow
    run(dc.advance(io, doc, store.save))
    run(dc.advance(io, doc, store.save))
    assert dc.counts(doc) == {"sweep": 1} and io.n("deck_variants") == 1
    io.df_get_job = real
    run(dc.advance(io, doc, store.save))
    run(dc.advance(io, doc, store.save))
    assert dc.counts(doc) == {"ready": 1}


# ── 해석 · 원장 ────────────────────────────────────────────────────────────────────────────────────────────────────────────
def submit(io, store, doc, **kw):
    return run(dc.submit(io, doc, store.save, **{"profile": "fullangle_26", "campaign": "C1", "only": [], "include_draft": False, "limit": 4, "retry_failed": False, **kw}))


def studied(io, store, n=3):
    io.study["objectives"] = [{"goal": "min", "kpi": "stress_part7"}]
    io.ask = [cand(io.study, {"rib_t": 0.6 + i * 0.1, "n_rib": 2}) for i in range(n)]
    return go(io, store, args(candidates=None, study_dir="/s", n=n), steps=6)


def test_submit_limit_and_once(kit):
    io, store = kit
    doc = go(io, store, args(candidates=many(6)), steps=8)
    assert submit(io, store, doc) == {"submitted": 4, "left": 2}
    assert submit(io, store, doc) == {"submitted": 2, "left": 0} and submit(io, store, doc) == {"submitted": 0, "left": 0}
    assert io.n("auto_submit") == 6 and len(io.runs) == 6
    a = next(x for t, x in io.calls if t == "auto_submit")
    assert a["subject"]["project"] == "P-1" and a["subject"]["revision"] == "PV" and len(a["idem_key"]) == 64 and a["campaign_id"] == "C1"
    assert submit(io, store, doc, profile="fullangle_162", limit=1)["submitted"] == 1          # 다른 묶음은 따로다


def test_submit_draft_needs_consent_and_only(kit):
    io, store = kit
    doc = go(io, store, args(candidates=many(2)), steps=1)
    io.lineage[io.derived[0]] = {"job": None, "derived_from": {"state": "draft"}}
    run(dc.advance(io, doc, store.save))
    draft = next(c["id"] for c in doc["candidates"] if dc.row_of(doc, c)["state"] == "draft")
    assert submit(io, store, doc, only=[draft])["submitted"] == 0
    assert submit(io, store, doc)["submitted"] == 1
    assert submit(io, store, doc, include_draft=True)["submitted"] == 1


def test_submit_not_ready_stops(kit):
    io, store = kit
    io.ready = False
    doc = go(io, store, args(candidates=many(2)), steps=3)
    got = submit(io, store, doc)
    assert got["submitted"] == 0 and got["left"] == 2 and got["missing"][0]["kind"] == "infra" and io.n("auto_check") == 1


def test_submit_skips_candidate_waiting_for_person(kit):
    io, store = kit
    doc = go(io, store, args(candidates=many(6)), steps=8)
    first, third = (dc.row_of(doc, doc["candidates"][i])["session_id"] for i in (0, 2))
    io.review = {first, third}
    got = submit(io, store, doc)
    assert (got["submitted"], got["left"], got["wait_person_total"]) == (4, 0, 2) and "missing" not in got          # 기다리는 후보는 한도(4)를 쓰지 않는다
    assert [w["session_id"] for w in got["wait_person"]] == [first, third] and "PID 8" in got["wait_person"][0]["why"]
    io.review = {first}                                                                                         # 사람이 하나를 정했다
    got = submit(io, store, doc)
    assert (got["submitted"], got["left"], got["wait_person_total"]) == (1, 0, 1)
    io.ready = False                                                                                            # 박스 문제가 함께면 멈춘다
    assert "missing" in submit(io, store, doc)


def test_retry_failed_run_gets_new_key(kit):
    io, store = kit
    doc = go(io, store, args(), steps=2)
    submit(io, store, doc)
    io.runs["r1"]["state"] = "failed"
    run(dc.poll(io, doc, store.save))
    assert submit(io, store, doc)["submitted"] == 0
    assert submit(io, store, doc, retry_failed=True)["submitted"] == 1 and len(io.runs) == 2


def test_poll_and_tell(kit):
    io, store = kit
    doc = studied(io, store)
    submit(io, store, doc)
    io.runs["r1"]["state"] = "done"
    run(dc.poll(io, doc, store.save))
    assert dc.running(doc) == 2
    assert run(dc.tell(io, doc, store.save, tell_failed=False)) == {"told": 1}
    row = io.told[0][0]
    c = doc["candidates"][0]
    assert row["candidate"] == {"id": c["id"], "values": c["values"], "source": "optimizer"}
    ev = row["evaluation"]
    assert ev["status"] == "done" and ev["kpis"]["stress_part7"] == {"value": 120.5, "unit": "MPa", "criterion": {"op": "<", "value": 200}}
    assert ev["kpis"]["mass_delta_g"] == {"value": 0.25, "unit": "g"} and "cost" not in ev and ev["repro"]["core_h_from"] == "unknown"
    assert len(ev["repro"]["deck"]["sha256"]) == 64 and ev["runs"] == [{"ref": "r1", "state": "done"}]
    assert run(dc.tell(io, doc, store.save, tell_failed=False)) == {"told": 0} and len(io.told) == 1          # 두 번 적지 않는다
    v = dc.view_eval(doc)
    assert v["counts"] == {"done": 1, "queued": 2} and v["rows"][0]["kpis"]["stress_part7"]["value"] == 120.5 and "note" not in v


def test_study_asked_again_tells_again(kit):
    """12-24 실물 시험 — 연구 폴더를 새로 만들면 같은 후보가 다시 나온다. 앞 표시가 남으면 새 원장에는 영영 적히지 않는다."""
    io, store = kit
    doc = studied(io, store)
    submit(io, store, doc)
    for r in io.runs.values():
        r["state"] = "done"
    run(dc.poll(io, doc, store.save))
    assert run(dc.tell(io, doc, store.save, tell_failed=False)) == {"told": 3}
    a = args(candidates=None, study_dir="/s", n=3)
    again, new = run(dc.start(io, store, "me", a))
    assert new is False and again["id"] == doc["id"]
    assert run(dc.tell(io, store.get(doc["id"], "me"), store.save, tell_failed=False)) == {"told": 3}


def test_left_out_part_is_said_once(kit):
    io, store = kit
    real = io.derive

    async def derive(**kw):
        return {**await real(**kw), "new_parts": 0, "left_out": 1, "left_out_parts": [{"name": "보스", "why": "닮은 옛 파트가 덱에서 지워졌다"}]}
    io.derive = derive
    doc = go(io, store, args(candidates=[{"values": {"rib_t": 1.2, "n_rib": 4}}, {"values": {"rib_t": 1.3, "n_rib": 4}}]), steps=3)
    got = dc.view_decks(doc)
    assert [r["left_out"] for r in got["rows"]] == [1, 1] and all("new_parts" not in r for r in got["rows"])
    said = [x for x in got["note"] if "left_out" in x]
    assert len(said) == 1 and said[0].count("보스") == 1 and "그 파트 없이" in said[0]


def test_unknown_mass_says_why_once(kit):
    io, store = kit
    doc = go(io, store, args(candidates=[{"values": {"rib_t": 1.2, "n_rib": 4}}, {"values": {"rib_t": 1.3, "n_rib": 4}}]), steps=0)
    io.row = {i: {"mass_delta_g": None, "mass_why": "재료를 정하지 않은 파트가 있다"} for i in doc["variants"]}
    for _ in range(2):
        run(dc.advance(io, doc, store.save))
    got = dc.view_decks(doc)
    assert all("mass_delta_g" not in r for r in got["rows"])
    assert [x for x in got["note"] if "질량" in x] == ["질량 차를 모르는 설계안 2 — 재료를 정하지 않은 파트가 있다"]


def test_failed_run_told_only_when_asked(kit):
    io, store = kit
    doc = studied(io, store, 1)
    submit(io, store, doc)
    io.runs["r1"]["state"] = "failed"
    run(dc.poll(io, doc, store.save))
    assert run(dc.tell(io, doc, store.save, tell_failed=False)) == {"told": 0, "held": {"run_failed": 1}}
    assert run(dc.tell(io, doc, store.save, tell_failed=True)) == {"told": 1}
    assert io.told[0][0]["evaluation"]["status"] == "failed" and io.told[0][0]["evaluation"]["why"]


def test_design_fault_told_system_fault_held(kit):
    io, store = kit
    io.study["objectives"] = [{"goal": "min", "kpi": "stress_part7"}]
    io.ask = [cand(io.study, {"rib_t": 0.6 + i * 0.1, "n_rib": 2}) for i in range(2)]
    doc = go(io, store, args(candidates=None, study_dir="/s", n=2), steps=0)
    a, b = doc["variants"]
    io.row = {a: {"state": "failed", "why": "다시 얹지 못했다 — 모서리가 사라졌다"}, b: {"state": "disk_low"}}
    run(dc.advance(io, doc, store.save))
    assert run(dc.tell(io, doc, store.save, tell_failed=False)) == {"told": 1, "held": {"system_fault": 1}}
    ev = io.told[0][0]["evaluation"]
    assert ev["status"] == "failed" and "모서리" in ev["why"] and "sha256" not in ev["repro"]["deck"]


def test_missing_kpi_is_not_told(kit):
    io, store = kit
    io.kpis = {}
    doc = studied(io, store, 1)
    submit(io, store, doc, campaign=None)
    io.runs["r1"]["state"] = "done"
    run(dc.poll(io, doc, store.save))
    assert run(dc.tell(io, doc, store.save, tell_failed=False)) == {"told": 0, "held": {"kpi_missing": 1}}
    v = dc.view_eval(doc)
    assert v["rows"][0]["kpi_missing"] == ["stress_part7"] and any("이름" in x for x in v["note"])


def test_no_campaign_note(kit):
    io, store = kit
    io.kpis = {}
    doc = go(io, store, args(), steps=0)
    io.row = {next(iter(doc["variants"])): {"mass_delta_g": None}}
    for _ in range(2):
        run(dc.advance(io, doc, store.save))
    submit(io, store, doc, campaign=None)
    io.runs["r1"]["state"] = "done"
    run(dc.poll(io, doc, store.save))
    assert any("캠페인" in x for x in dc.view_eval(doc)["note"])
    assert run(dc.tell(io, doc, store.save, tell_failed=False)) is None and dc.running(doc) == 0


def test_tell_is_split_by_bytes_and_keeps_progress(kit):
    io, store = kit
    io.kpis = {**io.kpis, **{f"k{i}": {"value": None, "unit": "MPa", "reason": "기준의 무리가 캠페인에 없습니다 " * 8} for i in range(60)}}
    doc = studied(io, store, 6)
    submit(io, store, doc, limit=20)
    for r in io.runs.values():
        r["state"] = "done"
    run(dc.poll(io, doc, store.save))
    one = dc._bytes({"candidate": {}, "evaluation": {"kpis": dc._tell_kpis(doc["runs"][next(iter(doc["runs"]))]["kpis"])}})
    assert 30_000 < one < dc.TELL_BYTES
    io.fail["study_tell"] = [None, Later("끊겼다")]
    with pytest.raises(Later):
        run(dc.tell(io, doc, store.save, tell_failed=False))
    first = len(io.told[0])
    assert 1 <= first < 6 and sum(1 for c in store.get(doc["id"], "me")["candidates"] if c.get("told")) == first
    assert run(dc.tell(io, doc, store.save, tell_failed=False)) == {"told": 6 - first}
    assert sum(len(x) for x in io.told) == 6


def test_skipped_rows_are_reported(kit):
    io, store = kit
    doc = studied(io, store, 2)
    submit(io, store, doc)
    for r in io.runs.values():
        r["state"] = "done"
    run(dc.poll(io, doc, store.save))
    io.skip = {doc["candidates"][0]["id"]: "이미 끝난 평가가 있다"}
    got = run(dc.tell(io, doc, store.save, tell_failed=False))
    assert got == {"told": 1, "skipped": [{"candidate": doc["candidates"][0]["id"], "why": "이미 끝난 평가가 있다"}]}


def test_odd_criterion_is_dropped_not_the_row():
    got = dc._tell_kpis({"a": {"value": 1.0, "criterion": {"op": "==", "value": 3}}, "b": {"value": "x", "reason": "못 쟀다"}, "c": {"value": 2, "criterion": {"op": "<", "value": 3}}})
    assert got == {"a": {"value": 1.0}, "b": {"value": None, "reason": "못 쟀다"}, "c": {"value": 2, "criterion": {"op": "<", "value": 3}}}


def test_poll_error_keeps_the_run(kit):
    io, store = kit
    doc = go(io, store, args(), steps=2)
    submit(io, store, doc)
    io.fail["auto_status"] = [Later("끊겼다")]
    run(dc.poll(io, doc, store.save))
    r = next(iter(doc["runs"].values()))
    assert r["state"] == "queued" and "끊겼다" in dc.view_eval(doc)["rows"][0]["last"]
    io.runs["r1"]["state"] = "done"
    io.fail["auto_result"] = [Later("끊겼다")]
    run(dc.poll(io, doc, store.save))
    assert r["state"] == "done" and dc.running(doc) == 1                    # KPI 를 못 거뒀으니 아직 끝이 아니다
    run(dc.poll(io, doc, store.save))
    assert dc.running(doc) == 0 and "last" not in dc.view_eval(doc)["rows"][0]
