# 설계 연구의 후보를 CAD 설계안 · 이월 · DynaForge 덱 · 해석 평가로 잇는 표와 걸음(HWAXPortal docs/cad-revision-loop HB-RL4 · RL-D41)
"""세 앱 사이를 허브가 표 하나로 잇는다 — 후보 id(모든 변수의 지문) → 설계안 id(cad_op 변수만의 지문) → 이월 계획 → DynaForge 세션 · 덱 → 해석 → KPI.
설계는 HWAXPortal docs/cad-revision-loop/hb-rl4-design.md, 값의 꼴은 같은 폴더 contract.md §5 · §7 · §8 · §10 이 정본이다.

  · 이 모듈은 앱을 직접 부르지 않는다. 부르는 쪽(gateway.py)이 주는 `io` 로만 읽고 쓴다 — sf · df · stmc(도구 하나) · session(DynaForge 세션) ·
    file_json(세션 파일) · derive(이월 묶음을 앞 세션에 적용한 새 세션). io 는 결과를 모르는 실패를 Later, 앱이 분명히 거절한 것을 Refused 로 올린다.
  · 표는 사슬마다 JSON 한 덩이다(sqlite 한 줄). 걸음마다 저장해 게이트웨이가 다시 떠도 다음 부름이 잇는다.
  · 후보 · 설계안 id 의 셈은 pyKooCAE `Runner/StudyLedger.py`(normalize_values · candidate_id)와 StepForge `core/design_space.py` 의 것 그대로다.
    한 글자라도 갈리면 같은 값이 두 id 를 받는다 — 시험이 고정 벡터로 맞댄다.
  · 실패에는 갈래가 있다. design 은 그 값으로 형상 · 덱이 서지 않은 것, system 은 디스크 · 연결 · 권한이다. design 만 연구 원장에 실패로 적는다.

이 모듈은 표준 라이브러리만 읽는다(게이트웨이 모듈을 읽지 않는다 — 시험이 따로 돈다).
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import sqlite3
import time
from contextlib import closing
from pathlib import Path

CANDIDATES_MAX = 50             # StepForge 설계안 일괄의 한 번 위끝(계약 §7)
DERIVE_PER_STEP = 2             # 한 걸음에 거는 파생 — 묶음 바이트를 게이트웨이가 옮긴다
DERIVE_INFLIGHT = 4             # 동시에 적용 중인 파생
TRIES_MAX = 5                   # 같은 자리에서 결과를 모르는 실패가 이만큼 이어지면 그 줄을 닫는다
SUBMIT_DEFAULT, SUBMIT_MAX = 4, 20      # 한 번에 내는 해석 — 하나가 26 이나 162 방향이다
PAGE = 20                       # 한 쪽 줄 수(계약 §11)
STATE_CHARS = 300
TELL_BYTES = 90_000             # study_tell 한 번의 인자 — SmartTwin MCP 는 인자 JSON 을 환경변수로도 넘겨 128 KiB 에서 서버 오류로 끝난다(12-23 답)
KEEP_DAYS = 180
KPI_RE = re.compile(r"[a-z0-9_]{1,40}")
DECK_EXT = (".k", ".key", ".dyn")
# StepForge 일괄의 후보 줄 — refused(이름이 겹침 · 사람이 고친 설계안) · disk_low 는 값의 탓이 아니다. failed 에는 형상이 안 선 것과 그 밖의 예외가 섞여 있어
# 까닭 글에서 형상 쪽만 고른다(core/design_edits.edits_for · job_worker._variant_build · core/variant 의 글). 모르면 system 이다 — 원장에 저절로 적지 않는다.
# 준 기준값이 지금 형상과 다른 것(baseline_mismatch)은 바탕이 바뀐 것이라 뺀다. 줄에 fault 칸(StepForge D-736)이 오면 그것을 쓰고, 글은 그 전 판의
# 줄에만 쓴다 — 왕복 확인이 어긋난 것은 형상이 선 뒤의 일이라 그쪽 뜻 그대로 system 이다.
_SHAPE_WHY = re.compile(r"다시 얹지 못했다|형상이 유효하지 않다|부피 있는 솔리드 하나가 아니다")
OPEN_VARIANT = ("queued", "carry", "planned", "applying")
WORD = {"queued": "설계안 짓기 대기", "carry": "이월 대기", "planned": "파생 대기", "applying": "DynaForge 적용 중", "sweep": "덱 변수 적용 중",
        "flatten": "후보 덱 펼치는 중", "ready": "덱 준비됨", "draft": "덱 준비됨(볼 줄 남음)", "failed": "실패"}


class Later(Exception):
    """결과를 모르는 실패(연결 · 5xx · 시간 초과) — 줄을 고치지 않고 다음 부름에 다시 한다."""


class Refused(Exception):
    """앱이 분명히 거절했다 — code(짧은 낱말) · why(한 줄) · data(앱이 준 칸)."""

    def __init__(self, code: str, why: str, data: dict | None = None):
        super().__init__(f"{code}: {why}")
        self.code, self.why, self.data = code, why, data or {}


class ChainError(Refused):
    """사슬이 스스로 멈춘 것 — 부른 쪽이 고칠 말이다."""


def one_line(text, n: int = 200) -> str:
    s = " ".join(str(text or "").split())
    return s if len(s) <= n else s[:n - 1] + "…"


# ── 값과 id(계약 §7 — pyKooCAE · StepForge 와 같은 셈) ───────────────────────────────────────────────────────────────────────
def _is_num(x) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x)


def normalize(variables: list[dict], values: dict) -> dict:
    """{이름: 값} → 정규화한 값(정의 차례). 빠짐 · 모르는 이름 · 범위 밖 · 고르기 밖은 ChainError(bad_values)."""
    if not isinstance(values, dict):
        raise ChainError("bad_values", "values 는 {변수 이름: 값} 이다")
    names = [v["name"] for v in variables]
    missing, extra = [n for n in names if n not in values], [k for k in values if k not in names]
    if missing or extra:
        raise ChainError("bad_values", (f"값이 빠진 변수 {missing}" if missing else f"모르는 변수 {[str(e)[:40] for e in extra]}"))
    out = {}
    for v in variables:
        n, x = v["name"], values[v["name"]]
        if v.get("choices") is not None:
            hit = [c for c in v["choices"] if c == x and type(c) is not bool and type(x) is not bool]
            if not hit:
                raise ChainError("bad_values", f"{n}={x!r} 가 고르기 {v['choices']} 밖이다")
            out[n] = hit[0]
            continue
        b = v.get("bounds")
        if not _is_num(x) or not (isinstance(b, (list, tuple)) and len(b) == 2 and all(_is_num(y) for y in b)):
            raise ChainError("bad_values", f"{n}={x!r} 는 수가 아니다" if not _is_num(x) else f"변수 {n} 에 bounds [아래, 위] 나 choices 가 없다")
        lo, hi = b
        if v.get("integer"):
            xi = int(math.floor(x + 0.5))
            if not lo <= xi <= hi:
                raise ChainError("bad_values", f"{n}={x} 가 범위 [{lo}, {hi}] 밖이다")
            out[n] = xi
        else:
            xf = float("%.6g" % float(x)) + 0.0         # + 0.0 — -0.0 을 0.0 으로(같은 값 = 같은 id)
            tol = 1e-9 * max(1.0, abs(hi - lo))
            if xf < lo - tol or xf > hi + tol:
                raise ChainError("bad_values", f"{n}={x} 가 범위 [{lo}, {hi}] 밖이다")
            out[n] = min(max(xf, float(lo)), float(hi))
    return out


def candidate_id(values: dict) -> str:
    text = json.dumps([[n, values[n]] for n in sorted(values)], ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


def _sha(obj) -> str:
    return hashlib.sha256(json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


# ── 표(sqlite 한 줄 = 사슬 하나) ────────────────────────────────────────────────────────────────────────────────────────────
class Store:
    """사슬 표 — 읽고 쓰는 것은 그 주인의 것만이다. 파일은 0600 이다(사람 · 과제 값이 든다)."""

    def __init__(self, path):
        self.path = Path(path)

    def _db(self) -> sqlite3.Connection:
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fresh = not self.path.exists()
        db = sqlite3.connect(self.path, timeout=10)
        if fresh:
            self.path.chmod(0o600)
        db.execute("CREATE TABLE IF NOT EXISTS chains (id TEXT PRIMARY KEY, owner TEXT NOT NULL, updated REAL NOT NULL, doc TEXT NOT NULL)")
        return db

    def get(self, chain_id: str, owner: str) -> dict | None:
        with closing(self._db()) as db:
            row = db.execute("SELECT doc FROM chains WHERE id=? AND owner=?", (chain_id, owner)).fetchone()
        return json.loads(row[0]) if row else None

    def save(self, doc: dict) -> None:
        now = time.time()
        with closing(self._db()) as db, db:
            db.execute("INSERT INTO chains(id, owner, updated, doc) VALUES(?,?,?,?) ON CONFLICT(id) DO UPDATE SET updated=excluded.updated, doc=excluded.doc "
                       "WHERE owner=excluded.owner", (doc["id"], doc["owner"], now, json.dumps(doc, ensure_ascii=False)))
            db.execute("DELETE FROM chains WHERE updated < ?", (now - KEEP_DAYS * 86400,))

    def recent(self, owner: str, n: int = 5) -> list[dict]:
        with closing(self._db()) as db:
            rows = db.execute("SELECT doc FROM chains WHERE owner=? ORDER BY updated DESC LIMIT ?", (owner, n)).fetchall()
        return [{"chain_id": d["id"], "project_id": d["project_id"], "space": d["space"], "counts": counts(d)} for d in (json.loads(r[0]) for r in rows)]


# ── 시작 ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────
def _study_result(got: dict) -> dict:
    """SmartTwin MCP 의 study 답 {ok, rc, result} → result. 실패면 Refused."""
    res = got.get("result") if isinstance(got.get("result"), dict) else {}
    if got.get("ok") is not True or res.get("error"):
        raise Refused(str(res.get("error") or "study_failed")[:40], one_line(res.get("why") or got.get("reason") or got.get("error") or "연구 도구가 실패로 답했다"))
    return res


async def _study(io, study_dir: str) -> dict:
    """연구의 정의 가운데 쓰는 칸 — {dir, variables, kpis, evaluator}."""
    st = _study_result(await io.stmc("study_status", {"study_dir": study_dir, "view": "full"}))
    if not isinstance(st.get("variables"), list) or not st["variables"]:
        raise ChainError("study_unreadable", "연구의 변수 정의를 읽지 못했다(study_status view=full 의 variables)")
    ev = st.get("evaluator")
    goals = [r.get("kpi") for k in ("objectives", "constraints") for r in (st.get(k) or []) if isinstance(r, dict) and r.get("kpi")]
    return {"dir": study_dir, "variables": [v for v in st["variables"] if isinstance(v, dict) and v.get("name")], "kpis": list(dict.fromkeys(goals)),
            "evaluator": (ev.get("kind") if isinstance(ev, dict) else ev) or None}


def _split_study(study: dict, cad_names: set, *, confirm: bool) -> list[dict]:
    """연구 변수 → DynaForge 덱 변수 정의. 나머지는 모두 설계 공간의 변수여야 한다. 허브가 지을 수 없는 변수면 ChainError."""
    deck = []
    for v in study["variables"]:
        kind, owner = v.get("kind") or "deck_param", v.get("owner")         # 연구 원장의 기본값과 같게
        if owner == "pykoocae":
            raise ChainError("not_supported", f"변수 {v['name']} 은 KMM 레시피가 고치는 값이다 — 이 사슬은 StepForge · DynaForge 변수만 짓는다")
        if kind == "deck_param":
            deck.append(v)
        elif kind == "morph_basis" and not confirm:
            raise ChainError("morph_basis_study", f"변수 {v['name']} 은 모프 기저다 — 그 연구는 study_tick 이 돌린다. 고른 값을 CAD 로 확인할 때는 confirm 을 준다")
        elif v["name"] not in cad_names:
            raise ChainError("variable_not_in_space", f"연구의 변수 {v['name']} 이 설계 공간에 없다 — 두 정의의 이름이 같아야 한다. 같은 치수인데 이름만 다르면, "
                             f"그 변수의 이름을 {v['name']} 으로 둔 설계 공간을 save_design_space 로 하나 더 저장해 space 에 준다(연구를 다시 돌리지 않는다)")
    return deck


async def _confirm_row(io, study: dict, want: str) -> dict:
    """확인할 후보 줄 — best 면 가장 좋은 끝난 평가, 아니면 그 id 의 줄."""
    cursor = None
    for _ in range(50):
        page = _study_result(await io.stmc("study_result", {"study_dir": study["dir"], "sort": "best", "status": "done", **({"cursor": cursor} if cursor else {})}))
        rows = [r for r in page.get("rows") or [] if isinstance(r, dict)]
        hit = rows[0] if rows and want == "best" else next((r for r in rows if r.get("id") == want), None)
        if hit is not None:
            return hit
        cursor = page.get("next_cursor")
        if not rows or not cursor or want == "best":
            break
    raise ChainError("no_candidate", "끝난 평가가 없다" if want == "best" else f"끝난 평가 가운데 후보 {want} 가 없다")


async def _pick_deck(io, project_id: str, space_deck: str | None, want: str) -> dict:
    """이월할 덱 등록 하나 — 공간이 정한 덱 · 사람이 고른 덱 · 하나뿐인 산 덱 차례. DynaForge 세션에서 온 것이어야 한다."""
    if space_deck and want and want != space_deck:
        raise ChainError("deck_mismatch", f"설계 공간은 덱 {space_deck} 에만 이월을 건다 — deck_id 를 비우거나 그 덱을 준다")
    decks, off = [], 0
    for _ in range(20):
        page = await io.sf("list_decks", {"project_id": project_id, "limit": 100, "offset": off})
        rows = [r for r in page.get("decks") or [] if isinstance(r, dict)]
        decks += [r for r in rows if not r.get("retired")]
        off += len(rows)
        if not rows or not page.get("more_after"):
            break
    want = want or space_deck or ""
    if not want and len(decks) > 1:
        raise ChainError("deck_ambiguous", "등록된 덱이 여럿이다 — deck_id 를 골라 준다",
                         {"decks": [{"deck_id": d.get("deck_id"), "main_name": d.get("main_name")} for d in decks[:10]]})
    pick = next((d for d in decks if d.get("deck_id") == want), None) if want else (decks[0] if decks else None)
    if pick is None:
        raise ChainError("deck_not_registered", (f"이 과제에 산 덱 등록 {want} 가 없다" if want else "이 과제에 등록된 해석 덱이 없다")
                         + " — dynaforge_deck_to_step_forge 로 DynaForge 덱을 먼저 등록한다")
    src = pick.get("source") if isinstance(pick.get("source"), dict) else {}
    if not src.get("session_id"):
        raise ChainError("no_source_session", "DynaForge 세션에서 온 덱이 아니다 — 이월을 적용할 앞 세션이 없다")
    return {"deck_id": pick["deck_id"], "main_name": pick.get("main_name"), "session_id": str(src["session_id"])}


async def start(io, store: Store, owner: str, a: dict) -> tuple[dict, bool]:
    """인자를 다 보고 나서야 설계안 일괄을 건다 → (사슬, 새로 지었나). 같은 인자면 앞 사슬을 돌려준다."""
    project_id, space = a["project_id"], a["space"]
    sp = await io.sf("design_space", {"project_id": project_id, "name": space, "full": True, **({"edition": a["edition"]} if a.get("edition") else {})})
    cad = [{k: v[k] for k in ("name", "bounds", "choices", "integer", "baseline", "unit") if v.get(k) is not None}
           for v in sp.get("variables") or [] if isinstance(v, dict) and v.get("name")]
    if not cad:
        raise ChainError("space_unreadable", "설계 공간의 변수를 읽지 못했다")
    if sp.get("retired"):
        raise ChainError("space_retired", f"은퇴한 설계 공간이다({space})")
    cad_names = {v["name"] for v in cad}
    study, confirm, short = None, None, None
    deck_vars = [v for v in a.get("deck_variables") or []]
    if a.get("study_dir"):
        study = await _study(io, a["study_dir"])
        if a.get("confirm"):
            deck_vars = _split_study(study, cad_names, confirm=True)
            row = await _confirm_row(io, study, a["confirm"])
            confirm = {"id": row.get("id"), "kpis": row.get("kpis") or {}, "deck_sha256": str(row.get("deck_sha256") or "").lower()}
            raw = [{"id": row.get("id"), "values": row.get("values"), "source": row.get("source")}]
        else:
            if study["evaluator"]:
                raise ChainError("study_has_evaluator", f"평가기({study['evaluator']})가 있는 연구다 — study_tick 이 돌린다. 이 사슬은 평가기 없이 만든 연구를 잇는다")
            deck_vars = _split_study(study, cad_names, confirm=False)
            got = _study_result(await io.stmc("study_ask", {"study_dir": study["dir"], "n": a.get("n") or 4}))
            raw = [c for c in got.get("candidates") or [] if isinstance(c, dict)]
            if not raw:
                raise ChainError("no_candidate", "연구가 낼 후보가 없다" + (f" — {one_line(got.get('why'))}" if got.get("why") else ""))
            short = one_line(got.get("why")) if got.get("why") else None
    else:
        raw = a["candidates"]
    if len(raw) > CANDIDATES_MAX:
        raise ChainError("too_many", f"후보 {len(raw)} — 한 번에 {CANDIDATES_MAX} 까지다(나눠 부른다)")
    clash = [v.get("name") for v in deck_vars if v.get("name") in cad_names]
    if clash:
        raise ChainError("variable_clash", f"덱 변수와 설계 공간의 변수 이름이 같다 {clash}")
    if any(not isinstance(v, dict) or not KPI_RE.fullmatch(str(v.get("name") or "")) or not v.get("target") or not v.get("param") for v in deck_vars):
        raise ChainError("bad_deck_variables", "덱 변수마다 name([a-z0-9_] 40자) · target · param 과 bounds 나 choices 가 필요하다(DynaForge variant_candidates 의 줄)")
    deck_vars = [{"kind": "deck_param", **v} for v in deck_vars]
    deck_names = {v["name"] for v in deck_vars}

    cands, variants, filled = [], {}, set()
    for i, c in enumerate(raw):
        vals = c.get("values") if isinstance(c, dict) else None
        if not isinstance(vals, dict):
            raise ChainError("bad_values", f"후보 {i + 1} 에 values {{변수 이름: 값}} 이 없다")
        given = str(c.get("id") or "")
        if study:
            vals = normalize(study["variables"], vals)
            if candidate_id(vals) != given:
                raise ChainError("id_mismatch", f"연구가 준 후보 id {given[:12]} 가 값의 지문과 다르다 — 값이 옮기는 동안 바뀌었다")
        unknown = [str(n)[:40] for n in vals if n not in cad_names and n not in deck_names]
        if unknown:
            raise ChainError("bad_values", f"후보 {i + 1} 의 모르는 변수 {unknown}")
        full = dict(vals)
        for v in [*cad, *deck_vars]:                          # 주지 않은 변수는 기준값 — 채웠다고 답이 말한다
            if v["name"] not in full and v.get("baseline") is not None:
                full[v["name"]] = v["baseline"]
                filled.add(v["name"])
        try:
            cv = normalize(cad, {n: x for n, x in full.items() if n in cad_names})
            dv = normalize(deck_vars, {n: x for n, x in full.items() if n in deck_names}) if deck_vars else {}
        except ChainError as e:
            raise ChainError(e.code, f"후보 {i + 1} — {e.why}") from None
        off = [n for n, x in vals.items() if study and {**cv, **dv}.get(n, x) != x]
        if off:
            raise ChainError("variable_mismatch", f"변수 {off} 의 정의가 연구와 설계 공간에서 다르다 — 연구가 낸 값 그대로 지을 수 없다(정수 · 고르기 · 범위를 맞춘다)")
        cid = given if study else candidate_id({**cv, **dv})
        if not study and given and given != cid:
            raise ChainError("id_mismatch", f"후보 {i + 1} 의 id {given[:12]} 가 값의 지문 {cid} 와 다르다 — id 를 비우면 허브가 센다")
        if any(x["id"] == cid for x in cands):
            continue
        vid = candidate_id(cv)
        variants.setdefault(vid, {"id": vid, "values": cv, "state": "queued", "tries": 0})
        cands.append({"id": cid, "values": vals if study else {**cv, **dv}, "source": c.get("source") or "human", "variant": vid, "deck_values": dv})
    if not cands:
        raise ChainError("no_candidate", "후보가 없다")

    deck = await _pick_deck(io, project_id, sp.get("deck_id"), a.get("deck_id") or "")
    chain_id = "dc_" + _sha([owner, project_id, space, sp.get("edition"), deck["deck_id"], (study or {}).get("dir"), bool(confirm), deck_vars,
                             sorted(c["id"] for c in cands)])[:20]
    old = store.get(chain_id, owner)
    if old is not None:
        if study and not confirm and [c for c in old["candidates"] if c.pop("told", None)]:
            store.save(old)                                    # 연구가 다시 낸 후보는 원장에 없다(폴더를 새로 만들었거나 줄을 안 받았다) — 다시 적는다
        return old, False
    prior = await io.session(deck["session_id"])
    if prior.get("mine") is not True:
        raise ChainError("prior_not_mine", "덱이 온 DynaForge 세션의 주인이 아니다 — 설계안의 새 세션은 그 세션의 주인만 짓는다", {"session_id": deck["session_id"]})
    doc = {"v": 1, "id": chain_id, "owner": owner, "created": time.time(), "project_id": project_id, "space": space, "edition": sp.get("edition"), "deck": deck,
           "subject": {"project": prior.get("task_key"), "revision": prior.get("dev_rev")}, "study": study and {k: study[k] for k in ("dir", "kpis")},
           "confirm": confirm, "deck_vars": deck_vars, "filled": sorted(filled), "short": short, "candidates": cands, "variants": variants, "batches": [], "runs": {}}
    store.save(doc)
    await _submit_batch(io, doc, list(variants))
    store.save(doc)
    return doc, True


async def _submit_batch(io, doc: dict, vids: list[str]) -> None:
    got = await io.sf("run_job", {"project_id": doc["project_id"], "kind": "variant_batch",
                                  "params": {"space": doc["space"], **({"edition": doc["edition"]} if doc.get("edition") else {}),
                                             "values": [doc["variants"][v]["values"] for v in vids]}})
    if not got.get("job_id"):
        raise Refused("no_job", "StepForge 가 설계안 일괄의 잡 id 를 주지 않았다")
    doc["batches"].append({"job_id": str(got["job_id"]), "variants": vids})


# ── 걸음 — 덱까지 ────────────────────────────────────────────────────────────────────────────────────────────────────────────
def _fail(row: dict, kind: str, why, code: str | None = None) -> None:
    row.update(state="failed", fault=kind, why=one_line(why) or "까닭을 받지 못했다", **({"code": code} if code else {}))


def _missed(row: dict, why) -> None:
    """결과를 모르는 실패 한 번 — 이어지면 줄을 닫는다."""
    row["tries"] = row.get("tries", 0) + 1
    row["last"] = one_line(why)
    if row["tries"] >= TRIES_MAX:
        _fail(row, "system", f"{TRIES_MAX}번 이어서 답을 받지 못했다 — {row['last']}", "upstream")


def _moved(row: dict, state: str, **kw) -> None:
    row.update(state=state, tries=0, **kw)
    row.pop("last", None)


async def _batches(io, doc: dict) -> None:
    """설계안 일괄의 줄 → 설계안마다의 과제 · 질량 차 · 이월 상태."""
    waiting = {i for i, v in doc["variants"].items() if v["state"] in ("queued", "carry")}
    if waiting and not doc["batches"]:                          # 잡을 걸기 전에 끊겼다 — 같은 값은 StepForge 가 다시 짓지 않는다
        await _submit_batch(io, doc, sorted(waiting))
    latest = {v: b["job_id"] for b in doc["batches"] for v in b["variants"]}
    for job_id in dict.fromkeys(latest[v] for v in sorted(waiting)):
        mine = [v for v in waiting if latest[v] == job_id]
        # 잡의 상태를 줄보다 먼저 읽는다 — 거꾸로면 줄을 읽은 뒤 끝난 잡의 마지막 줄을 '없다' 로 본다
        job = await io.sf("job_status", {"job_id": job_id})
        over = job.get("status") in ("done", "failed", "cancelled")
        for r in await _batch_rows(io, doc, job_id):
            v = doc["variants"].get(str(r.get("candidate")))
            if v is not None and v["id"] in mine and _take_row(v, r, doc["deck"]["deck_id"]):
                try:
                    await io.sf("run_job", {"project_id": doc["project_id"], "kind": "carryover",
                                            "params": {"other_project_id": v["project"], "deck_id": doc["deck"]["deck_id"], "build": True}})
                except Refused as e:
                    _fail(v, "system", e.why, "carryover_refused")
                else:
                    v.update(state="carry", kicked=True)
        for i in mine:
            v = doc["variants"][i]
            if v["state"] == "queued" and over:
                _fail(v, "system", f"설계안 일괄 잡이 {job.get('status')} 로 끝났는데 이 값의 줄이 없다" + (f" — {one_line(job.get('error'), 120)}" if job.get("error") else ""),
                      "no_variant_row")


async def _batch_rows(io, doc: dict, job_id: str) -> list[dict]:
    rows, cursor = [], None
    for _ in range(CANDIDATES_MAX):
        try:
            page = await io.sf("variant_batch_result", {"project_id": doc["project_id"], "batch_id": job_id, **({"cursor": cursor} if cursor is not None else {})})
        except Refused:
            return rows                                          # 첫 줄이 서기 전에는 「그 일괄이 없다」 로 거절한다 — 잡 상태가 끝을 가른다
        got = [r for r in page.get("rows") or [] if isinstance(r, dict)]
        rows += got
        cursor = page.get("next_cursor")
        if not got or cursor is None:
            break
    return rows


def _take_row(v: dict, r: dict, deck_id: str) -> bool:
    """일괄의 줄 하나를 설계안에 옮긴다 → 이월 잡을 새로 걸어야 하나(설계안이 덱 등록보다 먼저 섰거나 계획이 낡았거나, 사람이 실패를 다시 연 때)."""
    state = r.get("state")
    if state not in ("built", "reused"):
        fault = r.get("fault") if r.get("fault") in ("design", "system") else None
        why = str(r.get("why") or "")
        shape = state == "failed" and _SHAPE_WHY.search(why) and "baseline" not in why
        _fail(v, fault or ("design" if shape else "system"), why or f"설계안을 짓지 못했다({state})", str(state or "unknown")[:20])
        return False
    v["project"] = r.get("variant_project")
    v["mass_delta_g"] = r.get("mass_delta_g")
    v["mass_why"] = one_line(r["mass_why"], 160) if r.get("mass_delta_g") is None and r.get("mass_why") else None
    c = next((x for x in r.get("carryover") or [] if isinstance(x, dict) and x.get("deck_id") == deck_id), None)
    word, why = (c or {}).get("state"), (c or {}).get("why")
    if c is None:
        _fail(v, "system", "설계안에 이 덱의 이월이 걸리지 않았다", "no_carryover")
    elif word == "done" and c.get("plan_key"):
        for k in ("again", "kicked"):
            v.pop(k, None)
        _moved(v, "planned", plan_key=str(c["plan_key"]), review=c.get("review") or 0)
    elif word in ("done", "failed", "blocked"):
        if not v.get("kicked") and ((word == "blocked" and why in ("no_trigger", "stale")) or (word == "failed" and v.get("again"))):
            return True
        _fail(v, "system", why or f"이월이 {word} 로 끝났고 계획이 없다", f"carryover_{word}")
    else:
        v["state"] = "carry"
    return False


async def _applying(io, doc: dict) -> None:
    for v in [x for x in doc["variants"].values() if x["state"] == "applying"]:
        try:
            await _settle(io, v)
        except (Later, Refused) as e:
            _missed(v, e)


async def _settle(io, row: dict) -> None:
    """새 세션의 적용(· 펼침) 잡이 끝났으면 입력 덱을 적고 ready · draft 로."""
    ln = await io.df("session_lineage", {"session_id": row["session_id"]})
    job = ln.get("job") if isinstance(ln.get("job"), dict) else None
    if job and job.get("state") in ("queued", "running"):
        return
    if job and job.get("state") != "done":
        return _fail(row, "system", f"DynaForge 적용이 끝나지 못했다 — {one_line(job.get('detail'), 150) or job.get('state')}", "apply_failed")
    s = await io.session(row["session_id"])
    decks = [f for f in s.get("files") or [] if isinstance(f, dict) and f.get("kind") == "input" and str(f.get("filename") or "").lower().endswith(DECK_EXT)]
    if not decks:
        raise Later("새 세션에 입력 덱이 아직 없다")
    if len(decks) > 1:
        return _fail(row, "system", f"새 세션에 입력 덱이 {len(decks)}개다 — 어느 것인지 가릴 수 없다", "deck_ambiguous")
    f = decks[0]
    sm = ln.get("summary") if isinstance(ln.get("summary"), dict) else {}
    refused = {k: x.get("count") for k, x in (sm.get("refusals") or {}).items() if isinstance(x, dict)}
    draft = (ln.get("derived_from") or {}).get("state") == "draft"
    _moved(row, "draft" if draft else "ready", deck={"file_id": f.get("id"), "name": f.get("filename"), "sha256": str(f.get("sha256") or "").lower()},
           **({"refused": refused} if refused else {}))


async def _derive(io, doc: dict, save) -> None:
    flying = sum(1 for v in doc["variants"].values() if v["state"] == "applying")
    todo = [v for v in doc["variants"].values() if v["state"] == "planned"][:max(min(DERIVE_PER_STEP, DERIVE_INFLIGHT - flying), 0)]
    for v in todo:
        try:
            got = await io.derive(prior=doc["deck"]["session_id"], project_id=doc["project_id"], variant_project=v["project"], deck_id=doc["deck"]["deck_id"],
                                  plan_key=v["plan_key"], name=f"[설계안] {doc['space']}-{v['id']}")
        except Later as e:
            _missed(v, e)
        except Refused as e:
            if e.code == "plan_changed":                         # 계획을 다시 지었다 — 이월 줄을 다시 읽는다
                _missed(v, e.why)
                if v["state"] != "failed":
                    v["state"] = "carry"
            else:
                _fail(v, "system", e.why, e.code)
        else:
            _moved(v, "applying", session_id=got["session_id"], new_parts=got.get("new_parts") or 0, left_out=got.get("left_out") or 0,
                   left_out_parts=got.get("left_out_parts") or [], off_place=got.get("off_place") or 0)
        save(doc)


async def _sweep(io, doc: dict, save) -> None:
    """덱 변수 — 설계안의 새 세션마다 후보 덱을 한꺼번에 짓고, 지은 후보를 자식 세션으로 올린다."""
    if not doc["deck_vars"]:
        return
    for v in [x for x in doc["variants"].values() if x["state"] in ("ready", "draft")]:
        mine = [c for c in doc["candidates"] if c["variant"] == v["id"]]
        fresh = [c for c in mine if c.get("state") is None]
        try:
            if fresh:
                got = await io.df("deck_variants", {"session_id": v["session_id"], "model": v["deck"]["name"], "variables": doc["deck_vars"],
                                                    "candidates": [{"id": c["id"], "values": c["deck_values"]} for c in fresh]})
                if not got.get("id"):
                    raise Later("DynaForge 가 잡 id 를 주지 않았다")
                for c in fresh:
                    _moved(c, "sweep", job=str(got["id"]))
                save(doc)
            for job in dict.fromkeys(c["job"] for c in mine if c.get("state") == "sweep"):
                await _take_sweep(io, v, job, [c for c in mine if c.get("state") == "sweep" and c["job"] == job])
                save(doc)
        except Refused as e:
            for c in fresh:
                if c.get("state") is None:
                    _fail(c, "system", e.why, e.code)
        except Later as e:
            for c in mine:
                if c.get("state") in (None, "sweep"):
                    _missed(c, e)
    for c in [x for x in doc["candidates"] if x.get("state") == "flatten"]:
        try:
            await _settle(io, c)
        except (Later, Refused) as e:
            _missed(c, e)
        else:
            if c["state"] == "ready" and doc["variants"][c["variant"]]["state"] == "draft":
                c["state"] = "draft"


async def _take_sweep(io, v: dict, job_id: str, cands: list[dict]) -> None:
    try:
        job = await io.df("get_job", {"job_id": job_id})
    except Refused as e:
        raise Later(e.why) from None
    if job.get("status") in ("queued", "running", None):
        return
    # 잡이 실패(rc 1)여도 지은 후보는 남는다 — 잡 상태가 아니라 보고의 후보 줄을 읽는다(계약 §8)
    files = [f for f in (await io.session(v["session_id"])).get("files") or [] if isinstance(f, dict)]
    reports = sorted((f for f in files if str(f.get("filename") or "").endswith("/deck_variants.json")),
                     key=lambda f: (str(f.get("origin_job_id")) == job_id, f.get("id") or 0), reverse=True)
    rows: dict = {}
    for f in reports[:3]:
        rep = await io.file_json(v["session_id"], f["id"])
        for r in rep.get("candidates") or []:
            if isinstance(r, dict):
                rows.setdefault(str(r.get("id") or r.get("fingerprint")), r)
        if all(c["id"] in rows for c in cands):
            break
    for c in cands:
        r = rows.get(c["id"])
        if r is None:
            _fail(c, "system", f"후보 덱의 보고에 이 후보가 없다(잡 {job.get('status')}) — {one_line(job.get('error_summary'), 120)}", "no_report_row")
        elif r.get("state") not in ("built", "existing"):
            _fail(c, "design", r.get("why") or "이 값으로 덱이 서지 않았다", "deck_refused")
        else:
            f = next((x for x in files if x.get("kind") == "variant" and str(x.get("sha256") or "").lower() == str(r.get("sha256") or "-").lower()), None)
            if f is None:
                _fail(c, "system", "지은 후보 덱이 세션 파일에 없다", "no_deck_file")
                continue
            got = await io.df("promote_variant", {"session_id": v["session_id"], "file_id": f["id"], "name": f"[설계안] {v['id']} · {c['id']}"})
            _moved(c, "flatten", session_id=str(got["session_id"]))


async def advance(io, doc: dict, save) -> None:
    """할 수 있는 데까지 한 번 민다. 앱에 닿지 못하면 Later 가 그대로 올라간다(표는 그 앞까지 저장돼 있다)."""
    await _batches(io, doc)
    save(doc)
    await _applying(io, doc)
    save(doc)
    await _derive(io, doc, save)
    await _sweep(io, doc, save)
    save(doc)


async def retry(io, doc: dict, save) -> int:
    """실패한 줄을 다시 연다 — 짓기에서 실패한 설계안은 새 일괄로, 이월은 이월 잡으로, 파생은 파생부터 → 다시 연 수."""
    again, n = [], 0
    for v in doc["variants"].values():
        if v["state"] != "failed":
            continue
        n += 1
        carry = str(v.get("code") or "").startswith("carryover_")
        for k in ("fault", "why", "code", "last", "kicked"):
            v.pop(k, None)
        v["tries"] = 0
        if v.get("plan_key"):
            v["state"] = "planned"
        elif carry:                                              # 설계안은 섰다 — 이월 잡만 다시 건다
            v.update(state="carry", again=True)
        else:
            v["state"] = "queued"
            again.append(v["id"])
    for c in doc["candidates"]:
        if c.get("state") == "failed":
            n += 1
            for k in ("state", "fault", "why", "code", "last", "job", "session_id", "tries"):
                c.pop(k, None)
    if again:
        await _submit_batch(io, doc, again)
    save(doc)
    return n


# ── 읽기 ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────
def row_of(doc: dict, c: dict) -> dict:
    """후보 하나의 지금 — 덱 변수가 있으면 후보의 상태가, 없으면 설계안의 상태가 후보의 상태다."""
    v = doc["variants"][c["variant"]]
    own = bool(doc["deck_vars"]) and v["state"] in ("ready", "draft")
    s = c if own and c.get("state") else v
    state = "sweep" if own and not c.get("state") else s["state"]
    return {"state": state, "session_id": s.get("session_id"), "deck": s.get("deck") if state in ("ready", "draft") else None,
            "fault": s.get("fault"), "why": s.get("why"), "code": s.get("code"), "variant": v}


def counts(doc: dict) -> dict:
    out: dict = {}
    for c in doc["candidates"]:
        st = row_of(doc, c)["state"]
        out[st] = out.get(st, 0) + 1
    return out


def settled(doc: dict) -> bool:
    return all(row_of(doc, c)["state"] in ("ready", "draft", "failed") for c in doc["candidates"])


def same_deck(doc: dict) -> bool | None:
    """확인 길 — CAD 로 다시 지은 덱이 연구가 푼 덱과 바이트까지 같은가. 연구가 덱 지문을 남기지 않았거나 덱이 아직 없으면 None(모른다)."""
    ref = (doc.get("confirm") or {}).get("deck_sha256")
    deck = row_of(doc, doc["candidates"][0])["deck"] if ref else None
    return deck["sha256"] == ref if deck and deck.get("sha256") else None


def _page(items: list, cursor) -> tuple[list, int | None]:
    at = cursor if isinstance(cursor, int) and cursor >= 0 else 0
    return items[at:at + PAGE], (at + PAGE if at + PAGE < len(items) else None)


def view_decks(doc: dict, *, view: str = "rows", cursor=None) -> dict:
    n = counts(doc)
    if view == "state":
        words = " · ".join(f"{WORD[k]} {n[k]}" for k in WORD if n.get(k)) + (" · 연구가 푼 덱과 같다" if same_deck(doc) else "")
        return {"chain_id": doc["id"], "settled": settled(doc), "state": f"{doc['space']} — 후보 {len(doc['candidates'])}: {words}"[:STATE_CHARS]}
    page, nxt = _page(doc["candidates"], cursor)
    rows = []
    for c in page:
        r = row_of(doc, c)
        v = r["variant"]
        rows.append({"candidate": c["id"], "values": c["values"], "state": r["state"], "variant": v["id"], "variant_project": v.get("project"),
                     **({"session_id": r["session_id"]} if r["session_id"] else {}), **({"deck_sha256": r["deck"]["sha256"][:12]} if r["deck"] else {}),
                     **({"mass_delta_g": v["mass_delta_g"]} if v.get("mass_delta_g") is not None else {}),
                     **({"review": v["review"]} if v.get("review") else {}), **({"new_parts": v["new_parts"]} if v.get("new_parts") else {}),
                     **({"left_out": v["left_out"]} if v.get("left_out") else {}),
                     **({"refused": v["refused"]} if v.get("refused") else {}),
                     **({"fault": r["fault"], "why": r["why"]} if r["state"] == "failed" else {})})
    out = {"chain_id": doc["id"], "project_id": doc["project_id"], "space": doc["space"], "deck_id": doc["deck"]["deck_id"], "settled": settled(doc),
           "counts": n, "total": len(doc["candidates"]), "rows": rows, "next_cursor": nxt}
    note = []
    same = same_deck(doc)
    if same is not None:
        out["same_deck"] = same
        note.append("CAD 로 다시 지은 덱이 연구가 푼 덱과 바이트까지 같다 — 연구의 KPI 가 그대로 이 CAD 의 값이라 확인 해석을 다시 낼 것이 없다" if same
                    else "CAD 로 다시 지은 덱이 연구가 푼 덱과 다르다 — design_decks_evaluate 로 풀어 연구의 KPI 와 견준다")
    if doc.get("filled"):
        note.append(f"값을 주지 않은 변수 {doc['filled']} 는 기준값으로 채웠다")
    if doc.get("short"):
        note.append(f"연구가 청한 수보다 적게 냈다 — {doc['short']}")
    no_mass = [v["mass_why"] for v in doc["variants"].values() if v.get("mass_why")]
    if no_mass:                                              # 같은 까닭이 줄마다 되풀이된다 — 한 번만 말한다
        note.append(f"질량 차를 모르는 설계안 {len(no_mass)} — {' / '.join(list(dict.fromkeys(no_mass))[:2])}")
    if any(v.get("refused") for v in doc["variants"].values()):
        note.append("refused 는 새 덱에 옮기지 못한 접촉 · 구속 등이다 — 해석 앞에 DynaForge session_lineage(view=refusals)로 본다")
    if any(v.get("new_parts") for v in doc["variants"].values()):
        note.append("new_parts 가 있는 덱은 새 파트의 접촉과 초기 속도를 사람이 본다(초기 속도가 없으면 낙하에서 그 파트만 멈춰 있다)")
    left = list(dict.fromkeys(f"{x['name']}({x['why']})" for v in doc["variants"].values() for x in v.get("left_out_parts") or []))
    if left:                                                 # 확정(final)으로 설 수도 있다(DynaForge 판에 따라 다름) — 말하지 않으면 빠진 채 해석한다
        note.append(f"left_out 은 덱에 넣지 않은 새 파트다 — 그 파트 없이 해석된다: {' / '.join(left[:3])}" + (f" 외 {len(left) - 3}" if len(left) > 3 else ""))
    off = max((v.get("off_place") or 0 for v in doc["variants"].values()), default=0)
    if off:                                                  # 바탕 덱의 일이라 설계안마다 같다 — 한 번만 말한다
        note.append(f"기준 덱의 파트 {off}개가 기준 CAD 의 제자리에서 밀려 있다 — 앞 개정을 안 따라온 덱일 수 있고, 그렇다면 모든 후보 덱이 똑같이 어긋난다. 해석 앞에 "
                    f"StepForge carryover_report(project_id={doc['project_id']}, deck_id={doc['deck']['deck_id']}, view=summary) 의 refusals.off_place 를 본다")
    if n.get("draft"):
        note.append("draft 는 이월 계획에 사람이 볼 줄이 남은 덱이다 — 해석은 include_draft 를 줄 때만 낸다")
    return {**out, **({"note": note} if note else {})}


# ── 해석과 원장 ──────────────────────────────────────────────────────────────────────────────────────────────────────────────
def _run_key(profile: str, campaign: str | None, cid: str) -> str:
    return f"{profile}|{campaign or ''}|{cid}"


async def submit(io, doc: dict, save, *, profile: str, campaign: str | None, only: list[str], include_draft: bool, limit: int, retry_failed: bool) -> dict:
    """준비된 덱의 해석을 낸다 — 같은 덱 · profile · 캠페인은 한 번. → {submitted, left, missing?, wait_person?}

    사람이 정할 것만 남은 후보(DynaForge 부착 검토 — 이웃이 바뀐 부품을 그대로 둔 덱)는 건너뛰고 다음 후보를 낸다. 그 밖의 막힘은 후보와 상관없어 멈춘다."""
    doc["eval"] = {"profile": profile, "campaign_id": campaign}
    todo = []
    for c in doc["candidates"]:
        r = row_of(doc, c)
        if (only and c["id"] not in only) or r["state"] not in (("ready", "draft") if include_draft else ("ready",)):
            continue
        run = doc["runs"].get(_run_key(profile, campaign, c["id"]))
        if run is None or (retry_failed and run["state"] in ("failed", "cancelled")):
            todo.append((c, r, run))
    sent, wait = 0, []
    for c, r, run in todo:
        if sent >= limit:
            break
        subject = {**doc["subject"], "refs": {"dynaforge": r["session_id"]}}
        extra = {"campaign_id": campaign} if campaign else {}
        chk = await io.df("auto_check", {"subject": subject, "profile": profile, **extra})
        if chk.get("ready") is not True:
            missing = [{k: one_line(m.get(k), 160) for k in ("kind", "name", "why") if m.get(k)} for m in chk.get("missing") or [] if isinstance(m, dict)]
            if missing and all(m.get("kind") == "human_input" for m in missing):
                wait.append({"candidate": c["id"], "session_id": r["session_id"], "why": missing[0].get("why")})
                continue
            return {**_sent(sent, len(todo), wait), "missing": missing[:10], "at": c["id"]}
        attempt = (run or {}).get("attempt", 0) + 1
        idem = _sha(["design_chain", doc["owner"], r["session_id"], r["deck"]["sha256"], profile, campaign, attempt])
        got = await io.df("auto_submit", {"subject": subject, "profile": profile, "idem_key": idem, **extra})
        if not got.get("run_ref"):
            raise Refused("no_run", "DynaForge 가 run_ref 를 주지 않았다")
        doc["runs"][_run_key(profile, campaign, c["id"])] = {"candidate": c["id"], "profile": profile, "campaign_id": campaign, "run_ref": str(got["run_ref"]),
                                                             "state": str(got.get("state") or "queued"), "attempt": attempt, "deck_sha256": r["deck"]["sha256"]}
        sent += 1
        save(doc)
    return _sent(sent, len(todo), wait)


def _sent(sent: int, total: int, wait: list[dict]) -> dict:
    return {"submitted": sent, "left": total - sent - len(wait), **({"wait_person": wait[:10], "wait_person_total": len(wait)} if wait else {})}


async def poll(io, doc: dict, save) -> None:
    """낸 해석의 상태를 보고 끝난 것의 KPI 를 거둔다. 못 읽은 실행은 그대로 두고 까닭만 적는다."""
    for run in doc["runs"].values():
        if run["state"] in ("failed", "cancelled") or (run["state"] == "done" and "kpis" in run):
            continue
        try:
            st = await io.df("auto_status", {"run_ref": run["run_ref"]})
            run["state"] = str(st.get("state") or run["state"])
            run["detail"] = one_line(st.get("detail"), 160) or None
            if run["state"] == "done":
                res = await io.df("auto_result", {"run_ref": run["run_ref"]})
                run["kpis"] = {k: x for k, x in (res.get("kpis") or {}).items() if KPI_RE.fullmatch(str(k)) and isinstance(x, dict)}
                run.update(verdict=res.get("verdict"), report_id=res.get("report_id"))
                mass = doc["variants"][next(c["variant"] for c in doc["candidates"] if c["id"] == run["candidate"])].get("mass_delta_g")
                if _is_num(mass):
                    run["kpis"]["mass_delta_g"] = {"value": mass, "unit": "g"}
            run.pop("last", None)
        except (Later, Refused) as e:
            run["last"] = one_line(e)
        save(doc)


async def tell(io, doc: dict, save, *, tell_failed: bool) -> dict | None:
    """끝난 평가를 연구 원장에 적는다 → {told, skipped, held}. 연구가 없거나 확인 길이면 None(원장에 그 후보의 끝난 평가가 이미 있다)."""
    if not doc.get("study") or doc.get("confirm"):
        return None
    rows, marks, held = [], [], {}
    ev = doc.get("eval") or {}
    for c in doc["candidates"]:
        if c.get("told"):
            continue
        r = row_of(doc, c)
        run = doc["runs"].get(_run_key(ev.get("profile") or "", ev.get("campaign_id"), c["id"]))
        deck = {"builder": "hub_cad_chain", "candidate_id": c["id"], **({"sha256": r["deck"]["sha256"], "state": "built"} if r["deck"] else {"state": "refused"})}
        body = {"repro": {"deck": deck, "core_h_from": "unknown"}}      # DynaForge 는 코어 시간을 주지 않는다 — cost 를 비워 「모름」 으로 세게 한다
        if r["state"] == "failed":
            if r["fault"] != "design" and not tell_failed:
                held["system_fault"] = held.get("system_fault", 0) + 1
                continue
            body.update(status="failed", why=r["why"], repro={"deck": deck})
        elif run is None or run["state"] not in ("done", "failed", "cancelled") or (run["state"] == "done" and "kpis" not in run):
            continue
        elif run["state"] != "done":
            if not tell_failed:
                held["run_failed"] = held.get("run_failed", 0) + 1
                continue
            body.update(status="failed", why=one_line(run.get("detail") or f"해석이 {run['state']} 로 끝났다"), runs=[{"ref": run["run_ref"], "state": run["state"]}])
        else:
            lack = [k for k in doc["study"]["kpis"] if not _is_num((run["kpis"].get(k) or {}).get("value"))]
            if lack:
                held["kpi_missing"] = held.get("kpi_missing", 0) + 1
                run["lack"] = lack
                continue
            body.update(status="done", kpis=_tell_kpis(run["kpis"]), runs=[{"ref": run["run_ref"], "state": "done"}])
        rows.append({"candidate": {"id": c["id"], "values": c["values"], "source": c["source"]}, "evaluation": body})
        marks.append(c)
    told, skipped = 0, {}
    while rows:
        n, size = 0, 0
        while n < len(rows) and (n == 0 or size + _bytes(rows[n]) <= TELL_BYTES):
            size += _bytes(rows[n])
            n += 1
        got = _study_result(await io.stmc("study_tell", {"study_dir": doc["study"]["dir"], "evaluations": rows[:n]}))
        no = {str(s.get("id")): one_line(s.get("why"), 120) for s in got.get("skipped") or [] if isinstance(s, dict)}
        for c in marks[:n]:
            c["told"] = "skipped" if c["id"] in no else "ok"
            told += c["id"] not in no
        skipped.update(no)
        save(doc)                                                # 묶음마다 — 다음 묶음이 끊겨도 적은 것을 다시 보내지 않는다
        rows, marks = rows[n:], marks[n:]
    return {"told": told, **({"held": held} if held else {}),
            **({"skipped": [{"candidate": k, "why": w} for k, w in list(skipped.items())[:PAGE]]} if skipped else {})}


def _bytes(row: dict) -> int:
    return len(json.dumps(row)) + 2                              # 한글을 \uXXXX 로 센 쪽 — 받는 쪽이 어느 꼴로 넘겨도 안쪽이다


def _tell_kpis(kpis: dict) -> dict:
    """DynaForge KPI → 연구 원장의 칸. 판정은 원장이 다시 잰다 — 기준 꼴이 다르면 그 칸만 뺀다(하나 때문에 줄 전체가 거절된다)."""
    out = {}
    for k, x in kpis.items():
        c = x.get("criterion")
        ok = isinstance(c, dict) and c.get("op") in ("<=", ">=", "<", ">") and _is_num(c.get("value"))
        out[k] = {"value": x.get("value") if _is_num(x.get("value")) else None, **({"unit": x["unit"]} if x.get("unit") else {}),
                  **({"criterion": {"op": c["op"], "value": c["value"]}} if ok else {}), **({"reason": one_line(x["reason"])} if x.get("reason") else {})}
    return out


def running(doc: dict) -> int:
    return sum(1 for r in doc["runs"].values() if r["state"] not in ("done", "failed", "cancelled") or (r["state"] == "done" and "kpis" not in r))


def _compare(basis: dict, kpis: dict) -> dict:
    """확인 길 — 연구가 가진 값과 CAD 로 다시 지은 덱의 값을 나란히."""
    out = {}
    for k, b in basis.items():
        x, y = (b.get("value") if isinstance(b, dict) else b), (kpis.get(k) or {}).get("value")
        if _is_num(x) and _is_num(y):
            out[k] = {"study": x, "cad": y, **({"diff_pct": round((y - x) / abs(x) * 100, 2)} if x else {})}
    return out


def view_eval(doc: dict, *, view: str = "rows", cursor=None) -> dict:
    ev = doc.get("eval") or {}
    runs = [r for r in doc["runs"].values() if (r["profile"], r["campaign_id"]) == (ev.get("profile"), ev.get("campaign_id"))]
    n: dict = {}
    for r in runs:
        n[r["state"]] = n.get(r["state"], 0) + 1
    head = {"chain_id": doc["id"], "profile": ev.get("profile"), "campaign_id": ev.get("campaign_id"), "running": running(doc), "counts": n}
    if view == "state":
        return {"chain_id": doc["id"], "running": head["running"], "state": (f"{ev.get('profile') or '해석 없음'} — " + (" · ".join(f"{k} {x}" for k, x in n.items()) or "낸 것 없음"))[:STATE_CHARS]}
    page, nxt = _page(runs, cursor)
    want = (doc.get("study") or {}).get("kpis") or []
    rows = []
    for r in page:
        k = r.get("kpis") or {}
        show = [x for x in want if x in k] or sorted(k)[:6]
        rows.append({"candidate": r["candidate"], "state": r["state"], "run_ref": r["run_ref"], **({"report_id": r["report_id"]} if r.get("report_id") else {}),
                     **({"verdict": r["verdict"]} if r.get("verdict") else {}), **({"detail": r["detail"]} if r.get("detail") and r["state"] != "done" else {}),
                     **({"kpis": {x: {y: k[x][y] for y in ("value", "unit", "verdict", "reason") if k[x].get(y) is not None} for x in show}, "kpi_total": len(k)} if k else {}),
                     **({"kpi_missing": r["lack"]} if r.get("lack") else {}), **({"last": r["last"]} if r.get("last") else {}),
                     **({"compare": _compare(doc["confirm"]["kpis"], k)} if doc.get("confirm") and k else {})})
    note = []
    if any(r["state"] == "done" and not r.get("kpis") for r in runs) and not ev.get("campaign_id"):
        note.append("캠페인 없이 낸 해석은 기준별 KPI 가 비어 있다 — 기준값을 둔 campaign_id 로 다시 낸다(수치는 report_id 의 리포트에 있다)")
    if any(r.get("lack") for r in runs):
        note.append("연구의 목적 · 제약 KPI 가 결과에 없어 원장에 적지 않았다 — 캠페인의 기준 이름(<축>_part<N> 등)과 연구의 KPI 이름을 맞춘다")
    return {**head, "total": len(runs), "rows": rows, "next_cursor": nxt, **({"note": note} if note else {})}
