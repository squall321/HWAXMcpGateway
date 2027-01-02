# 부품 앱(Forge)이 내준 파일에서 STEP · 해석 덱을 골라 임시 파일로 푸는 일(HWAXPortal docs/forge-transfer)
"""게이트웨이 도구 forge_step_to_step_forge · forge_deck_to_dynaforge · step_forge_set_to_dynaforge · step_forge_approved_model_to_dynaforge 가 쓴다. 앱을 부르는 일은 gateway.py 가 하고 여기는
주소와 파일만 본다.

  · 주소는 앱의 도구가 알려 준 글자를 받는다(`/<앱>/api/…`). 다른 앱 · /api/ 밖 · `..` 는 거절한다.
  · 종류는 이름이 아니라 내용으로 가린다. zip 이면 필요한 파일만 풀고, 두고 온 파일의 이름을 말한다.
  · 틀리면 Bad 를 던진다 — 하나라도 못 풀면 아무것도 보내지 않는다.

이 모듈은 표준 라이브러리만 읽는다(게이트웨이 모듈을 읽지 않는다 — 시험이 따로 돈다).
"""
from __future__ import annotations

import hashlib
import json
import posixpath
import re
import tempfile
import zipfile
import zlib
from urllib.parse import unquote, urlsplit

# 내려받을 STEP · 덱 주소가 있는 부품 앱. 게이트웨이 백엔드 키 = 포털 시스템 이름 = 주소의 첫 마디. DropForge 는 내주는 파일이 없어 없다
FORGES = {"packageforge": "PackageForge", "interconnectforge": "InterconnectForge", "thermalforge": "ThermalForge",
          "magneticsforge": "MagneticsForge", "batteryforge": "BatteryForge", "pcbforge": "PCBForge",
          # 뒤에 더해진 앱 여섯 — 등록한 단품의 모양을 /api/refs/<번호>/shape.step 으로 내준다
          "displayforge": "DisplayForge", "cameraforge": "CameraForge", "actuatorforge": "ActuatorForge",
          "speakerforge": "SpeakerForge", "sensorforge": "SensorForge", "shieldingforge": "ShieldingForge"}
FILE_MAX = 512 * 1024 * 1024
TOTAL_MAX = 2 * 1024 * 1024 * 1024
FILES_MAX = 200
ZIP_ENTRIES_MAX = 5000
HEAD = 256 * 1024                   # 덱의 첫 키워드를 찾는 앞부분 — 머리 주석이 긴 덱이 있다
STEP_EXT = (".step", ".stp")
DECK_EXT = (".k", ".key", ".dyn")
CHUNK = 1 << 20
# 세트의 구성과 상세 묶음(HWAXPortal docs/forge-cad/contract.md) — 받는 DynaForge 의 상한과 같은 값
SET_CONFIG_MAX = 4 * 1024 * 1024
SET_BUNDLES_TOTAL = 1000 * 1024 * 1024
SET_BUNDLES_MAX = 200
SET_DOC_MAX = 8 * 1024 * 1024
# 배포 정보 design/1 — 어느 과제의 어느 차수로 만든 것인지. 덱과 모양 옆에 두는 글이다(HWAXPortal docs/forge-intake/contract.md 9절)
DESIGN_EXT = ".design.json"
DESIGN_MAX = 1024 * 1024
DESIGN_LINES = 200
# 승인한 모델(HWAXPortal docs/forge-cad/approved-model.md) — 덱은 FILE_MAX. 셋 다 받는 DynaForge 의 상한과 같은 값
RECEIPT_MAX = 1024 * 1024
MODEL_MAX = 32 * 1024 * 1024


class Bad(Exception):
    """이 파일 · 주소로는 보낼 수 없다 — (까닭, 자세히)."""


def is_design(name: str) -> bool:
    return name.lower().endswith(DESIGN_EXT)


def beside(name: str) -> tuple[str, str]:
    """그 덱 · 모양 옆에 두는 배포 정보의 이름 — phone.k 면 phone.design.json, 그다음 phone.k.design.json."""
    return posixpath.splitext(name)[0] + DESIGN_EXT, name + DESIGN_EXT


def design_doc(raw: bytes) -> dict:
    """design/1 글 → 표. 쓸 수 없으면 Bad(까닭) — 부른 쪽은 덱만 옮기고 그 까닭을 답에 적는다."""
    if len(raw) > DESIGN_MAX:
        raise Bad("배포 정보 파일이 1 MB를 넘는다")
    try:
        doc = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        doc = None
    if not isinstance(doc, dict) or doc.get("schema") != "design/1" or not isinstance(doc.get("from"), list) or not all(isinstance(x, dict) for x in doc["from"]):
        raise Bad("배포 정보 파일이 design/1 꼴이 아니다")
    if len(doc["from"]) > DESIGN_LINES:
        raise Bad(f"배포 정보가 {len(doc['from'])}줄이다 — {DESIGN_LINES}줄까지 싣는다")
    return doc


def design_fits(doc: dict, shas: set[str]) -> bool:
    """이 배포 정보가 지금 옮기는 파일의 것인가 — 적힌 첫 지문(주 덱 · 모양)으로 본다. 지문을 적지 않았으면 이름으로만 이은 것이라 True 다."""
    at = next((doc[k] for k in ("deck", "shape") if isinstance(doc.get(k), dict)), None)
    rows = at.get("files") if at is not None else None
    if not isinstance(rows, list) or not rows:
        return True
    return isinstance(rows[0], dict) and str(rows[0].get("sha256") or "").lower() in shas


def design_join(docs: list[dict]) -> dict:
    """요청에 함께 싣는 design/1 하나 — 줄을 차례로 모으고 같은 줄은 한 번만. 묶음과 한 요청에 가므로 지문 칸은 적지 않는다."""
    once = {json.dumps(x, ensure_ascii=False, sort_keys=True): x for d in docs for x in d["from"]}
    return {"schema": "design/1", "from": list(once.values())}


def design_bytes(doc: dict, name: str = "", sha256: str = "") -> bytes:
    """design/1 → 파일 바이트. name 과 sha256 을 주면 옆 파일의 지문(deck.files)을 적는다. 같은 내용이면 늘 같은 바이트다."""
    out = {"schema": "design/1", **({"deck": {"files": [{"file": posixpath.basename(name), "sha256": sha256}]}} if name else {}), "from": doc["from"]}
    return json.dumps(out, ensure_ascii=False, sort_keys=True).encode()


def app_path(app: str, raw) -> str:
    """앱의 도구가 준 주소 → 그 앱 안의 경로와 물음(`/api/…?…`)."""
    s = re.sub(r"^GET\s+", "", str(raw or "").strip(), flags=re.I)
    s = re.split(r"\s+\((?:zip|JSON)\)|[.,]\s+(?=[가-힣])", s, maxsplit=1)[0]      # 앱이 주소 뒤에 붙여 적는 설명(「…/bundle (zip). 자격은 …」)은 주소가 아니다
    u = urlsplit(s)
    path = u.path
    if path.startswith(f"/{app}/"):
        path = path[len(app) + 1:]
    plain = unquote(path)
    if not path.startswith("/api/") or "\\" in plain or any(c in ("", ".", "..") for c in plain.split("/")[1:]) or re.search(r"[\x00-\x1f<>]", plain + unquote(u.query)):
        raise Bad(f"내려받기 주소 꼴이 아니다({s[:120]!r})", f"{FORGES[app]} 의 도구가 알려 준 주소를 그대로 준다 — /{app}/api/… 이고 <파일 이름> 자리는 실제 이름으로 채운다")
    return path + (f"?{u.query}" if u.query else "")


def told_name(disposition: str, path: str) -> str:
    """받은 파일의 이름 — Content-Disposition(filename* 먼저), 없으면 주소의 마지막 마디."""
    m = re.search(r"filename\*\s*=\s*(?:UTF-8|utf-8)''([^;]+)", disposition or "")
    name = unquote(m.group(1).strip()) if m else ""
    if not name:
        m = re.search(r'filename\s*=\s*"([^"]*)"|filename\s*=\s*([^;]+)', disposition or "")
        name = (m.group(1) if m and m.group(1) is not None else m.group(2) if m else "").strip()
    return posixpath.basename((name or unquote(urlsplit(path).path)).replace("\\", "/")) or "file"


def kind_of(f) -> str | None:
    """받은 바이트의 종류 — zip · step · deck · design(배포 정보), 모르면 None. 파일은 처음으로 되감는다."""
    f.seek(0)
    head = f.read(HEAD)
    if head.removeprefix(b"\xef\xbb\xbf").lstrip().startswith(b"{"):
        head += f.read(DESIGN_MAX)                       # schema 칸이 줄들 뒤에 있을 수 있다
        f.seek(0)
        return "design" if re.search(rb'"schema"\s*:\s*"design/1"', head) else None
    f.seek(0)
    if head.startswith(b"PK\x03\x04"):
        return "zip"
    if b"ISO-10303-21" in head[:1024]:
        return "step"
    for line in head.removeprefix(b"\xef\xbb\xbf").splitlines():
        if not line.strip() or line.startswith(b"$"):
            continue
        return "deck" if re.match(rb"\*[A-Za-z]", line) else None
    return None


def digest(f) -> tuple[int, str]:
    """(바이트, sha256) — 파일을 처음으로 되감는다."""
    f.seek(0)
    h, n = hashlib.sha256(), 0
    while chunk := f.read(CHUNK):
        h.update(chunk)
        n += len(chunk)
    f.seek(0)
    return n, h.hexdigest()


def _rel(name: str) -> str | None:
    """zip 안 이름 → 정규화한 상대 경로. 폴더 밖 · 절대 경로면 None."""
    s = name.replace("\\", "/")
    r = posixpath.normpath(s)
    return None if not s or s.startswith("/") or re.match(r"[A-Za-z]:", s) or r in (".", "..") or r.startswith("../") else r


def unpack(f, want: str, tmps: list, includes) -> tuple[list[dict], list[str]]:
    """zip 에서 want(step · deck)만 푼다 → ([{name, file, bytes, sha256}], 두고 온 이름들). 덱이면 *INCLUDE 가 가리키는 다른 확장자 파일도 데려온다.
    푼 파일 옆의 배포 정보(design/1)도 데려온다 — 1 MB 를 넘으면 두고 온다.
    includes(파일) — 그 덱의 *INCLUDE 이름들."""
    try:
        z = zipfile.ZipFile(f)
        infos = [i for i in z.infolist() if not i.is_dir()]
    except (zipfile.BadZipFile, NotImplementedError, OSError) as e:
        raise Bad("받은 zip 을 열지 못했다", str(e)[:200]) from None
    if len(infos) > ZIP_ENTRIES_MAX:
        raise Bad(f"zip 안의 파일이 {len(infos)}개다 — {ZIP_ENTRIES_MAX}개까지 푼다")
    named = {}
    for i in infos:
        rel = _rel(i.filename)
        if rel is None or rel in named:
            raise Bad(f"zip 안의 이름을 쓸 수 없다({i.filename[:80]!r})", "폴더 밖을 가리키거나 이름이 겹친다")
        named[rel] = i
    ext = STEP_EXT if want == "step" else DECK_EXT
    todo = [n for n in named if n.lower().endswith(ext)]
    taken, seen, total = [], set(todo), 0
    while todo:
        name = todo.pop(0)
        if not is_design(name) and sum(not is_design(x["name"]) for x in taken) >= FILES_MAX:
            raise Bad(f"옮길 파일이 {FILES_MAX}개를 넘는다", "묶음 대신 파일 주소를 골라 준다")
        out = tempfile.TemporaryFile()
        tmps.append(out)
        size = 0
        try:
            with z.open(named[name]) as src:
                while chunk := src.read(CHUNK):
                    size += len(chunk)
                    if size > FILE_MAX or total + size > TOTAL_MAX:         # 적힌 크기가 틀려도 실제 바이트로 막는다
                        raise Bad("크기 상한을 넘는다 — 하나도 보내지 않았다(파일마다 512 MB · 합 2 GB)")
                    out.write(chunk)
        except (zipfile.BadZipFile, zlib.error, RuntimeError, NotImplementedError, OSError, EOFError) as e:       # RuntimeError — 암호가 걸린 zip
            raise Bad(f"zip 안의 {name[:80]} 을 풀지 못했다", str(e)[:200]) from None
        total += size
        n, sha = digest(out)
        taken.append({"name": name, "file": out, "bytes": n, "sha256": sha})
        if name.lower().endswith(ext):
            side = next((s for s in beside(name) if s in named and s not in seen and named[s].file_size <= DESIGN_MAX), None)
            if side:
                seen.add(side)
                todo.append(side)
        if want == "deck" and not is_design(name):
            for inc in includes(out):
                rel = _rel(posixpath.join(posixpath.dirname(name), inc))
                for cand in (rel, _rel(inc)):
                    if cand in named and cand not in seen:
                        seen.add(cand)
                        todo.append(cand)
    return taken, [n for n in named if n not in seen]


def lost_includes(names: list[str], got: list[dict], includes) -> list[str]:
    """보낸 덱의 *INCLUDE 가운데 함께 가지 않은 것 — 「덱 → 이름」."""
    have, out = set(names), []
    for name, g in zip(names, got):
        if not name.lower().endswith(DECK_EXT):
            continue
        folder = posixpath.dirname(name)
        for inc in includes(g["file"]):
            if _rel(posixpath.join(folder, inc)) not in have and _rel(inc) not in have:
                out.append(f"{name} → {inc[:120]}")
    return out


def pack(files: list[dict], tmps: list):
    """여러 STEP 을 zip 하나로 — StepForge 는 새 과제에 파일 하나나 zip 하나를 받는다."""
    out = tempfile.TemporaryFile()
    tmps.append(out)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=1) as z:
        for x in files:
            x["file"].seek(0)
            with z.open(zipfile.ZipInfo(x["name"]), "w", force_zip64=True) as dst:
                while chunk := x["file"].read(CHUNK):
                    dst.write(chunk)
            x["file"].seek(0)
    out.seek(0)
    return out


def set_config(raw: bytes, project_id: str) -> tuple[dict, list[str]]:
    """구성 글 setconfig/1 → (구성, 켠 자리가 쓰는 묶음의 지문들 — 자리 차례, 같은 것은 한 번). moved · refit 은 원래 모양으로 짓는 자리라 묶음이 필요 없다."""
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        doc = None
    if not isinstance(doc, dict) or doc.get("schema") != "setconfig/1" or not isinstance(doc.get("slots"), list):
        raise Bad("StepForge 가 준 구성이 setconfig/1 꼴이 아니다", "받는 규격이 바뀌었으면 게이트웨이를 맞춘다")
    if str(doc.get("project") or "") != project_id:
        raise Bad("받은 구성이 다른 과제의 것이다", f"물은 과제 {project_id} · 구성의 과제 {str(doc.get('project'))[:64]}")
    want: dict[str, None] = {}
    for s in doc["slots"]:
        s = s if isinstance(s, dict) else {}
        if s.get("use") != "detail" or (s.get("status") or "ok") not in ("ok", "waiting"):
            continue
        sha = str((s.get("detail") or {}).get("sha256") or "").lower()
        if not re.fullmatch(r"[0-9a-f]{64}", sha):
            raise Bad(f"켠 자리에 묶음의 지문이 없다({str(s.get('slot'))[:120]})")
        want[sha] = None
    if len(want) > SET_BUNDLES_MAX:
        raise Bad(f"켠 자리의 묶음이 {len(want)}개다 — 한 번에 {SET_BUNDLES_MAX}개까지 넘긴다")
    return doc, list(want)


def check_bundle(f, sha: str) -> None:
    """상세 묶음 zip 의 지문(맨 위 setdetail.json 바이트의 sha256)이 구성에 적힌 것과 같은가. 나머지 칸과 조각의 지문은 DynaForge 가 본다."""
    try:
        with zipfile.ZipFile(f) as z, z.open("setdetail.json") as src:
            raw = src.read(SET_DOC_MAX + 1)
    except (zipfile.BadZipFile, zlib.error, KeyError, RuntimeError, NotImplementedError, OSError, EOFError) as e:
        raise Bad(f"상세 묶음 {sha[:12]} 을 열지 못했다", str(e)[:200]) from None
    if len(raw) > SET_DOC_MAX:
        raise Bad(f"상세 묶음 {sha[:12]} 의 setdetail.json 이 {SET_DOC_MAX // 1024 ** 2} MB 를 넘는다")
    if (got := hashlib.sha256(raw).hexdigest()) != sha:
        raise Bad("상세 묶음의 지문이 구성에 적힌 것과 다르다 — 하나도 보내지 않았다", f"받은 {got[:16]}… · 구성 {sha[:16]}…")
    f.seek(0)


def receipt(raw: bytes, review_id: str, sha: str) -> dict:
    """원장이 준 cadreceipt/1 이 물은 모델의 것인가. targets 의 내용은 DynaForge 가 덱과 대조한다."""
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        doc = None
    if not isinstance(doc, dict) or doc.get("schema") != "cadreceipt/1" or not isinstance(doc.get("targets"), dict) or not doc["targets"]:
        raise Bad("StepForge 가 준 승인 기록이 cadreceipt/1 꼴이 아니다", "받는 규격이 바뀌었으면 게이트웨이를 맞춘다")
    if doc.get("review_id") != review_id or doc.get("approved_sha256") != sha:
        raise Bad("받은 승인 기록이 다른 모델의 것이다 — 하나도 보내지 않았다")
    if not re.fullmatch(r"[0-9a-f]{64}", str(doc.get("deck_sha256"))):
        raise Bad("승인 기록에 덱의 지문이 없다")
    return doc


def same_digest(what: str, got: str, want: str) -> None:
    if got != want:
        raise Bad(f"받은 {what}의 지문이 승인 기록과 다르다 — 하나도 보내지 않았다", f"받은 {got[:16]}… · 승인 {want[:16]}…")
