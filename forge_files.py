# 부품 앱(Forge)이 내준 파일에서 STEP · 해석 덱을 골라 임시 파일로 푸는 일(HWAXPortal docs/forge-transfer)
"""게이트웨이 도구 forge_step_to_step_forge · forge_deck_to_dynaforge 가 쓴다. 앱을 부르는 일은 gateway.py 가 하고 여기는 주소와 파일만 본다.

  · 주소는 앱의 도구가 알려 준 글자를 받는다(`/<앱>/api/…`). 다른 앱 · /api/ 밖 · `..` 는 거절한다.
  · 종류는 이름이 아니라 내용으로 가린다. zip 이면 필요한 파일만 풀고, 두고 온 파일의 이름을 말한다.
  · 틀리면 Bad 를 던진다 — 하나라도 못 풀면 아무것도 보내지 않는다.

이 모듈은 표준 라이브러리만 읽는다(게이트웨이 모듈을 읽지 않는다 — 시험이 따로 돈다).
"""
from __future__ import annotations

import hashlib
import posixpath
import re
import tempfile
import zipfile
import zlib
from urllib.parse import unquote, urlsplit

# 내려받을 STEP · 덱 주소가 있는 부품 앱. 게이트웨이 백엔드 키 = 포털 시스템 이름 = 주소의 첫 마디. DropForge 는 내주는 파일이 없어 없다
FORGES = {"packageforge": "PackageForge", "interconnectforge": "InterconnectForge", "thermalforge": "ThermalForge",
          "magneticsforge": "MagneticsForge", "batteryforge": "BatteryForge", "pcbforge": "PCBForge"}
FILE_MAX = 512 * 1024 * 1024
TOTAL_MAX = 2 * 1024 * 1024 * 1024
FILES_MAX = 200
ZIP_ENTRIES_MAX = 5000
HEAD = 256 * 1024                   # 덱의 첫 키워드를 찾는 앞부분 — 머리 주석이 긴 덱이 있다
STEP_EXT = (".step", ".stp")
DECK_EXT = (".k", ".key", ".dyn")
CHUNK = 1 << 20


class Bad(Exception):
    """이 파일 · 주소로는 보낼 수 없다 — (까닭, 자세히)."""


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
    """받은 바이트의 종류 — zip · step · deck, 모르면 None. 파일은 처음으로 되감는다."""
    f.seek(0)
    head = f.read(HEAD)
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
        if len(taken) >= FILES_MAX:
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
        if want == "deck":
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
