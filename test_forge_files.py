# 부품 앱의 파일 고르기 · 풀기(forge_files.py) 시험 — 주소 막이 · 종류 판정 · zip 에서 필요한 것만 · 상한
from __future__ import annotations

import io
import json
import re
import zipfile

import pytest

import forge_files as ff

STEP = b"ISO-10303-21;\nHEADER;\nENDSEC;\n"
DECK = b"$ made by BatteryForge\n*KEYWORD\n*NODE\n1,0.,0.,0.\n*END\n"


def incs(f):
    f.seek(0)
    got = [m.decode() for m in re.findall(rb"^\*INCLUDE\s*\n(\S+)", f.read(), re.M)]
    f.seek(0)
    return got


def zipped(**files):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        for n, d in files.items():
            z.writestr(n, d)
    b.seek(0)
    return b


@pytest.mark.parametrize("raw, want", [
    ("/batteryforge/api/jobs/ab12/files/deck/cell.k", "/api/jobs/ab12/files/deck/cell.k"),
    ("GET /batteryforge/api/jobs/ab12/bundle", "/api/jobs/ab12/bundle"),
    ("https://portal.example/batteryforge/api/records/VC-1/deck?version=1&level=L2", "/api/records/VC-1/deck?version=1&level=L2"),
    ("/api/files/abc", "/api/files/abc"),
    ("/batteryforge/api/items/1/files/%ED%8C%8C%EC%9D%BC.step", "/api/items/1/files/%ED%8C%8C%EC%9D%BC.step"),
    ("GET /batteryforge/api/jobs/ab12/bundle. 파일 전부와 report.json, 만든 조건 input.json의 zip입니다.", "/api/jobs/ab12/bundle"),
    ("GET /batteryforge/api/jobs/ab12/bundle (zip). 자격은 upload_instructions와 같습니다.", "/api/jobs/ab12/bundle"),
    ("/batteryforge/api/jobs/ab12/files/폰 덱, v2 (안 A).k", "/api/jobs/ab12/files/폰 덱, v2 (안 A).k"),
])
def test_앱의_도구가_준_주소를_그대로_받는다(raw, want):
    assert ff.app_path("batteryforge", raw) == want


@pytest.mark.parametrize("raw", [
    "", None, "/thermalforge/api/records/x/step", "/batteryforge/mcp/", "/batteryforge/api/../mcp/", "/batteryforge/api/%2e%2e/mcp", "/batteryforge/api//x",
    "/batteryforge/api/jobs/a/files/<파일 이름>", "/batteryforge/api/x\\..\\y", "/batteryforge/api/x%0d%0ay", "http://evil.example/other"])
def test_다른_앱이나_api_밖은_거절한다(raw):
    with pytest.raises(ff.Bad):
        ff.app_path("batteryforge", raw)


def test_받은_이름은_머리가_먼저다():
    p = "/api/items/1/revisions/1/step"
    assert ff.told_name("attachment; filename*=UTF-8''%EA%B3%B5%EA%B0%9C_v1.step", p) == "공개_v1.step"
    assert ff.told_name('attachment; filename="VC-0001_v1_L0.zip"', p) == "VC-0001_v1_L0.zip"
    assert ff.told_name("", "/api/jobs/a/files/deck/c%20d.k?download=true") == "c d.k"
    assert ff.told_name('attachment; filename="../../etc/x.k"', p) == "x.k"


def test_종류는_내용으로_가린다():
    k = lambda b: ff.kind_of(io.BytesIO(b))  # noqa: E731
    assert k(STEP) == "step" and k(DECK) == "deck" and k(zipped(a="1").getvalue()) == "zip"
    assert k(b"\xef\xbb\xbf*KEYWORD\n") == "deck" and k(b"$ x\n" * 9000 + b"*KEYWORD\n") == "deck", "BOM · 긴 머리 주석"
    assert k(b'{"detail": "x"}') is None and k(b"") is None and k(b"<html>") is None and k(b"1,2,3\n*NODE\n") is None


def test_묶음에서_STEP_만_푼다():
    tmps = []
    got, left = ff.unpack(zipped(**{"cad/cell.step": STEP, "main.k": DECK, "input.json": "{}"}), "step", tmps, incs)
    assert [(g["name"], g["bytes"]) for g in got] == [("cad/cell.step", len(STEP))] and got[0]["file"].read() == STEP
    assert left == ["main.k", "input.json"]


def test_덱이_부르는_파일은_확장자가_달라도_데려온다():
    main = b"*KEYWORD\n*INCLUDE\nmat/curve.inc\n*INCLUDE\nold.k\n*END\n"
    z = zipped(**{"deck/main.k": main, "deck/mat/curve.inc": "*DEFINE_CURVE\n", "deck/README.txt": "x", "input.json": "{}"})
    got, left = ff.unpack(z, "deck", [], incs)
    assert [g["name"] for g in got] == ["deck/main.k", "deck/mat/curve.inc"] and left == ["deck/README.txt", "input.json"]
    assert ff.lost_includes([g["name"] for g in got], got, incs) == ["deck/main.k → old.k"]


@pytest.mark.parametrize("name", ["../x.k", "/etc/x.k", "C:/x.k", "a/../../x.k"])
def test_폴더_밖을_가리키는_묶음은_거절한다(name):
    with pytest.raises(ff.Bad):
        ff.unpack(zipped(**{name: DECK}), "deck", [], incs)


def test_상한은_적힌_크기가_아니라_푼_바이트로_막는다(monkeypatch):
    monkeypatch.setattr(ff, "FILE_MAX", 1000)
    with pytest.raises(ff.Bad, match="크기 상한"):
        ff.unpack(zipped(**{"big.k": b"*KEYWORD\n" + b"0" * 5000}), "deck", [], incs)
    monkeypatch.setattr(ff, "FILE_MAX", 10000)
    monkeypatch.setattr(ff, "TOTAL_MAX", 8000)
    with pytest.raises(ff.Bad, match="크기 상한"):
        ff.unpack(zipped(**{f"{i}.k": b"*KEYWORD\n" + b"0" * 5000 for i in range(2)}), "deck", [], incs)
    monkeypatch.setattr(ff, "FILES_MAX", 1)
    with pytest.raises(ff.Bad, match="1개를 넘는다"):
        ff.unpack(zipped(**{"a.k": DECK, "b.k": DECK}), "deck", [], incs)


def test_깨진_묶음은_까닭을_말한다():
    whole = zipped(**{"a.k": DECK * 50}).getvalue()
    with pytest.raises(ff.Bad, match="열지 못했다"):
        ff.unpack(io.BytesIO(whole[:60]), "deck", [], incs)
    at = whole.index(b"a.k") + 8
    with pytest.raises(ff.Bad, match="풀지 못했다"):
        ff.unpack(io.BytesIO(whole[:at] + bytes([whole[at] ^ 0xFF, whole[at + 1] ^ 0xFF]) + whole[at + 2:]), "deck", [], incs)


def test_압축이_깨진_파일도_까닭을_말한다():
    whole = zipped(**{"a.k": bytes(range(256)) * 400}).getvalue()
    for at in range(33, 200, 7):                    # 압축 자료가 깨지면 zlib.error, 남으면 CRC 어긋남 — 둘 다 같은 말로 거절한다
        with pytest.raises(ff.Bad, match="풀지 못했다"):
            ff.unpack(io.BytesIO(whole[:at] + b"\xff\xff\xff" + whole[at + 3:]), "deck", [], incs)


def test_여러_STEP_은_zip_하나로_묶는다():
    files = [{"name": n, "file": io.BytesIO(STEP + n.encode())} for n in ("a.step", "sub/b.step")]
    with zipfile.ZipFile(ff.pack(files, [])) as z:
        assert z.namelist() == ["a.step", "sub/b.step"] and z.read("sub/b.step") == STEP + b"sub/b.step"
    assert files[0]["file"].read() == STEP + b"a.step", "보낸 뒤에도 처음부터 읽힌다"


def design(**top):
    return json.dumps({"from": [{"platform": "batteryforge", "item": "b_1", "pad": "x" * 9}], **top, "schema": "design/1"}).encode()


def test_배포_정보는_같은_이름의_덱과_함께만_온다():
    z = zipped(**{"a/main.k": DECK, "a/main.design.json": design(), "a/b.k": DECK, "a/b.k.design.json": design(), "design.json": design(), "x.design.json": design()})
    got, left = ff.unpack(z, "deck", [], incs)
    assert [g["name"] for g in got] == ["a/main.k", "a/b.k", "a/main.design.json", "a/b.k.design.json"] and left == ["design.json", "x.design.json"]
    got, left = ff.unpack(zipped(**{"c.step": STEP, "c.design.json": design(pad="y" * ff.DESIGN_MAX)}), "step", [], incs)
    assert [g["name"] for g in got] == ["c.step"] and left == ["c.design.json"], "너무 큰 것은 두고 온다"


def test_배포_정보는_파일_수_상한에_들지_않는다(monkeypatch):
    monkeypatch.setattr(ff, "FILES_MAX", 2)
    got, _left = ff.unpack(zipped(**{f"{n}{e}": b for n in "ab" for e, b in ((".k", DECK), (".design.json", design()))}), "deck", [], incs)
    assert len(got) == 4


def test_배포_정보인지는_칸이_뒤에_있어도_안다():
    long = design(note="n" * ff.HEAD * 2)
    assert ff.kind_of(io.BytesIO(long)) == "design" and ff.kind_of(io.BytesIO(b'\xef\xbb\xbf {"schema": "setconfig/1"}')) is None
    assert ff.design_doc(b"\xef\xbb\xbf" + design())["from"][0]["item"] == "b_1"


def test_배포_정보의_지문은_첫_파일로_보고_모은_줄은_같은_것을_한_번만_적는다():
    doc = ff.design_doc(design(deck={"files": [{"file": "a.k", "sha256": "AB"}, {"file": "b.k", "sha256": "cd"}]}))
    assert ff.design_fits(doc, {"ab"}) and not ff.design_fits(doc, {"cd"}) and ff.design_fits(ff.design_doc(design()), {"zz"}), "지문이 없으면 이름으로만 이은 것이다"
    assert not ff.design_fits({"from": [], "deck": {"files": ["x"]}}, {"ab"})
    both = ff.design_join([doc, ff.design_doc(design())])
    assert len(both["from"]) == 1 and set(both) == {"schema", "from"}
    raw = ff.design_bytes(both, "dir/a.k", "ab")
    assert raw == ff.design_bytes(both, "dir/a.k", "ab") and json.loads(raw)["deck"] == {"files": [{"file": "a.k", "sha256": "ab"}]}


@pytest.mark.parametrize("raw", [b"", b"[]", b"{", b"\xff", b'{"schema": "design/2", "from": []}', b'{"schema": "design/1"}', b'{"schema": "design/1", "from": [1]}'])
def test_꼴이_아닌_배포_정보는_까닭을_말한다(raw):
    with pytest.raises(ff.Bad, match="design/1 꼴이 아니다"):
        ff.design_doc(raw)
