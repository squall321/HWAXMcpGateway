# DynaForge 서비스 kr_ PAT 를 만료 전에 미리 다시 받는지 — provision-config.sh 의 남은 날 읽기와 재발급 판단을 원문에서 떼어 가짜 서버로 본다
"""dev 에서 08-17 에 받은 서비스 kr_ PAT 가 11-15 에 만료돼 11-29 부터 서비스 호출이 전량 401 이었다(재발급은 '죽었을 때만' 이었다).
남은 날을 그 토큰의 자기 토큰 목록(GET /api/v1/me/tokens)에서 읽고, KOORM_RENEW_DAYS 안쪽이면 미리 다시 받는다."""
import datetime as dt
import json
import re
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
SRC = (HERE / "provision-config.sh").read_text(encoding="utf-8")
TOK = "kr_abcdefgh" + "x" * 34          # 앞 12자 'kr_abcdefghx' 가 token_prefix


def _func(name: str) -> str:
    return re.search(rf"\n({name}\(\) \{{.*?\n\}})\n", SRC, re.S).group(1)


RENEW_LINE = re.search(r"\nKOORM_RENEW_DAYS=(\d+)\n", SRC).group(0).strip()
DECIDE = re.search(r"\n(    _koorm_keep=0\n.*?\n      rm -f /tmp/koormint\.\$\$\.err\n    fi\n)", SRC, re.S).group(1)


def _iso(days: float) -> str:
    return (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=days)).isoformat()


@pytest.fixture
def fake_dyna():
    """GET /api/v1/me/tokens 에 state['body'](또는 state['code'] 만)로 답하는 가짜 DynaForge."""
    state = {"code": 200, "body": None, "auth": []}

    class H(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            state["auth"].append(self.headers.get("Authorization"))
            raw = b"" if state["body"] is None else json.dumps(state["body"]).encode()
            self.send_response(state["code"])
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    state["base"] = f"http://127.0.0.1:{srv.server_address[1]}"
    yield state
    srv.shutdown()


def _days_left(base: str, tok: str = TOK) -> str:
    script = f"{_func('koorm_token_days_left')}\nkoorm_token_days_left \"$1\"\n"
    r = subprocess.run(["bash", "-c", script, "_", tok], env={"KOORM_BASE": base, "PATH": "/usr/bin:/bin"},
                       capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    return r.stdout.strip()


def _rows(*rows):
    return {"success": True, "data": list(rows), "message": None, "errors": None}


def test_남은_날은_앞_12자가_같은_살아_있는_줄에서_센다(fake_dyna):
    fake_dyna["body"] = _rows(
        {"id": 1, "token_prefix": TOK[:12], "expires_at": _iso(-3), "revoked_at": _iso(-5)},   # 같은 앞자리라도 회수된 줄은 아니다
        {"id": 2, "token_prefix": "kr_zzzzzzzzz", "expires_at": _iso(400), "revoked_at": None},  # 남의 토큰
        {"id": 3, "token_prefix": TOK[:12], "expires_at": _iso(10.04), "revoked_at": None},
    )
    assert _days_left(fake_dyna["base"]) == "10"
    assert fake_dyna["auth"] == [f"Bearer {TOK}"], "그 토큰 자신으로 자기 목록을 읽는다"


def test_만료_없음은_none_못_읽으면_빈_값(fake_dyna):
    fake_dyna["body"] = _rows({"id": 3, "token_prefix": TOK[:12], "expires_at": None, "revoked_at": None})
    assert _days_left(fake_dyna["base"]) == "none"
    fake_dyna["body"] = _rows({"id": 2, "token_prefix": "kr_zzzzzzzzz", "expires_at": _iso(5), "revoked_at": None})
    assert _days_left(fake_dyna["base"]) == "", "맞는 줄이 없으면 모른다 — 지어내지 않는다"
    fake_dyna["code"], fake_dyna["body"] = 404, None
    assert _days_left(fake_dyna["base"]) == "", "목록 창구가 없는 판"
    assert _days_left("http://127.0.0.1:9") == "", "닿지 않음"
    assert _days_left(fake_dyna["base"], "") == ""


def _decide(alive: bool, left: str, mint: str, tok: str = TOK) -> tuple[str, str]:
    """재발급 판단 블록을 그대로 돌린다 — 살아 있음 · 남은 날 · 발급은 가짜. → (출력, 끝의 KOORM_MCP_TOKEN)."""
    script = "\n".join([
        RENEW_LINE,
        f"koorm_token_alive() {{ return {0 if alive else 1}; }}",
        f"koorm_token_days_left() {{ printf '%s' '{left}'; }}",
        f"mint_koorm() {{ printf '%s' '{mint}'; [ -n '{mint}' ]; }}",
        f"KOORM_MCP_TOKEN='{tok}'; _koorm_up=0",
        DECIDE,
        'echo "TOKEN=$KOORM_MCP_TOKEN UP=$_koorm_up"',
    ])
    r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    out = r.stdout
    return out, out.rsplit("TOKEN=", 1)[1].split()[0]


def test_만료가_가까우면_살아_있어도_미리_다시_받는다():
    out, tok = _decide(alive=True, left="5", mint="kr_new")
    assert "5일 뒤 만료 — 미리 다시 받는다" in out and tok == "kr_new"
    assert "만료·취소됨" not in out, "살아 있는 토큰을 죽었다고 말하지 않는다"


def test_넉넉하거나_만료를_모르거나_만료가_없으면_그대로_둔다():
    for left, word in (("40", "남은 40일"), ("", "만료 시각은 못 읽음"), ("none", "만료 없음")):
        out, tok = _decide(alive=True, left=left, mint="kr_new")
        assert word in out and tok == TOK and "자동 발급" not in out, left


def test_경계는_RENEW_DAYS_안쪽만():
    days = int(RENEW_LINE.split("=")[1])
    assert _decide(alive=True, left=str(days), mint="kr_new")[1] == TOK
    assert _decide(alive=True, left=str(days - 1), mint="kr_new")[1] == "kr_new"


def test_미리_다시_받기가_실패하면_살아_있는_토큰을_지키고_그렇게_말한다():
    out, tok = _decide(alive=True, left="3", mint="")
    assert tok == TOK and "미리 다시 받기 실패 — 기존 것을 그대로 둔다(3일 뒤 만료" in out
    assert "호출 시 인증 실패" not in out


def test_죽은_토큰은_종전대로_다시_받고_실패면_그렇게_말한다():
    out, tok = _decide(alive=False, left="", mint="kr_new")
    assert "만료·취소됨" in out and tok == "kr_new"
    out, tok = _decide(alive=False, left="", mint="")
    assert "호출 시 인증 실패" in out and tok == TOK
