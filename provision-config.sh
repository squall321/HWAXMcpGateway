#!/usr/bin/env bash
# fresh 서버 1회 프로비저닝 — gateway_config.json + 에이전트 mcp_servers.json 자동 생성.
#
# 하는 일 (전부 이 박스 로컬에서, 네트워크 불필요):
#   1) GW_TOKEN 생성 (openssl rand -hex 32)
#   2) SignalForge 형제 레포의 .env 에서 SF_MCP_TOKEN(MCP)·API_KEY(REST) 읽기
#   3) mxwp_api 인스턴스 안에서 mxwp_ 서비스 토큰 2개(MCP용·REST용) 발급
#      (앱의 _gen_token/hash_password 를 그대로 import — 포맷/해시가 앱과 항상 일치)
#   4) gateway_config.json 작성(chmod 600) + HWAXAgentServer/mcp_servers.json 작성
#   5) ReportArchive 백엔드: RAT_TOKEN 환경변수가 있으면 포함, 없으면 생략(그 백엔드만 빠짐)
#      워크스페이스 슬러그는 RA_WORKSPACE_SLUG > 기존 config 값 > "dev" 순으로 정한다
#      (예전엔 "dev" 하드코딩이라 --force 마다 운영 박스 값을 덮어썼다).
#
# 백엔드 주소는 전부 오버라이드 가능하다 — 서비스가 다른 서버로 빠질 수 있기 때문이다.
# 우선순위는 env > 기존 config(.bak) > 같은 박스 localhost 기본값이다. env 를 안 쓰더라도
# 손으로 바꿔 둔 주소는 --force 재생성에서 보존된다.
# ⚠ 단 **자기 .env 에 포트를 선언하는 형제 서비스**(지금은 SignalForge MCP_PORT)는 그 선언이
#   로컬 .bak 을 이긴다(provision_urls.py). 기본값이 한 번 박히면 .bak 이 그 틀린 값을 영원히
#   물려받았다 — cae00 은 8008 인데 8013 이 박혀 signalforge 가 09-18 부터 DOWN 이었다.
#   .bak 이 원격 호스트를 가리키면(사람이 옮긴 것) 그대로 둔다. update-all 이 같은 판정으로
#   드리프트를 찾아 이 스크립트를 --force 로 다시 부른다.
#   RA_MCP_URL   SF_MCP_URL   MXWP_MCP_URL   AIDH_MCP_URL      (MCP 엔드포인트)
#   SF_REST_BASE MXWP_REST_BASE AIDH_REST_BASE                 (REST 베이스)
#   HEAX_MCP_SERVERS_URL / HEAX_MCP_BASE                       (heax registry — 기존부터 있던 손잡이)
#   6) ODB 자동화 허브: ODB_HUB_TOKEN 과 주소(ODB_HUB_BASE > 직전 config)가 있으면 odb-hub 백엔드 포함(cae00 에서만 도달하는 사내 서버).
#      기본 주소는 없다 — 사내 주소를 이 파일에 적지 않는다. 토큰만 있고 주소를 모르면 만들지 않고 켜는 법을 찍는다.
#   7) AI Ready Portal(ARP): ARP_BASE 와 ARP_TOKEN 이 둘 다 있으면 arp 백엔드 포함(cae00 전용 사내 서버).
#      ARP 는 2026-10-01 인증을 켰다(/api/auth/me enabled:true) — 토큰이 없으면 이 백엔드만 빠진다(ODB_HUB_TOKEN 과 같다).
#      둘 다 env > 직전 config 다. 한쪽만 있으면 '켜려면' 과 함께 생략을 찍는다 — 주소만 있을 때도, 토큰만 있을 때도.
#      ⚠ 주소가 직전 config 에만 있던 박스는 항목이 빠지면서 주소도 사라진다(그때 찍어 준다). ARP_BASE 도 provision.env 에 둔다.
#      주의 — 게이트웨이는 "url" 키가 있는 항목만 백엔드로 읽는다(gateway.py:42). mcp-remote 의
#      {"command":"npx","args":[...]} 형식을 넣으면 에러 없이 조용히 무시되므로 url 형식으로 쓴다.
#   8) 사람별 위임(ste 방식, heax_registry.per_user_sso): STE_SSO_SECRET · RA_SSO_SECRET(+RA_SSO_URL) ·
#      TESTSCOPE_SSO_SECRET(+TESTSCOPE_SSO_URL, 기본 주소 없음). 비밀이 없는 실행은 직전 값을 이어받는다 —
#      끄는 것은 PER_USER_SSO_OFF(update-all 이 infra/.env 의 빈 RA·TestScope 비밀을 보고 넘긴다)로만.
#      그 밖의 앱은 이 파일을 고치지 않고 붙인다 — PER_USER_SSO_APPS="<per_user 키>:<ENV 접두> …"
#      (예: "newapp:NEWAPP" → NEWAPP_SSO_SECRET · NEWAPP_SSO_URL, 기본 주소 없음 · NEWAPP_SSO_CLIENT 는 발급 요청의 클라이언트 이름 —
#      비면 gateway, 한 발급처에 위임이 둘 이상이면 갈라 적는다). PER_USER_SSO_OFF 로도 꺼진다 —
#      쌍을 남기고 비밀을 비웠든, 쌍째 지웠든(순회가 쓴 항목의 managed_by 표지로 가린다). 어느 쪽이든 **이름이 와야** 꺼진다 —
#      목록이 비었다고 스스로 지우지 않는다. 넘기는 쪽은 provision.env 를 읽은 호출자다(update-all, 손으로는 PER_USER_SSO_OFF=<키>).
#      heax-hub 밖에서 도는 앱(MatNexus 처럼 다른 조직 서버)은 <접두>_MCP_URL 을 더 적으면 MCP 백엔드도 같은 키로 붙는다
#      (서비스 토큰 없음 — 사람별 호출은 그 위임으로. 주소가 없는 실행은 직전 config 의 백엔드를 그대로 둔다).
#      DynaForge(kooremapper_mcp) 위임은 env 가 아니라 KooRemapper .env 의 게이트웨이 비밀로 생긴다 — KOORM_SEND_PLAT=1 이면 그 위임 호출에
#      호출자의 plat: 권한을 서명과 함께 싣는다(0 이면 끔, 안 적으면 직전 config). 일반 앱의 <접두>_SEND_PLAT 과 한 곳이 다르다 — 그것은
#      그 앱의 비밀이 있는 실행에서만 읽히고, 이것은 비밀 없이 항목째 이어받은 실행에도 먹는다.
#   9) TestScope: TESTSCOPE_MCP_URL(> 직전 config 주소)이 있으면 testscope 백엔드(서비스 토큰 없음).
#      사람별 호출은 RA 처럼 두 방식 중 하나다 — 기본은 사람이 포털 '개인 토큰 › 외부 연결' 에 등록한
#      TestScope 토큰(게이트웨이 PORTAL_CONN_BACKENDS), TESTSCOPE_SSO_SECRET 이 있으면 8)의 위임(게이트웨이에서 먼저 탄다).
#      기본 호스트가 없어 주소를 모르면 만들지 않는다.
#  10) SmartTwinMCP: SMARTTWIN_MCP_URL(> 직전 config 의 **기본값이 아닌** 주소)이 있으면 smart-twin-mcp 백엔드.
#      예전처럼 같은 박스 기본 주소로 무조건 등재하지 않는다 — 띄운 적 없는 박스에서 가짜 DOWN 이 남았다.
#      같은 박스에서 쓰는 곳(dev)도 provision.env 에 SMARTTWIN_MCP_URL=http://127.0.0.1:5013/mcp 를 적는다.
#  11) StepForge 단언 쓰기: STEPFORGE_SSO_SECRET(StepForge secrets.env 의 STEPFORGE_SSO_SECRET 과 같은 값 — STEPFORGE_GATEWAY_SECRET 과는 따로,
#      + STEPFORGE_SSO_URL — 기본은
#      <HEAX_MCP_BASE>/apps/step_forge/api/auth/sso)이 있으면 heax_registry.rest_sso.step_forge 와 rest.step-forge 의 delegate · write_paths.
#      per_user_sso 와 따로 둔다(StepForge MCP 길은 공유 세션 그대로 — HWAXPortal docs/core-link CK-3). 비밀이 없는 실행은 직전 항목을 이어받는다.
#
# 사용:  bash provision-config.sh            # 이미 config 있으면 건드리지 않음
#        bash provision-config.sh --force    # 재생성(기존은 .bak 백업)
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PARENT="$(dirname "$HERE")"
CFG="$HERE/gateway_config.json"
AGENT_DIR="$PARENT/HWAXAgentServer"
FORCE=0; [ "${1:-}" = "--force" ] && FORCE=1

if [ -f "$CFG" ] && [ "$FORCE" = 0 ]; then
  echo "이미 존재: $CFG — 재생성하려면 --force"
  exit 0
fi
# .bak 은 매 실행 덮어쓴다 — 그래서 한 번 잘못 만들어진 config 로 재실행하면 '멀쩡했던 백업'이
# 그 자리에서 사라진다. cae00 에서 reportarchive·odb-hub 가 빠진 config 가 만들어진 직후가
# 정확히 그 상태였다(2026-08-12). 세대 백업을 함께 남겨 되돌릴 수 있게 한다(최근 5개 보관).
if [ -f "$CFG" ]; then
  cp -f "$CFG" "$CFG.bak"
  cp -f "$CFG" "$CFG.bak.$(date +%Y%m%d-%H%M%S)"
  chmod 600 "$CFG.bak" "$CFG".bak.* 2>/dev/null || true
  ls -1t "$CFG".bak.20* 2>/dev/null | tail -n +6 | xargs -r rm -f
  echo "기존 config 백업: $CFG.bak (+ 세대본)"
fi

echo "▶ 1) GW_TOKEN 준비"
# --force 재생성 시 기존 토큰을 보존한다 — 회전하면 에이전트/PAT 소비자와의 정합이 깨질 수 있고,
# 백엔드 추가가 목적인 재프로비저닝에 토큰 회전은 불필요하다. 명시 회전은 ROTATE_GW_TOKEN=1.
GW_TOKEN=""
# 조건에 FORCE 가 빠져 있었다 — .bak 은 지워지지 않고 남으므로, config 만 지우고 재실행하면
# '신규 프로비저닝'인데도 예전 .bak 에서 토큰을 끌어와 회전이 안 된다(출력은 '✓ 보존'이라 경고도 없다).
# 이번 실행이 26행에서 방금 백업을 뜬 경우(=FORCE 이고 config 가 있었던 경우)에만 보존한다.
if [ "$FORCE" = 1 ] && [ "${ROTATE_GW_TOKEN:-0}" != "1" ] && [ -f "$CFG.bak" ]; then
  GW_TOKEN="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["_gateway"]["token"])' "$CFG.bak" 2>/dev/null || true)"
  # 토큰 앞자리를 찍지 않는다 — 이 출력은 update-all 로그에 그대로 남는다.
  [ -n "$GW_TOKEN" ] && echo "  ✓ 기존 GW_TOKEN 보존"
fi
[ -n "$GW_TOKEN" ] || { GW_TOKEN="$(openssl rand -hex 32)"; echo "  ✓ 신규 생성"; }

echo "▶ 2) SignalForge .env 에서 토큰 읽기"
SF_ENV="$PARENT/SignalForge/.env"
SF_MCP_TOKEN="$(grep -E '^SF_MCP_TOKEN=' "$SF_ENV" 2>/dev/null | head -1 | cut -d= -f2-)"
SF_API_KEY="$(grep -E '^API_KEY=' "$SF_ENV" 2>/dev/null | head -1 | cut -d= -f2-)"
# SF_MCP_TOKEN 미설정 = SF MCP 서버가 무인증(standalone) 모드로 도는 것 → 헤더 없이 붙는다.
[ -n "$SF_MCP_TOKEN" ] && echo "  ✓ SF_MCP_TOKEN (${SF_MCP_TOKEN:0:8}…)" \
  || echo "  · SF_MCP_TOKEN 미설정 — SF MCP 는 무인증 모드 → 헤더 없이 연결"
[ -n "$SF_API_KEY" ]   && echo "  ✓ API_KEY (${SF_API_KEY:0:6}…)"        || echo "  ⚠ API_KEY 없음 — signalforge REST inject 생략됨"

echo "▶ 3) mxwp 서비스 토큰 발급 (mxwp_api 인스턴스 안에서, 앱 코드로)"
mint_mxwp() {  # $1=토큰이름 $2=앱디렉토리 $3=DSN → stdout 마지막 줄이 평문 토큰. 실패 시 stderr 노출.
  apptainer exec instance://mxwp_api bash -lc "cd '$2' && python3 - '$1' '$3'" <<'PYEOF' | tail -1
import asyncio, sys
sys.path.insert(0, ".")
from app.routers.api_tokens import _gen_token
from app.core.security import hash_password
name, dsn = sys.argv[1], sys.argv[2].replace("postgresql+asyncpg://", "postgresql://")
tok, prefix = _gen_token()
h = hash_password(tok)
async def main():
    import asyncpg
    conn = await asyncpg.connect(dsn)
    uid = (await conn.fetchval("select id from users where email='admin@mx.local'")
           or await conn.fetchval("select id from users limit 1"))
    assert uid, "users 테이블이 비어 있음"
    # 재실행(--force) 시 같은 이름이 이미 있으면 토큰을 회전(rotate) — (user_id,name) 유니크 제약 대응.
    await conn.execute(
        "insert into api_tokens (user_id, name, token_prefix, token_hash, scopes)"
        " values ($1, $2, $3, $4, '[\"read\", \"write\"]'::jsonb)"
        " on conflict (user_id, name) do update set"
        " token_prefix=excluded.token_prefix, token_hash=excluded.token_hash,"
        " scopes=excluded.scopes, revoked_at=null, expires_at=null",
        uid, name, prefix, h)
    await conn.close()
try:
    asyncio.run(main())
except Exception as exc:  # traceback 대신 원인 한 줄 (프로비저닝 출력 가독성)
    print(f"MINT_FAIL: {exc!r}", file=sys.stderr)
    raise SystemExit(1)
print(tok)
PYEOF
}
# heax-hub MCP 토큰 자동 발급 — heax-hub 백엔드(호스트 venv)에서 pat_service 로 admin PAT 를 민팅.
# admin 유저여야 /api/v1/mcp/servers 가 전체 앱을 보인다(visible_app_ids=None). mxwp 자동 발급과 동형.
mint_heax() {  # $1=토큰이름 → stdout 마지막 줄이 평문 토큰. 실패 시 stderr.
  local hdir="$PARENT/HEAXHub/backend"
  [ -x "$hdir/.venv/bin/python" ] || { echo "heax-hub venv 없음: $hdir/.venv" >&2; return 1; }
  ( cd "$hdir" && .venv/bin/python - "$1" <<'PYEOF' ) | tail -1
import sys
sys.path.insert(0, ".")
from app.db.base import Base
from app.db.session import SessionLocal, engine
from app.db.models.user import User, UserRole
from app.db.models.personal_access_token import PersonalAccessToken
from app.services import pat_service
name = sys.argv[1]
# PAT 테이블은 alembic 마이그레이션에 없는 신규 테이블이라, cae00 처럼 alembic 로만 스키마를
# 만드는 배포엔 존재하지 않아 DELETE/INSERT 가 UndefinedTable 로 죽었다. 발급 전 멱등 create_all
# 로 이 테이블만 보장한다(기존 테이블은 불변 — 테스트가 쓰는 것과 동일한 패턴).
Base.metadata.create_all(engine, tables=[PersonalAccessToken.__table__])
db = SessionLocal()
try:
    user = (db.query(User).filter(User.role == UserRole.ADMIN).order_by(User.created_at.asc()).first()
            or db.query(User).order_by(User.created_at.asc()).first())
    assert user, "users 테이블이 비어 있음"
    # 새것을 먼저 받고, 받은 뒤에 같은 이름의 옛것을 지운다(재실행 누적 방지 — 평문 회수 불가라 매번 새 토큰). 지우고 나서 받다가
    # 실패하면 앞 config 의 토큰(prev_heax_token 이 잇는 것)이 이미 지워져 heax 앱이 챗에서 한꺼번에 빠졌다(HWAXPortal request-1027 HG-08).
    # 받기가 실패하면 아무것도 지우지 않는다. 지우기가 실패해도 새 토큰은 이미 찍혔고 옛것도 살아 있어 끊기지 않는다(다음 실행이 치운다).
    row, tok = pat_service.issue(db, user=user, name=name)
    print(tok, flush=True)
    db.query(PersonalAccessToken).filter(
        PersonalAccessToken.user_id == user.id,
        PersonalAccessToken.name == name,
        PersonalAccessToken.id != row.id).delete(synchronize_session=False)
    db.commit()
finally:
    db.close()
PYEOF
}
# DynaForge(kooremapper) MCP 전용 kr_ PAT 발급 — heax 서비스 PAT 로는 이 앱이 안 열린다.
# 이 앱은 매니페스트가 portal_auth 를 일부러 빼고(launch.mode=proxy) Authorization 을 자기
# REST(:8700)로 넘겨 재검증한다. 그래서 heax_ 토큰을 주면 shared/auth.py 가 "토큰이 유효하지
# 않거나 만료되었습니다"로 전량 거절한다 — 도구 22개가 목록에만 뜨고 호출은 0% 성공이었다.
# 발급은 KooRemapper 의 게이트웨이 SSO(/api/v1/auth/sso)를 그대로 쓴다. 신뢰 근거는 공유
# 시크릿이고, 사용자당 직전 SSO PAT 를 회수하므로 재실행해도 토큰이 쌓이지 않는다.
mint_koorm() {  # → stdout 마지막 줄이 kr_ 평문 토큰. 실패 시 stderr.
  local envf="$PARENT/KooRemapper/platform/.env" base="${KOORM_BASE:-http://127.0.0.1:8700}"
  [ -f "$envf" ] || { echo "KooRemapper platform/.env 없음: $envf" >&2; return 1; }
  local sec; sec="$(awk -F= '/^KOORM_HEAX_GATEWAY_SECRET=/{sub(/^[^=]*=/,"");print;exit}' "$envf")"
  [ -n "$sec" ] || { echo "KOORM_HEAX_GATEWAY_SECRET 미설정 — SSO 엔드포인트가 닫혀 있다" >&2; return 1; }
  local body
  body="$(curl -sS -m 15 -X POST "$base/api/v1/auth/sso" \
      -H "X-Heax-Gateway-Secret: $sec" \
      -H "X-Heax-User-Email: ${KOORM_SVC_EMAIL:-hwax-gateway@heax.local}" \
      -H "X-Heax-User-Name: HWAX MCP Gateway (service)" 2>&1)" || {
    echo "SSO 호출 실패: $body" >&2; return 1; }
  printf '%s' "$body" | python3 -c '
import json,sys
try: d=json.load(sys.stdin)
except Exception: print("SSO 응답이 JSON 이 아님", file=sys.stderr); raise SystemExit(1)
def find(o):
    if isinstance(o,dict):
        for k,v in o.items():
            if k in ("access_token","token") and isinstance(v,str): return v
            r=find(v)
            if r: return r
    return None
t=find(d)
if not t: print(f"토큰 없음: {json.dumps(d,ensure_ascii=False)[:200]}", file=sys.stderr); raise SystemExit(1)
print(t)'
}

prev_heax_token() {  # 직전 config 의 heax_registry 토큰(없으면 빈 문자열) — 자동 발급이 실패했을 때 잇는다
  [ -f "$CFG" ] || return 0
  python3 - "$CFG" <<'PY' 2>/dev/null || true
import json,sys
try:
    d=json.load(open(sys.argv[1]))
except Exception:
    raise SystemExit(0)
print((d.get("heax_registry") or {}).get("token") or "")
PY
}

prev_koorm_token() {  # 직전 config 에 저장된 kr_ PAT (없으면 빈 문자열)
  [ -f "$CFG" ] || return 0
  python3 - "$CFG" <<'PY' 2>/dev/null || true
import json,sys
try:
    d=json.load(open(sys.argv[1]))
except Exception:
    raise SystemExit(0)
print(((d.get("heax_registry") or {}).get("app_tokens") or {}).get("kooremapper_mcp",""))
PY
}

koorm_token_alive() {  # kr_ PAT 가 아직 유효한가 — 읽기 전용 엔드포인트로 확인
  local tok="$1" base="${KOORM_BASE:-http://127.0.0.1:8700}" code
  [ -n "$tok" ] || return 1
  code="$(curl -s -o /dev/null -m 8 -w '%{http_code}' \
      -H "Authorization: Bearer $tok" "$base/api/v1/operations" 2>/dev/null)" || return 1
  [ "$code" = "200" ]
}
# kr_ PAT 의 남은 날 — 살아 있는지만 보면 만료 날을 넘겨 조용히 401 이 된다. DynaForge 서비스 PAT 는 기본 90일이라, dev 에서 08-17 에 받은
# 토큰이 11-15 에 끝나 11-29 부터 서비스 호출이 전량 401 이었다(재발급은 '죽었을 때만' 이었다). 그 토큰으로 자기 토큰 목록
# (GET /api/v1/me/tokens)을 읽어 앞 12자(token_prefix)가 같은 살아 있는 줄의 expires_at 으로 센다 → 정수(남은 날, 내림) · none(만료 없음) ·
# 빈 값(못 읽음 — 목록 창구가 없는 판 등이면 종전대로 둔다). KOORM_RENEW_DAYS 안쪽이면 미리 다시 받는다 — 포털 update-all §5 의 kr_ PAT
# 점검이 같은 날수로 재프로비저닝을 건다(HWAXPortal 시험이 두 값을 맞댄다). 다시 받으면 같은 이름의 앞 것이 곧바로 회수되므로 게이트웨이를
# 다시 띄워야 새 것을 쥔다(update-all 의 재프로비저닝은 재기동까지가 한 벌이다).
KOORM_RENEW_DAYS=30
koorm_token_days_left() {
  local tok="$1" base="${KOORM_BASE:-http://127.0.0.1:8700}"
  [ -n "$tok" ] || return 0
  curl -s -m 8 -H "Authorization: Bearer $tok" "$base/api/v1/me/tokens" 2>/dev/null | python3 -c '
import datetime as dt, json, sys
try:
    rows = json.load(sys.stdin).get("data")
except Exception:
    raise SystemExit(0)
for r in rows if isinstance(rows, list) else []:
    if isinstance(r, dict) and r.get("token_prefix") == sys.argv[1] and not r.get("revoked_at"):
        e = r.get("expires_at")
        if not e:
            print("none")
            raise SystemExit(0)
        try:
            t = dt.datetime.fromisoformat(str(e).replace("Z", "+00:00"))
        except ValueError:
            raise SystemExit(0)
        t = t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)
        print(int((t - dt.datetime.now(dt.timezone.utc)).total_seconds() // 86400))
        raise SystemExit(0)
' "${tok:0:12}" 2>/dev/null || true
}

prev_mxwp_token() {  # $1=mcp|rest → 직전 config 의 mxwp 서비스 토큰(없으면 빈 문자열)
  [ -f "$CFG" ] || return 0
  python3 - "$CFG" "$1" <<'PY' 2>/dev/null || true
import json, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception:
    raise SystemExit(0)
if sys.argv[2] == "mcp":
    v = ((d.get("mx-white-paper") or {}).get("headers") or {}).get("Authorization") or ""
else:
    v = (((d.get("rest") or {}).get("mx-white-paper") or {}).get("inject") or {}).get("value") or ""
print(v.replace("Bearer ", "").strip())
PY
}

mxwp_token_alive() {  # mxwp 서비스 토큰이 아직 유효한가 — 그 토큰으로 /api/v1/me 가 200 인가. 토큰은 argv 에 싣지 않는다(-H @-, ps 에 보인다)
  local tok="$1" base="${MXWP_REST_BASE:-http://127.0.0.1:8800}" code
  [ -n "$tok" ] || return 1
  code="$(printf 'Authorization: Bearer %s\n' "$tok" | curl -s -o /dev/null -m 8 -w '%{http_code}' -H @- "$base/api/v1/me" 2>/dev/null)" \
    || return 1
  [ "$code" = "200" ]
}

MXWP_MCP=""; MXWP_REST=""
# 파이프+조기종료(grep -q)는 pipefail 아래서 SIGPIPE(141) 오판을 만든다 — 목록을 먼저 받는다.
# 실측: 경합 중 600회 중 88회(14.7%)가 '떠 있는데 없다'로 읽혔다(HEAXHub _common.sh:instance_running 주석).
_inst_list="$(apptainer instance list 2>/dev/null || true)"
case $'\n'"$(printf '%s\n' "$_inst_list" | awk 'NR>1{print $1}')"$'\n' in
  *$'\n'mxwp_api$'\n'*) _has_mxwp=1 ;;
  *) _has_mxwp=0 ;;
esac
if [ "$_has_mxwp" = "1" ]; then
  # 앱 코드 경로 자동 탐지 (배포마다 다를 수 있음: apps/api, dist/… 등)
  MXAPP="$(apptainer exec instance://mxwp_api bash -lc \
    'find /workspace -maxdepth 6 -path "*/app/routers/api_tokens.py" -not -path "*/node_modules/*" 2>/dev/null | head -1')"
  MXAPP="${MXAPP%/app/routers/api_tokens.py}"
  # DSN 자동 탐지: 실행 중인 API 프로세스 environ → 컨테이너 env → dev 기본값
  MXDSN="$(apptainer exec instance://mxwp_api bash -lc \
    'for e in /proc/[0-9]*/environ; do tr "\0" "\n" < "$e" 2>/dev/null | grep -m1 "^DATABASE_URL="; done 2>/dev/null | head -1 | cut -d= -f2-')"
  [ -n "$MXDSN" ] || MXDSN="postgresql://mxwp:mxwp_dev_password_change_me@127.0.0.1:5532/mxwp"
  if [ -z "$MXAPP" ]; then
    echo "  ⚠ 컨테이너에서 mxwp 앱 코드(app/routers/api_tokens.py)를 못 찾음 — mx 백엔드 생략"
  else
    echo "  · 앱 경로: $MXAPP | DSN: $(echo "$MXDSN" | sed 's/:[^:@]*@/:***@/')"
    # 살아 있는 토큰은 잇는다 — DynaForge kr_ PAT 와 같은 규칙(아래 koorm_token_alive). 예전엔 --force 마다 같은 이름 행을 덮어써(회전)
    # 떠 있는 게이트웨이의 옛 토큰이 그 순간 죽었고(재기동까지 MXWP 호출 401 — 2026-10-24 dev 실측), MXWP 시험이 api_tokens 를 비운
    # 뒤에는 죽은 토큰을 알아볼 길이 없었다. 명시 회전은 ROTATE_MXWP_TOKENS=1.
    for _kind in mcp rest; do
      _prev=""
      [ "${ROTATE_MXWP_TOKENS:-0}" = 1 ] || _prev="$(prev_mxwp_token "$_kind")"
      if mxwp_token_alive "$_prev"; then
        _tok="$_prev"; echo "  ✓ ${_kind^^}용 기존 토큰 유효 — 재발급 생략"
      else
        [ -n "$_prev" ] && echo "  · ${_kind^^}용 기존 토큰이 죽었다(지워짐 · 회수 · 검증 불가) — 다시 발급한다"
        _tok="$(mint_mxwp "hwax-gateway-$_kind" "$MXAPP" "$MXDSN")"
        case "$_tok" in
          mxwp_*) echo "  ✓ ${_kind^^}용 (${_tok:0:13}…)" ;;
          *) echo "  ⚠ ${_kind^^}용 발급 실패 — 위 에러 참조"; _tok="" ;;
        esac
      fi
      if [ "$_kind" = mcp ]; then MXWP_MCP="$_tok"; else MXWP_REST="$_tok"; fi
    done
    unset _prev _tok _kind
  fi
else
  echo "  ⚠ mxwp_api 인스턴스 없음 — mx-white-paper 백엔드 생략됨(뜬 뒤 --force 재실행)"
fi

# heax_registry 자동 활성화 — HEAX_MCP_TOKEN 미설정 시 heax-hub 에서 admin PAT 를 자동 발급한다.
# (env 로 명시돼 있으면 그대로 존중.) 이걸로 update-all 만으로 heax 도구가 전량 챗까지 간다.
if [ -z "${HEAX_MCP_TOKEN:-}" ]; then
  if [ -x "$PARENT/HEAXHub/backend/.venv/bin/python" ]; then
    echo "▶ heax MCP 토큰 자동 발급(hwax-gateway-mcp)"
    HEAX_MCP_TOKEN="$(mint_heax hwax-gateway-mcp 2>/tmp/heaxmint.$$.err || true)"
    case "${HEAX_MCP_TOKEN:-}" in
      heax_*) echo "  ✓ heax MCP 토큰 (${HEAX_MCP_TOKEN:0:14}…) → heax_registry 활성" ;;
      *) [ -s /tmp/heaxmint.$$.err ] && sed 's/^/    /' /tmp/heaxmint.$$.err >&2
         # 발급이 실패하면 앞 config 의 토큰으로 잇는다 — 비우면 heax_registry 가 통째로 빠진 config 가 rc 0 으로 나오고(허브 앱 자동탐지 ·
         # app_tokens · rest.step-forge 까지), 바로 뒤 재기동이 그것을 싣는다(HWAXPortal docs/gotchas 10-24 · 10-25 cae00 업데이트 점검).
         HEAX_MCP_TOKEN="$(prev_heax_token)"
         case "$HEAX_MCP_TOKEN" in
           heax_*) echo "  ⚠ heax 토큰 자동 발급 실패 — 앞 config 의 토큰(${HEAX_MCP_TOKEN:0:14}…)으로 heax_registry 를 잇는다(고정하려면 provision.env 에 HEAX_MCP_TOKEN)" ;;
           *) echo "  ⚠ heax 토큰 자동 발급 실패 — 앞 config 에도 토큰이 없어 heax_registry 생략(수동: provision.env 에 HEAX_MCP_TOKEN)"
              HEAX_MCP_TOKEN="" ;;
         esac ;;
    esac
    rm -f /tmp/heaxmint.$$.err
  else
    echo "  · heax-hub 백엔드 venv 미발견 — heax_registry 생략(heax 앱 자동탐지 비활성)"
  fi
fi

# DynaForge MCP 는 자체 kr_ PAT 를 요구한다 — heax_registry 가 켜져 있을 때만 의미가 있다.
#
# ⚠ 예전 조건은 `[ -z "$KOORM_MCP_TOKEN" ]` 이었다 — 즉 '값이 있으면 통과'다. 그런데 아래
#   app_tokens 는 직전 config 의 값을 이어받으므로, 한 번 취소·만료된 kr_ PAT 가 박히면
#   --force 를 몇 번 돌려도 그 죽은 토큰이 계속 옮겨간다. 증상이 고약한 게, 도구 목록은
#   heax_registry 로 뜨고 **호출만 전량 401** 이라 "붙었는데 안 된다"로 보인다.
#   (실측: dev 의 저장 토큰이 401 "토큰이 유효하지 않거나 취소·만료되었습니다",
#    같은 순간 새로 발급한 토큰은 200. cae00 도 같은 이유였다.)
#   → 이어받기 전에 살아 있는지 묻고, 죽었으면 다시 발급한다.
if [ -n "${HEAX_MCP_TOKEN:-}" ]; then
  if [ -d "$PARENT/KooRemapper/platform" ]; then
    [ -n "${KOORM_MCP_TOKEN:-}" ] || KOORM_MCP_TOKEN="$(prev_koorm_token)"
    _koorm_up=0   # DynaForge 가 실제로 응답했는가 — 아래 위임 메시지가 이 값을 봐야 한다.
    _koorm_keep=0
    if koorm_token_alive "${KOORM_MCP_TOKEN:-}"; then
      _koorm_up=1
      _koorm_left="$(koorm_token_days_left "$KOORM_MCP_TOKEN")"
      case "$_koorm_left" in
        '')   echo "  ✓ 기존 kr_ PAT 유효(만료 시각은 못 읽음 — 이 DynaForge 판에 /api/v1/me/tokens 가 없으면 죽을 때 다시 받는다) — 재발급 생략"; _koorm_keep=1 ;;
        none) echo "  ✓ 기존 kr_ PAT 유효(만료 없음) — 재발급 생략"; _koorm_keep=1 ;;
        *) if [ "$_koorm_left" -lt "$KOORM_RENEW_DAYS" ]; then
             echo "  · 기존 kr_ PAT 가 ${_koorm_left}일 뒤 만료 — 미리 다시 받는다(${KOORM_RENEW_DAYS}일 안쪽)"
           else
             echo "  ✓ 기존 kr_ PAT 유효(남은 ${_koorm_left}일) — 재발급 생략"; _koorm_keep=1
           fi ;;
      esac
    fi
    if [ "$_koorm_keep" = 0 ]; then
      [ -n "${KOORM_MCP_TOKEN:-}" ] && [ "$_koorm_up" = 0 ] && echo "  · 기존 kr_ PAT 가 만료·취소됨(또는 검증 불가) — 재발급한다"
      echo "▶ DynaForge MCP 토큰 자동 발급(kr_ PAT)"
      _koorm_new="$(mint_koorm 2>/tmp/koormint.$$.err || true)"
      case "${_koorm_new:-}" in
        kr_*) KOORM_MCP_TOKEN="$_koorm_new"; _koorm_up=1
              echo "  ✓ kr_ PAT 발급 → heax_registry.app_tokens.kooremapper_mcp" ;;
        # 발급 실패 시 기존 값을 지우지는 않는다(멀쩡한 토큰을 날리는 사고 방지).
        # 다만 그 토큰은 방금 검증에 실패했으므로 호출은 계속 401 이다 — 그 사실을 말해 둔다.
        *) if [ "$_koorm_up" = 1 ]; then
             echo "  ⚠ kr_ PAT 미리 다시 받기 실패 — 기존 것을 그대로 둔다(${_koorm_left}일 뒤 만료, 그때까지는 호출된다 · 다음 실행이 다시 해 본다)"
           else
             echo "  ⚠ kr_ PAT 발급 실패 — DynaForge MCP 도구는 호출 시 인증 실패한다(목록에는 뜬다)"
           fi
           [ -s /tmp/koormint.$$.err ] && sed 's/^/    /' /tmp/koormint.$$.err >&2 ;;
      esac
      unset _koorm_new
      rm -f /tmp/koormint.$$.err
    fi
    # 사용자 위임 — 게이트웨이가 호출자별 kr_ PAT 를 직접 발급할 수 있게 SSO 좌표를 넘긴다.
    # 서비스 계정 하나로만 부르면 DynaForge 눈에는 모든 호출이 '게이트웨이'라, 사용자 소유
    # 세션이 하나도 안 보인다(세션 12건이 있는데 심의는 0건을 봤다). 시크릿은 kr_ PAT 를
    # 발급할 때 쓰는 그 값이고, config 는 이미 평문 PAT 를 담는 파일이라 노출 등급이 같다.
    KOORM_SSO_SECRET="$(awk -F= '/^KOORM_HEAX_GATEWAY_SECRET=/{sub(/^[^=]*=/,"");print;exit}' \
        "$PARENT/KooRemapper/platform/.env" 2>/dev/null || true)"
    KOORM_SSO_URL="${KOORM_BASE:-http://127.0.0.1:8700}/api/v1/auth/sso"
    # ⚠ 시크릿이 있다는 것과 위임이 동작한다는 것은 다르다. 예전엔 .env 를 읽었다는
    # 이유만으로 초록을 찍었고, DynaForge 가 통째로 죽어 kr_ PAT 발급이 방금 실패한
    # 직후에도 "✓ 위임 활성" 이 나갔다(cae00 2026-08-18). 실패 바로 밑의 초록은
    # 사람을 잘못된 결론으로 데려간다 — 앱 응답 여부까지 보고 말한다.
    if [ -z "$KOORM_SSO_SECRET" ]; then
      echo "  ⚠ KOORM_HEAX_GATEWAY_SECRET 미발견 — 사용자 위임 없이 서비스 계정 시야로만 조회한다"
    elif [ "${_koorm_up:-0}" = "1" ]; then
      echo "  ✓ DynaForge 사용자 위임 활성 — 심의·챗이 호출자 본인 시야로 조회한다"
    else
      echo "  ⚠ DynaForge 사용자 위임: 설정은 기록했지만 지금은 확인 못 했다(앱이 응답하지 않음)."
      echo "    앱이 뜨면 그때부터 동작한다. 지금은 위임도 서비스 계정도 아니라 호출 자체가 안 된다."
    fi
  else
    echo "  · KooRemapper 레포 미발견 — DynaForge MCP 토큰 생략"
  fi
fi

# ── HWAXRisk 사용자 위임 — 리스크 심사 앱도 사용자별 시야로 답한다 ────────────
# 이 앱은 과제를 소유자·멤버·조직공개로 나눠 보여주므로, 서비스 계정 하나로 부르면 과제가
# 0건이다(2026-09-07 실측). 시크릿은 앱 데이터 디렉터리의 secrets.env 에 있다. 주소는
# 앱 포트가 아니라 Caddy 경로로 잡는다 — SIF 재배포마다 포트가 바뀌기 때문이다(9293→9295 실측).
# 그 라우트는 forward_auth 가 걸려 있어 게이트웨이가 heax 서비스 토큰을 함께 보낸다(auth=heax).
HR_DATA="$PARENT/HEAXHub/var/app_data/hwax_risk"
HR_SECRETS="$HR_DATA/secrets.env"
hr_secret() { awk -F= '/^HWAXRISK_HEAX_GATEWAY_SECRET=/{sub(/^[^=]*=/,"");print;exit}' "$HR_SECRETS" 2>/dev/null; }
HR_SSO_SECRET="$(hr_secret || true)"
if [ -z "$HR_SSO_SECRET" ] && [ -d "$HR_DATA" ]; then
  # 없으면 여기서 만든다 — 게이트웨이와 앱만 나눠 갖는 로컬 값이고, 앱은 요청마다 secrets.env 를
  # 다시 읽으므로 재기동도 필요 없다. 다른 시크릿이 이미 있을 수 있으니 덮지 말고 덧붙인다.
  ( umask 177; printf 'HWAXRISK_HEAX_GATEWAY_SECRET=%s\n' \
      "$(python3 -c 'import secrets;print(secrets.token_urlsafe(32))')" >> "$HR_SECRETS" )
  chmod 600 "$HR_SECRETS" 2>/dev/null || true
  HR_SSO_SECRET="$(hr_secret || true)"
  [ -n "$HR_SSO_SECRET" ] && echo "  ✓ HWAXRisk 게이트웨이 시크릿 신규 발급 → $HR_SECRETS"
fi
if [ -n "$HR_SSO_SECRET" ]; then
  HWAXRISK_SSO_SECRET="$HR_SSO_SECRET"
  echo "  ✓ HWAXRisk 사용자 위임 활성 — 심의·챗이 호출자 본인 과제를 본다"
elif [ -d "$HR_DATA" ]; then
  echo "  ⚠ $HR_SECRETS 에 시크릿을 쓰지 못했다 — 리스크 앱은 조직공개 과제만 보인다(권한 확인)"
else
  echo "  · HEAXHub 에 hwax_risk 앱 데이터 없음 — 리스크 앱 사용자 위임 생략"
fi
unset HR_DATA HR_SECRETS HR_SSO_SECRET

if [ -n "${ARP_BASE:-}" ] && [ -n "${ARP_TOKEN:-}" ]; then
  echo "  ✓ ARP(AI Ready Portal) 주소·토큰 확인 — ${ARP_BASE}/mcp 로 등록"
elif [ -n "${ARP_BASE:-}" ]; then
  # 여기서 '생략'을 단정하면 안 된다 — 직전 config 에 토큰이 있으면 아래 _carry 가 이어받는다. 실제로 빠질 때는 4) 가 말한다.
  echo "  · ARP_TOKEN 미설정 — 직전 config 에 있으면 그 값을 이어받고, 없으면 이 백엔드만 빠진다(ARP 는 2026-10-01 부터 인증)"
else
  echo "  · ARP_BASE 미설정 — 직전 config 에 있으면 그 값을 이어받고, 없으면 이 백엔드만 빠진다"
fi

if [ -z "${ODB_HUB_TOKEN:-}" ]; then
  # 여기서 '생략'을 단정하면 안 된다 — 직전 config 에 토큰이 있으면 아래 _carry 가 이어받는다.
  echo "  · ODB_HUB_TOKEN 미설정 — 직전 config 에 있으면 그 값을 이어받고, 없으면 이 백엔드만 빠진다"
else
  # 주소는 찍지 않는다 — 사내 주소이고 이 출력은 update-all 로그에 남는다. 예전에는 그 주소가 기본값으로 이 줄과 아래 파이썬
  # 블록에 박혀 있었다(GitHub 에 있는 추적 파일이다). 주소를 모르면 4) 가 켜는 법과 함께 말한다.
  echo "  ✓ odb-hub 토큰 확인 — 주소는 ODB_HUB_BASE(없으면 직전 config)에서 읽는다"
fi

echo "▶ 4) config 파일 작성"
GW_TOKEN="$GW_TOKEN" SF_MCP_TOKEN="$SF_MCP_TOKEN" SF_API_KEY="$SF_API_KEY" \
MXWP_MCP="$MXWP_MCP" MXWP_REST="$MXWP_REST" RAT_TOKEN="${RAT_TOKEN:-}" \
HEAX_MCP_TOKEN="${HEAX_MCP_TOKEN:-}" HEAX_MCP_SERVERS_URL="${HEAX_MCP_SERVERS_URL:-}" HEAX_MCP_BASE="${HEAX_MCP_BASE:-}" \
KOORM_MCP_TOKEN="${KOORM_MCP_TOKEN:-}" \
KOORM_SSO_SECRET="${KOORM_SSO_SECRET:-}" KOORM_SSO_URL="${KOORM_SSO_URL:-}" \
ODB_HUB_TOKEN="${ODB_HUB_TOKEN:-}" ODB_HUB_BASE="${ODB_HUB_BASE:-}" \
ARP_BASE="${ARP_BASE:-}" ARP_TOKEN="${ARP_TOKEN:-}" \
RA_WORKSPACE_SLUG="${RA_WORKSPACE_SLUG:-}" \
RA_MCP_URL="${RA_MCP_URL:-}" SF_MCP_URL="${SF_MCP_URL:-}" MXWP_MCP_URL="${MXWP_MCP_URL:-}" \
AIDH_MCP_URL="${AIDH_MCP_URL:-}" AIDH_REST_BASE="${AIDH_REST_BASE:-}" \
MXWP_REST_BASE="${MXWP_REST_BASE:-}" SF_REST_BASE="${SF_REST_BASE:-}" \
HWAXRISK_SSO_URL="${HWAXRISK_SSO_URL:-}" HWAXRISK_SSO_SECRET="${HWAXRISK_SSO_SECRET:-}" \
HWAXRISK_PORTAL_PAT_URL="${HWAXRISK_PORTAL_PAT_URL:-}" \
CFG="$CFG" AGENT_DIR="$AGENT_DIR" HERE="$HERE" SIBLING_ROOT="$PARENT" python3 - <<'PYEOF'
import json, os, re, sys
e = os.environ
sys.path.insert(0, e["HERE"])
import provision_urls  # 형제 서비스가 선언한 포트로 주소를 정한다(update-all 도 같은 판정을 쓴다)


def _prev(key, field="url"):
    """직전 config(.bak)의 값 — --force 재생성이 손으로 바꾼 주소를 잃지 않게 한다."""
    try:
        with open(e["CFG"] + ".bak") as f:
            return (json.load(f).get(key) or {}).get(field)
    except Exception:
        return None


def _prev_entry(key):
    """직전 config(.bak)의 항목 통째(dict 일 때만) — 손으로 붙인 필드까지 이어받을 때."""
    try:
        with open(e["CFG"] + ".bak") as f:
            v = json.load(f).get(key)
        return v if isinstance(v, dict) else None
    except Exception:
        return None


def _url(env_key, key, default, field="url"):
    """백엔드 주소: env > 기존 config > 기본값(같은 박스 localhost).

    서비스가 다른 서버로 빠질 수 있으므로 전부 오버라이드 가능해야 한다 —
    예전엔 127.0.0.1 이 리터럴로 박혀 있어 원격 배치를 표현할 방법이 없었다.
    heax_registry 만 이 손잡이를 갖고 있었는데, 나머지도 같은 이유로 필요하다.
    """
    return e.get(env_key) or _prev(key, field) or default


def _prev_ra_slug():
    """직전 config 의 reportarchive 슬러그. --force 재생성이 값을 잃지 않게 한다."""
    try:
        with open(e["CFG"] + ".bak") as f:
            return ((json.load(f).get("reportarchive") or {}).get("headers") or {}).get("X-Workspace-Slug")
    except Exception:
        return None

# env 가 이 박스에 없다고 '돌고 있던 백엔드'를 지우면 안 된다. 직전 config(.bak, 이번 실행이
# 26행에서 라이브를 그대로 복사해 둔 것)에 토큰이 있으면 그걸 이어받는다.
# cae00 에서 실제로 이것 때문에 reportarchive(24개)+odb-hub 가 한 번에 사라졌다(2026-08-12).
# 경고는 config 를 이미 쓴 뒤에 나오므로 사후약방문이었다. 지우려면 config 를 직접 편집하면 된다.
def _prev_rest(site):
    """직전 config 의 rest.<site> 설정 전체(base·inject·per_user)."""
    try:
        with open(e["CFG"] + ".bak") as f:
            return (json.load(f).get("rest") or {}).get(site)
    except Exception:
        return None


def _carry(env_key, getter, label):
    v = e.get(env_key)
    if v:
        return v
    v = getter()
    if v:
        print(f"  · {label}: env 없음 → 직전 config 값을 이어받는다(사라지지 않게)")
    return v

_RAT = _carry("RAT_TOKEN",
              lambda: ((_prev("reportarchive", "headers") or {}).get("Authorization") or "")
                      .replace("Bearer ", "").strip() or None,
              "RAT_TOKEN")
# odb-hub 는 헤더(Bearer)를 먼저 보고, 없으면 옛 쿼리 꼴(…/mcp?token=…)을 읽는다 — 헤더로 옮기기 전 config 를 든 박스도 잇는다(HG-02).
_ODB = _carry("ODB_HUB_TOKEN",
              lambda: ((_prev("odb-hub", "headers") or {}).get("Authorization") or "").replace("Bearer ", "").strip()
                      or (re.search(r'[?&]token=([^&]+)', _prev("odb-hub") or "") or [None, None])[1],
              "ODB_HUB_TOKEN")

# mxwp 토큰은 **떠 있는 컨테이너 안에서** 발급한다. 그 인스턴스가 죽어 있으면 발급이 실패하고,
# 그러면 종전에는 mx-white-paper 백엔드와 REST 사이트가 통째로 사라졌다 — 토큰이 만료된 것도
# 아니고 그냥 못 물어본 것인데도. 마운트 네임스페이스가 끊긴 인스턴스에서 실제로 그렇게 됐다
# (`transport endpoint is not connected`, 2026-09-23). 직전 config 의 토큰을 이어받는다.
_MXWP_MCP = _carry("MXWP_MCP",
                   lambda: ((_prev("mx-white-paper", "headers") or {}).get("Authorization") or "")
                           .replace("Bearer ", "").strip() or None,
                   "MXWP_MCP")
_MXWP_REST = _carry("MXWP_REST",
                    lambda: (((_prev_rest("mx-white-paper") or {}).get("inject") or {})
                             .get("value") or "").replace("Bearer ", "").strip() or None,
                    "MXWP_REST")

cfg = {"_gateway": {"host": "127.0.0.1", "port": 9110, "token": e["GW_TOKEN"]}}
if _RAT:
    cfg["reportarchive"] = {"url": _url("RA_MCP_URL", "reportarchive", "http://127.0.0.1:3002/mcp"),
        "transport": "streamable_http",
        "headers": {"Authorization": f"Bearer {_RAT}",
                    # 슬러그가 "dev" 로 하드코딩돼 있었다. 박스마다 다를 수 있는 값인데
                    # --force 가 돌 때마다 무조건 dev 로 덮어쓴다 — 운영 박스가 다른 워크스페이스를
                    # 쓰고 있었다면 조용히 엉뚱한 곳을 가리키게 된다(경고도 없다).
                    # 기존 config 값 > env > "dev" 순으로 존중한다.
                    "X-Workspace-Slug": e.get("RA_WORKSPACE_SLUG") or _prev_ra_slug() or "dev"}}
# SF MCP 는 SF_MCP_TOKEN 미설정 시 무인증 모드로 돌므로 헤더 없이도 포함한다.
# ⚠ 주소는 SignalForge 자신의 `.env`(MCP_PORT)가 정본이다 — 박스마다 다르다(dev 8013, cae00 8008).
#   전에는 기본값 8013 이 한 번 박히면 `.bak` 이 그 값을 영원히 물려받아 cae00 에서
#   `signalforge: false` 가 09-18 부터 떠 있었다(재기동으로도 안 고쳐졌다).
_sf_url, _sf_why = provision_urls.resolve(
    "signalforge", env_url=e.get("SF_MCP_URL"), prev_url=_prev("signalforge", "url"),
    sibling_root=e.get("SIBLING_ROOT"), default="http://127.0.0.1:8013/mcp")
print(f"  · signalforge MCP 주소: {_sf_url}  (근거: {_sf_why})")
cfg["signalforge"] = {"url": _sf_url,
                      "transport": "streamable_http"}
if e.get("SF_MCP_TOKEN"):
    cfg["signalforge"]["headers"] = {"Authorization": f"Bearer {e['SF_MCP_TOKEN']}"}
if _MXWP_MCP:
    cfg["mx-white-paper"] = {"url": _url("MXWP_MCP_URL", "mx-white-paper", "http://127.0.0.1:8765/mcp"),
        "transport": "streamable_http",
        "headers": {"Authorization": f"Bearer {_MXWP_MCP}"}}
# AIDH MCP 는 api_server 에 내장(:8001/mcp, auth_required=false → 무인증) — 항상 포함.
cfg["ai-data-hub"] = {"url": _url("AIDH_MCP_URL", "ai-data-hub", "http://127.0.0.1:8001/mcp/"),
                      "transport": "streamable_http"}
# SmartTwinMCP(:5013) — 해석 잡 제출·후처리·수집. smart-twin-cluster(:5012, 대시보드 slurm 조회)와
# 별개 서버다. 이게 없으면 잡을 던질 수는 있어도 후처리·결과 수집 도구가 통째로 안 보인다.
# ⚠ 예전엔 기본값(같은 박스 :5013)으로 무조건 등재했다 — 띄운 적 없는 박스에도 서서 가짜 DOWN 이 영구히 남았다
#   (cae00 2026-10-01·10-08 실측: :5013 수신 없음). 없어진 서비스는 아니다 — dev 는 그 주소에서 듣고 도구 18종을 낸다.
#   그래서 주소가 **설정된** 박스에서만 등재한다(HWAXPortal docs/change-request-8-10 D-4) — env, 또는 직전 config 의
#   기본값이 아닌 주소(사람이 옮겨 적은 것). 직전 config 의 기본값은 설정이 아니라 예전 프로비저너가 박은 값이라
#   이어받지 않는다 — 이어받으면 반영 뒤에도 가짜 DOWN 이 그대로다. 그 대가로 같은 박스에서 쓰는 곳(dev)은
#   provision.env 에 SMARTTWIN_MCP_URL 을 적어야 한다. update-all 의 기대 조건이 이 조건·이 기본값과 글자까지 같아야 한다.
_ST_DEFAULT = "http://127.0.0.1:5013/mcp"
_ST_PREV = _prev("smart-twin-mcp")
# ⚠ 아래 줄은 **글자 그대로** 읽힌다 — HWAXPortal update-all 의 `_gw_stale` 이 이 줄의 비교식을 `grep -F` 로 찾아 '옛 기본값을 빼는
#   판' 인지 가리고, 포털 시험(test_update_all_gateway_expectations)이 이 줄과 위 기본값 줄을 원문에서 꺼내 돌린다. 고쳐 쓰면 방아쇠가
#   조용히 꺼진다 — 저쪽과 함께 고친다. 그 글자를 주석에 옮겨 적지 않는다(주석이 대신 맞아 버린다).
_ST_URL = e.get("SMARTTWIN_MCP_URL") or (_ST_PREV if _ST_PREV != _ST_DEFAULT else None)
if _ST_URL:
    cfg["smart-twin-mcp"] = {"url": _ST_URL, "transport": "streamable_http"}
else:
    # 조용히 빠지지 않게 켜는 법과 함께 말한다 — 관리 키라 아래 '보존' 으로 되살아나지 않는다.
    _st_why = (f"직전 config 의 주소가 옛 기본값({_ST_DEFAULT})뿐이다(설정한 주소가 아니라 이어받지 않는다)"
               if _ST_PREV else "SMARTTWIN_MCP_URL 이 없다")
    print(f"  {'⚠' if _ST_PREV else '·'} smart-twin-mcp 생략 — {_st_why}. 해석 잡 제출·후처리 도구가 붙지 않는다. "
          f"켜려면 provision.env 에 SMARTTWIN_MCP_URL=<SmartTwinMCP 주소>(같은 박스면 {_ST_DEFAULT}) 를 적고 "
          "update-all 재실행(손으로 돌릴 때는 env 로 주고 --force)")
# ste(SmartTwinExplorer 웹) MCP — REST 의 얇은 래퍼(:15812). 잡 제출·상태·결과를 낸다.
# 별도 프로세스인 이유는 starlette 버전 충돌이고, 그 덕에 인증·쿼터가 REST 한 곳에서만
# 강제된다. **ste 는 stcx 와 다른 클러스터다**(ste 24대 / stcx 356대).
cfg["ste"] = {"url": _url("STE_MCP_URL", "ste", "http://127.0.0.1:15812/mcp"),
              "transport": "streamable_http"}
# 심의 MCP 는 HWAXAgentServer 에 내장(:9009/mcp, 루프백 무인증) — 항상 포함.
# 이게 없으면 MCP 클라이언트에서 심의를 시작할 방법이 아예 없다(도구 목록에 진입점 0개).
cfg["hwax-deliberation"] = {"url": _url("DELIB_MCP_URL", "hwax-deliberation", "http://127.0.0.1:9009/mcp/"),
                            "transport": "streamable_http"}
def _rest_base(env_key, key, default):
    return e.get(env_key) or (_prev_rest(key) or {}).get("base") or default


rest = {"ai-data-hub": {"base": _rest_base("AIDH_REST_BASE", "ai-data-hub", "http://127.0.0.1:8001")}}
if _MXWP_REST:
    rest["mx-white-paper"] = {"base": _rest_base("MXWP_REST_BASE", "mx-white-paper", "http://127.0.0.1:8800"),
        "inject": {"header": "Authorization", "value": f"Bearer {_MXWP_REST}"}}
if e.get("SF_API_KEY"):
    rest["signalforge"] = {"base": _rest_base("SF_REST_BASE", "signalforge", "http://127.0.0.1:17370"),
        "inject": {"header": "X-API-Key", "value": e["SF_API_KEY"]}}
cfg["rest"] = rest
cfg["portal"] = {"jwks_url": "http://127.0.0.1:8723/.well-known/jwks.json",
                 "revoked_url": "http://127.0.0.1:8723/auth/pat/revoked.json",
                 # 사용자별 RA 위임(포털 /internal/connections)의 주소. 종전엔 이 줄이 없어 --force 한 번에
                 # 사라졌고(손으로 넣는 wire 스크립트만 썼다), 게이트웨이가 포털에 묻지도 않고 전원을
                 # 서비스 계정으로 RA 에 보냈다 — 남의 글이 서비스 토큰 주인 명의로 올라갔다(2026-09-29).
                 "api_base": _prev("portal", "api_base") or "http://127.0.0.1:8723",
                 "audience_ok": []}          # rest 사이트가 정해진 뒤 아래에서 채운다
# ODB 자동화 허브 — cae00 에서만 도달하는 사내 MCP 서버. dev 에서는 닿지 않는다(실측: 포트 차단).
# 반드시 url 형식이어야 한다 — 게이트웨이는 `"url" in v` 인 항목만 백엔드로 읽는다(gateway.py:42).
# mcp-remote 의 {"command":"npx","args":[...]} 형식을 그대로 넣으면 에러 없이 조용히 무시된다.
# mcp-remote 는 그 URL 로 가는 stdio 브리지일 뿐이라, HTTP 를 직접 말하는 이 게이트웨이에는 불필요하다.
# 토큰은 레포에 박지 않는다 — provision.env 의 ODB_HUB_TOKEN 을 쓴다(RAT_TOKEN 과 동형).
# 토큰은 쿼리(?token=)가 아니라 Authorization: Bearer 로 싣는다(HWAXPortal docs/request-1027 HG-02, ODB 는 10-15 에 `/mcp` 가 Bearer 를
# 받는다고 회신). 쿼리 꼴은 접속 · 프록시 로그에 토큰을 남겼고, 사람별 위임 때 팀 토큰(쿼리)과 그 사람 토큰(헤더)이 한 요청에 같이
# 가서 ODB 가 쿼리를 먼저 보면 그 사람 호출이 팀 계정으로 찍혔다. 헤더면 단발 세션이 같은 이름의 헤더를 그 사람 토큰으로 갈아 끼운다.
if _ODB:
    # 호스트는 보존하되 토큰은 항상 env 의 현재 값을 쓴다.
    # URL 통째로 보존하면 .bak 에 박힌 옛 토큰이 되살아나 새 토큰을 덮어쓴다 —
    # 호스트는 '설정'이고 토큰은 '시크릿'이라 수명이 다르다.
    _odb_prev = _prev("odb-hub")            # 예: http://<ODB 서버>:8000/mcp (옛 꼴은 …/mcp?token=old — 주소만 쓴다)
    # 주소: env > 직전 config > **없음.** 예전에는 마지막에 사내 주소가 기본값으로 박혀 있었다 — 추적 파일에 내부 IP 를 적지
    # 않고(이 리포는 GitHub 에 있다), 그 주소가 맞는 박스는 하나뿐이라 다른 박스에서는 없는 서버에 토큰을 실어 보낸다.
    # 이미 붙어 있는 박스는 직전 config 가 주소를 알고 있어 아무것도 새로 적지 않아도 그대로 선다.
    _odb_base = e.get("ODB_HUB_BASE") or (_odb_prev.split("/mcp")[0] if _odb_prev else None)
    if _odb_base:
        # ⚠ 아래 줄도 **글자 그대로** 읽힌다 — update-all 의 `_gw_stale` 이 `grep -F` 로 찾아 '헤더 꼴을 짓는 판' 인지 가리고(아니면 옛 쿼리 꼴
        #   odb-hub 를 다시 짓게 당기지 않는다 — HWAXPortal docs/request-1027 HP-28), 고쳐 쓰면 방아쇠가 조용히 꺼진다 — 저쪽과 함께 고친다.
        _odb_auth = {"Authorization": f"Bearer {_ODB}"}
        cfg["odb-hub"] = {"url": f'{_odb_base}/mcp', "transport": "streamable_http", "headers": _odb_auth}
    else:
        # 토큰만 있고 주소를 모른다 — 지어내지 않는다. 조용히 빠지지 않게 켜는 법과 함께 말한다(토큰은 찍지 않는다).
        print("  ⚠ odb-hub 생략 — ODB_HUB_TOKEN 은 있는데 허브 주소를 모른다(ODB_HUB_BASE·직전 config 둘 다 없음). "
              "켜려면 provision.env 에 ODB_HUB_BASE=http://<ODB 자동화 허브 서버>:<포트> 를 적고 update-all 재실행"
              "(손으로 돌릴 때는 env 로 주고 --force)")

# AI Ready Portal(ARP) — cae00 에서만 도달하는 사내 포탈. 2026-10-01 부터 인증이 켜져 토큰 없이 등재하면 401 → 가짜 DOWN.
# 그래서 주소와 토큰이 **둘 다** 있을 때만 등재한다. HWAXPortal update-all 의 기대 조건도 같다 — 한쪽만 주소로 판정하면
# 토큰 없는 박스가 매 실행 arp 를 '빠짐' 으로 보고 재프로비저닝을 헛돌린다(docs/change-request-8-10 D-5).
# 토큰은 odb-hub 와 같이 Authorization: Bearer 로 싣는다 — 쿼리(?token=)는 접속 · 프록시 로그에 토큰을 남긴다(HG-02).
# ⚠ 클라이언트가 주는 mcp-remote 형식({"command":"npx","args":[...]})을 그대로 넣으면
# 게이트웨이는 "url" 키가 없는 항목을 백엔드로 읽지 않아 에러 없이 조용히 무시한다(odb-hub 와 같은 함정).
# mcp-remote 는 HTTP MCP 로 가는 stdio 브리지일 뿐이라, HTTP 를 직접 말하는 여기엔 불필요하다.
# env 가 없으면 직전 config 의 주소·토큰을 이어받는다 — 한 번 붙여 두면 --force 재생성에서 안 사라진다.
_ARP = _carry("ARP_TOKEN",
              lambda: ((_prev("arp", "headers") or {}).get("Authorization") or "")
                      .replace("Bearer ", "").strip() or None,
              "ARP_TOKEN")
_ARP_PREV = _prev("arp")                      # 예: http://<ARP 서버>:3001/mcp
_ARP_BASE = e.get("ARP_BASE") or (_ARP_PREV.split("/mcp")[0] if _ARP_PREV else None)
# ⚠ 아래 `if` 줄도 **글자 그대로** 읽힌다 — update-all 의 `_gw_stale` 이 `grep -F` 로 찾아 '무토큰 arp 를 빼는 판' 인지 가리고, 포털
#   시험이 이 블록을 원문에서 꺼내 돌린다. 고쳐 쓰면 방아쇠가 조용히 꺼진다 — 저쪽과 함께 고친다(그 글자를 주석에 옮겨 적지 않는다).
if _ARP_BASE and _ARP:
    cfg["arp"] = {"url": f'{_ARP_BASE.rstrip("/")}/mcp', "transport": "streamable_http",
                  "headers": {"Authorization": f"Bearer {_ARP}"}}
elif _ARP_BASE:
    # 옛 무토큰 항목은 MANAGED 키라 아래 '보존' 으로 되살아나지 않는다 — 조용히 빠지지 않게 켜는 법과 함께 말한다.
    # ⚠ 주소를 env 로 받지 못한 실행이면 **주소도 이 항목과 함께 사라진다** — 직전 config 가 그 주소를 아는 유일한 곳이고,
    # 다음 --force 는 arp 없는 config 로 .bak 을 덮는다. 'ARP_TOKEN 을 적어라' 만 말하던 때는 그대로 따른 다음 실행이 주소를
    # 몰라 arp 를 만들지 않으면서 아무 말도 없었다(사본 재현). 그래서 주소를 찍어 주고 함께 적으라고 한다. 한 줄로 낸다.
    _arp_addr = "" if e.get("ARP_BASE") else (
        f" ⚠ 이번 실행은 ARP_BASE 를 받지 못해 주소를 직전 config 에서 읽었다 — 이 항목이 빠지면 주소도 함께 사라지니 "
        f"ARP_BASE={_ARP_BASE} 도 함께 적는다(포털 infra/.env 에 ARP_HOST 가 있으면 update-all 1f 가 채운다)")
    print("  ⚠ arp 생략 — ARP 주소는 있는데 ARP_TOKEN 이 없다(env·직전 config 둘 다 없음, ARP 는 2026-10-01 부터 인증). "
          "켜려면 provision.env 에 ARP_TOKEN=<ARP MCP 서비스 토큰> 을 적고 update-all 재실행(손으로 돌릴 때는 env 로 주고 --force)"
          + _arp_addr)
elif _ARP:
    # 토큰만 있고 주소를 모른다 — 지어내지 않는다(없는 서버에 토큰을 보내게 된다). 위에서 빠진 박스가 토큰만 적으면 여기로 온다.
    # 토큰은 찍지 않는다. 주소도 토큰도 없는 박스(dev)는 예전처럼 조용하다 — 쓰지 않는 박스에 매번 '생략' 을 찍지 않는다.
    print("  ⚠ arp 생략 — ARP_TOKEN 은 있는데 ARP 주소를 모른다(ARP_BASE·직전 config 둘 다 없음). "
          "켜려면 provision.env 에 ARP_BASE=http://<ARP 서버>:3001 을 적거나 포털 infra/.env 에 ARP_HOST 를 적고 update-all 재실행"
          "(손으로 돌릴 때는 env 로 주고 --force)")

# heax-hub MCP 앱 자동탐지(옵션) — heax registry 를 폴링해 mcp:{expose} 앱을 heax-<id> 백엔드로 흡수.
#   token: HEAX_MCP_TOKEN env(heax 'MCP 토큰' 메뉴/PAT). 없으면 heax_registry 생략(그 기능만 빠짐).
#   servers_url/base: dev 기본 localhost. prod 은 HEAX_MCP_SERVERS_URL/HEAX_MCP_BASE(도메인)로 오버라이드.
#   app_tokens: 자체 인증을 쓰는 앱의 토큰 예외표. heax 서비스 PAT 를 자기 백엔드로 넘겨
#     재검증하는 앱(kooremapper_mcp)은 종류가 안 맞아 호출이 전량 실패하므로 여기서 갈아끼운다.
#     발급이 실패한 실행에서 기존 토큰까지 날리면 멀쩡하던 앱이 죽으므로 이전 값을 보존한다.
if e.get("HEAX_MCP_TOKEN"):
    app_tokens = dict(_prev("heax_registry", "app_tokens") or {})
    if e.get("KOORM_MCP_TOKEN"):
        app_tokens["kooremapper_mcp"] = e["KOORM_MCP_TOKEN"]
    cfg["heax_registry"] = {
        "servers_url": e.get("HEAX_MCP_SERVERS_URL") or "http://127.0.0.1:4040/api/v1/mcp/servers",
        "base": e.get("HEAX_MCP_BASE") or "http://127.0.0.1:4180",
        "token": e["HEAX_MCP_TOKEN"]}
    if app_tokens:
        cfg["heax_registry"]["app_tokens"] = app_tokens
# per_user_sso 는 HEAX 토큰과 **따로** 쓴다 — 이 블록이 `if HEAX_MCP_TOKEN` 안에 있어서 heax 토큰 자동 발급이 실패한
# 박스에서는 ste 위임까지 통째로 사라지고, 게이트웨이가 ste 를 토큰 없이(서비스 신분) 불러 REST 가 401 이었다
# (HWAXPortal docs/ste-cae00 D-30). 게이트웨이는 servers_url 없는 heax_registry 를 '앱 자동탐지 없음' 으로 읽는다.
# per_user_sso: 호출자별 자격증명을 게이트웨이가 직접 발급할 앱. 이번 실행이 시크릿을
# 못 읽었다고 기존 설정을 지우면(레포 미체크아웃 등) 멀쩡하던 위임이 조용히 꺼진다.
per_user = dict(_prev("heax_registry", "per_user_sso") or {})
if e.get("KOORM_SSO_SECRET"):
    _krm_prev = per_user.get("kooremapper_mcp") if isinstance(per_user.get("kooremapper_mcp"), dict) else {}
    per_user["kooremapper_mcp"] = {
        "sso_url": e.get("KOORM_SSO_URL") or "http://127.0.0.1:8700/api/v1/auth/sso",
        "secret": e["KOORM_SSO_SECRET"],
        "client": "deliberation",
        # 새로 쓰는 항목도 직전 send_plat 을 잇는다 — 안 그러면 KOORM_SEND_PLAT 을 안 적은 실행(손으로 돌린 --force)이 끈다.
        **({"send_plat": _krm_prev["send_plat"]} if "send_plat" in _krm_prev else {})}
# KOORM_SEND_PLAT — DynaForge 위임 호출에도 호출자의 plat: 권한을 서명과 함께 싣는다(gateway PLAT_HEADER — DynaForge 가 해석 잡을 내기 전에
# 그 사람의 권한을 본다, HWAXPortal docs/followups-1017/requests §2 · 사용자 결정 8). 이 위임은 아래 일반 순회가 덮지 않아 <접두>_SEND_PLAT 이
# 닿지 않는다. 적혀 있을 때만 이 값이 정하고(1 · true · yes · on 이면 켬, 그 밖의 값이면 — 빈 값도 — 끔), 안 적었으면 직전 config 를 잇는다.
# <접두>_SEND_PLAT 과 다른 곳이 하나다 — 그것은 그 앱의 비밀이 있는 실행에서만 읽혀 비밀 없는 실행에서는 0 도 끄지 못하고, 이것은 비밀을
# 못 읽어 항목째 이어받은 실행에도 먹는다. 이 비밀은 provision.env 가 아니라 KooRemapper .env 에 있어 손잡이를 적은 실행이 비밀을 읽는다는
# 보장이 없다(heax 토큰이 없거나 그 리포가 없는 박스). 이것을 본떠 판정하는 쪽(포털 update-all 의 드리프트 판정 등)은 비밀이 아니라 항목이
# 있는지로 가른다. 값은 환경에서 그대로 물려받는다 — 위 ▶ 4) 의 대입어 사슬에 `${…:-}` 로 넣으면 안 적은 실행이 빈 값으로 넘어와
# '적었다 → 끔' 이 된다(일반 앱의 <접두>_SEND_PLAT 과 같은 길).
_krm_sp = e.get("KOORM_SEND_PLAT")
_krm = per_user.get("kooremapper_mcp")
if _krm_sp is not None:
    _krm_on = _krm_sp.strip().lower() in ("1", "true", "yes", "on")
    if isinstance(_krm, dict):
        if _krm_on:
            _krm["send_plat"] = True
        else:
            _krm.pop("send_plat", None)
    elif _krm_on:
        # 까닭을 하나로 단정하지 않는다 — 이 블록은 비밀이 비었다는 것만 안다. 셸은 heax 토큰이 없거나 KooRemapper 리포가 없으면 .env 를
        # 읽지도 않는다(그 .env 에는 비밀이 있을 수 있다 — '.env 에 없다' 를 믿고 열어 본 사람은 비밀을 보고 길을 잃는다). 까닭은 위 셸 줄이 말한다.
        print("  ⚠ KOORM_SEND_PLAT 을 켰는데 DynaForge 사람별 위임이 없다 — 이번 실행이 위임을 만들지 못했고(KooRemapper 비밀을 읽지 "
              "못했거나 heax 토큰이 없어 읽지 않았다 — 까닭은 위 heax 토큰 · KooRemapper 줄) 직전 config 에도 항목이 없다 — plat 권한 전달 생략")
if isinstance(_krm, dict) and _krm.get("send_plat") is True:
    # ✓ 가 아니다 — 설정에 적었다는 뜻일 뿐, 앱이 응답했는지는 위 셸 줄이 말한다(앱이 죽은 실행의 ⚠ 바로 밑에 초록을 찍지 않는다).
    print("  · DynaForge 사람별 위임 — plat 권한 전달 켬(send_plat)")
if e.get("HWAXRISK_SSO_SECRET"):
    per_user["hwax_risk"] = {
        "sso_url": e.get("HWAXRISK_SSO_URL") or (
            (e.get("HEAX_MCP_BASE") or "http://127.0.0.1:4180").rstrip("/")
            + "/apps/hwax_risk/api/auth/sso"),
        "secret": e["HWAXRISK_SSO_SECRET"],
        "client": "deliberation",
        # 발급 요청은 서비스 토큰으로 Caddy 를 통과하고(auth), 실제 호출에서는 사용자 자격을
        # Authorization 이 아니라 이 헤더로 싣는다(token_header) — 둘 다 forward_auth 때문이다.
        "auth": "heax",
        "token_header": "X-Heax-Sso-Assertion"}
    # 단언 발급 응답이 portal_pat_wanted 를 실으면 게이트웨이가 호출자 PAT 로 포털에서 바꿔 받은 PAT 를 넘길 곳(HWAXPortal
    # docs/risk-credentials §4.2). sso_url 과 같은 Caddy 문 뒤라 거기서 유도하고, 이 항목을 다시 쓸 때마다 같이 쓴다 — --force 에서
    # 빠지면 Claude 로 온 사람의 패널 잡이 자격 없음으로 멈춘다(빠진 칸이 위임을 조용히 끈 앞선 사고와 같은 꼴). 손잡이는 env 하나다.
    _hr_sso = per_user["hwax_risk"]["sso_url"]
    _hr_ppu = e.get("HWAXRISK_PORTAL_PAT_URL") or (
        _hr_sso[:-len("/api/auth/sso")] + "/api/auth/portal-pat" if _hr_sso.endswith("/api/auth/sso") else "")
    # 교환 본문의 상한 — 게이트웨이는 앱이 무엇을 바라든 이 안에서만 교환을 청한다(이 칸이 없으면 건너뛴다). 앱의 바람
    # (HWAXRisk routes.PORTAL_PAT_WANTED)과 같은 값이고, 청중 step-forge 는 위임 캡처의 REST 다리 몫이다(context-notes C-10).
    # portal_pat_url 과 같이 항목을 다시 쓸 때마다 적는다 — 비밀 없이 이어받는 실행은 직전 항목을 칸째 이어받는다.
    per_user["hwax_risk"]["portal_pat_spec"] = {"name": "hwax-risk", "audiences": ["mcp-gateway", "step-forge"],
                                                "scopes": ["read"], "max_ttl_days": 90}
    if _hr_ppu:
        per_user["hwax_risk"]["portal_pat_url"] = _hr_ppu
    else:
        print("  ⚠ hwax_risk portal_pat_url 생략 — HWAXRISK_SSO_URL 이 …/api/auth/sso 로 끝나지 않아 등록 주소를 유도하지 못했다"
              "(Claude 로 온 사람의 포털 PAT 를 리스크 앱에 넘기지 못한다). 켜려면 HWAXRISK_PORTAL_PAT_URL 을 주고 --force")
if e.get("STE_SSO_SECRET"):
    # ste 는 heax-hub 앱이 아니라 설정에 직접 적은 백엔드다 — 키가 곧 위임 식별자다.
    # Caddy forward_auth 뒤가 아니므로 auth/token_header 는 쓰지 않는다(그 둘은 Caddy 전용
    # 손잡이다). ste MCP 가 호출자 Authorization 을 REST 로 그대로 넘기므로 잡 소유권이 산다.
    # ⚠ MCP url 은 `_url()` 이 직전 config 값을 보존하는데 sso_url 만 env → 기본값이었다.
    #   그래서 STE_SSO_URL 없이 --force 를 돌리면 멀쩡하던 VM 주소가 127.0.0.1 로 **덮였다**.
    #   같은 규칙으로 맞춘다: env > 직전 config > 기본값.
    per_user["ste"] = {
        "sso_url": e.get("STE_SSO_URL")
                   or (per_user.get("ste") or {}).get("sso_url")
                   or "http://127.0.0.1:15810/api/auth/sso",
        "secret": e["STE_SSO_SECRET"],
        "client": "gateway"}
# RA 도 ste 방식이다(HWAXPortal docs/sso-delegation) — 규칙도 ste 와 같다(env > 직전 config > 기본값,
# 이번 실행에 비밀이 없다고 있던 항목을 지우지 않는다 — 위 per_user 가 직전 값에서 시작한다).
if e.get("RA_SSO_SECRET"):
    # 서비스 백엔드(RAT_TOKEN)는 그대로 둔다 — 도구 목록은 그 서비스 세션으로 모은다. 사람별 호출만 이 길로 가고,
    # 게이트웨이에서 이 분기가 포털 등록 연결(PORTAL_CONN)보다 먼저다.
    # X-Workspace-Slug 는 서비스 계정의 부서라 사람별 호출에서 뺀다 — 없으면 RA 가 그 사람 홈 부서로 정한다(ra-request §3).
    per_user["reportarchive"] = {
        "sso_url": e.get("RA_SSO_URL")
                   or (per_user.get("reportarchive") or {}).get("sso_url")
                   or "http://127.0.0.1:3000/api/auth/sso",
        "secret": e["RA_SSO_SECRET"],
        "client": "gateway",
        "strip_headers": ["X-Workspace-Slug"]}
    print(f"  ✓ RA 사람별 위임 — {per_user['reportarchive']['sso_url']}")
# TestScope 도 RA 처럼 두 방식을 고른다 — 비밀이 없으면 등록 토큰(PORTAL_CONN), 있으면 이 위임이 먼저 탄다.
# 비밀은 사람이 넣는다 — TestScope 가 /api/auth/sso 를 갖추기 전에 생기면 그 순간 사람별 TestScope 호출이 전부 거부된다.
# 기본 호스트는 없다(다른 조직의 서버라 박스마다 다르다) — env > 직전 config, 둘 다 없으면 만들지 않는다.
# 부서 헤더가 없어 strip_headers 는 쓰지 않는다. 비밀이 없는 실행이 있던 항목을 지우지 않는 것은 RA 와 같다.
if e.get("TESTSCOPE_SSO_SECRET"):
    _ts_sso = e.get("TESTSCOPE_SSO_URL") or (per_user.get("testscope") or {}).get("sso_url")
    if _ts_sso:
        per_user["testscope"] = {"sso_url": _ts_sso, "secret": e["TESTSCOPE_SSO_SECRET"], "client": "gateway"}
        print(f"  ✓ TestScope 사람별 위임 — {_ts_sso}")
    else:
        print("  ⚠ TESTSCOPE_SSO_SECRET 은 있는데 주소가 없다(TESTSCOPE_SSO_URL·직전 config 둘 다 없음) — "
              "TestScope 위임 생략, 사람별 호출은 등록 토큰 방식 그대로")
# 일반 앱 — 모양이 {sso_url, secret, client:"gateway"} 인 앱은 이 파일을 고치지 않고 붙인다(앱별 분기가 위로 다섯까지 늘었다).
# PER_USER_SSO_APPS="<per_user 키>:<ENV 접두> …"  예) "newapp:NEWAPP" → NEWAPP_SSO_SECRET · NEWAPP_SSO_URL
# 규칙은 TestScope 와 같다 — env > 직전 config 주소, 주소가 없으면 만들지 않는다(기본 호스트 없음), 비밀이 없는 실행은 이어받는다.
# 손으로 붙여 둔 필드(strip_headers 등)는 남는다. 위 다섯 앱은 모양이 제각각이라(auth·token_header·strip_headers·client)
# 이 순회로 덮지 않는다 — 덮이면 그 앱의 위임이 다른 주소·모양으로 조용히 바뀐다. 못 읽은 쌍은 건너뛰되 말한다
# (조용히 건너뛰면 '적었는데 왜 안 켜지나' 를 로그에서 찾을 수 없다). 못 읽은 쌍은 몇 번째인지와 콜론 앞 키만 찍는다 —
# 값 자리에 비밀을 잘못 적었을 수 있고, 이 출력은 update-all 로그에 그대로 남는다.
_GENERIC_SSO = {}
_GENERIC_MCP = {}   # {<키>: (<접두>_MCP_URL 값, 접두)} — heax-hub 밖 앱의 MCP 백엔드
for _i, _pair in enumerate((e.get("PER_USER_SSO_APPS") or "").split(), 1):
    _k, _sep, _p = _pair.partition(":")
    if not _k or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", _p):
        print(f"  ⚠ PER_USER_SSO_APPS: {_i}번째 쌍" + (f"('{_k}:…')" if _sep else "(콜론 없음)")
              + " 을 읽지 못했다(<per_user 키>:<ENV 접두> 꼴, 접두는 환경변수 이름) — 건너뛴다")
        continue
    if _k in ("kooremapper_mcp", "hwax_risk", "ste", "reportarchive", "testscope"):
        print(f"  ⚠ PER_USER_SSO_APPS: {_k} — 이 파일이 직접 만드는 위임이라 순회로 덮지 않는다(건너뛴다)")
        continue
    if _k in _GENERIC_SSO:
        # 한 키는 **먼저 적힌 쌍 하나만** 쓴다 — per_user 키 하나에 위임은 하나다. HWAXPortal update-all 은 이미 그렇게 읽는다
        # (_sso_generic_pairs — 뒤 쌍의 접두는 자식에게 넘기지도 않는다). 손으로 돌린 실행만 뒤 쌍이 앞 쌍의 주소·비밀을 덮었고,
        # 끄는 표(_SSO_OFF_KEYS)까지 뒤 쌍의 비밀 이름으로 바뀌어 앞 쌍으로 방금 만든 위임이 같은 실행에서 지워졌다(블록을 떼어
        # 재현). 못 읽은 쌍은 '먼저' 로 치지 않는다(위에서 이미 건너뛰었다). 키만 찍는다 — 쌍점 뒤는 비밀을 잘못 적은 것일 수 있다.
        print(f"  ⚠ PER_USER_SSO_APPS: {_k} — 두 번 적혔다. 먼저 적힌 쌍만 쓴다({_i}번째 쌍은 건너뛴다 — 그 쌍의 비밀·주소는 "
              "보지 않는다). provision.env 에서 한 쌍만 남긴다")
        continue
    _GENERIC_SSO[_k] = (f"{_p}_SSO_SECRET", _k)
    if e.get(f"{_p}_SSO_SECRET"):
        _u = e.get(f"{_p}_SSO_URL") or (per_user.get(_k) or {}).get("sso_url")
        if _u:
            # managed_by — 이 순회가 쓴 항목이라는 표지다(게이트웨이는 읽지 않는다). 목록에서 뺀 앱을 아래 끄기가 이것으로 가린다.
            # <접두>_SSO_CLIENT — 발급 요청의 클라이언트 이름(X-Heax-Client). 비면 gateway. 같은 발급처(같은 비밀 · 주소)에 위임이 둘 이상이면
            # 이름을 가른다 — 발급처가 '같은 이름의 직전 토큰' 을 회수하면 두 위임이 같은 사람의 토큰을 서로 죽인다(SimFlow HG-03 과 같은 꼴 —
            # KooSlurm 하나가 smart-twin-mcp · smart-twin-cluster 둘에 kst_ 를 내는 경우, HWAXPortal docs/request-1027 · 낙하 트윈 10-29).
            # 읽지 못한 값은 gateway 로 두고 말한다(값은 비밀이 아니라 찍는다 — 발급처의 허용 목록과 맞춰 볼 일이다).
            _cl = (e.get(f"{_p}_SSO_CLIENT") or "").strip()
            if _cl and not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", _cl):
                print(f"  ⚠ {_p}_SSO_CLIENT={_cl[:64]!r} 를 읽지 못했다(영숫자 · . · _ · - 64자까지) — {_k} 은 gateway 로 보낸다")
                _cl = ""
            per_user[_k] = {**(per_user.get(_k) or {}), "sso_url": _u, "secret": e[f"{_p}_SSO_SECRET"],
                            "client": _cl or "gateway", "managed_by": "PER_USER_SSO_APPS"}
            # <접두>_SEND_PLAT — 위임 호출에 호출자의 plat: 권한을 서명과 함께 싣는다(gateway PLAT_HEADER, HWAXPortal docs/mxwp-wiki P4).
            # 적혀 있을 때만 이 값이 정한다(1 · true · yes · on 이면 켬, 그 밖의 값이면 끔). 안 적었으면 직전 config 를 이어받는다.
            _sp = e.get(f"{_p}_SEND_PLAT")
            if _sp is not None:
                if _sp.strip().lower() in ("1", "true", "yes", "on"):
                    per_user[_k]["send_plat"] = True
                else:
                    per_user[_k].pop("send_plat", None)
            print(f"  ✓ {_k} 사람별 위임 — {_u}" + (" · plat 권한 전달" if per_user[_k].get("send_plat") else "")
                  + (f" · 클라이언트 {_cl}" if _cl else ""))
        else:
            print(f"  ⚠ {_p}_SSO_SECRET 은 있는데 주소가 없다({_p}_SSO_URL·직전 config 둘 다 없음) — {_k} 위임 생략")
    if e.get(f"{_p}_MCP_URL"):
        _GENERIC_MCP[_k] = (e[f"{_p}_MCP_URL"], _p)   # 백엔드는 위임이 다 정해진 뒤(끄기 다음) 만든다 — 아래 MANAGED 옆
# 끄기 — 위의 '비밀이 없는 실행은 이어받는다' 는 비밀을 **못 읽은** 실행(손으로 돌린 --force 등)을 위한 것이다. 그래서
# infra/.env 에서 비밀을 비워도 위임이 남아, 포털 화면은 '토큰 등록' 인데 게이트웨이만 위임으로 부르고 거부했다(되돌리기가 안 됐다).
# update-all 이 infra/.env 를 읽어 비밀이 빈 서비스를 PER_USER_SSO_OFF 로 넘기면 그 항목만 지운다. 비밀이 같이 왔으면 끄지 않고,
# 받는 이름은 이 둘과 이번 실행의 PER_USER_SSO_APPS 에 적힌 일반 앱뿐이다(ste·hwax_risk 등은 비밀 출처가 다른 리포라 이 손잡이로
# 끄지 않는다). 일반 앱은 목록에 있어야 '비밀이 비었다' 로 꺼진다 — 어느 env 가 그 앱의 비밀인지 모르면 그 판정을 할 수 없다.
# ⚠ 목록에서 **뺀** 일반 앱은 따로 받는다 — 앱을 걷을 때 사람은 PER_USER_SSO_APPS 의 쌍과 <접두>_SSO_* 줄을 지운다. 그러면
# 위 규칙으로는 끌 길이 없어(목록에 없으니 표에 없다) 위임이 옛 비밀로 남고, 게이트웨이는 그 앱에 계속 사람별 토큰을 청했다.
# 순회가 쓴 항목(managed_by 표지)이고 이번 목록의 어느 쌍도 그 이름이 아니면, PER_USER_SSO_OFF 에 이름이 온 것만으로 끈다.
#   · 이름은 쌍의 콜론 앞으로 본다(못 읽은 쌍도) — 접두를 잘못 적은 것을 '뺐다' 로 읽어 위임을 끄지 않게.
#   · 목록이 비었다고 **스스로** 지우지 않는다. 이 스크립트는 provision.env 를 읽지 않아 손으로 돌린 --force 에는 목록이 없다 —
#     스스로 지우면 그때마다 일반 앱 위임이 전부 꺼진다. '목록에 없다 = 껐다' 는 provision.env 를 읽은 쪽(update-all)이 판정해
#     이름을 넘길 일이다(RA·TestScope 의 빈 비밀과 같은 길). 손으로 끌 때는 PER_USER_SSO_OFF=<키> 를 주고 --force.
#   · 표지 없는 이름은 여전히 받지 않는다 — 이 손잡이가 ste·hwax_risk 나 손으로 붙인 위임(비밀 출처를 이 실행이 모른다)을
#     지우면 안 된다. 표지가 생기기 전에 만든 일반 앱 항목은 비밀과 함께 한 번 다시 돌면 표지가 붙는다.
_SSO_OFF_KEYS = {"reportarchive": ("RA_SSO_SECRET", "RA"), "testscope": ("TESTSCOPE_SSO_SECRET", "TestScope"),
                 **_GENERIC_SSO}
_SSO_LISTED = {_pair.partition(":")[0] for _pair in (e.get("PER_USER_SSO_APPS") or "").split()}
for _k in (e.get("PER_USER_SSO_OFF") or "").split():
    _cur = per_user.get(_k)
    if _k not in _SSO_LISTED and isinstance(_cur, dict) and _cur.get("managed_by") == "PER_USER_SSO_APPS":
        per_user.pop(_k)
        print(f"  · {_k} 사람별 위임 끔(PER_USER_SSO_APPS 에서 빠졌다) — 서비스 계정으로")
        continue
    if _k in _SSO_OFF_KEYS and not e.get(_SSO_OFF_KEYS[_k][0]) and per_user.pop(_k, None):
        # 일반 앱의 등록 토큰 길은 포털 박스 권한표의 connect: 다(HWAXPortal docs/ext-connect) — 여기서 위임만 끄면 서비스 계정으로 나간다.
        _to = ("서비스 계정으로(토큰 등록 앱이면 PER_USER_SSO_APPS 에서 빼고 포털 박스 권한표의 connect: 로 붙인다 — 같은 키의 정적 백엔드가 "
               "있으면 게이트웨이가 그 connect 를 collision 으로 무시한다)") if _k in _GENERIC_SSO else "등록 토큰 방식으로"
        print(f"  · {_SSO_OFF_KEYS[_k][1]} 사람별 위임 끔({_SSO_OFF_KEYS[_k][0]} 비어 있음) — {_to}")
if per_user:
    cfg.setdefault("heax_registry", {})["per_user_sso"] = per_user
# StepForge 단언 쓰기(HWAXPortal docs/core-link §5 · CK-3) — 챗의 사람(또는 서비스 PAT 의 작업)이 REST 다리로 StepForge 의 정해진 쓰기 경로
# (온톨로지 잇기 · 넣기 · 정의)를 그 명의로 부른다. per_user_sso 와 **따로** 둔다(rest_sso) — 거기 두면 게이트웨이가 StepForge MCP 호출 전부를
# 사람별 세션으로 바꾼다. 비밀은 StepForge secrets.env 의 STEPFORGE_SSO_SECRET 과 같은 값이고(발급 비밀이자 단언의 HMAC 키 — 포털 신원 검증의
# STEPFORGE_GATEWAY_SECRET 과는 따로다), 주소는 hwax_risk 처럼 Caddy 경로(forward_auth 를 서비스
# 토큰으로 통과 — auth heax, 단언은 token_header 로). 비밀이 없는 실행은 직전 항목을 이어받는다(hwax_risk 와 같은 규칙).
rest_sso = dict(_prev("heax_registry", "rest_sso") or {})
if e.get("STEPFORGE_SSO_SECRET"):
    rest_sso["step_forge"] = {
        "sso_url": e.get("STEPFORGE_SSO_URL") or (
            (e.get("HEAX_MCP_BASE") or "http://127.0.0.1:4180").rstrip("/") + "/apps/step_forge/api/auth/sso"),
        "secret": e["STEPFORGE_SSO_SECRET"],
        "client": "gateway",
        "auth": "heax",
        "token_header": "X-Heax-Sso-Assertion"}
    print(f"  ✓ StepForge 단언 쓰기(rest_sso.step_forge) — {rest_sso['step_forge']['sso_url']}")
elif "step_forge" not in rest_sso:
    print("  · StepForge 단언 쓰기 꺼짐(rest_sso.step_forge 없음) — 챗의 StepForge 온톨로지 적용(REST POST)은 거절된다. 켜려면 provision.env 에 "
          "STEPFORGE_SSO_SECRET(StepForge secrets.env 의 STEPFORGE_SSO_SECRET 과 같은 값 — STEPFORGE_GATEWAY_SECRET 과는 따로) 을 적고 update-all 재실행"
          "(손으로 돌릴 때는 env 로 주고 --force)")
if rest_sso:
    cfg.setdefault("heax_registry", {})["rest_sso"] = rest_sso

# TestScope MCP 백엔드 — 모양은 두 방식이 같다. 사람별 호출의 자격만 다르다 — 기본은 사람이 그쪽에서 받은 tsc_pat_ 를
# 포털 '개인 토큰 › 외부 연결' 에 등록한 것(PORTAL_CONN_BACKENDS), 위 per_user_sso.testscope 가 있으면 그 위임 토큰.
# 서비스 Authorization 은 없다 — tools/list 는 토큰 없이 된다.
# 기본 호스트가 없다 — env > 직전 config 주소, 둘 다 없으면 만들지 않는다(127.0.0.1 로 지어내면 없는 서비스를 가리킨다).
# 손으로 붙여 둔 필드(allowed_groups 등)는 이어받는다.
_ts_prev = _prev_entry("testscope")
_ts_url = e.get("TESTSCOPE_MCP_URL") or (_ts_prev or {}).get("url")
if _ts_url:
    cfg["testscope"] = {**(_ts_prev or {}), "url": _ts_url, "transport": "streamable_http"}
    _ts_how = "위임 토큰으로(per_user_sso)" if "testscope" in per_user else "포털에 등록한 TestScope 토큰으로"
    print(f"  ✓ testscope — {_ts_url}(사람별 호출은 {_ts_how})")

# ── REST 다리 사이트 확장 ────────────────────────────────────────────────────
# per_user 블록 **뒤에** 둔다 — ste 의 REST base 는 그 sso_url 이 가리키는 곳이 정본이라
# (같은 웹 백엔드다) 여기서 유도한다. 앞에 두면 박스마다 포트를 손으로 또 적게 된다.
#
# 자격은 셋이 다르다. **본인 명의로 갈 수 있는 곳은 본인 명의로 간다** —
#   · ste·DynaForge : per_user(사용자 위임이 이미 있다) → 쓰기까지 그 사람 권한 그대로
#   · StepForge     : 서비스 토큰 주입뿐이라 읽기전용으로 묶인다(allowed_methods 가 자동으로)
#                     — 이 앱은 자체 소유권 판정이 없어서 서비스 자격 = 전체 시야다
def _origin(url, default):
    m = re.match(r"^(https?://[^/]+)", str(url or ""))
    return m.group(1) if m else default


# per_user 는 heax 분기 안에서만 정의되므로 지역변수가 아니라 **방금 쓴 cfg** 에서 읽는다.
_pu = (cfg.get("heax_registry") or {}).get("per_user_sso") or {}
if "ste" in _pu:
    rest["ste"] = {"base": _rest_base("STE_REST_BASE", "ste",
                                      _origin((_pu["ste"] or {}).get("sso_url"),
                                              "http://127.0.0.1:15810")),
                   "per_user": "ste"}
if "kooremapper_mcp" in _pu:
    rest["dyna-forge"] = {"base": _rest_base("KOORM_REST_BASE", "dyna-forge",
                                             _origin((_pu["kooremapper_mcp"] or {}).get("sso_url"),
                                                     "http://127.0.0.1:8700")),
                          "per_user": "kooremapper_mcp"}
# MX WhitePaper — 사람별 위임(PER_USER_SSO_APPS 의 mx-white-paper)이 있으면 REST 다리도 그 사람 명의로 부른다(쓰기도 본인 이름으로
# 열린다 — rest_proxy.allowed_methods). 위임이 없으면 위의 서비스 토큰 주입(GET · HEAD 만) 그대로 — 위임 창구가 없는 MXWP 판에서
# REST 가 끊기지 않게(HWAXPortal docs/mxwp-wiki P2).
if "mx-white-paper" in _pu:
    rest["mx-white-paper"] = {"base": _rest_base("MXWP_REST_BASE", "mx-white-paper", "http://127.0.0.1:8800"),
                              "per_user": "mx-white-paper"}
# SimFlow — 사람별 위임(PER_USER_SSO_APPS 의 simflow)이 있으면 REST 다리도 그 사람 명의로 간다. 주소는 그 sso_url 의 origin 이다(같은
# 웹 백엔드 — ste 와 같은 유도). 챗 업로드가 이 길로 SimFlow 에 파일을 넣는다(/api/simflow/api/v1/mcp-uploads — HWAXPortal
# docs/request-1027 HG-04 · HP-15). 종전엔 사이트가 없어 404 였다.
if "simflow" in _pu and _origin((_pu["simflow"] or {}).get("sso_url"), None):
    rest["simflow"] = {"base": _rest_base("SIMFLOW_REST_BASE", "simflow", _origin(_pu["simflow"]["sso_url"], None)),
                       "per_user": "simflow"}
if e.get("HEAX_MCP_TOKEN"):
    # StepForge 는 Caddy forward_auth 뒤다 — 문을 통과하려면 이 토큰이어야 한다.
    rest["step-forge"] = {
        "base": _rest_base("STEPFORGE_REST_BASE", "step-forge",
                           (e.get("HEAX_MCP_BASE") or "http://127.0.0.1:4180").rstrip("/")
                           + "/apps/step_forge"),
        "inject": {"header": "Authorization", "value": f"Bearer {e['HEAX_MCP_TOKEN']}"}}
    # 단언 쓰기가 켜졌으면(위 rest_sso.step_forge) 정해진 쓰기 경로만 그 명의로 연다 — 게이트웨이 rest_call 이 이 POST 다섯에만 단언을 싣고 그 밖의
    # 쓰기는 405 다. GET · HEAD 는 위 inject 그대로이고, REST 프록시(/api/step-forge/)는 단언을 싣지 않아 읽기만 그대로다(rest_proxy.allowed_methods).
    if "step_forge" in ((cfg.get("heax_registry") or {}).get("rest_sso") or {}):
        rest["step-forge"]["delegate"] = "step_forge"
        # /api/onto-fill · /api/plm-sync — StepForge 가 채우기 잡 · 허브 받기 잡을 거는 고정 경로(그쪽 core-link 답 11-09). 사람 단언은 다섯 다,
        # 서비스 단언은 plm-sync · onto-link(규칙 단) · onto-fill(증명 규칙)만 StepForge 가 받는다 — 박스 작업의 허용은 service_tools.local.json.
        rest["step-forge"]["write_paths"] = ["/api/onto-link", "/api/onto-put", "/api/onto-define", "/api/onto-fill", "/api/plm-sync"]
cfg["rest"] = rest
# 허용 청중은 **rest 사이트와 정확히 같다.** 손으로 적어 두면 두 방향으로 어긋난다 —
#   · 사이트는 있는데 청중에 없으면 프록시가 `unknown site` 404 로 답한다(`handle()`).
#   · 청중에 있는데 사이트가 없으면 그 aud 로 PAT 를 찍어도 아무 효과가 없다. 포털 허용
#     목록의 heax-hub 가 정확히 그 모양이었다 — 소비처 없는 허용은 사람을 헷갈리게 한다.
cfg["portal"]["audience_ok"] = sorted(rest)
# 프로비저너가 만드는 키는 아래가 전부다. 그 밖의 백엔드는 손으로 붙인 것이므로 보존한다.
# 예전엔 cfg 를 빈 dict 에서 시작해 파일을 통째로 덮어썼다 — 그래서 --force 한 번에
# smart-twin-cluster(slurm 도구 19개)가 조용히 사라진다. update-all 의 기대 목록에도
# 없어서 사라진 사실조차 안 잡힌다(실측). 관리 키는 여기서 보존하지 않는다 —
# 관리 키 중 토큰이 필요한 것(reportarchive·odb-hub·arp)은 env 가 없어도 직전 config 에서
# 이어받으므로(_carry) 여기까지 와서 사라지는 일은 없다. 일부러 빼는 것은 둘이다 — 토큰 없이
# 등재돼 있던 옛 arp 항목과 옛 기본 주소로만 남은 smart-twin-mcp(가짜 DOWN 을 내던 모양). 관리 키라서
# 빠지고, 빠질 때 위에서 '켜려면' 과 함께 말한다.
MANAGED = {"_gateway", "reportarchive", "signalforge", "mx-white-paper",
           "ai-data-hub", "hwax-deliberation", "smart-twin-mcp", "ste",
           "rest", "portal", "heax_registry", "odb-hub", "arp", "testscope"}
# 일반 앱의 MCP 백엔드(<접두>_MCP_URL) — heax-hub 밖에서 도는 앱은 레지스트리가 찾아 주지 않아 정적 백엔드로 붙인다. 키가 위임
# 키와 같아야 게이트웨이가 그 백엔드를 사람별 위임으로 부른다(gateway._delegation_app_id). 서비스 Authorization 은 없다 — 위임이
# 없으면 토큰 없이 불러 앱이 401 로 막는다(남의 자료를 서비스 자격으로 보지 않는다). 위임이 다 정해진 여기서 만든다(끄기 다음).
# 이 파일이 만드는 이름은 덮지 않는다 — 덮으면 그 백엔드의 토큰 · 주소가 조용히 바뀐다. 주소가 없는 실행은 만들지 않고, 직전
# config 의 것은 아래 보존(MANAGED 밖)이 그대로 둔다(TestScope 의 'env > 직전 config' 와 같다). 손으로 붙인 필드는 이어받는다.
for _k, (_u, _p) in _GENERIC_MCP.items():
    if _k in MANAGED or _k in cfg:
        print(f"  ⚠ {_p}_MCP_URL: {_k} — 이 파일이 만드는 백엔드 이름이라 덮지 않는다(건너뛴다). PER_USER_SSO_APPS 의 키를 바꾼다")
        continue
    cfg[_k] = {**(_prev_entry(_k) or {}), "url": _u, "transport": "streamable_http"}
    print(f"  ✓ {_k} — {_u}" + ("(사람별 호출은 위임 토큰으로)" if _k in per_user else
                                f"(⚠ 위임이 없다 — 토큰 없이 불러 앱이 거절한다. 켜려면 {_p}_SSO_SECRET · {_p}_SSO_URL. 토큰 등록 앱이면 "
                                "PER_USER_SSO_APPS 에서 빼고 포털 박스 권한표의 connect: 로 붙인다 — 같은 키의 정적 백엔드가 있으면 "
                                "게이트웨이가 그 connect 를 collision 으로 무시한다)"))
try:
    with open(e["CFG"]) as f:
        prev = json.load(f)
except Exception:
    prev = {}
for k, v in prev.items():
    if k not in MANAGED and k not in cfg:
        cfg[k] = v
        print(f"  · 보존: {k} (프로비저너가 만들지 않는 백엔드 — 덮어쓰지 않는다)")
with open(e["CFG"], "w") as f:
    json.dump(cfg, f, indent=2, ensure_ascii=False); f.write("\n")
print(f"  ✓ {e['CFG']}")

agent = os.path.join(e["AGENT_DIR"], "mcp_servers.json")
if os.path.isdir(e["AGENT_DIR"]):
    with open(agent, "w") as f:
        json.dump({"gateway": {"url": "http://127.0.0.1:9110/mcp", "transport": "streamable_http",
                   "headers": {"Authorization": f"Bearer {e['GW_TOKEN']}"}}}, f, indent=2); f.write("\n")
    print(f"  ✓ {agent} (같은 GW_TOKEN)")
else:
    print(f"  ⚠ {e['AGENT_DIR']} 없음 — mcp_servers.json 생략(에이전트 클론 후 --force 재실행)")
PYEOF
# 히어독의 성공 여부를 아무도 안 봤다 — config 작성이 통째로 실패해도 아래 chmod 를 지나
# '▶ 완료' 를 찍고 exit 0 으로 끝났다. 호출부(update-all §5)도 종료코드를 안 보므로
# 재프로비저닝 실패가 어디에도 안 남는다. set -e 는 켤 수 없다 — 이 파일엔 '실패가 정상'인
# grep/case 분기가 여럿이라 그것들까지 죽는다. 그래서 여기만 명시적으로 검사한다.
rc=$?
[ "$rc" = 0 ] || { echo "✗ config 작성 실패(python rc=$rc) — 기존 config 를 그대로 둔다" >&2; exit 1; }
# 있던 백엔드가 조용히 사라지는 것을 막는다. 관리 키는 토큰 env 가 없으면 만들어지지 않는데,
# 그게 '의도된 제거'인지 '이 박스에 provision.env 가 없을 뿐'인지 스크립트는 구분하지 못한다.
# 실제로 dev 에서 --force 한 번에 reportarchive(도구 24개)가 사라졌다. 최소한 말은 해야 한다.
if [ -f "$CFG.bak" ]; then
  CFG="$CFG" python3 - <<'PYCHK'
import json, os
cfg = os.environ["CFG"]
try:
    a = json.load(open(cfg)); b = json.load(open(cfg + ".bak"))
except Exception:
    raise SystemExit(0)
skip = {"rest", "portal"}
gone = sorted(k for k in b if k not in skip and k not in a)
if gone:
    print("  ⚠ 이전 config 에 있었으나 이번에 빠진 백엔드: " + ", ".join(gone))
    print("     해당 토큰 env 가 이 박스에 없으면 그 백엔드는 생성되지 않는다(예: RAT_TOKEN → reportarchive).")
    print("     의도한 제거가 아니라면 provision.env 를 채우고 --force 를 다시 돌리거나,")
    print(f"     {os.path.basename(cfg)}.bak 에서 해당 키만 복원하라.")
PYCHK
fi
chmod 600 "$CFG" 2>/dev/null
chmod 600 "$AGENT_DIR/mcp_servers.json" 2>/dev/null   # GW_TOKEN 평문 — config와 동일하게 보호

echo "▶ 완료 — 게이트웨이 기동: (포털) ./infra/scripts/services.sh up mcp-gateway agent-server"
