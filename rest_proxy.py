# 포털 PAT(RS256, scope=api)를 JWKS로 검증하고 하위 사이트 REST API로 프록시하는 게이트웨이 확장
"""REST proxy surface for the HWAX gateway.

Mirrors the MCP fan-out (one caller token → per-backend native token) for plain REST:
a caller presents ONE portal-issued PAT (`Authorization: Bearer <jwt>`); the gateway
verifies it against the portal JWKS (RS256, scope="api", aud contains the target site,
not in the published revoked-jti denylist), then forwards `/api/<site>/<path>` to that
site's REST base injecting the site's OWN service credential. Sub-sites are never changed.
"""

import json
import logging
import os
import re
import time
from urllib.parse import quote, unquote

import anyio
import httpx
import jwt
from jwt import PyJWKClient
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

# hop-by-hop headers not forwarded verbatim (+ host/authorization which we rewrite)
_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te",
        "trailers", "transfer-encoding", "upgrade", "host", "content-length", "authorization"}
# 클라이언트가 실어 보내도 상류로 넘기지 않는 것 — 위임 발급의 호출자 헤더는 게이트웨이만 싣는다(gateway.DELEGATE_HEADER).
# 앱은 시크릿 대조 뒤 이 값을 그대로 믿고, Caddy 는 이 이름을 지우지 않는다.
_NEVER_FORWARD = {"x-hwax-delegate-email", "x-hwax-delegate-service",
                  # 소속 · plat 증명(gateway AFF_HEADER · PLAT_HEADER) — 사람별 경로에서 게이트웨이가 지은 것만 간다. 클라이언트 사본은
                  # 서명이 맞을 리 없지만, 같은 이름이 둘 실리면 앱이 어느 쪽을 읽을지 모른다(HWAXPortal docs/mxwp-wiki P4).
                  "x-heax-user-affiliation", "x-heax-aff-proof", "x-heax-user-plat", "x-heax-plat-proof",
                  # 승인 기록의 서명(gateway.RECEIPT_PROOF_HEADER) — 게이트웨이가 StepForge 원장에서 직접 읽었다는 뜻이라 사람이 실어 보낸 것은 지운다
                  "x-heax-receipt-proof",
                  # 서명 단언(StepForge · 리스크 앱의 X-Heax-Sso-Assertion) — 게이트웨이가 받은 것만 싣는다(rest_call 의 단언 쓰기 · per_user 의
                  # token_header 는 거르기 뒤에 제 값을 넣는다). 클라이언트 사본을 넘기면 가로챈 단언이 수명(최대 한 시간) 동안 이 길로 되쓰인다.
                  "x-heax-sso-assertion"}



log = logging.getLogger("hwax-mcp-gateway")

# 포털 서명 키(JWKS) 조회 한도(초). PyJWKClient 의 기본은 30초이고 urllib 로 **동기**로 받는다 — 요청 인증 안에서 이벤트 루프를
# 붙잡았다. 포털이 매달리면 게이트웨이 전체(진행 중인 도구 호출·호출자에게 보내는 ping 까지)가 최대 30초 멈춰, 호출자들의 침묵
# 한도와 heartbeat 를 한꺼번에 건드린다. 죽은 상대를 재는 값이라 짧게 두고, 조회 자체는 스레드로 뺀다(2026-10-08 결정표 gateway-23).
JWKS_TIMEOUT_S = float(os.environ.get("GATEWAY_JWKS_TIMEOUT", "5"))
# 상류를 기다리는 한도(초) — read 침묵·write·pool 각각이고 **전체 기한이 아니다**(2GB 업로드·결과 스트림은 길어도 상류가 이만큼
# 말이 없을 때만 끊긴다). 연결은 종전 30초 그대로다(죽은 상대를 재는 값). 이 길은 안쪽이라 부르는 쪽 한도보다 짧아야 한다 — 가장
# 짧은 바깥이 리스크 앱의 원천 호출 120초(HWAXRisk DEFAULT_SOURCE_CALL_TIMEOUT_S, 위임 캡처가 /api/step-forge 로 큰 트리를 읽는다)라
# 그 밑 110 이다(nginx /mcp-gw/ 는 1시간). 종전 30초는 그 트리를 다리로만 30초에 끊고 502 `upstream unreachable` 이라고 말했다(BEH-3).
# GATEWAY_REST_CALL_TIMEOUT 은 쓰지 않는다 — 그것은 rest_call(MCP) 한 건의 전체 기한이고 기본이 호출 한도(600)라 이 길의 바깥보다 길다.
REST_PROXY_UPSTREAM_TIMEOUT_S = float(os.environ.get("REST_PROXY_UPSTREAM_TIMEOUT_S", "110"))
# 만료된 토큰에 돌려주는 401 본문 — `/mcp` 와 `/api/` 가 같은 말을 한다. 틀린 토큰과 같은 `unauthorized` 로 답하던 때는
# 수 시간짜리 심의 도중에 자격이 끝난 것을 호출자(엔진)가 원인으로 적을 수 없었다.
EXPIRED_BODY = {"error": "expired", "detail": "토큰 수명이 끝났다(포털 CHAT_PAT_TTL_S 또는 PAT 만료)"}


class PatExpired(Exception):
    """서명은 맞는데 수명이 끝난 토큰 — 틀린 토큰(None)과 가른다."""


# StepForge 의 POST 가운데 이 다리가 여는 것(HWAXPortal docs/forge-cad FC-35) — 부품 앱이 포털 중계로 부른다. 나머지 POST 는 그대로 닫혀 있다.
#   read    목록 · 이름을 본문으로 받아 POST 일 뿐 남기는 것이 없다. 읽기 전용 토큰도 된다
#   export  그 파트의 STEP 을 산출물로 남긴다. 읽기 전용 토큰은 안 된다
#   person  상세를 세트에 등록한다 · 승인한 개정을 과제의 새 개정으로 올린다 · 반출을 승인한 모델을 맡긴다(approved-model.md). 부르는 사람의 서명 단언을 실어 보내고, 못 받으면 보내지 않는다(서비스 자격으로 쓰지 않는다)
_STEP_FORGE_POSTS = (
    (re.compile(r"api/part-history"), "read"),
    (re.compile(r"api/projects/[^/]+/part-location"), "read"),
    (re.compile(r"api/projects/[^/]+/export-part-step"), "export"),
    (re.compile(r"api/projects/[^/]+/details"), "person"),
    (re.compile(r"api/projects/[^/]+/cad-revisions"), "person"),
    (re.compile(r"api/cad-reviews/[^/]+/models"), "person"),
)
_READ_BODY_MAX = 256 * 1024      # read · export 의 본문(JSON) 상한 — 경로 목록과 이름뿐이다


def opened_post(site: str, method: str, path: str) -> str | None:
    """이 요청이 위 표의 POST 인가 — read | export | person, 아니면 None."""
    if site != "step-forge" or method.upper() != "POST":
        return None
    return next((kind for at, kind in _STEP_FORGE_POSTS if at.fullmatch(path.strip("/"))), None)


def leaves_base(path: str) -> bool:
    """경로가 그 사이트의 주소 밖으로 나가나 — `..` 마디가 있으면 참. httpx 가 `..` 를 접으므로 허브처럼 한 주소에 앱이 여럿이면
    그 사이트에 실은 자격이 다른 앱의 주소로 간다. 앞단이 한 번 더 풀 수 있어 %2e 로 적은 것도 본다."""
    for _ in range(4):
        if ".." in re.split(r"[/\\]", path):
            return True
        path = unquote(path)
    return False


def credential_mode(conf: dict) -> str:
    """이 사이트를 **누구 명의로** 부르는가. `per_user` | `inject` | `none`.

    **정본은 여기 하나다** — REST 프록시와 게이트웨이의 MCP 다리가 같은 답을 봐야 한다.
    `per_user` 가 `inject` 를 이긴다. 사용자 위임이 가능한 사이트를 서비스 자격으로 부르면
    잡 소유자가 한 명으로 뭉치고 감사 원장에는 그 한 명이 전부 한 것으로 남는다.
    """
    if conf.get("per_user"):
        return "per_user"
    return "inject" if conf.get("inject") else "none"


def is_read_only(claims: dict) -> bool:
    """포털 PAT 가 읽기 전용인가 — scopes 에 read 가 있고 write 가 없을 때만. 칸이 없는 옛 PAT 은 포털 기본(read · write)이라 아니다.
    챗 · 절차 PAT 의 `["chat"]` 은 읽기 전용이 아니다('write 가 없으면 읽기' 로 보면 웹 챗이 막힌다 — HWAXPortal docs/followups-1017 FU-D18)."""
    raw = (claims or {}).get("scopes")
    if not isinstance(raw, list):
        return False
    s = {str(x).strip().lower() for x in raw}
    return "read" in s and "write" not in s


def allowed_methods(conf: dict) -> list[str] | None:
    """이 사이트에서 허용되는 HTTP 메서드. None = 제한 없음.

    **정본은 여기 하나다.** 게이트웨이의 MCP 다리(`gateway._rest_call`)도 이것을 부른다 —
    같은 규칙을 두 군데 적어 두면 MCP 로는 통하고 REST 로는 막히는(또는 그 반대) 두 얼굴이 된다.
    """
    if conf.get("methods"):
        return list(conf["methods"])        # 사이트가 명시했으면 그대로
    # **쓰기의 기본은 닫힘이다.** 여는 길은 둘뿐 —
    #   · `per_user` : 호출자 본인의 토큰으로 가므로 권한 상승이 없다. 그 사이트가 자기
    #     사용자에게 허용하는 만큼만 되고, 누가 했는지도 상류 원장에 남는다.
    #   · `methods`  : 사람이 그 사이트에 대해 명시적으로 열었다.
    #
    # ⚠ `inject` 는 그 사이트의 **마스터 키**라 당연히 묶이지만, 자격이 **아무것도 없는**
    # 사이트(`none`)도 똑같이 묶는다. 예전엔 "주입이 없으니 권한 상승도 없다" 고 보고 열어
    # 뒀는데, 그 전제가 틀렸다 — 상류가 무인증 200 이면(ai-data-hub 실측) 이 프록시가
    # **유일한 관문**이라 '권한 상승이 없다' 가 아니라 '아무 통제도 없다' 였다. 게다가 이제
    # `rest_call` 로 LLM 이 부를 수 있어서, 전문가챗 허가만 있는 사람(feat:expert-chat 이
    # plat:aidatahub 를 함의한다)이 변경 op 를 그대로 부를 수 있었다.
    #
    # ⚠ `delegate` · `write_paths`(StepForge — HWAXPortal docs/core-link §5)는 여기서 열지 않는다. 그 쓰기는 MCP 다리(`gateway._rest_call`)만
    # 부르는 사람의 서명 단언을 실어 보낸다. 이 프록시(`/api/<site>/`)는 위 `_STEP_FORGE_POSTS` 의 넷만 따로 열고(쓰기 하나는 단언과 함께)
    # 그 밖은 GET · HEAD 그대로다 — 메서드째 열면 서비스 토큰(inject)으로 쓰기가 나간다.
    return None if credential_mode(conf) == "per_user" else ["GET", "HEAD"]

class PortalPatVerifier:
    """포털 PAT 검증(JWKS RS256, scope=api, aud, 폐기목록 60s 캐시). /mcp 게이트와 REST 프록시가 공유.
    verify(token, audience) → 성공 시 claims dict, 실패 시 None(오류를 None 으로 흡수). **만료만** `PatExpired` 로 올린다."""

    def __init__(self, portal_conf: dict):
        jwks_url = portal_conf.get("jwks_url")
        self.jwks = PyJWKClient(jwks_url, cache_keys=True, timeout=JWKS_TIMEOUT_S) if jwks_url else None
        self._revoked_url = portal_conf.get("revoked_url")
        self._revoked: set[str] = set()
        self._revoked_at = 0.0
        self._client = httpx.AsyncClient(timeout=10.0)

    async def _revoked_set(self) -> set[str]:
        now = time.monotonic()
        if not self._revoked_url or (self._revoked_at and now - self._revoked_at < 60):
            return self._revoked
        try:
            r = await self._client.get(self._revoked_url, timeout=5)
            r.raise_for_status()
            body = r.json()
            # ⚠ 'revoked' 키가 없으면 빈 목록으로 받아들이면 안 된다. 포털 재기동 중
            # 앞단이 200 으로 {"detail": …} 같은 것을 돌려주면 폐기가 통째로 꺼지고,
            # _revoked_at 도장까지 찍혀 60초 동안 재조회조차 안 한다. 토큰이 무기한으로
            # 발급될 수 있는 지금 이것이 마지막 방어선이라 조용히 비우면 안 된다.
            if not isinstance(body, dict) or "revoked" not in body:
                raise ValueError(f"revoked 목록 형식이 아니다: {str(body)[:120]}")
            self._revoked = set(body["revoked"])
            self._revoked_at = now
        except Exception as exc:  # noqa: BLE001 — 직전 목록 유지(fail-closed 는 더 위험)
            # 조용히 넘기지 않는다. 이 목록은 무기한 토큰의 유일한 차단 수단이라,
            # 갱신 실패가 이어지면 폐기가 반영 안 된 채 계속 도는 것이므로 보여야 한다.
            log.warning("폐기목록 갱신 실패 — 직전 목록(%d건) 유지: %r", len(self._revoked), exc)
        return self._revoked

    async def verify(self, token: str, audience: str) -> dict | None:
        if not self.jwks or not token:
            return None
        try:
            # 키 조회는 스레드에서 — 모르는 kid 면 포털에 동기로 묻는다(JWKS_TIMEOUT_S 주석).
            key = (await anyio.to_thread.run_sync(self.jwks.get_signing_key_from_jwt, token)).key
            claims = jwt.decode(token, key, algorithms=["RS256"], audience=audience,
                                options={"require": ["exp", "aud", "sub", "jti"], "leeway": 30})
            if claims.get("scope") != "api":
                return None
            if claims["jti"] in await self._revoked_set():
                return None
            return claims
        except jwt.ExpiredSignatureError:
            raise PatExpired() from None
        except Exception:  # noqa: BLE001 — any failure = not a valid PAT
            return None


class RestProxy:
    def __init__(self, rest_conf: dict, portal_conf: dict, audit, allow=None, mint=None, deny_text=None, proofs=None, forget=None,
                 person=None, person_forget=None):
        # `forget(app_id, email, tok)` — per_user 사이트가 우리가 실은 토큰을 401 로 거절하면 그 토큰을 캐시에서 버린다(gateway._forget_user_pat,
        # HWAXPortal docs/request-1027 HG-04). 흘려보낸 본문이라 안에서 다시 보내지 않는다 — 응답에 X-Gateway-Token-Evicted 를 달아
        # 게이트웨이 자신의 401(PAT 거절)과 가른다. 호출자가 다시 보내면 새 토큰으로 간다.
        self.forget = forget
        # `person(app_id, email) -> (헤더, 단언)` — 사람 명의로만 여는 쓰기(_STEP_FORGE_POSTS 의 person)에 싣는다. 없으면 그 경로는 503 이다.
        # `person_forget(app_id, email, 단언)` — 위층이 401 · 403 으로 거절한 단언을 캐시에서 버린다(다시 보내지는 않는다 — 쓰기다).
        self.person = person
        self.person_forget = person_forget
        # `proofs(app_id, email, pat_groups) -> {헤더: 값}` — per_user 사이트에 실을 소속 · plat 증명(gateway._rest_proofs). MCP 경로와
        # 같은 규칙을 게이트웨이에서 주입받는다. 없으면 싣지 않는다(앱은 범위 토큰 없음으로 본다 — 닫힌 쪽).
        self.proofs = proofs
        # ⚠ `allow(site, groups)` 는 **MCP 경로와 같은 규칙**이다(`gateway._backend_allowed`).
        # 없이 두면 이 프록시는 자격 체계를 통째로 우회한다 — 아래 handle() 참조.
        self.allow = allow
        # `deny_text(site, groups, email)` — 403 본문의 사유. MCP 경로(gateway._deny_text)와 같은 말을 해야
        # 정책 미수신의 일시 거부가 이 경로에서만 "포털에서 청하라" 로 남지 않는다(3라운드 검토).
        self.deny_text = deny_text
        # `mint(app_id, email) -> token` — per_user 사이트를 **호출자 본인 명의로** 부를 때 쓴다.
        # 게이트웨이가 쥔 기계(`_user_pat`)를 주입받는다. 없으면 per_user 사이트는 막는다.
        self.mint = mint
        self.rest = rest_conf or {}
        self.audience_ok = set(portal_conf.get("audience_ok", list(self.rest)))
        self.audit = audit
        jwks_url = portal_conf.get("jwks_url")
        self.jwks = PyJWKClient(jwks_url, cache_keys=True, timeout=JWKS_TIMEOUT_S) if jwks_url else None
        self._revoked_url = portal_conf.get("revoked_url")
        self._revoked: set[str] = set()
        self._revoked_at = 0.0
        self._client = httpx.AsyncClient(
            timeout=httpx.Timeout(REST_PROXY_UPSTREAM_TIMEOUT_S, connect=min(30.0, REST_PROXY_UPSTREAM_TIMEOUT_S)),
            follow_redirects=False)

    async def _revoked_set(self) -> set[str]:
        """Portal-published revoked-jti denylist, cached 60s. Fail-open (keep last-known)."""
        now = time.monotonic()
        if not self._revoked_url or (self._revoked_at and now - self._revoked_at < 60):
            return self._revoked
        try:
            r = await self._client.get(self._revoked_url, timeout=5)
            r.raise_for_status()
            body = r.json()
            # ⚠ 'revoked' 키가 없으면 빈 목록으로 받아들이면 안 된다. 포털 재기동 중
            # 앞단이 200 으로 {"detail": …} 같은 것을 돌려주면 폐기가 통째로 꺼지고,
            # _revoked_at 도장까지 찍혀 60초 동안 재조회조차 안 한다. 토큰이 무기한으로
            # 발급될 수 있는 지금 이것이 마지막 방어선이라 조용히 비우면 안 된다.
            if not isinstance(body, dict) or "revoked" not in body:
                raise ValueError(f"revoked 목록 형식이 아니다: {str(body)[:120]}")
            self._revoked = set(body["revoked"])
            self._revoked_at = now
        except Exception as exc:  # noqa: BLE001 — 직전 목록 유지(fail-closed 는 더 위험)
            # 조용히 넘기지 않는다. 이 목록은 무기한 토큰의 유일한 차단 수단이라,
            # 갱신 실패가 이어지면 폐기가 반영 안 된 채 계속 도는 것이므로 보여야 한다.
            log.warning("폐기목록 갱신 실패 — 직전 목록(%d건) 유지: %r", len(self._revoked), exc)
        return self._revoked

    def _verify(self, token: str, site: str) -> dict:
        if not self.jwks:
            raise ValueError("portal jwks not configured")
        key = self.jwks.get_signing_key_from_jwt(token).key  # cached by kid after first fetch
        claims = jwt.decode(token, key, algorithms=["RS256"], audience=site,
                            options={"require": ["exp", "aud", "sub", "jti"], "leeway": 30})
        if claims.get("scope") != "api":
            raise ValueError("token is not scope=api")
        return claims

    async def handle(self, request: Request):
        site = request.path_params["site"]
        path = request.path_params["path"]
        conf = self.rest.get(site)
        t0 = time.monotonic()
        if not conf or site not in self.audience_ok:
            return JSONResponse({"error": f"unknown site: {site}"}, status_code=404)
        # 이 경로는 MCP 요청 컨텍스트 밖이라 감사가 스스로 주소를 못 읽는다 — 직접 넘긴다. nginx 를 거친 요청이면
        # uvicorn 이 이미 nginx 의 $remote_addr 로 바꿔 두었다(HWAXPortal docs/gateway-audit-ip D-2). 형식 검사는 감사가 한다.
        ip = getattr(request.client, "host", None)
        # 감사의 도구 칸 — 토큰 없이도 보낼 수 있는 줄이라 요청이 정한 길이를 그대로 싣지 않는다(검토 1차).
        what = f"{request.method[:10]} /{path[:200]}"
        if leaves_base(path):
            self.audit(what, site, False, "path leaves the site", 0, ip=ip)
            return JSONResponse({"error": "bad path", "detail": "경로에 `..` 를 쓸 수 없다."}, status_code=400)
        auth = request.headers.get("authorization", "")
        token = auth[7:].strip() if auth[:7].lower() == "bearer " else ""
        if not token:
            self.audit(what, site, False, "pat: missing bearer", 0, ip=ip)
            return JSONResponse({"error": "missing bearer PAT"}, status_code=401)
        try:
            # 스레드에서 — `_verify` 는 모르는 kid 면 포털에 동기로 묻는다(JWKS_TIMEOUT_S 주석).
            claims = await anyio.to_thread.run_sync(self._verify, token, site)
            if claims["jti"] in await self._revoked_set():
                raise ValueError("token revoked")
        except jwt.ExpiredSignatureError:
            self.audit(what, site, False, "pat: expired", 0, ip=ip)
            return JSONResponse(EXPIRED_BODY, status_code=401)
        except Exception as e:  # noqa: BLE001
            self.audit(what, site, False, f"pat: {e!r}", 0, ip=ip)
            return JSONResponse({"error": "invalid PAT", "detail": str(e)}, status_code=401)
        # 계정은 MCP 줄과 같게 이메일로 적는다 — `sub` 는 SSO 사용자면 이메일이 아닐 수 있다(D-6).
        who = str(claims.get("email") or "").strip().lower() or claims.get("sub")

        # ⚠ 서비스 자격증명을 주입하는 사이트는 기본적으로 읽기만 허용한다.
        # 아래 inject 는 "그 사이트의 마스터 키" 다. PAT 검증은 서명·aud·scope=="api"·폐기목록
        # 까지고 groups 도 PAT 의 scopes 도 경로도 보지 않으므로, 포털에 로그인한 최저 권한
        # 사용자가 aud 만 맞는 PAT(ttl_days=0 이면 100년)를 스스로 찍어 공개 오리진
        # /mcp-gw/api/<site>/... 로 그 마스터 키 권한을 그대로 쓸 수 있었다. 아무도 실수하지
        # 않아도 그렇게 된다 — 허용 audience 목록이 사용자·그룹과 무관한 전역 설정이기 때문이다.
        # 쓰기를 열려면 사이트 설정에 methods 를 명시하게 한다(감사로그 기준 이 프록시는
        # 아직 호출 0건이라, 닫아도 깨지는 사용처가 없다).
        # inject 가 없는 사이트는 권한 상승이 없으므로 종전대로 둔다.
        allowed = allowed_methods(conf)
        opened = opened_post(site, request.method, path)
        if opened is None and allowed is not None and request.method.upper() not in {m.upper() for m in allowed}:
            self.audit(what, site, False, "method not allowed", 0,
                       caller=who, ip=ip, via="pat")
            return JSONResponse(
                {"error": "method not allowed for this site",
                 "detail": f"{site} 는 {'/'.join(allowed)} 만 허용한다. 쓰기가 필요하면 "
                           f"게이트웨이 설정의 rest.{site}.methods 에 명시하라."},
                status_code=405)

        # 읽기 전용 PAT(scopes 에 read 만)는 GET · HEAD 만 — MCP 의 rest_call 과 같은 규칙(HWAXPortal docs/followups-1017 결정 5).
        if is_read_only(claims) and request.method.upper() not in ("GET", "HEAD") and opened != "read":
            self.audit(what, site, False, "read-only", 0, caller=who, ip=ip, via="pat")
            return JSONResponse({"error": "read-only token",
                                 "detail": "읽기 전용 토큰(scopes 에 read 만)은 GET · HEAD 만 부른다."}, status_code=403)

        # ⚠ **자격을 MCP 와 같은 규칙으로 본다.** 여태 PAT 서명·aud·scope·폐기목록까지만
        # 보고 **groups 를 안 봤다** — 그래서 자격 0개인 사람이 MCP 로는 `forbidden:` 을
        # 받는 백엔드를 이 경로로는 200 으로 읽었다(실측). `inject` 없는 사이트는 권한
        # 상승이 없다고 봤는데, 상류 AIDataHub 가 **인증 없이 200** 이라 이 프록시가
        # 유일한 관문이었다(6차 감사). 규칙은 게이트웨이에서 주입받는다 — 여기서 다시
        # 만들면 두 경로가 어긋난다.
        if self.allow is not None:
            groups = [str(g) for g in (claims.get("groups") or [])]
            if not await self.allow(site, groups, str(claims.get("email") or "")):
                self.audit(what, site, False, "forbidden", 0,
                           caller=who, ip=ip, via="pat")
                detail = "이 백엔드를 쓸 권한이 없습니다 — 포털 '내 권한' 에서 요청하세요."
                if self.deny_text is not None:
                    try:
                        detail = await self.deny_text(site, groups, str(claims.get("email") or ""))
                    except Exception:  # noqa: BLE001 — 사유 조회가 죽어도 403 자체는 낸다
                        pass
                return JSONResponse({"error": f"forbidden: {site}", "detail": detail}, status_code=403)

        # 풀린 경로를 다시 적는다 — 그대로 이으면 이름에 든 `?` · `#` · `%` 가 질의 · 조각 · 다른 글자로 읽혀 엉뚱한 주소가 된다.
        url = conf["base"].rstrip("/") + "/" + quote(path.lstrip("/"), safe="/:@!$&'()*+,;=~")
        _skip = _HOP | _NEVER_FORWARD
        headers = {k: v for k, v in request.headers.items() if k.lower() not in _skip}
        email = str(claims.get("email") or "").strip().lower()
        mode = credential_mode(conf)                       # per_user | inject | none
        tok = None
        if mode == "per_user":
            # 서비스 자격으로 조용히 강등하지 않는다 — 그러면 남의 시야로 200 을 돌려주고,
            # 실패가 정상 응답과 구분되지 않는다(MCP 경로와 같은 자세).
            if not self.mint:
                return JSONResponse({"error": "per-user credential minting not wired",
                                     "detail": f"{site} 는 본인 명의로만 부른다."}, status_code=503)
            if not email:
                return JSONResponse({"error": "PAT 에 이메일이 없다",
                                     "detail": f"{site} 는 본인 명의로만 부른다."}, status_code=401)
            try:
                tok, tok_header = await self.mint(str(conf["per_user"]), email)
            except Exception as e:  # noqa: BLE001
                self.audit(what, site, False, f"per-user: {e!r}", 0,
                           caller=who, ip=ip, via="pat")
                return JSONResponse({"error": f"{email} 자격증명을 받지 못했다",
                                     "detail": str(e)[:300]}, status_code=502)
            if tok_header:
                headers[tok_header] = tok
            else:
                headers["Authorization"] = f"Bearer {tok}"
            if self.proofs is not None:
                try:
                    headers.update(await self.proofs(str(conf["per_user"]), email,
                                                     [str(g) for g in (claims.get("groups") or [])]))
                except Exception:  # noqa: BLE001 — 증명을 못 지으면 싣지 않는다(앱은 범위 토큰 없음으로 본다 — 닫힌 쪽)
                    log.warning("소속 · plat 증명을 짓지 못했다(%s) — 증명 없이 부른다", site)
        elif mode == "inject":
            headers[conf["inject"]["header"]] = conf["inject"]["value"]  # the site's OWN service credential
        headers["x-forwarded-user"] = email                # identity hint (site may ignore)
        asserted = None
        if opened == "person":
            dlg = str(conf.get("delegate") or "")
            if not email:
                return JSONResponse({"error": "PAT 에 이메일이 없다", "detail": f"{site} 의 이 쓰기는 본인 명의로만 간다."}, status_code=401)
            try:
                if self.person is None or not dlg:
                    raise RuntimeError(f"rest.{site}.delegate 가 없다(STEPFORGE_SSO_SECRET 을 적고 provision-config.sh 를 다시 돌린다)")
                header, asserted = await self.person(dlg, email)
            except Exception as e:  # noqa: BLE001
                self.audit(what, site, False, f"assertion: {e!r}", 0, caller=who, ip=ip, via="pat")
                return JSONResponse({"error": "assertion unavailable", "detail": f"{email} 명의의 서명을 받지 못했다 — {str(e)[:300]}"},
                                    status_code=503)
            headers[header] = asserted
        sent = None
        if opened in ("read", "export"):
            sent, no = b"", None
            async for chunk in request.stream():
                sent += chunk
                if len(sent) > _READ_BODY_MAX:
                    break
            try:
                asked = json.loads(sent) if len(sent) <= _READ_BODY_MAX else None
            except ValueError:
                asked = None
            if len(sent) > _READ_BODY_MAX:
                no = (413, "body too large", f"본문은 {_READ_BODY_MAX // 1024} KB 까지다.")
            elif not isinstance(asked, dict):
                no = (400, "bad body", "본문은 JSON 객체여야 한다.")
            elif asked.get("store_zones"):       # part-location 이 남기는 단 하나 — 이 다리는 읽기만 연다
                no = (405, "method not allowed for this path", "store_zones 는 구역을 저장한다 — 여기서는 읽기만 된다.")
            if no:
                self.audit(what, site, False, no[1], 0, caller=who, ip=ip, via="pat")
                return JSONResponse({"error": no[1], "detail": no[2]}, status_code=no[0])
        # ⚠ **요청도 응답도 버퍼링하지 않는다.** 종전엔 `await request.body()` 가 업로드 전량을 메모리에 받았고
        #   응답도 `up.content` 로 통째였다 — 2GB k파일이 이 경로로 못 가던 확정 원인이고(2026-09-24 적대 검토),
        #   result.zip 을 받으면 게이트웨이가 그만큼 부풀었다. 요청은 request.stream() 을 그대로 흘리고,
        #   응답은 StreamingResponse 로 흘린다. 스트림 자체는 이 프록시가 만들지 않으므로 상한을 두지 않는다 —
        #   받는 쪽(브라우저·curl)이 바이트를 감당한다. 모델에 보이는 rest_call 만 상한이 있다.
        async def _body():
            async for chunk in request.stream():
                yield chunk
        try:
            # 같은 키를 여러 번 준 쿼리(`?tags=a&tags=b`)를 접지 않는다 — dict() 는 마지막 값만 남겼다.
            req = self._client.build_request(request.method, url, params=request.query_params.multi_items(),
                                             content=_body() if sent is None else sent, headers=headers)
            up = await self._client.send(req, stream=True)
        except (httpx.ReadTimeout, httpx.WriteTimeout, httpx.PoolTimeout):
            # 느린 것과 안 닿는 것을 가른다(rest_call 과 같은 자세) — 연결 시간 초과(ConnectTimeout)는 아래 502 다. 응답 머리가 온 뒤의
            # 침묵은 이미 상태를 보낸 스트림 안이라 여기로 오지 않는다.
            late = f"{site} 가 {REST_PROXY_UPSTREAM_TIMEOUT_S:g}초 안에 답하지 않았다(REST_PROXY_UPSTREAM_TIMEOUT_S)"
            self.audit(what, site, False, late,
                       round((time.monotonic() - t0) * 1000), caller=who, ip=ip, via="pat")
            return JSONResponse({"error": "upstream timeout", "detail": late}, status_code=504)
        except Exception as e:  # noqa: BLE001
            self.audit(what, site, False, f"upstream: {e!r}",
                       round((time.monotonic() - t0) * 1000), caller=who, ip=ip, via="pat")
            return JSONResponse({"error": "upstream unreachable", "detail": str(e)}, status_code=502)
        evicted = mode == "per_user" and up.status_code == 401 and self.forget is not None
        if evicted:
            self.forget(str(conf["per_user"]), email, tok)
        if asserted is not None and up.status_code in (401, 403) and self.person_forget is not None:
            self.person_forget(str(conf["delegate"]), email, asserted)
        self.audit(what, site, up.status_code < 400, None,
                   round((time.monotonic() - t0) * 1000), caller=who, ip=ip, via="pat",
                   note="token-evicted" if evicted else None)
        out_headers = {k: v for k, v in up.headers.items() if k.lower() not in _HOP}
        if evicted:
            out_headers["X-Gateway-Token-Evicted"] = "1"

        async def _out():
            try:
                async for chunk in up.aiter_raw():
                    yield chunk
            finally:
                await up.aclose()
        return StreamingResponse(_out(), status_code=up.status_code, headers=out_headers)

    def routes(self) -> list[Route]:
        return [Route("/api/{site}/{path:path}", self.handle,
                      methods=["GET", "POST", "PUT", "PATCH", "DELETE"])]
