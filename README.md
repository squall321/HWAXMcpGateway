# HWAX MCP Gateway

HWAX 페더레이션의 **중앙 MCP 게이트웨이**. 채팅 에이전트(HWAXAgentServer)가 서버별 MCP를 직접 들고 fan-out하던 것을, 이 게이트웨이 1개 엔드포인트로 모았다. 게이트웨이가 3개 백엔드 MCP를 집계해 도구를 재노출하고, 각 백엔드로 호출을 포워딩할 때 **해당 서버의 토큰을 중앙에서 주입**한다(토큰이 에이전트 설정에서 게이트웨이로 이동).

## 구조
- `gateway.py` — FastMCP 저수준 Server(`fm._mcp_server`)에 `@list_tools`/`@call_tool(validate_input=False)`을 달아 집계 재노출. 전송은 `fm.streamable_http_app()`(StreamableHTTPSessionManager, 경로 `/mcp`)을 그대로 쓰고, SignalForge식 순수 ASGI `_bearer_gate`로 감싸 인바운드 `Authorization: Bearer <GW_TOKEN>` 인증.
- 기동 lifespan에서 백엔드별 `streamablehttp_client` + `ClientSession.initialize()` + `list_tools()`를 1회 수행해 원본 `types.Tool`을 무손실 수집. 이름 충돌(현재 `extract_pptx_images` 2건)만 `backend_` 프리픽스로 rename → 정확히 46개 고유 도구.
- `call_tool`은 route 맵으로 백엔드를 찾아 raw `ClientSession.call_tool`의 `CallToolResult`를 그대로 반환(langchain 이중변환 회피, image/structuredContent 충실도 보존). 세션이 죽으면 1회 재연결하고, 재시도는 첫 시도와 **같은 자격**으로 나간다 — 신원 전달 백엔드(`IDENTITY_FWD_BACKENDS`, 기본 `hwax-deliberation` 과 부품 포지 여섯 · DropForge)는 신원 헤더를 실은 단발 세션으로 부르므로 상주 세션이 죽어 있어도 재연결을 기다리지 않는다.
- 백엔드에는 **tools/call 한 번만** 보낸다(`_tools_call_only` — 상주 세션 · 일회성 세션 모두). MCP 파이썬 클라이언트의 `call_tool` 은 호출이 성공한 **뒤에** 출력 스키마를 대조하는데(캐시에 없는 이름이면 `tools/list` 를 다시 묻는다), 그 대조가 실패하면 예외가 올라와 재연결 · 토큰 재발급 재시도가 **이미 돈 도구를 다시** 돌렸다. 그래서 **게이트웨이는 백엔드 답의 출력 스키마(`outputSchema`)를 대조하지 않는다** — 답을 그대로 돌려주고, 대조는 그 답을 받는 끝 클라이언트가 한다(HWAXPortal docs/report-figures RF-26 · docs/leftovers-1121).
- 백엔드 1개가 기동 시 다운이면 그 도구만 빠지고 나머지는 정상 노출(전체 실패 아님).

## 인가 — 그룹 기반 도구 필터 (계획서 §4)
백엔드별 가시성을 caller의 `groups`로 건다. 에이전트가 매 요청 `X-HWAX-Groups`(콤마구분)에 사용자 그룹을 실어 보내면, 게이트웨이가:
- **`tools/list`** 를 필터 — 백엔드 `allowed_groups`가 caller groups와 교집합이 있는 도구만 노출(보이지 않는 도구는 LLM이 존재조차 모름).
- **`tools/call`** 을 가드 — list에서 숨겼어도 직접 호출을 시도하면 `forbidden`(이중 방어).

포털 PAT 로 들어온 호출은 PAT 에 박힌 발급 때 값이 아니라 포털의 **지금** 답(`GET /internal/access/entitlements`)을 쓴다 — 권한 키(`feat:`·`plat:`)는 응답의 `keys` 로 바꾸고, 관리자 표지(`portal-admin`)는 PAT 에 박힌 것을 떼고 응답이 `"is_admin": true` 일 때만 붙인다. 이 그룹은 신원 전달 백엔드까지 내려가므로, 떼지 않으면 관리자 해제가 하위에서 먹지 않는다. 칸이 없으면(옛 포털) 붙이지 않는다 — 이 표지를 읽는 백엔드·`allowed_groups` 규칙이 없어 아무도 막히지 않는다(2026-10-07 dev 대조). 포털에 물을 때는 토큰의 로그인 그룹을 그대로 준다(누가 관리자인지는 포털이 정한다). PAT 의 그룹을 읽는 길은 둘이고 **둘 다** 이렇게 한다 — `/mcp` 는 인증 미들웨어가, REST 프록시(`/api/<site>/`)는 `_rest_groups` 가. 한쪽만 떼면 같은 토큰이 `/mcp` 에서는 막히고 `/api` 에서는 통한다.

규칙: 백엔드 `allowed_groups`가 **비었거나 없으면 전체 공개**(기존 동작 보존), 있으면 교집합 필요. 헤더가 없거나 그룹이 비면 제한 백엔드는 숨김(**fail-closed**). 어느 도구가 어느 백엔드인지는 게이트웨이의 `route` 맵만 알기에(에이전트엔 평탄화되어 도착) 필터는 여기서만 가능하다. 헤더는 `_low.request_context.request.headers`로 읽는다(streamable-http가 Starlette Request를 핸들러까지 전달).

## 읽기 전용 포털 PAT — 조회만(HWAXPortal docs/followups-1017 결정 5)

포털 PAT 의 `scopes` 가 `read` 만이면(**`read` 가 있고 `write` 가 없을 때** — 챗 · 절차 PAT 의 `["chat"]` 은 해당 없음, 칸이 없는 옛 PAT 은
포털 기본 읽기 · 쓰기) 다음만 부른다. 막으면 `read_only: …` 로 까닭(`read-only`) · 도구 이름과 여는 법을 답하고 감사 원장에 `read-only` 를 남긴다.

- 백엔드 도구 — **`read_tools.json`(추적)의 `백엔드키:원래 이름`**(별칭 · 접두 노출 이름도 원래 이름으로 푼다) 또는 **앱이 그 도구에 단
  `readOnlyHint`**(재집계마다 다시 읽는다). 처음 목록은 리스크 앱이 읽기 토큰으로 부르는 26종(10-18 대조). 이 목록은 분석 루틴 단계의 읽기
  목록이기도 하다(아래 '분석 루틴') — 여기 더한 것은 두 쓰임에 다 열리므로 읽기만 더한다. 10-30 에 이름 꼴로 막히던 조회 넷(`ai-data-hub:get_record` ·
  `get_record_sections` · `describe_record_schema` — `record` 가 쓰기 동사, `heax-hwax_risk:risk_next_step` — 조회 낱말이 없다)을 앱 소스로 읽기임을
  확인하고 더했다. 루틴 단계의 이름 규칙을 좁히며(아래 — R3 리뷰 2차) 그 규칙으로만 열리던 진짜 읽기 일곱도 소스로 확인하고 더했다
  (`signalforge:resolve_product_keyword` · `heax-step_forge:resolve_materials` · `reportarchive:resolve` · `testscope:resolve` — `resolve` 가 조회 낱말에서
  빠졌다, `heax-step_forge:upload_instructions` · `heax-kooremapper_mcp:report_upload_instructions` — 안내 글만 준다, `reportarchive:preview_publish` — 게시
  미리보기, 게시하지 않고 확인 토큰은 서명뿐이라 저장이 없다). 11-09 에 쓰기 낱말(`_WRITE_NAME`)에 `link` · `edit` · `sync` 를 더하며
  둘을 더했다 — 그 낱말로 막히게 된 `ste:get_sync_settings`(설정 조회)와 쓰지 않는 미리 보기 `heax-kooremapper_mcp:plan_task_links`
  (HWAXPortal docs/core-link CK-5). 같은 파일의 `deny` 와 박스 덧씌우기 `read_tools.local.json` 의 `deny` 가 맨 먼저다 — 거기 있으면 읽기 목록 · 앱 표지와
  무관하게 막는다(11-17 부터 읽기 전용 PAT 도 — HWAXPortal docs/request-1117 R-7, 종전은 루틴 단계만).
- **재기동 없이**(GW-02) — `read_tools.json` 도 바뀐 시각으로 다시 읽는다(1초에 한 번 본다 · JSON 이 깨지거나 칸 하나라도 목록이 아니면 셋 다 마지막
  값 · 경고). 읽기 전용 PAT 도 박스 덧씌우기 `read_tools.local.json` 의 `tools` 를 읽는다(같은 박스 관리자가 쓰는 파일이라 신뢰가 같다). 차례는 ① 닫기
  목록 ② 앱의 `destructiveHint` ③ 추적 `tools` · `override`(지금 그대로 — 앱의 `readOnlyHint=False` 보다 먼저) ④ 박스 덧씌우기 `tools`(앱이
  `readOnlyHint=False` 를 적지 않았을 때만 — 루틴 · 패널 판정과 같이 앱 표지가 이긴다) ⑤ 앱의 `readOnlyHint`. 거절 글은 `read_only: '<도구>' — 읽기 전용 토큰
  (read-only — …)` 꼴로 부른 앱에 그대로 간다(앞머리 `read_only:` 는 그대로 — 리스크 앱이 그것으로 판정한다).
- **관리자 보기 · 고치기** — MCP `gateway_readonly_allowlist`(포털이 지금 관리자라고 답한 사람만 · tools/list 도 관리자에게만 — 항목마다 출처 ·
  닫힘 · 앱 표지가 막는 항목(`blocked_by_label`), 두 파일의 지문 · 읽은 시각 · 오류, 그리고 같은 항목이 루틴 단계 · MCP Apps 패널의 첫 쓰기 확인에도 든다는
  `scope`). REST `GET /readonly-allowlist[?q=]`(밖에서는 `/mcp-gw/readonly-allowlist`)와 `PATCH /readonly-allowlist`
  — 자격은 게이트웨이 공유 비밀(포털 관리자 화면) 또는 관리자 PAT(MCP 청중, 읽기 전용 PAT 은 보기만). PATCH 본문은
  `{"add": [...], "remove": [...], "deny_add": [...], "deny_remove": [...], "expect": "<지문>"}`(항목은 `백엔드키:원래 이름`, 한 번에 200개까지) — 박스
  덧씌우기를 같은 폴더 임시 파일 → `os.replace` 로 통째로 새로 쓰고(다른 칸은 그대로), `expect` 가 지금 지문과 다르면 409, 파일이 깨져 있으면 덮지 않고
  409 다. 추적 `read_tools.json` 의 항목은 지우지 못한다(git 으로 — 박스에서 닫으려면 `deny_add`). 더한 항목에 앱이 쓰기 · 파괴 표지를 달았으면 항목은
  남기고 `warnings` 에 그 이름과 '표지가 있는 동안 열리지 않는다' 를 싣는다. 고치기마다 감사 한 줄(`PATCH /readonly-allowlist`, note `fp <지문> +항목 -항목
  deny+항목 …` — 120자에서 잘린다, 공유 비밀 호출이면 `caller` 는 함께 실린 `x-hwax-user` — 감사에만 쓰고 권한은 주지 않는다).
- 게이트웨이 자체 도구 — 조회(search_tools · list_tool_apps · rest_catalog · search_conversations · browse_experts · use_experts ·
  verify_answer)는 열고 `save_conversation` 은 막는다. `rest_call` 과 REST 다리(`/api/<site>/`)는 GET · HEAD 만. `invoke_tool` 은 안쪽 도구로 본다.
- 표지 `x-hwax-readonly` 는 PAT 분기에서만 싣고 클라이언트 사본은 두 분기(GW_TOKEN · PAT) 모두 버린다.
- 판정 밖 — 읽기 PAT 로 포털 `/agent/chat` · 카드 대조를 부르면 포털이 챗 PAT 를 새로 찍어 심의(RA 초안 저장)가 돈다. 리스크 앱 패널의
  길이라 그대로 둔다(결정 FU-D17).

## 앱 키 · 환경 · 정본 · 옛 키 — `list_tool_apps`(HWAXPortal docs/request-1117 GW-05)

- 앱 줄마다 `env`(**`dev` · `prod` 둘뿐** — 이름은 게이트웨이가 정한다, 사용자 결정 D5 · DynaForge · 리스크 앱도 같은 이름) · `canonical` · `aliases`
  (`[{key, prefix}]` — 이 앱으로 옮겨 온 옛 키), 옛 키 앱이 아직 붙어 있으면 `replaced_by`. 맨 위 `env` 는 박스 값과 출처(`app_keys.local.json` ·
  `GATEWAY_ENV` · `unset`)다.
- 환경 — 박스 덧씌우기 `app_keys.local.json`(gitignore, merge patch, 바뀐 시각으로 다시 읽음)의 `apps.<키>.env` > `default_env` > 띄운 셸의 `GATEWAY_ENV` >
  `unknown`(출처 `unset` 과 고칠 곳을 note 로 — dev 로도 prod 로도 지어내지 않는다). 운영 박스(cae00)는 `{"default_env": "prod"}` 를, dev 박스는
  `{"default_env": "dev"}` 를 적는다. 다른 이름(staging · production …)은 받지 않고 `env.errors` 에 칸 이름을 싣는다(`env.errors` 는 관리자 · 내부
  서비스에게만 — 박스의 앱 키가 든다).
- 정본 — 덧씌우기 `apps.<키>.canonical`, 없으면 옛 키 · 코어 어휘표의 시험 사본(staging 역할) · 형제 허브(sibling 역할)가 거짓, 나머지는 참.
- 옛 키 표 — 추적 `app_keys.json` 의 `retired`(`dynaforge-prod` → `heax-kooremapper_mcp` · 접두 `dynaforgeprod_`, `stepforge-prod` → `heax-step_forge` ·
  접두 `stepforgeprod_`). 옛 접두 이름을 부르면(직접 · `invoke_tool`) `unknown tool: … — 옛 키 '…' 의 이름이다 — 지금은 앱 '…' 의 '…' 로 부른다`(감사
  note `retired-key`), `list_tool_apps(app=옛 키)` 는 `moved`, 옛 키 · 접두를 담은 `search_tools` 질의는 답에 `moved` 를 싣는다. **대신 부르지 않는다.**
  부르는 사람이 지금 키의 앱을 쓸 권한이 없으면 그 앱 · 도구 이름을 말하지 않고 '다른 앱으로 옮겼다 — 권한이 없다' 만 말한다.
  그 밖의 답은 바이트까지 그대로다.

## 서비스 PAT — 박스 작업의 신원(HWAXPortal docs/core-link SRC-13 · 계약 design §3)

박스 작업(update-all 훅 등)이 사람 손 없이 부르는 신원이다. 포털 관리자가 작업마다 찍고(`POST /auth/pat/service`, 1 ~ 365일), 회수는 기존
폐기 목록(`revoked.json`, 60초마다 읽는다)이다. 게이트웨이 공유 비밀(GW_TOKEN)은 `x-hwax-user` 를 믿어 아무 사람으로나 행세하므로 박스 작업에
내주지 않는다(CK-4).

- 받는 꼴(`_service_scope`) — 청중은 `mcp-gateway-service` 하나뿐(다른 청중이 섞이면 거절) · `purpose: service` · jti 머리 `svc-` ·
  `sub: system:<작업>`(작업은 `^[a-z0-9][a-z0-9-]{0,39}$`) · `scope: api` · `scopes: ["service"]` · 수명 365일까지. 서비스 표지(purpose · 서비스 청중 ·
  `system:` sub · `service` scope) 가운데 하나라도 있는데 꼴이 어긋나면 401(감사 `unauthorized: bad-service-token`)이다 — 일반 PAT 로 떨어지지
  않는다. jti 머리는 표지가 아니다(사람 PAT 의 jti 는 무작위라 우연히 `svc-` 로 시작할 수 있다 — 꼴 검사에만 쓴다). 이메일 · 그룹 칸은 보지 않는다.
- 허용 목록 — 리포 루트의 `service_tools.local.json`(gitignore). 바뀐 시각이 다르면 재기동 없이 다시 읽고, 꼴이 하나라도 틀리면 통째로 버려
  모든 서비스 호출을 막는다(경고 한 줄). 파일에 없는 작업의 토큰은 문에서 **403** 이다.

  ```json
  {"jobs": {"core-link": {"tools": ["heax-step_forge:run_job", "heax-kooremapper_mcp:plan_task_links"],
                          "rest":  [{"site": "step-forge", "method": "POST", "path": "/api/onto-link"}]}}}
  ```

  `tools` 는 `백엔드키:원래 이름`(노출 이름 · 별칭은 원래 이름으로 푼다), `rest` 는 사이트 · 메서드 · 경로가 글자 그대로 맞아야 연다(앞머리
  맞춤 없음 — GET · HEAD 도 적는다).
- 요청 신원 — `x-hwax-user` 를 싣지 않고 안쪽 머리 `x-hwax-service: <작업>` 를 싣는다(클라이언트가 보낸 사본은 모든 분기가 버린다). `via=service`,
  그룹은 `gateway:service` 라 포털 접근 정책을 건너뛴다 — 울타리는 허용 목록이다.
- 집행 — tools/list 는 그 작업의 도구만(rest 항목이 있으면 `rest_call` 도) 낸다. 목록 밖 tools/call 은 `forbidden: <도구> — service-denied(…)` 와
  감사 `mode=refused` 이고, `invoke_tool` 을 거쳐도 안쪽 이름으로 같은 판정이다. `rest_call` 은 rest 항목과 맞을 때만 간다. 리소스 · 프롬프트는
  보이지 않는다.
- 감사 — `caller=system:<작업>` · `note=svc:<jti 의 svc- 뒤 8자>`(예 `svc:0123abcd`) · `via=service`. `/health` 의 `service_jobs` 가 작업마다 도구 수 · REST 수를 싣는다(토큰 ·
  jti 없음). 기동 로그에 작업 줄이 하나 남는다.
- 사람별 위임 앱(리스크 · MX 백서 · DynaForge · ste)은 신원이 없어 서비스 계정으로 불린다. RA · TestScope 는 서비스 세션이 실제 사람의 토큰이라
  서비스 작업이 부르면 그 사람 행세가 된다(CK-4) — 허용 목록에 적어도 읽을 때 빼고(작업 · 도구를 짚는 ⚠ 한 줄, 기동 포함) 호출은
  `service-denied(impersonation)` 이다.
- 신원 전달 백엔드(`IDENTITY_FWD_BACKENDS`, 기본 `hwax-deliberation` 과 부품 포지 여섯 · DropForge)도 같은 자리에서 빼고 호출은 `service-denied(identity-forward)` 다.
  서비스 요청은 사람 · 작업 머리 없이 `gateway:service` 그룹만 실려 그쪽에는 공유 비밀의 내부 호출로 보이고, 심의 엔진은 GW_TOKEN 으로
  게이트웨이를 다시 불러(서비스 울타리 밖) 지정 도구를 돌리고 RA 공유 세션으로 쓰며, 목록 도구는 모든 사람의 잡을 본다. 서비스 신원을 실어
  보낼 길이 생기기 전까지 닫아 둔다.

## 설정 — `gateway_config.json` (gitignore, 시크릿)
**전체 스키마·플레이스홀더는 커밋된 `gateway_config.example.json` 참고** — fresh 배포 시 이걸 복사해 실토큰만 채운다. `gateway_config.json` 자체는 gitignore(600).
현 `mcp_servers.json`과 동일 JSON 스키마 + 최상위 `_gateway` 블록. 백엔드에 선택적 `allowed_groups`(미지정 = 전체 공개).
```json
{
  "_gateway": { "host": "127.0.0.1", "port": 9110, "token": "<GW_TOKEN>" },
  "reportarchive":  { "url": "http://127.0.0.1:3002/mcp", "headers": { "Authorization": "Bearer rat_…",  "X-Workspace-Slug": "dev" }, "allowed_groups": ["report-users"] },
  "signalforge":    { "url": "http://127.0.0.1:8013/mcp", "headers": { "Authorization": "Bearer sfmcp_…" } },
  "mx-white-paper": { "url": "http://127.0.0.1:8765/mcp", "headers": { "Authorization": "Bearer mxwp_…" } }
}
```

## 내부 목적지는 사내 프록시를 거치지 않는다 — `NO_PROXY` 자동 유도
httpx 는 환경의 `HTTP(S)_PROXY` 를 따른다(`trust_env` 기본값). 사내 프록시가 걸린 박스에서는 내부 백엔드 호출까지 프록시로 나가고, 상대가 IP 허용목록으로 거절한다(RA 사람별 위임 403). 게이트웨이는 **설정을 읽은 직후**(클라이언트를 하나도 만들기 전에) 자기가 부르는 주소의 호스트를 `NO_PROXY`·`no_proxy` 에 더한다 — 운영자가 셸에 따로 적지 않아도 된다.

- 모으는 곳 — 백엔드 `url` · `heax_registry.per_user_sso.*.sso_url`·`portal_pat_url` · `heax_registry.rest_sso.*.sso_url` · `rest.*.base` · `portal.api_base`·`jwks_url`·`revoked_url` · `heax_registry.servers_url`·`base`. 레지스트리로 뒤늦게 발견되는 앱은 발견할 때 같은 함수로 더한다. `127.0.0.1`·`localhost`·`::1` 은 늘 넣는다.
- 있던 값은 지우지 않는다. 한쪽 철자에만 있으면 다른 쪽이 그 값을 이어받고(파이썬은 소문자를 먼저 본다), 둘 다 있으면 각자 제 값 뒤에 붙인다. 값이 `*` 하나면 그대로 둔다.
- 호스트만 적는다(포트·계정·쿼리는 뺀다). CIDR 이나 `.example.com` 항목이 이미 있어도 주소를 따로 더한다 — httpx 는 CIDR 을 대역으로 읽지 않고, 점으로 시작하는 항목은 하위 도메인만 덮는다.
- 무엇을 더했는지는 기동 로그에 호스트 이름으로 남는다(`NO_PROXY 에 내부 목적지 N곳을 더했다`). IP·평범한 DNS 이름이 아닌 호스트는 적지 않고 경고를 남긴다.
- 설정에 적힌 주소는 전부 프록시 밖으로 나간다. 프록시를 **거쳐야만** 닿는 주소를 백엔드로 두는 구성과는 맞지 않는다(지금 그런 백엔드는 없다).

## REST 프록시 — 포털 PAT 하나로 하위 사이트 REST API (`rest_proxy.py`)
MCP fan-out과 같은 패턴("호출자 토큰 1개 → 백엔드별 네이티브 토큰 주입")을 **일반 REST**로 확장. 클라이언트가 **포털이 발급한 PAT 하나**(`Authorization: Bearer <JWT>`)로 `/api/<site>/<path>`를 치면, 게이트웨이가:
1. 포털 **JWKS로 PAT 검증**(RS256, `scope=api`, `aud`에 대상 site 포함, exp, 그리고 `portal.revoked_url` 폐기목록에 없을 것 — 60s 캐시).
2. `rest.<site>.base` 로 라우팅하며 **그 사이트의 서비스 토큰을 주입**(`inject.header/value`) 후 httpx 포워드. 호출자 신원은 `X-Forwarded-User` 헤더 + 게이트웨이 audit(`caller`=이메일·`ip`·`via`)에 남는다.
- **하위 사이트 코드는 무변경** — 각 사이트는 자기 서비스 토큰만 본다.
- `/mcp`(GW_TOKEN)와 인증 분리 — `/api/*`는 GW_TOKEN 게이트를 우회하고 라우트가 자체 PAT 검증.
- **graceful**: config에 `rest`/`portal`이 없으면 REST 표면 off, MCP만 정상 기동(옛 config 서버에 새 코드 배포해도 안 깨짐).

### 사이트별 서비스 토큰 조달 (`rest.<site>.inject`)
| site | base | 주입 | 토큰 조달 |
|---|---|---|---|
| mx-white-paper | :8800 | `Authorization: Bearer` | `mxwp_` read+write 토큰 발급 — 인증된 사용자로 `POST /api/v1/me/api-tokens {"scopes":["read","write"]}` (또는 api_tokens 테이블 직접 INSERT: `hash_password(token)`). |
| signalforge | :17370 | `X-API-Key` | 그 서비스의 `settings.API_KEY`(SignalForge `.env`) 그대로. |
| ai-data-hub | :8001 | (없음) | `auth_required=false` → 익명 허용이라 inject 불필요. 잠글 땐 api_keys에 서비스 키 생성 후 `X-API-Key` inject. |

포털 PAT는 `POST /auth/pat`(세션+CSRF, `audiences`는 config `portal.audience_ok` 내에서), 폐기는 `DELETE /auth/pat/{jti}` → `/auth/pat/revoked.json`에 등장(게이트웨이가 폴링).

### StepForge 단언 쓰기 — `rest.step-forge.delegate` · `heax_registry.rest_sso`(HWAXPortal docs/core-link SRC-15 · 계약 §5)

챗의 사람(또는 서비스 PAT 의 작업)이 `rest_call(site="step-forge", method="POST", path=…)` 로 StepForge 온톨로지 적용을 **그 명의로** 부른다.
GET · HEAD 는 지금 그대로(`inject` — 허브 서비스 토큰)이고, StepForge MCP 길도 공유 세션 그대로다 — 발급 칸을 `per_user_sso` 와 따로
(`rest_sso.step_forge`) 둔 까닭이다(CK-3). REST 프록시(`/api/step-forge/`)는 단언을 싣지 않아 읽기만 그대로다(`allowed_methods`) — 클라이언트가
보낸 `X-Heax-Sso-Assertion` 도 상류로 넘기지 않는다(가로챈 단언을 그 수명 동안 되쓰지 못하게).

- 쓰기 — `write_paths`(`/api/onto-link` · `/api/onto-put` · `/api/onto-define` · `/api/onto-fill` · `/api/plm-sync`)의 POST 만 연다. 사람(PAT · 챗의 그 사람 이메일)은 사람 단언, 서비스는
  그 작업의 `rest` 항목에 있을 때만 서비스 단언이다. 신원이 없으면(GW_TOKEN 만) `신원이 없다`(`status: 403`), 그 밖의 쓰기 메서드 · 경로는
  `method not allowed for this path`(`status: 405`)다. 읽기 전용 토큰 · 루틴은 지금처럼 `rest_call` 쓰기를 막는다.
- 운반 — `Authorization: Bearer <허브 서비스 토큰>`(Caddy 문) + `X-Heax-Sso-Assertion: <단언>`(주체). `x-forwarded-user` 는 사람일 때 지금처럼 싣는다.
- 발급 — `POST <sso_url>` 에 `X-Heax-Gateway-Secret` · 주체 하나(`X-Hwax-Delegate-Email` 또는 `X-Hwax-Delegate-Service`) · `X-Heax-Client` · Caddy 용
  `Authorization`. 답 `{"token": "sfsso_…", "expires_in": N}` 을 주체마다 `expires_in − 60초` 까지 캐시한다(60초 이하 · 없음은 담지 않는다). 받은
  토큰은 `sfsso_` 머리에 읽히는 몸이어야 하고(아니면 — 예: 주소가 다른 앱 창구를 가리켜 개인 토큰이 왔다 — 발급 실패), 주체 칸은 정확히 하나
  (`e` 또는 `s` — 값이 아니라 칸이 있는지로 본다)가 청한 것과 같아야 한다. 어긋나면 발급 실패다 — 서비스 토큰으로 쓰지 않는다. 위층이 401 · 403
  이면 그 단언을 캐시에서 버린다(쓰기라 다시 보내지는 않는다).
- 감사 — `caller` 는 그 이메일 또는 `system:<작업>`, 쓰기 경로 호출은 `note` 에 `rest:POST <경로>`(버렸으면 `+assertion-dropped`).
- 설정 — `provision-config.sh` 가 `STEPFORGE_SSO_SECRET` 으로 만든다(아래 표). 칸이 없으면 쓰기는 거절하고 켜는 법을 말한다. `rest_catalog` 는
  켜진 사이트에만 `write_paths` 를 싣는다.

## ste 방식 사람별 위임 — `heax_registry.per_user_sso`
게이트웨이가 서비스의 `POST /api/auth/sso` 에 공유 비밀(`X-Heax-Gateway-Secret`)과 호출자 이메일을 보내 **그 사람 토큰**을 받아 그 명의로 부른다. 토큰은 12시간 캐시하되 응답의 `expires_in` 이 더 짧으면 그보다 2분 먼저 버린다. 그 2분은 위임 백엔드의 도구가 짧거나 토큰을 요청이 도착할 때만 본다는 전제이고, **발급자가 주는 수명은 호출 한도(`GATEWAY_CALL_TIMEOUT`, 600초)보다 길어야 한다**(hwax_risk `HWAXRISK_SSO_TTL_S` 900초) — 길지 않으면 발급 때 경고를 남긴다. 백엔드가 401 이면 한 번 다시 받고, 받지 못하면 거부한다(서비스 계정으로 강등하지 않는다). 포털은 토큰을 쥐지 않는다.

- 항목 `{sso_url, secret, client, strip_headers?}` — `strip_headers` 는 서비스 계정 설정에만 맞는 헤더를 사람별 호출에서 뺀다(RA 의 `X-Workspace-Slug`: 서비스 부서가 남으면 남의 부서로 읽고 쓴다).
- 발급 요청은 호출자를 `X-Heax-User-Email` 과 `X-Hwax-Delegate-Email` 둘에 싣는다. Caddy 경로로 발급받는 앱(`auth: heax` — hwax_risk)은 forward_auth 가 앞의 것을 지우고 서비스 토큰 주인(heax 첫 관리자)으로 다시 실으므로, 앱은 뒤의 것(Caddy 가 건드리지 않는다)을 먼저 읽는다. 값은 게이트웨이가 확인한 신원뿐이다 — 클라이언트가 보낸 같은 이름 헤더는 `/mcp`(인증 미들웨어)와 `/api/`(REST 프록시) 모두 버린다. 받은 단언이 리스크 앱 꼴(`rrsso_`)이면 그 이메일이 보낸 사람인지 본다. 다를 때(위임이 접혔다) 거부하는 것은 **앱이 위임을 아는 판일 때뿐이다** — 그 앱은 위임 헤더로 발급한 단언에만 표지 `d` 를 싣는다(HWAXRisk 2eecb36). `d` 가 있는데 남의 이메일이면 위임 헤더가 앱에 닿기 전에 바뀐 것이라 발급 실패로 거부한다. `d` 가 없으면(위임 헤더를 모르는 옛 앱 — HWAXRisk main) 종전 동작대로 그 단언으로 부르고, 발급 때 경고 로그 한 줄과 MCP 도구 호출마다 감사 `note=folded-old-app` 만 남긴다(REST 다리 길은 경고 로그뿐이다). 접힌 신원의 쓰기는 위임을 아는 앱이 `d` 없는 단언을 받지 않아 스스로 막는다. 그래서 게이트웨이를 앱보다 먼저 내도 hwax_risk 사람별 호출이 거부되지 않는다(종전처럼 접힌 신원으로 돈다) — 옛 앱이 남은 동안 감사에 `folded-old-app` 이 보이면 HWAXRisk 새 판 배포가 필요하다는 뜻이다.
- `portal_pat_url`(선택 — 지금은 hwax_risk) — 발급 응답에 `portal_pat_wanted`(앱이 그 사람의 포털 PAT 가 없거나 곧 끝난다고 보는 것)가 실리면, 게이트웨이가 호출자 본인의 포털 PAT 로 포털 `POST /auth/pat/exchange` 를 불러 같은 사람의 더 좁은 PAT 를 받고 이 주소로 넘긴다 — 성공이면 `{pat}`, 교환 실패면 `{error, message}`, 헤더는 발급과 같다(HWAXPortal `docs/risk-credentials` §4.2). `provision-config.sh` 가 `sso_url` 끝의 `/api/auth/sso` 를 `/api/auth/portal-pat` 로 바꿔 적는다(`HWAXRISK_PORTAL_PAT_URL` 로 덮는다, 유도하지 못하면 생략을 로그에 남긴다).
  - `portal_pat_spec`(이 칸이 있어야 건넨다) — 교환 본문의 상한 `{name, audiences, scopes, max_ttl_days}` 이다. 본문은 이 명세 안에서만 만든다 — `name` 은 명세의 것(바란 이름은 버린다), `audiences` 는 바람 ∩ 명세 ∩ 호출자 PAT 의 aud, `scopes` 는 바람 ∩ 명세, `ttl_days` 는 바람과 `max_ttl_days` 중 짧은 것(바람이 없거나 꼴이 틀리면 `max_ttl_days`), `min_remaining_s` 는 바람의 값이 0 이상 정수일 때만 싣는다. 바람의 다른 칸(`reason`·`require_audiences` 등)은 포털로 보내지 않는다. 바람의 `require_audiences`(앱이 '이 청중 때문에' 바란 것 — 예: 등록된 PAT 에 `step-forge` 가 없다) 가운데 하나라도 그 본문의 청중에 들지 못하면(호출자 PAT 에 없거나 명세가 뺐거나 호출자 청중을 못 읽었다) `skipped-aud-unavailable` 로 포털을 부르지 않는다 — 받아도 앱은 여전히 모자라다고 보고 단언마다 다시 바란다. 명세가 없으면 `skipped-no-spec`, 꼴이 틀리면 `skipped-bad-spec`, 청중·범위 겹침이 비면 `skipped-no-audience`·`skipped-no-scope` 이고 포털도 앱도 부르지 않는다. `provision-config.sh` 가 hwax_risk 에 `{"name":"hwax-risk","audiences":["mcp-gateway","step-forge"],"scopes":["read"],"max_ttl_days":90}` 를 적는다(`portal_pat_url` 처럼 `--force` 재생성에서도, 비밀 없이 이어받는 실행에서도 남는다).
  - **포털 PAT 로 들어온 호출(`via=pat`)에만** 한다 — GW_TOKEN(에이전트 서버)·웹 챗·절차 PAT·요청 문맥 밖의 발급(REST 다리)은 건너뛴다. 교환으로 받은 자식 PAT(포털이 `par` = 원 jti 를 찍는다 — 원이 될 수 없다)로 들어온 호출도 포털·앱을 부르지 않고 `skipped-child` 로 건너뛴다 — 대개 앱 자신이 그 사람 자격으로 게이트웨이를 다시 부른 것이고, 교환하면 거절이 앱에 가 앱이 실패 쉼에 든다.
  - 발급 직후, 그 도구 호출을 앱에 보내기 전에 같은 잠금 안에서 하고, 전체 8초를 넘기지 않으며 실패해도 도구 호출은 그대로 간다. 한 번 건넨 (앱, 사람)은 5분 동안 다시 하지 않는다(401 뒤 강제 재발급이 또 교환하지 않게).
  - 앱은 바람을 **발급 응답에만** 싣는다. 그 발급의 호출이 건넬 수 없었으면(포털 PAT 가 아닌 호출·교환 자식·5분 쉼 안) 또는 잠깐 실패했으면(교환·등록의 시간 초과·닿지 않음·5xx) 그 바람을 (앱, 사람)마다 남겨 두고, 캐시된 단언으로 가는 같은 사람의 다음 호출에서 다시 건넨다 — 단언이 캐시에 사는 동안(hwax_risk 900초 − 2분) 포털 PAT 로 온 호출도 발급을 거치지 않아 건네지 못하던 것을 막는다. 5분 쉼은 그대로 지키고, 캐시 길에서 바람이 그대로 남는 건너뜀은 감사 note 로 적지 않는다(호출마다 같은 줄이 붙는다). 등록되거나, 거절·설정 탓으로 끝났거나, 다음 발급이 바람을 싣지 않으면 지운다. 메모리에 상한(1024)을 두고 넘치면 가장 오래 손대지 않은 것부터 버린다(버려도 다음 발급이 다시 싣는다).
  - 교환은 됐는데 앱 등록이 실패하면(200 이 아님·시간 초과·닿지 않음) 새 PAT 를 그 PAT 스스로 폐기한다 — 포털 `POST /auth/pat/revoke-self` 에 `Authorization: Bearer <새 PAT>`. 같은 8초 안에서 하는 최선 노력이고(교환 + 등록은 그 4분의 3 안에서 끝내 폐기 몫을 남긴다), 결과는 `portal-pat:revoked-unused` 또는 `portal-pat:revoke-failed` 로 앞 note 에 `+` 로 붙는다. 등록 시간 초과는 앱이 실은 받았을 수도 있지만, 그러면 앱이 다음 단언에서 폐기된 PAT 를 보고 다시 바란다 — 주인 없는 토큰을 최대 90일 남기는 것보다 낫다.
  - 결과는 그 호출의 감사 `note` 에 접힌다 — `portal-pat:registered` · `portal-pat:exchange-<code>` · `portal-pat:register-<status>`(시간 초과는 `-timeout`) · `portal-pat:revoked-unused`·`revoke-failed` · `portal-pat:skipped-<까닭>`. 토큰 값은 로그·감사 어디에도 적지 않고, 호출자의 원 PAT 는 포털에만 간다.
- `per_user_sso` 가 포털 등록 연결(`PORTAL_CONN_BACKENDS`, 포털 '개인 토큰 › 외부 연결' 의 RA·TestScope 토큰)보다 **먼저**다 — 위임이 켜진 서비스는 등록 토큰을 쓰지 않는다.
- `provision-config.sh` 가 env 로 만든다. 순서는 env > 직전 config > 기본값이고, 비밀이 없는 실행은 직전 항목을 지우지 않고 이어받는다. 운영에서는 update-all 이 포털 `infra/.env` 에서 읽어 넘긴다(HWAXPortal `docs/sso-delegation`).

| env | 만드는 것 |
|---|---|
| `STE_SSO_SECRET` · `STE_SSO_URL` | `per_user_sso.ste` |
| `RA_SSO_SECRET` · `RA_SSO_URL`(기본 `http://127.0.0.1:3000/api/auth/sso`) | `per_user_sso.reportarchive` + `strip_headers: ["X-Workspace-Slug"]`. 서비스 백엔드(`RAT_TOKEN`)는 그대로 — 도구 목록은 그 세션으로 모은다 |
| `TESTSCOPE_SSO_SECRET` · `TESTSCOPE_SSO_URL`(기본 없음 — 운영에서는 포털이 `TESTSCOPE_BASE_URL` 에서 유도해 넘긴다) | `per_user_sso.testscope`(부서 헤더가 없어 `strip_headers` 없음). 주소를 모르면 만들지 않고 생략을 로그에 남긴다 |
| `STEPFORGE_SSO_SECRET`(StepForge 의 `STEPFORGE_GATEWAY_SECRET` 과 같은 값) · `STEPFORGE_SSO_URL`(기본 `<HEAX_MCP_BASE>/apps/step_forge/api/auth/sso`) | `rest_sso.step_forge`(`per_user_sso` 가 **아니다** — 위 'StepForge 단언 쓰기') + 허브 토큰이 있으면 `rest.step-forge` 의 `delegate` · `write_paths`. 비밀이 없는 실행은 직전 항목을 이어받고, 없으면 꺼짐을 로그에 남긴다 |
| `PER_USER_SSO_APPS`(공백 구분 `<per_user 키>:<ENV 접두>`, 예 `newapp:NEWAPP`) + `<접두>_SSO_SECRET` · `<접두>_SSO_URL`(기본 없음) | `per_user_sso.<키>` = `{sso_url, secret, client: "gateway", managed_by: "PER_USER_SSO_APPS"}` — 이 모양의 앱은 `provision-config.sh` 를 고치지 않고 붙는다. `managed_by` 는 이 순회가 쓴 항목이라는 표지다(게이트웨이는 읽지 않는다 — 목록에서 뺀 앱을 끌 때 가린다). 규칙은 TestScope 와 같고(env > 직전 config 주소, 주소를 모르면 만들지 않고 로그에 남긴다, 비밀 없는 실행은 이어받는다), 손으로 붙여 둔 필드(`strip_headers` 등)는 남는다. 스크립트가 직접 만드는 다섯 키(`kooremapper_mcp`·`hwax_risk`·`ste`·`reportarchive`·`testscope`)와 못 읽은 쌍은 건너뛰고 그 사실을 로그에 남긴다. 한 키를 두 번 적으면 **먼저 적힌 쌍만** 쓰고 뒤 쌍은 경고와 함께 건너뛴다(HWAXPortal update-all 과 같은 읽기 — 끄기 판정도 먼저 적힌 쌍의 비밀을 본다) |
| `PER_USER_SSO_OFF`(공백 구분 `reportarchive`·`testscope` — HWAXPortal update-all 이 infra/.env 의 빈 비밀을 보고 넘긴다 — 와 일반 앱의 키) | 그 위임 항목을 지운다(토큰 등록으로 되돌리기 — 일반 앱은 등록 토큰 길이 없어 서비스 계정으로 나간다). 비밀 없는 손 실행은 직전 값을 이어받으므로 끄는 길은 이것뿐이다. 비밀이 같이 오면 끄지 않는다. 일반 앱은 두 경우에 꺼진다 — 그 실행의 `PER_USER_SSO_APPS` 에 쌍이 있고 비밀이 비었을 때, 또는 쌍째 빠졌고 항목에 `managed_by` 표지가 있을 때(앱을 걷으며 줄을 지운 경우). 어느 쪽이든 이름이 와야 한다 — 목록이 비었다고 스크립트가 스스로 지우지는 않는다(손 실행에는 목록이 없다). 넘기는 쪽은 provision.env 를 읽은 호출자다(update-all, 손으로는 `PER_USER_SSO_OFF=<키>` 를 주고 `--force`). 표지 없는 항목(손으로 붙인 위임, `ste`·`hwax_risk` 등)은 이름이 와도 지우지 않는다 |
| `KOORM_SEND_PLAT`(1 · true · yes · on 이면 켬, 그 밖의 값이면 — 빈 값도 — 끔, 안 적으면 직전 config) | `per_user_sso.kooremapper_mcp.send_plat` — DynaForge 위임 호출에 호출자의 `plat:` 권한을 서명과 함께(`X-Heax-User-Plat` · `X-Heax-Plat-Proof`) 싣는다. 위임 항목은 env 가 아니라 KooRemapper `.env` 의 게이트웨이 비밀로 생기고, 비밀을 다시 읽어 항목을 새로 쓰는 실행도 직전 값을 잇는다. 일반 앱의 `<접두>_SEND_PLAT` 과 한 곳이 다르다 — 그것은 그 앱의 비밀이 있는 실행에서만 읽혀 비밀 없는 실행에서는 `0` 도 끄지 못하고, 이것은 비밀 없이 항목째 이어받은 실행에도 먹는다(켬 · 끔 둘 다 — 이 비밀은 provision.env 가 아니라 KooRemapper `.env` 에 있어 heax 토큰이나 그 리포가 없는 실행은 읽지 못한다). 그래서 이것을 본떠 판정하는 쪽(포털의 드리프트 판정 등)은 비밀이 아니라 항목이 있는지로 가른다. 위임이 없으면 칸만 만들지 않고 생략을 로그에 남긴다. 값은 호출자의 환경에서 읽는다(이 스크립트는 provision.env 를 읽지 않는다). provision.env 에 적은 값은 그 파일을 export 해 넘기는 실행에서 그대로 먹으니(HWAXPortal update-all 의 MCP 자동 복구가 이미 그렇게 넘긴다) 켤 때가 되기 전에는 적지 않는다. 손으로 켤 때는 이 디렉터리에서 `( set -a; . ./provision.env; set +a; KOORM_SEND_PLAT=1 bash provision-config.sh --force )` 로 돌리고 게이트웨이를 다시 띄운다 — provision.env 없이 맨손으로 돌리면 거기에만 적힌 설정이 빠진다(예: `SMARTTWIN_MCP_URL` 만 믿던 smart-twin-mcp 백엔드가 config 에서 빠진다) |

### WebDesignAgents — MCP 쪽 주인(선택 · 기본 꺼짐, HWAXPortal docs/wda-deck W-18)
포털의 '발표자료로' 가 만든 WDA 실행에는 주인이 있고, WDA 는 주인 있는 실행을 MCP 에 **없는 것으로** 답한다(게이트웨이가 상주 세션
하나로 허브 서비스 토큰을 싣기 때문에 `/mcp` 의 `X-Heax-User-Email` 은 허브 첫 관리자로 접힌다). 개인 Claude 로 **자기** 발표자료의
장면을 보고 고치게 하려면 이 위임을 켠다 — 게이트웨이가 그 사람의 단기 단언을 받아 실어 보내고, WDA 는 서명을 보고 그 주인에게만 연다.
꺼 두면 지금과 같다(주인 있는 실행은 MCP 에 없다). 코드는 고칠 것이 없고 **설정만** 한다 — 박스의 `gateway_config.json` 은 사람이 고친다.

1. **WDA 먼저** — 허브의 앱 데이터 디렉터리 `HEAXHub/var/app_data/web_design_agents/secrets.env`(0600)에 한 줄을 적는다.
   16자 이상의 무작위 값이어야 한다(짧으면 WDA 가 없는 것으로 본다). 파일은 호출마다 읽으므로 WDA 재기동은 없다.
   ```
   WDA_GATEWAY_SECRET=<16자 이상 무작위 — 게이트웨이와만 나눈다>
   ```
   그 판의 WDA 인지는 `GET /apps/web_design_agents/api/health` 의 `features` 에 `mcp_owner` 가 있는지로 본다(비밀이 있을 때만 실린다).
2. **게이트웨이** — `gateway_config.json` 의 `heax_registry.per_user_sso` 에 **손으로** 이 항목을 넣고 게이트웨이를 다시 띄운다.
   ```json
   "web_design_agents": {
     "sso_url": "<heax_registry.base>/apps/web_design_agents/api/auth/sso",
     "secret": "<WDA 의 WDA_GATEWAY_SECRET 과 같은 값>",
     "client": "gateway",
     "auth": "heax",
     "token_header": "X-Heax-Sso-Assertion"
   }
   ```
   - `auth: heax` — 발급 주소가 허브 Caddy 경로라 forward_auth 를 서비스 토큰으로 지난다. `token_header` — 사람별 호출도 Caddy 를 지나야 하므로
     `Authorization` 은 서비스 토큰으로 두고 단언은 이 머리로 싣는다(hwax_risk 와 같은 까닭).
   - `PER_USER_SSO_APPS` 로 만들지 **않는다** — 그 순회는 `{sso_url, secret, client}` 만 쓰고 `auth` · `token_header` 를 적지 않아, 발급이
     Caddy 에서 401 로 끊기고 신원 있는 WDA 호출이 전부 거부된다. 손으로 넣은 항목은 `provision-config.sh` 가 지우지 않고 이어받는다.
3. **켜면 달라지는 것** — 신원 있는 호출(개인 PAT · 웹 챗)의 WDA 도구는 호출마다 그 사람의 단발 세션으로 간다. 발급이 실패하면 서비스
   계정으로 내려가지 않고 **거부**한다(위 규칙 그대로) — 그래서 1 을 먼저 하고, 비밀을 바꿀 때는 두 곳을 함께 바꾼 뒤 게이트웨이를 다시 띄운다
   (단언은 약 58분 캐시한다 — 다시 띄우면 비운다). 신원 없는 내부 호출은 종전대로 서비스 계정이다(주인 있는 실행은 닫힌 채).
4. **무엇이 열리나** — 그 사람이 주인인 실행에 `scene_list` · `scene_html` · `scene_still` · `scenario_patch` · `scenario_revise` ·
   `report_fragmentize` · `scenario_build` · `render_submit` · `render_status` · `qa_run` 이 닿는다. 남의 실행 · 지운 실행은 여전히 `NOT_FOUND` 다.
   MCP 로 만든 실행은 지금처럼 주인이 없다. WDA 의 단언은 `wdsso_` 꼴이라 위 `rrsso_` 접힘 검사는 타지 않는다 — WDA 가 위임 머리
   (`X-Hwax-Delegate-Email`)로만 발급하고 `X-Heax-User-Email` 로는 내려가지 않아 접힌 신원의 단언이 생기지 않는다(위임 머리가 없으면 400).
5. **확인** — 감사 원장(`audit.jsonl`)에서 그 사람의 WDA 호출에 `per-user:` 실패 줄이 없는지, 그 사람의 실행 id 로 `scene_list` 가
   답하는지(다른 사람의 PAT 로는 `NOT_FOUND`) 본다. **끄기** — 항목을 지우고 게이트웨이를 다시 띄운다(WDA 의 `secrets.env` 줄도 지운다).

## 등록 토큰 방식 — `PORTAL_CONN_BACKENDS`(RA·TestScope)
사람이 그 서비스에서 직접 받은 개인 토큰을 포털 '개인 토큰 › 외부 연결'(`/tokens?tab=connect`)에 등록하면, 게이트웨이가 호출 때 포털 `GET /internal/connections/<service>?email=`(GW_TOKEN)로 그 토큰을 읽어 그 사람 명의로 부른다. 신원이 있는데 등록이 없거나 포털에 묻지 못하면 **거부**하고 등록을 안내한다(서비스 계정으로 대신 부르지 않는다). 신원 없는 내부 호출만 서비스 세션으로 간다.

| 백엔드 | 토큰 | 부서 헤더 |
|---|---|---|
| `reportarchive` | `rat_…` | 등록한 워크스페이스를 `X-Workspace-Slug` 로(비면 서비스 값을 지운다) |
| `testscope` | `tsc_pat_…`(TestScope 에서 발급, `/api/auth/me` 를 부르려면 `read` 범위) | 싣지 않는다 |

위 둘은 **내장**이다. 그 밖의 토큰 등록 플랫폼(FMEA · MatNexus 등)은 **선언**으로 붙는다 — 포털 박스 권한표(`backend/config/access.local.yaml`)의 그 플랫폼 항목에 `connect:` 블록을 적으면, 게이트웨이가 포털 `/internal/access/policy` 의 `connections`(권한 행과 한 응답)를 받아 같은 길에 넣고 백엔드를 스스로 붙이고 뗀다(코드 · 빌드 · 재기동 없음, HWAXPortal `docs/ext-connect`). 상주 세션은 **목록 전용**이다(`list_auth: open` 이면 자격 없이, `registered:<포털 이메일>` 이면 그 계정이 등록한 토큰을 목록 세션에만 싣는다). 호출은 언제나 부르는 사람의 등록 토큰으로 가고, 신원 없는 호출은 거절하며(서비스 계정 없음), 권한 행이 없거나 선언이 지워지면 내부 서비스 호출에도 닫힌다. 이름이 겹치면 선언 쪽 도구만 `<키>_` 접두가 붙는다. 선언의 `read_tools` 는 `read_tools.json` 에 더해지는 읽기 목록이다(앱이 `readOnlyHint=False` 를 적었으면 앱이 이긴다). 감사 줄에 `tok:<토큰 sha256 앞 10자>` 를 남기고, 상태는 `/health` 의 `conn_platforms`(키 → ok · down · no-list-token · collision · no-policy-row · invalid)로 본다. 정적 · heax · 내장 · 위임(`per_user_sso`) · 신원 전달 키와 겹치는 선언은 collision 으로 받지 않는다 — 토큰 등록 앱이면 `PER_USER_SSO_APPS` 에서 뺀다. 선언 캐시는 `.conn_registry_cache.json`(0600, 토큰 없음)이다.

TestScope 는 다른 조직의 포털(제 주소로 노출)이라 RA 처럼 두 방식 중 하나로 붙는다 — TestScope 코드는 여기서 손대지 않는다. **기본(`TESTSCOPE_SSO_SECRET` 없음)** 은 이 등록 토큰 길이고, **비밀이 있으면** `per_user_sso.testscope` 가 생겨 위 우선순위대로 그쪽이 먼저 탄다(등록할 것 없음). 위임은 TestScope 가 `POST /api/auth/sso`(위 계약)를 갖춘 뒤에만 켠다 — 그 전에 비밀이 생기면 발급이 실패해 신원 있는 TestScope 호출이 전부 거부되고 등록 토큰으로 돌아가지 않는다. 그래서 비밀은 자동으로 만들지 않고 사람이 넣는다. 백엔드는 두 방식이 같다 — `provision-config.sh` 가 `TESTSCOPE_MCP_URL`(> 직전 config 주소)로 만든다(`streamable_http`, 서비스 `Authorization` 없음 — tools/list 는 토큰 없이 된다). 기본 호스트가 없어 주소를 모르면 만들지 않는다.

## 시간 한도 — 손잡이는 프로세스 env(박스는 provision.env), 기본값은 코드
게이트웨이는 `.env` 를 읽지 않고 HWAXPortal `infra/services.yaml` 의 `mcp-gateway` 항목도 env 를 넘기지 않는다 — **`gateway.py` 의 기본값이 곧 운영값**이다. 바꾸려면 `start.sh` 를 부르는 환경에 export 하거나(값은 초), **박스에서는 곁의 `provision.env` 에 한 줄 적는다** — `start.sh` 가 아래 표의 손잡이(기동 로그 줄의 열셋)만, 숫자 값만 그 파일에서 환경에 싣는다(띄운 셸의 값이 먼저 · 토큰 줄은 싣지 않는다 · 싣는 값은 `· 박스 시간 한도(provision.env): …` 한 줄로 찍는다, HWAXPortal docs/request-1125 HG-24). 종전엔 셸 환경뿐이라 `~/.bashrc` · crontab 환경 줄에 적었고, 그 줄을 안 읽는 셸로 띄우면 말없이 기본값으로 돌았다 — 박스는 그 우회 줄을 걷는다. `provision.env` 는 포털 update-all 의 게이트웨이 지문이라 바꾸면 다음 update-all 이 다시 띄운다(손으로는 `./start.sh restart`). 닿았는지는 기동 로그의 한 줄(`시간 한도(초) — GATEWAY_CALL_TIMEOUT=600 · …`)로 본다 — 이 프로세스에 실제로 걸린 값이다.

원칙은 셋이다. ① 안쪽 한도가 그것을 감싸는 한도보다 작다. ② 느린 도구(시간 초과)와 죽은 상대(연결 실패)를 가른다 — 시간 초과는 **한 번으로 끝내고**(재시도·세션 교체·토큰 재발급 없음) 연결 실패만 한 번 다시 건다. ③ 만료 문구는 몇 초였고 어느 손잡이인지 말한다.

| env | 기본 | 무엇을 재나 | 걸리면 |
|---|---|---|---|
| `GATEWAY_CALL_TIMEOUT` | 600 | 백엔드 도구 호출 1건(상주 세션·사람별·등록 토큰·신원 전달 네 길 공통) | `backend <키>: <도구> 이 600초 안에 답하지 않았다(GATEWAY_CALL_TIMEOUT)…` — 도구는 한 번만 불렸고 세션은 그대로다. 백엔드는 아직 일하고 있을 수 있다 |
| `GATEWAY_RECONNECT_TIMEOUT` | 30 | 죽은 상대 — 단발 세션의 핸드셰이크(connect + initialize)와, 연결 실패 뒤 상주 세션이 돌아오기를 기다리는 시간 | `backend <키> unavailable: 30초 안에 세션을 열지 못했다(GATEWAY_RECONNECT_TIMEOUT)` · `… unavailable: 30초 안에 돌아오지 않았다(…)` — 죽은 상대라 머리에 `unavailable:` 를 남긴다(포털 절차 판정기가 이 머리로 '불통' 을 가른다). 느린 도구의 문구에는 붙이지 않는다 |
| `GATEWAY_BACKEND_READ_TIMEOUT` | 호출 한도 + 60 | 백엔드 세션 아래 HTTP read 침묵(MCP SDK 의 숨은 300초에 이름을 붙였다) | 호출 한도가 먼저 걸리므로 위 문구가 나온다. 호출 한도보다 크지 않게 적으면 따르지 않고 기본값을 쓴다(기동 로그에 경고) — 이것이 먼저 걸리면 세션째 끊긴다 |
| `GATEWAY_BACKEND_HTTP_TIMEOUT` | 30 | 같은 세션의 connect·write·pool | 연결 실패로 다뤄진다(한 번 다시 건다) |
| `GATEWAY_LIVENESS_TIMEOUT` | 10 | 생사 탐침 — 재활 패스(`GATEWAY_REVIVE_INTERVAL`, 60초)마다 연결된 백엔드에 보내는 `list_tools` 한 번. 부팅·재활 패스가 백엔드에 거는 핸드셰이크(첫 연결·재연결)도 이 값이다 | 탐침은 아래 횟수만큼 **연속으로** 놓치면 세션을 간다. 핸드셰이크는 놓고 가서 다음 패스가 다시 건다(`backend <키> 첫 연결 10초 초과 — 다음 패스에서 다시 시도(GATEWAY_LIVENESS_TIMEOUT)`) — 매달린 백엔드 하나가 부팅이나 다른 백엔드의 탐침·재연결·카탈로그 갱신을 세우지 않는다 |
| `GATEWAY_LIVENESS_STRIKES` | 2 | 탐침 무응답을 몇 번 연속 놓쳐야 세션을 가는가. 한 번으로 갈면 이벤트 루프가 잠깐 바쁜 건강한 백엔드의 진행 중인 답을 버린다. 예외로 실패한 탐침(세션 종료·연결 거부)은 종전대로 한 번에 간다 | 세션을 갈 때 그 세션에 걸린 진행 중 호출을 곧바로 실패로 돌려준다 — `backend <키> 가 탐침에 2회 연속 답하지 않아 세션을 갈았다(GATEWAY_LIVENESS_TIMEOUT × GATEWAY_LIVENESS_STRIKES) — <도구> 의 실행 여부는 모른다`. 죽은 백엔드는 약 2분 안에 호출자를 놓아 준다(단발 세션의 호출은 건드리지 않는다) |
| `GATEWAY_AGG_STALE_ROUNDS` · `GATEWAY_HEAX_MISS_DROP` | 10 · 10 | 닿지 않는 백엔드(또는 레지스트리에서 빠진 앱)의 도구를 몇 패스 뒤에 카탈로그에서 빼는가 — 약 10분(종전 3패스) | 남아 있는 동안은 `backend <키> unavailable: … backend session down`, 빠진 뒤에는 `unknown tool`. 수 시간짜리 심의 도중의 앱 재배포가 '도구가 없다' 로 읽히지 않게 길게 둔다 |
| `GATEWAY_PORTAL_SAVE_TIMEOUT` | 120 | `save_conversation` — 심의 전사 전체를 포털에 올리는 POST 의 답(연결은 8초) | `CONV_UNAVAILABLE: 포털이 120초 안에 저장을 확인하지 않았다(GATEWAY_PORTAL_SAVE_TIMEOUT) — 저장됐을 수 있으니 다시 보내기 전에 대화 목록을 확인하라` |
| `GATEWAY_REST_CALL_TIMEOUT` | 호출 한도 | `rest_call` 한 건 — read 침묵과 전체 기한 둘 다(연결은 10초). 전용 도구가 없을 때의 다리라 도구 호출과 같은 단위다 | `<사이트> 가 600초 안에 답하지 않았다(GATEWAY_REST_CALL_TIMEOUT)` — 느린 것이다. 연결 시간 초과·거부는 종전대로 `upstream unreachable` |
| `REST_PROXY_UPSTREAM_TIMEOUT_S` | 110 | REST 프록시(`/api/<site>/`)가 상류를 기다리는 시간 — read 침묵·write·pool 각각이고 전체 기한이 아니다(2GB 업로드·결과 스트림은 상류가 이만큼 말이 없을 때만 끊긴다). 연결은 30초 그대로. 가장 짧은 바깥이 리스크 앱의 원천 호출 120초(HWAXRisk `DEFAULT_SOURCE_CALL_TIMEOUT_S` — 위임 캡처가 `/api/step-forge` 로 큰 트리를 읽는다)라 그 밑이다. `GATEWAY_REST_CALL_TIMEOUT` 은 `rest_call` 의 전체 기한이고 기본 600 이라 이 길에 쓰지 않는다 | 504 `{"error": "upstream timeout", "detail": "<사이트> 가 110초 안에 답하지 않았다(REST_PROXY_UPSTREAM_TIMEOUT_S)"}`(종전 30초에 502 `upstream unreachable`). 연결 실패는 그대로 502 |
| `GATEWAY_JWKS_TIMEOUT` | 5 | 호출자 토큰(포털 PAT)을 검증할 때의 포털 서명 키 조회 — `/mcp` 와 `/api/<site>/` 둘 다. 스레드에서 돈다(동기 urllib 가 이벤트 루프를 붙잡지 않게) | 검증 실패로 다뤄져 401 `unauthorized`(감사 `unverified-token`). 포털이 매달려도 진행 중인 호출과 ping 은 멈추지 않는다 |

**0 은 '끔' 이 아니다.** 이 표에 0 을 '끔'·'없음' 으로 읽는 손잡이는 없다 — 기한 0 은 상대에 닿기도 전에 걸린다. 엔진의 `MCP_CALL_TIMEOUT_S`·`DELIB_TIMEOUT_S` 가 0=없음이라 같은 뜻으로 적기 쉽다. `GATEWAY_CALL_TIMEOUT` 과 `GATEWAY_RECONNECT_TIMEOUT` 은 0 이하를 **받지 않는다** — 따르면 모든 도구 호출(재연결 한도는 단발 세션의 호출)이 곧바로 실패하므로, 기본값(600 · 30)으로 돌고 기동 로그에 `GATEWAY_CALL_TIMEOUT=0 는 따르지 않는다 …` 를 남긴다. 호출 한도는 끌 수 없다(아래 '층'). 나머지 초 단위 손잡이는 적은 값을 그대로 쓰므로 0 을 적지 않는다 — 그 길이 곧바로 실패한다(`GATEWAY_BACKEND_READ_TIMEOUT` 만 호출 한도보다 크지 않으면 스스로 바로잡는다).

층 — 핸드셰이크·재연결 30 < 호출 600 < 전송 read·단발 세션 바깥 기한 660(= 30 + 600 + 30) < 엔진 `MCP_CALL_TIMEOUT_S` 900 < nginx `/mcp-gw/` 3600. 포털 절차 워밍업(690)도 660 바깥이다. **`GATEWAY_CALL_TIMEOUT` 을 올리면 엔진·포털 워밍업·nginx 셋을 같은 폭으로 올린다**(전송 read 와 단발 세션 바깥 기한은 스스로 따라 오른다). 안쪽(백엔드 자신의 한도 — KooRemapper MCP→REST 240, AIDataHub 풀 60 + 검색 90 등)은 600 보다 작아야 한다. HWAXPortal 절차 시험(`test_procedures_census`)이 `gateway.py` 의 기본값을 읽어 30~600 으로 묶으므로 600 을 넘기려면 그 상한부터 고친다. 600 으로도 모자란 도구는 한도를 올리지 말고 잡 도구(제출 + 상태 조회)로 돌린다 — 이 값이 호출 중 죽은 무상태 백엔드에서 호출자를 풀어 주는 마지막 값이다.

그대로 둔 값 — 느린 일을 재지 않고 죽은 상대·신선도를 재는 값이라 짧게 둔다.

| env | 기본 | 무엇 |
|---|---|---|
| `GATEWAY_REVIVE_INTERVAL` | 60 | 재활 패스 주기(탐침·재연결·레지스트리 폴·카탈로그 갱신) |
| `GATEWAY_USER_PAT_TTL` | 43200 | 사람별 위임 토큰 캐시. 응답의 `expires_in` − 120초가 더 짧으면 그것 |
| `GATEWAY_AFF_PROOF_TTL` | 120 | 소속 증명의 재전송 창(앱은 요청이 도착할 때 본다) |
| `GATEWAY_CONN_TTL` | 300 | 포털 등록 토큰 캐시(조회 실패·미등록은 30초) |
| `GATEWAY_APP_STATUS_TTL` | 600 | 허브가 판(build)을 모르는 앱(원격 노드 · 프록시 앱)의 판 · 인스턴스 — 그 앱의 `system_status`(인자 없음 · 읽기로 확인된 것만, 상주 세션)를 앱마다 이 주기에 한 번 불러 `list_tool_apps` 줄의 `build`(`source: app_status`)와 `instance`(그 앱이 말한 호스트 · 배포 환경)로 싣는다. 허브가 준 build 가 먼저 · 못 받으면 칸이 없다 · 0 이면 끔(provision.env 로도 — HWAXPortal docs/request-1125 PT-2) |
| `GATEWAY_ACCESS_POLICY_TTL` · `GATEWAY_ACCESS_ENT_TTL` | 60 · 60 | 포털 권한 정책 갱신 주기 · 사람별 권한 캐시(포털이 불통이면 직전 값) |
| `GATEWAY_CACHE_TTL` | 300 | 읽기 전용 응답 캐시. 상태·잡·`deliberate_*`·`risk_*` 는 캐시하지 않아 폴링이 실제 상태를 본다 |
| `EVID_TTL_S` | 1800 | `verify_answer` 의 조회 기록. 지나면 `조회 기록이 만료됐다 … (EVID_TTL_S)` |
| `ORG_TAX_TTL_S` | 600 | 조직도 라벨 캐시 |

손잡이 없이 리터럴로 남은 것도 있다 — 죽은 상대를 재는 포털 조회 8초(등록 토큰·권한·정책·조직도) · REST 사이트의 OpenAPI 조회 8초 · 사람별 토큰 발급 15초 · 레지스트리 폴 10초 · 폐기 목록 5초, 그리고 심의가 쓰지 않는 길의 `search_conversations` 120초 · REST 스트리밍 프록시(`/api/<site>/`)의 연결 30초(상류 침묵은 위 `REST_PROXY_UPSTREAM_TIMEOUT_S`).

**만료된 호출자 토큰**은 틀린 토큰과 다르게 답한다 — 401 본문 `{"error": "expired", "detail": "토큰 수명이 끝났다(포털 CHAT_PAT_TTL_S 또는 PAT 만료)"}`, 감사 줄은 `/mcp` 가 `unauthorized: expired`, `/api/` 가 `pat: expired` 다. 서명이 틀린 토큰은 `exp` 가 지났어도 만료로 치지 않는다(주장일 뿐이다). 수 시간짜리 심의에서 시작할 때 받은 챗 토큰이 도중에 끝나면 여기서 거절되고, 엔진은 그것을 보고 서비스 계정으로 넘긴다.

진행 중인 도구 호출은 끝날 때까지 감사 줄도 진행 알림도 없다(호출자에게는 15초마다 SSE ping 만 흐른다). 살아 있음은 호출자 쪽(엔진의 ping·상태줄)이 보인다. `/mcp` 세션에는 idle 한도를 두지 않는다 — 수 시간짜리 `deliberate_status` 폴링이 여기서 끊기지 않는 이유다.

그 **15초 ping** 은 sse-starlette 의 기본값이다(MCP SDK 는 간격을 따로 주지 않는다). 호출자들의 한도가 이 수에 기대어 있다 — 게이트웨이를 부르는 쪽의 httpx 침묵 한도는 15초보다 크면 죽은 게이트웨이만 잡고(포털 `upload.mcp_call` 의 timeout·절차 실행기 `CLIENT_TIMEOUT`, 리스크 앱 `HWAXRISK_SOURCE_CALL_TIMEOUT_S`·`ra_client.DEFAULT_TIMEOUT` — 값은 각 리포가 정본이라 여기 적지 않는다), 15초보다 작으면 그것이 실제 호출 상한이다(리스크 앱의 필드 근거 조회 `field_source.FIELD_TIMEOUT_S` 가 그 경우다). 15초를 넘는 '상한' 은 벽시계 기한으로 구현해야 걸린다. 게이트웨이는 전용 venv(아래 「게이트웨이 전용 venv」)로 뜨므로 그 라이브러리(`requirements.txt`)를 올릴 때 이 전제를 다시 확인한다(시험이 건다).

## 크기 — 게이트웨이는 도구 결과를 자르지 않는다

운영 모델의 창은 1,048,576 토큰(GLM-5.2)이다. Claude 사용자는 이 게이트웨이를 거쳐 받은 결과로 심의하므로 여기서 잘리면 잘린 근거로 심의한다. 그래서 게이트웨이는 **생산자로서 자르지 않고**, 작은 창이 필요한 소비자(에이전트 서버의 웹 챗)가 자기 쪽에서 자른다(`TOOL_RESULT_MAX`).

- 백엔드 도구 결과(직접 호출·`invoke_tool`·캐시 적중)는 본문을 그대로 준다. 감사 줄의 `chars` 가 돌려준 결과의 글자 수다.
  예외 하나 — 박스가 결과 손잡이를 켜고(`GATEWAY_RESULT_REFS=1`) 연결이 `X-HWAX-Result: ref` 로 청하면 큰 결과는 앞머리 + 손잡이로 간다(원문은
  게이트웨이에 남아 쪽으로 받거나 묻는다 — 아래 '결과 손잡이'). 그때도 `chars` 는 원문 크기다.
- `search_tools` 는 `detail=true` 일 때 찾은 도구의 설명 전문과 인자 스키마 전부(`$defs` 포함)를(아래 표의 상한 안에서 — 기본은 한 줄 요약 · 필수 인자), `list_tool_apps` 는 도구·앱 설명 전문을, `use_experts` 는 역할 문서 전문을, `rest_catalog` 는 경로의 인자(`params`)·본문(`body`) 스키마를 준다. `rest_call` 은 JSON 이 아닌 본문도 통째로 준다.
- 순위·목록은 이름을 먼저 싣는다 — `search_tools` 의 `ranked`(그다음 `truncated`·`detail_capped`·`note`, 전문 `matches` 는 맨 뒤), `list_tool_apps(app=)` 의 `tool_names`. 작은 창의 소비자가 앞에서부터 글자로 잘라도(dev 웹 챗 6,000자) 뒤 순위 도구가 '없다' 로 읽히지 않는다.
- `search_tools` 의 답은 촘촘한 JSON 이다(빈칸 없는 구분자 · 한글 그대로 — 11-02, HWAXPortal docs/token-saving TS-5). 들여쓴 꼴(indent=2)은 같은 내용을 10-16 카탈로그 스냅샷 · 평가셋 150 질의에서 기본 1.55배 · `detail=true` 1.33배로 불렸다. 받는 쪽은 JSON 으로 읽거나(`/search-eval` · `tool_search_eval/run.py`) 글을 그대로 모델에 준다(Claude Code · 웹 챗 안내대) — 줄 · 빈칸 꼴에 기대는 곳이 없어 골라 쓰기가 아니라 기본이다.
- `save_conversation` 은 포털 입력 한도(발언 20,000자·한 번에 200건 — 포털 `ConvMessageIn`·`ConvCreate` 가 정본, 시험이 대조한다)를 넘는 것을 버리지 않는다. 긴 발언은 `(긴 발언 나눔 k/N)` 로 이어 싣고, 200건 넘는 것은 덧붙이기로 보낸다. 도중에 멈추면 `CONV_PARTIAL:` 이다.

남는 상한 — 창이 아닌 까닭이 있는 것만 두고, 넘으면 말한다.

| 무엇 | 값 | 까닭 · 넘으면 |
|---|---|---|
| `GATEWAY_REST_CALL_MAX_BYTES` | 1,048,576 바이트 | 메모리 보호(120MB 응답에 피크 521MB 실측). 자르지 않고 **거부**하며 바이트·손잡이·좁히는 법을 말한다 |
| `GATEWAY_CACHE_ITEM_MAX_BYTES` · `GATEWAY_CACHE_MAX_BYTES` | 1,048,576 · 67,108,864 바이트 | 응답 캐시(300초)의 메모리 보호 — 결과는 자르지 않는다. 한 건이 앞의 값을 넘으면 그대로 돌려주되 캐시에 담지 않고(`/health` 의 `cache.too_big`), 담은 것의 합(`cache.bytes`)이 뒤의 값을 넘으면 오래된 것부터 버린다 |
| `EVID_MAX_CHARS` | 1,048,576 | `verify_answer` 근거 원장의 호출자 한 칸(원문이 아니라 숫자 줄기). 메모리 보호. 넘치면 오래된 조회부터 버리고 `evidence_trimmed` 로 말한다 |
| `EVID_MAX_CALLS` | 없음(0) | 적으면 건수 천장이다 — 낮출 때만 쓴다 |
| 결과 건수 `search_tools`·`browse_experts`·`rest_catalog` | 8(≤20)·40(≤200)·40(≤200) | 순위·목록이다. 넘으면 `truncated` 가 말한다 |
| `GATEWAY_SEARCH_DETAIL_MAX_CHARS` | 25,000자 | `search_tools(detail=true)` 한 응답. Claude Code 의 MCP 결과 문턱(`MAX_MCP_OUTPUT_TOKENS` 기본 25,000토큰 — 넘으면 본문 대신 파일로 빼거나 앞 100,000자에서 자른다)을 1자≈1토큰으로 잡은 값이다(에이전트 서버 `DELIB_MCP_PAGE_CHARS`·리스크 앱 `CLAUDE_MCP_RESULT_CHARS` 와 같은 환산). 10-16 스냅샷에서 limit 8 은 150 질의 중 4건, limit 20 은 92건이 넘었다. 넘으면 자르지 않고 상위부터 전문을 싣다가 넘칠 자리부터 기본 꼴(한 줄 요약)로 내며, `detail_capped`(`max_chars` · 전문으로 실은 건수 `full_count`(`ranked` 의 앞에서부터) · 요약으로 남긴 이름 `brief` · 한 도구의 전문을 받는 호출 `how`)가 전문(`matches`) 앞에서 말한다. 첫 줄은 상한보다 커도 늘 전문이다. `detail=true` 이고 질의가 보이는 도구의 노출 이름과 같으면(대소문자 무시) 그 도구가 순위 · 사본 접기와 상관없이 첫 줄이다 — `search_tools(query="<이름>", detail=true, limit=1)` 이 늘 그 도구의 전문을 준다(순위로는 446개 중 10개가 1위가 아니었다). 기본 꼴(`detail` 없음)에는 걸리지 않는다. 0 이하면 끈다. 사용자 PC 가 `MAX_MCP_OUTPUT_TOKENS` 를 낮춰 쓰는 것은 이 값이 따라가지 못한다(서버 값 하나다) |
| `use_experts` 5명·앱 3·입구 도구 12 | — | 포털 `pinned_agents`·에이전트 서버 `_persona_meta` 와 같은 제품 규칙. 넘긴 것은 `dropped_keys`·`*_omitted` |
| 감사 `corr`·`note`·`error` | 120·120·200자 | 무기한 보존·한 호출 한 줄. 잘렸으면 `…(원문 N자)` 가 붙는다 |
| 대화 저장의 이름·제목 | 120·200자 | 포털 입력 한도. 응답 `clipped` 와 감사 `note` 에 남는다 |

## 인자 설명 점수판 — `/tools-map` 의 `arg_scores`

도구 인자에 설명이 거의 없다(2026-09-15 실측 — 468종의 인자 1,348개 중 15개, HWAXPortal `docs/procedures/gaps/hub-arg-descriptions.yaml`). 게이트웨이는 재집계마다 앱별로 세어 무인증 `/tools-map` 에 `arg_scores` 를 덧붙인다(있던 칸은 그대로다). **보고만 한다** — 막지도 숨기지도 않는다. 기준 모델은 LaminateAnalyzerMCP 의 '각 필드 description 에 단위와 유효 범위' 다.

- 인자는 `inputSchema.properties` 의 맨 위 키다. 객체 속성·배열 항목 안으로 내려가지 않는다(실측과 같은 눈금). 설명 있음은 그 속성의 `description` 이 공백 아닌 글일 때다(`title` 은 세지 않는다).
- 단위·범위 있음은 설명이 있고, 그 글에 단위(`mm`·`MPa`·`Hz`·`%`·`°`, 숫자 뒤의 `N`·`s`·`초`·`분` 등)나 범위(`범위`·`이상`·`이하`·`최소`·`최대`·`min`·`max`·`between`·`default`, 숫자에 붙은 부등호·`1~10`)가 들었거나 스키마가 `enum`·숫자 경계(`minimum`·`maximum`·`exclusive*`)를 가질 때다. 낱말의 정본은 `gateway.py` 의 `_ARG_UNIT_RANGE_RE` 다. 설명 없는 인자는 세지 않으므로 이 수는 설명 있음을 넘지 않는다.
- 게이트웨이 로컬 도구는 `_gateway` 앱으로 센다 — tools/list 가 붙이는 목록(`_local_tools`) 그대로라 REST 다리 둘은 사이트가 있을 때만 들어간다.
- 모양은 `{threshold, total: {apps, tools, args, described, unit_or_range, described_ratio, unit_or_range_ratio}, apps: [{app, tools, args, described, unit_or_range, described_ratio, unit_or_range_ratio, worst: [{tool, args, described}]}]}` 다. 앱은 설명 비율이 낮은 순(같으면 설명 없는 인자가 많은 순)이고 인자가 없는 앱(비율 `null`)은 맨 뒤다. `worst` 는 앱마다 최대 다섯 — 설명 없는 인자가 많은 순(같으면 인자가 많은 순)이고 설명이 다 있는 도구는 싣지 않는다. 수만 싣는다(인자 이름·설명·값은 없다).
- 기준은 `GATEWAY_ARG_DESC_WARN_RATIO`(기본 0.3, **미만**이면 부족 · 0 이면 끈다)다. 기동(첫 재집계) 때는 기준 미만 앱 수를 요약 한 줄(`인자 설명 부족 — 기동 때 붙은 앱 N개 가운데 M개가 …`)로만 남긴다 — 거의 모든 앱이 기준 아래라 앱마다 한 줄이면 기동마다 열댓 줄이 쌓인다. 기동 뒤 새로 붙는 앱은 붙을 때 한 줄(`인자 설명 부족 — <앱> 의 …`, 앱 이름·비율·가장 나쁜 도구)이다. 앱마다 프로세스당 한 번이고, 재프로비저닝은 게이트웨이를 다시 띄우므로 그때 다시 본다.

## 코어 어휘표 — 형제 포털 리포의 정본을 읽는다(HWAXPortal docs/request-1029 B-1)

정본은 `../HWAXPortal/backend/config/core_vocab.json` 이다. 게이트웨이와 포털은 늘 한 박스에 형제 리포로 있다(dev `~/claude` · cae00 `~/Projects`). 바뀐 시각이 다르면 다시 읽으므로, 표를 고치면 재기동 없이 다음 검색부터 탄다.

- `search_tools` — 코어 낱말(`search.words`)이 든 질의는 허브 읽기 도구 이름(`search.tools`)에 이름 적중을 준다(R-4). 띄어 쓴 꼴('관리 기준')은 붙여 쓴 꼴이 질의에 있으면 그 조각을 담은 낱말마다 잇는다.
- 정본 소개 줄 — 정본 앱(`canonical.app`)의 도구 설명 앞에 `[canonical.tagline]` 을 집계 때 붙인다(R-3). 줄이 바뀌면 다음 재활 회차(60초)에 다시 집계한다.
- 사본 접기 — 원래 이름과 설명(소개 줄은 떼고 본다)이 같은 사본은 정본 한 줄로 접고 나머지는 `same_in` 이다. 질의가 사본의 앱 이름을 부르면 그 사본이 무리를 대표한다(허브 건너기). 허브 가족(정본 + 역할 `sibling` 인 형제)의 줄은 설명이 달라도 **원래 이름만으로** 접는다(E-2 E2-2 — 허브 판이 어긋나거나 설치별 소개가 설명에 들어와도 한 줄). 무리는 그 이름의 첫 가족 줄이 연 것이라 설명이 같으면 종전과 바이트까지 같고, 설명이 다른 사본만 `same_in` 에 `differs: true` 가 붙는다. 가족 밖 줄(가족 밖 키로 붙은 허브 사본 등)도 소개 줄을 뗀 설명이 그 이름의 가족 줄이나 정본 도구와 같으면 그 가족 무리로 간다 — 정본은 이름마다 한 번만 선다(검토 10-31). 접힌 표는 무리마다 따로다.
- 심의 가중 — 코어 질문(코어 낱말이 든 질의)에 '심의 · 토의 · 회의' 가 없으면 일반 업무 낱말(원인 · 판정 · 설계 …)을 `deliberate_start` 에 잇지 않는다(R-5). 코어 낱말이 없는 질의는 종전대로다.
- 앱 역할(E-2 E2-1) — 가족(정본 + 형제, 어휘표 차례) · 비코어(`noncore` — `note` 는 그 앱이 갖는 것) · 시험(`staging`)을 다 읽는다. `list_tool_apps` · `/tools-map` 의 앱 줄에 `role`(canonical · sibling · noncore)과 비코어의 `role_note`, `search_tools` 결과 줄에는 형제 · 비코어에만 `role` 이 실린다(정본은 설명 앞 소개 줄이 말한다).
- 가족은 늘 접두(E2-3) — 가족 도구는 겹침과 상관없이 `<키>_<이름>` 으로 낸다(허브 하나 박스 · 한 허브에만 있는 도구도 — 나머지 허브가 올라와도 이름이 뒤집히지 않는다). 옛 규칙(겹칠 때만)이면 맨 이름이던 가족 도구는 그 맨 이름을 **호출 별칭**으로 남기고(목록에는 안 올린다) 이름들을 `/health core_vocab.roles.family_prefixed` · 로그 한 줄로 알린다. 별칭이 지키는 것은 게이트웨이를 거쳐 그 이름으로 **부르는** 쪽(직접 호출 · `invoke_tool`)뿐이다 — 목록에 실린 이름에 묶는 쪽(Claude Code · Desktop 의 도구 이름 `mcp__hwax__<이름>` · 허용 규칙 · 운영자 정의 동기화 · 에이전트 서버의 목록 이름 묶음)은 접두 이름으로 고친다. 가족은 마지막으로 온전히 읽은 표(덧씌우기 포함)의 것이다 — 표가 없거나 깨졌거나 덧씌우기를 버린 사이에도 노출 이름은 그대로고 소개 줄만 빠진다(표 없이 새로 뜬 프로세스는 지금 규칙).
- 형제 소개 줄(E2-4) — 형제의 `apps.<키>.tagline` 이 차면 정본과 같은 길로 그 형제 도구 설명 앞에 붙는다(비코어 · 시험 앱의 칸은 쓰지 않는다). 문안은 운영자가 박스 덧씌우기에 쓴다. 가족 · 형제 소개 줄이 바뀌면 다음 재활 회차에 다시 집계한다. 순위는 그대로다 — 점수(부분문자열 · 의미 순위 둘 다)는 그 줄을 뗀 설명으로 내고, 형제가 정본 아래로 접히면 `same_in` 의 그 형제 칸이 `differs: true` 와 `tagline`(그 줄)을 싣는다(검토 10-31).
- 시험 사본 숨김 — 앱 역할이 `staging` 인 앱(`apps.<키>.role`)은 tools/list · `search_tools` 에서 빠진다(R-6). 웹 챗 묶음 · 개인 Claude 기본 목록 · 검색 결과가 한 번에 빠진다. `invoke_tool` · 노출 이름 호출은 경로가 그대로다(숨김만 — 허브 앱 켜고 끄기와 같은 자리).
- 박스 덧씌우기 — 같은 자리의 `core_vocab.local.json`(포털 리포 gitignore)을 JSON merge patch 로 얹는다(아래 '검색 손잡이' 와 같은 규칙). 코어 낱말 · 정본 · 앱 역할을 cae00 에서 커밋 없이 고친다. 깨지면 버리고 기본 표로 돈다. 에이전트 서버도 같은 파일을 같은 규칙으로 읽는다 — 두 쪽의 `/health` `core_vocab.fingerprint` 가 같아야 한다(포털 update-all §6 이 견준다).
- 온톨로지 입구(HWAXPortal docs/ontology-first OF-7) — 어휘표 `ontology.apps.<백엔드 키>.entry`(그 앱에서 이름 · 코드를 키로 푸는 원래 이름)를 앱 줄마다 거르며 읽는다(`_onto_entries` — 에이전트 서버 `onto_links` 와 같은 규칙, 허브 가족의 entry 는 버린다, **예외를 내지 않는다** — 틀린 줄 하나가 덧씌우기 전체를 버리면 두 서비스의 지문이 갈린다). 검색 손잡이 `onto_first`(기본 끔 — 칸이 없어도 끔, 가중치 `weights.onto` 4)를 켜면 질의가 그 앱 이름을 부른 줄에서 입구 도구에 가중치를 더하고(보정 뺀 점수에는 넣지 않는다 · 질의 기록 `via` 에 `onto_first`), 코어 질문(어휘표 검색 낱말이 든 질의)에는 걸지 않는다. 추적 기본 표에는 입구가 없다. 켜기는 cae00 `/search-eval` 의 `+onto_first` 판을 본 뒤 박스 덧씌우기로 한다. 서버 지침 · 도구 설명은 그대로다.
- 표가 없거나 꼴이 틀리면 지금 동작(손 낱말 · 소개 줄 없음 · 숨기지 않음)으로 돈다. `/health` 의 `core_vocab` 이 `{loaded, version, words, canonical, canonical_backend, staging_hidden, tagline_applied}` 또는 `{loaded: false, error}` 를 싣고, 실린 표에는 지문 `fingerprint`(덧씌운 표) · `base`(기본 표) · 덧씌우기 `overlay`(`present` · 건드린 칸 · 버린 까닭)가 붙는다(경로는 싣지 않는다). `canonical_backend` 가 false 면 정본 키가 이 박스의 백엔드 키와 달라 소개 줄 · 정본 대표 접기가 꺼져 있다. `staging_hidden` 은 이 박스에서 숨긴 백엔드다. `roles` 는 `{family: {키: 이 박스에 있나}, noncore: {키: 있나}, sibling_taglines, family_prefixed: {count, names}}` 다 — 덧씌우기에 키를 틀리게 적으면 여기서 false 로 보인다.

## 검색 손잡이 — `search_tuning.json` + 박스 덧씌우기(HWAXPortal docs/request-1029 E-7)

`search_tools` 의 손 동의어(77) · 쓰기 의도 낱말 · 품질 낱말 · 심의 낱말 · 가중치는 코드 상수가 아니라 `search_tuning.json`(추적 — 기본값)에 있다. 10-29 에 상수를 옮기며 응답 · 평가가 옮기기 전과 바이트까지 같은 것을 먼저 보였다(`test_gateway.py` 의 `_SEARCH_TOOLS_MASTER`).

- 박스 튜닝 — 같은 자리의 `search_tuning.local.json`(gitignore)에 바꿀 칸만 적는다. **JSON merge patch(RFC 7386)** — 객체는 재귀로 합치고 그 밖은 바꾸며 `null` 은 지운다(목록은 통째로 바뀐다). 두 파일의 바뀐 시각을 보고 **재기동 없이** 다음 검색부터 탄다. 덧씌우기가 깨지면(JSON 아님 · 객체 아님 · 가중치가 수가 아님 · `to` 가 목록이 아님) 버리고 기본값으로 돌며 까닭을 `/health` 에 싣는다.
- 묶음별 끄기 `switches` — `synonyms`(손 동의어) · `core_vocab`(코어 어휘표 낱말) · `delib_narrow`(코어 질문의 심의 가중 끔) · `quality`(품질 낱말 가중) · `write_penalty`(쓰기 도구 감점) · `copy_fold`(같은 도구 사본 접기).
- 기본이 끔인 손잡이 `noncore_demote`(E-2 E2-5 — 칸이 없어도 끔으로 읽는다) — 켜면 코어 질문(어휘표 검색 낱말이 든 질의)에서 비코어 앱 도구의 점수에 `weights.noncore`(0.5)를 곱한다. 질의가 그 앱 이름을 부르면 낮추지 않고(게이트웨이 라벨의 이름에 더해 어휘표의 앱 라벨 · 백엔드 키도 이름이다 — 외부 연결 앱의 라벨은 포털 플랫폼 라벨 'FMEA Agent' 다), 질의 기록 `via` 에 `demote:noncore` 가 남는다. 켜기는 cae00 `/search-eval` 의 `+noncore_demote` 판을 본 뒤 박스 덧씌우기로 한다.
- 손 동의어 한 줄은 `{to: [이을 낱말 · 도구 이름 조각], owner, source_fix}` 다. 열쇠에 빈칸이 있으면(`표 칸`) 빈칸을 뺀 꼴이 빈칸을 뺀 질의에서 어느 낱말의 머리부터 들 때 맞춘다(`목표 칸` 은 아니다) — 질의의 한 글자 낱말은 버려져 낱말로는 못 맞힌다(11-02 PC 키트 — 그 전에는 띄어 쓴 열쇠가 말없이 안 먹었다). `owner` 는 그 낱말이 도구 설명에 없어 우리가 보정하는 플랫폼(백엔드 키, 일반 낱말은 null), `source_fix` 는 그쪽이 고칠 것이다 — 아래 피드백 보고서가 읽는다. 보정은 비계다 — 그쪽이 설명을 고치면 걷는다.
- 지문 — `/health` 의 `search_tuning` 이 `{fingerprint(덧씌운 값), base(기본값), switches_off, synonyms, overlay{present, fingerprint, changed, error}}` 를 싣는다(기본이 끔인 손잡이를 켰으면 `switches_on` 이 더 붙는다). 지문은 `_doc` 을 뺀 키 차례 JSON 의 sha256 앞 12자이고 질의 기록 줄(`fp`) · 평가 결과에도 실린다 — dev 와 cae00 이 다르게 도는 것을 숫자 곁에서 보인다.

## 개인 Claude 보기 — 전체 · 묶음 · 가벼운(HWAXPortal docs/request-1029 E-4)

개인 PAT 의 **tools/list 에만** 얹는다 — `search_tools` · `invoke_tool` · 이름 · 권한은 그대로다(보기는 선호다, 권한이 아니다). 검색 · 평가 · 앱 목록은 `_visible_tools` 를 그대로 쓰고 tools/list 만 `_listed_tools` 를 쓴다.

| 보기 | tools/list |
|---|---|
| `full`(기본) | 지금 그대로 — 권한 안의 백엔드 도구 − 끈 앱 − 시험 앱 + 로컬 도구(형제 사본 포함) |
| `bundle:<영역>,…` | 고른 영역(`tool_areas.json`)의 백엔드 도구 + 정본 읽기 도구(어휘표 검색 칸의 도구 — (정본 키, 원래 이름)) + 로컬 도구 전부. 형제 사본은 읽기(지식 영역)만 — 지식 영역을 고를 때(TS-22) · 미분류 도구는 안 든다 |
| `light` | `search_tools` · `invoke_tool` · `list_tool_apps` · `verify_answer` + 시야 안의 **패널 도구**(`_meta.ui`) 전부(G-1 — 끈 박스는 앞의 둘만) |
| `purpose:<목적 키>,…` | 고른 목적의 단계 + 로컬 도구 + 그 목적 앱(`tool_purposes.json` 의 `apps`)의 **패널 도구**(G-1 — 끈 박스는 패널 없이). 아래 'MCP 현대화 M3' 절 |

- 정하는 차례 — 연결 머리 `X-HWAX-View` 가 보기 글이면 그것, `portal` 이면 포털 사람 설정(`/internal/access/entitlements` 의 `view` — 고르지 않았으면 **기본 묶음**, 아래 역할 묶음), 머리가 없으면 전체. 포털 설정은 머리로 청한 연결에만 얹는다 — 포털 등록 배치 · 명령이 Claude Code · Desktop 에 `X-HWAX-View: portal` 을 단다. 머리 없는 개인 PAT 에도 얹던 때는 사람의 토큰으로 tools/list 를 읽는 서버 앱(리스크 심사 · MXWP 위키)과 스크립트가 그 사람의 보기로 도구를 잃었다(검토 10-31). 게이트웨이가 PAT 분기에서 정해 `x-hwax-view` · `x-hwax-view-src` 를 갈아 끼운다(클라이언트 사본은 버린다). 웹 챗 · 절차 PAT 는 늘 전체, GW_TOKEN 분기는 두 머리를 버린다. 틀린 꼴의 머리는 전체로 간다(`view.error`).
- **역할 묶음**(HWAXPortal docs/token-saving TS-21 · TS-22 — 사용자 결정 12-04) — `tool_areas.json` 의 `roles` 가 영역 위에 이름 붙은 묶음을 둔다: 디지털 워커(CAD · 메시 · 해석 실행 · 계산 · 결과) · 보고서 · 지식(사내 지식 · 웹/논문 · 심의/리스크 · 보고서, **default**) · 재료 · 회로(ECAD) · 품질 · 시장 신호 · 시험 규격 · 데이터 관리. `system` 은 어느 역할에도 없다(로컬 도구는 어느 묶음에나 실린다). 보기 글은 여전히 `bundle:<영역>` — 역할은 포털 보기 화면이 영역을 한 번에 고르는 단추다. 머리 `portal` 로 붙었는데 포털에서 보기를 고르지 않은(또는 저장 값이 틀린 꼴인) 사람은 default 역할의 묶음을 받는다(출처 `portal-default` — `list_tool_apps` 의 `view.note` 가 포털에서 바꾸는 자리를 말하고 `view.roles` 가 담은 역할을 말한다). 손잡이 `GATEWAY_PORTAL_DEFAULT_VIEW` — `role`(기본) · `full`(종전 — 고르지 않으면 전체) · 그 밖의 보기 글(틀린 꼴이면 전체). 머리 없는 연결은 그대로 전체다. `/tools-map` 의 `roles`(역할마다 묶음이 싣는 백엔드 도구 수 — 권한 · 끄기 거르기 전, 형제는 읽기만) · `default_view` 를 포털이 읽는다.
- 리포 `.mcp.json`(HWAXPortal)은 `X-HWAX-View: ${HWAX_GATEWAY_VIEW:-full}` 이다 — 리포 파이프라인은 사람 설정과 상관없이 늘 전체다.
- `list_tool_apps`(앱 · 영역 둘 다)의 `view` — 보기 · 영역 · 목록에 실은 수(`listed`) · 보기로 뺀 수(`hidden_by_view`) · 모르는 영역 · 출처 · 틀린 머리(`error`) · 안내. `/health` 의 `tools_list_by_view` 는 기동 뒤 보기별 tools/list 수다(SDK 가 호출 검증 캐시를 채우려 부르는 길은 세지 않고 보기도 얹지 않는다).
- **패널 도구는 줄인 보기에도 싣는다**(HWAXPortal docs/request-1125 G-1 · 사용자 결정 11-28) — 패널 화면은 클라이언트가 tools/list 에서 `_meta.ui` 를 본 도구를 그 이름으로 부를 때만 열린다(invoke_tool 로 감싸면 안 열린다 — 서버 지침 1번). 두 도구뿐이던 `light` · 단계만 싣던 `purpose:` 에서 패널이 안 열렸다. 가벼운 보기는 앱 목록 · 답 검증 · 시야 안 패널 전부를, 목적 보기는 그 목적 앱의 패널을 더한다(단계가 하나도 안 보이는 목적 — `view.unknown_purposes` — 은 그 앱의 패널도 없다). 여전히 빼기만 한다 — 시야(`_visible_tools`) 안 · 시야 차례 · 검색 · 호출 · 권한은 그대로다. 손잡이 `GATEWAY_VIEW_PANELS`(기본 켬 — 띄운 셸 환경이 먼저, 없으면 곁의 `provision.env` 줄) — `0` 이면 두 보기의 목록이 종전과 바이트까지 같다(바꾸면 다시 띄운다). `bundle:` 은 바꾸지 않았다(고른 영역에 든 패널 도구는 이미 실린다 — 다른 영역의 패널은 아니다).
- 끈 앱은 어느 보기에서도 빠진다. 열린 세션의 목록은 재연결해야 바뀐다(listChanged 를 알리지 않는다). 보기 글의 꼴은 포털 `backend/app/access/hub_view.py` 와 같다(시험이 맞댄다).
- `/tools-map` 의 `views`(`["full", "bundle", "light"]`)가 이 게이트웨이가 보기를 안다고 말한다 — 포털 보기 화면이 이것이 없는 옛 게이트웨이와 붙으면 '저장했지만 아직 전체로 돈다' 고 알린다.

## 검색 고리 창구 — `/search-log` · `/search-review` · `/search-eval`(E-9)

포털 관리자 '도구 검색 검토' 화면과 `tool_search_eval/run.py live` 가 부른다. 질의 원문을 내므로 공유 비밀(`_gateway.token` — `/conn-invalidate` 와 같다)을 요구한다(틀리면 401).

| 창구 | 하는 일 |
|---|---|
| `GET /search-log?days=7&limit=200&q=` | 최근 질의(새것 먼저)마다 상위 다섯 · 보정 표지(`via` · `boost_only`) · 뒤이은 호출(`outcomes`)과 박스 표시(`mark`). `days` 는 질의 기록 창 안, `limit` 은 1,000까지, `q` 는 대소문자 없이 부분 일치 |
| `POST /search-review` | `{q, verdict: ok\|gold\|remove, gold, memo?, qid?}` → 박스 정답쌍 `tool_search_eval/pairs.local.jsonl`(`source: "box"`, id `box-<질의 해시>`). 같은 질의는 바꿔 쓰고 `remove` 는 지운다. `gold` 는 `앱키:원래 이름` 1 ~ 10개 |
| `POST /search-eval` | 떠 있는 카탈로그 · 서비스 시야로 정답쌍(추적 + 박스)을 판마다(덧씌운 값 · 기본값 · 보정 끔 · 묶음 하나씩 끔) 잰다. 부분문자열 순위만 · 기록 안 남김 · 일꾼 스레드(게이트웨이 루프를 막지 않는다) · 한 번에 하나(409) |

## 이용 통계 창구 — `/usage-rollup`(HWAXPortal docs/ops-dashboard M2)

포털 관리자 '이용 통계' 가 날마다 접어 가는 원천이다 — 포털 컨테이너는 감사 원장(`audit.jsonl`)을 열 수 없다. 사람별 호출 수(이메일)를 내므로 공유 비밀(`_gateway.token`)을 요구한다(틀리면 401). 읽기만 한다 — 감사 원장은 건드리지 않고 접은 표만 쓴다. 셈과 규칙은 `usage_rollup.py` 머리에 있다.

| 창구 | 하는 일 |
|---|---|
| `GET /usage-rollup?since=YYYY-MM-DD&until=YYYY-MM-DD` | KST 날 × 백엔드 × 도구(원래 이름) × via 마다 호출 수 · 실패(앱 쪽 · 관문 쪽) · 캐시 적중 · 큰 응답 · 글자 수 · 지연 칸과 p50 · p95 어림, 사람(소문자 메일)별 날마다 호출 수, 이름 없는 줄 수, `/mcp` 인증 실패 까닭별 수. 비우면 오늘까지 사흘, 기간은 400일까지(넘으면 400) |
| `POST /usage-rollup` | 본문 `{since, until, exclude?: [이메일], actor_tools?: [원래 이름]}` — 뺄 계정은 호출 수 · 지연 · 사람 줄 모두에서 빠진다(이메일을 주소에 싣지 않게 본문으로 받는다). `actor_tools` 는 그 도구의 성공 호출을 사람별로 따로 낸다(5개까지) |

- 감사 원장을 물을 때마다 훑지 않는다 — 읽은 자리(바이트)를 적어 두고 그 뒤의 줄만 KST 날마다 접어 `usage-rollup.sqlite`(원장 곁 · 0600 — `GATEWAY_USAGE_ROLLUP` 이 덮는다)에 더한다. 원장이 줄었거나 머리가 달라지면 처음부터 다시 접는다.
- 한 물음이 접는 시간은 20초까지다. 다 못 접으면 `complete: false` 와 `scanned_through`(마지막으로 접은 줄의 시각)로 말하고 다음 물음이 잇는다 — 큰 원장의 첫 물음이 그렇다.
- 답의 `fields` 는 칸(caller · via · ip · chars)이 원장에 처음 나온 날이다 — 그 전 날의 그 칸은 0 이 아니라 기록 전이다. `rules` 는 상태 묻기 도구 · 큰 응답 문턱 · 지연 칸 · 관문 쪽 실패의 머리말이다.
- 싣지 않는 것 — IP · 오류 글 · 메모 · 대화 열쇠 · 요청 ID. 모르는 도구(호출자가 적은 글자)는 `(unknown)` 한 칸으로 접는다.
- 호출자가 빈 줄의 `audit_for`(아래 감사 전용 머리)는 따로 접는다 — 사람 줄은 `actors_for` · `actor_tools_for` 로 내고 `anon` 에 들지 않는다. 뺄 계정은 이 칸에도 건다. 접은 표의 꼴이 바뀌면(`SCHEMA_VERSION`) 표를 버리고 원장 처음부터 다시 접는다.

### 감사 전용 머리 `x-hwax-audit-for`(누구의 일 — HWAXPortal docs/ops-dashboard OD-52)

에이전트 서버가 사람의 챗 · 심의 · 심의 준비에서 나온 호출을 서비스 자격(`_gateway.token`)으로 보낼 때 그 사람의 이메일을 싣는다. 게이트웨이는 **GW_TOKEN 분기에서만** 받아 감사 줄의 `audit_for` 칸에 적는다(호출자 칸이 빌 때만 — 호출자가 있는 위임 길의 줄은 그대로다). 권한 판정 · 위임 길 · 신원 · 캐시 열쇠 · 가림 · 검색 고리 어디에도 쓰지 않는다 — 시험이 머리를 바꿔 보내도 결과 · 백엔드가 받은 호출 · 캐시 열쇠가 같은지와, 그 값을 읽는 자리가 감사 줄 하나뿐인지를 본다. PAT · 서비스 · 패널 분기는 클라이언트가 보낸 사본을 버린다. **검증하지 않은 주장이다** — 공유 비밀을 쥔 쪽이 아무 이름이나 적을 수 있고, 그러면 이용 통계의 '누구의 일' 만 틀린다. 리스크 앱 등 공유 비밀로 붙는 다른 서비스도 같은 머리를 실을 수 있다(지금은 에이전트 서버만 싣는다).

## 플랫폼별 피드백 보고서 — `platform_feedback_report.py`(E-8)

우리가 다루지 않는 플랫폼에 돌려줄 마크다운이다. 보정이 그쪽 설명의 빈 곳을 가리므로, 무엇을 가렸는지와 그쪽이 고칠 것을 플랫폼마다 적는다. **cae00 에서 짓는다** — 실사용 질의가 거기 있다.

```bash
python3 platform_feedback_report.py                                        # 이 박스 게이트웨이 · 감사 · 질의 기록, 30일, 전 플랫폼
python3 platform_feedback_report.py --platform heax-step_forge --out stepforge.md
```

- 일곱 절 — ① 보정 덕에만 찾아진 질의(규칙마다 · 손 동의어는 `owner` · `source_fix` — 비코어 낮추기 `demote:noncore` 는 점수를 뺀 규칙이라 싣지 않는다) ② 상위 다섯에 보이고도 안 불림(다른 도구를 불렀나 · 아무것도 안 불렀나) ③ 상위 다섯 밖에서 불림(결과에 없었는데 불림 · 6위 아래) ④ 실패(플랫폼 쪽 — 게이트웨이 · 권한에서 막힌 forbidden · refused · per-user 는 따로 센다) ⑤ 큰 응답(감사 `chars`, `--big-chars` 기본 50,000) ⑥ 인자 설명(`/tools-map` `arg_scores`) ⑦ 안 불린 도구(`tool_usage_report.py` 와 같은 셈). 맨 위 요약표는 피드백이 많은 플랫폼이 먼저다.
- 질의 원문은 싣는다(고칠 낱말이 거기 있다). 부른 사람 · 주소는 싣지 않는다 — 실패 사유 글에 `@` 가 들었으면 싣지 않고, 사유의 숫자는 `#` 로 접는다. 표마다 `--rows`(기본 10)를 넘으면 '그 밖 N개' 로 적는다.
- 손잡이 읽기는 게이트웨이와 같은 규칙이고 지문이 같다(`test_gateway.py` 가 맞댄다). 질의 기록은 KST 날짜로, 감사는 UTC 시각으로 기간을 끊는다. 표준 라이브러리만 쓴다(`python3` 로 돈다).

## 오래 안 불린 도구 보고 — `tool_usage_report.py`(HWAXPortal docs/request-1029 E-3)

지금 노출된 도구(`/tools-map`) 가운데 최근 N일(기본 30) 감사 기록(`audit.jsonl`)에 한 번도 나오지 않은 것을 앱별로 적는 마크다운이다. 앱 주인에게 넘긴다.

```bash
python3 tool_usage_report.py                         # 이 박스 게이트웨이(127.0.0.1:9110) · 감사 기록 · 30일, 화면
python3 tool_usage_report.py --days 60 --out unused.md
```

- 성공 · 실패 · 거부를 가리지 않고 한 번이라도 나왔으면 불린 것이다. 별칭(`<백엔드 키에서 하이픈 뺀 것>_<원래 이름>`)과 접두가 붙기 전 맨 이름의 호출도 그 도구로 센다.
- 게이트웨이 자체 도구(`_gateway`)는 감사에 다 남지 않아 세지 않는다. 도구가 생긴 날은 모른다 — 최근에 붙은 앱은 안 불린 것이 당연할 수 있다.
- 보고서에는 도구 이름과 수만 있다(부른 사람 · 주소는 없다). 감사 경로는 게이트웨이와 같은 규칙이다(`GATEWAY_AUDIT`, 없으면 이 리포의 `audit.jsonl`).

## 도구 등록 점검표 — 문서 + 읽기만 하는 훑기(HWAXPortal docs/request-1117 GW-04)

배치 원칙(데이터를 가진 플랫폼이 함수를 갖는다 · 포털 · 게이트웨이는 노출 · 연결만 · 보고만 하는 함수는 주인 플랫폼으로)과 점검 항목은
`docs/tool-registration-checklist.md`, 훑기는 `tool_registration_scan.py`(`/tools-map` 또는 저장한 파일 · 선택으로 설명 스냅숏 → 앱마다 도구 · 데이터
주인 추정 · 보고만 의심 · 까닭, 끝에 질의 점검 D1 — 낙하 · 부분 충격 해석 결과는 DynaForge 만, Report Archive 의 분석 실행 도구 넷은 그 질의에서 1위가
아니어야 한다). 관리자 도구 · 저장 없음(사용자 결정) — 아무것도 쓰지 않는다. 기본 검색 순위는 이 일로 바꾸지 않는다(박스 덧씌우기 제안은 그 문서).

## search_tools 의미 순위 — 선택, 기본 꺼짐

`search_tools` 의 부분문자열 순위에 AIDataHub 임베딩 순위를 RRF(k=60)로 **더한다**(갈아 끼우지 않는다 — 한국어 업무어는 부분문자열이 이기는 사례가 있다). 켤지는 평가 결과를 보고 정한다 — 평가셋·러너·숫자는 `tool_search_eval/README.md`.

| 손잡이 | 기본 | 뜻 |
|---|---|---|
| `GATEWAY_TOOL_SEARCH_EMBED_URL` | 비어 있음(꺼짐) | AIDataHub `/api/embed` 의 주소(예 `http://127.0.0.1:8001/api/embed`). 비면 `search_tools` 의 답은 종전과 바이트 단위로 같고 임베더를 부르지 않는다 |
| `GATEWAY_TOOL_SEARCH_EMBED_TIMEOUT` | 2 | 질의 한 건의 임베딩 한도(초). 넘거나 임베더가 오류면 그 호출은 부분문자열 순위로 답한다. 0 이하는 따르지 않는다(끄려면 주소를 비운다) |

- 켜면 결과에 `mode` 가 붙는다 — `rrf`, 또는 못 섞었을 때 `substring` 과 까닭 `mode_reason`(색인이 덜 참 · 임베더 오류 · 시간 초과 · 차원이 바뀜).
- 색인은 도구마다 '앱 라벨 · 이름: 설명' 글의 해시로 두고 재집계 뒤 뒤에서 새 글만 임베딩한다(기동 직후 첫 색인 동안은 부분문자열로 답한다). 순위만 쓰고 코사인 값으로 거르지 않는다.
- 게이트웨이는 `.env` 를 읽지 않는다 — 띄우는 프로세스의 env 에 있어야 하고, 기동 로그의 `search_tools 의미 순위 켬` 줄로 닿았는지 본다.
- 실사용 질의 모으기(10-18 결정 21 → 10-29 굴러가는 창) — `search_tools` 질의를 이름 없이 날짜 파일 `tool_search_eval/queries-YYYY-MM-DD.local.jsonl` 에 남기고, 같은 호출자가 600초 안에 부른 백엔드 도구를 결과 줄로 잇는다. 창은 `GATEWAY_TOOL_QUERY_LOG_DAYS`(기본 30)일, 끄기는 `GATEWAY_TOOL_QUERY_LOG=0`. 꼴과 쓰는 법은 `tool_search_eval/README.md` '실사용 질의' · '박스에서 닫히는 고리'.

## 분석 루틴 — 로컬 도구 여섯 · 프롬프트(HWAXPortal docs/analysis-routines)

정의 · 실행 원장 · 보고서 렌더는 포털 `/routines-api` 가 쥐고, 게이트웨이는 호출자 PAT 를 그대로 넘기는 로컬 도구 여섯(`routine_list` · `routine_get` ·
`routine_run_start` · `routine_call` · `routine_step_done` · `routine_report_submit`)과 단계 울타리를 맡는다. 사람 PAT 로만 돈다(공유 비밀 · 익명은 거절).
읽기 전용 PAT 는 `routine_list` · `routine_get` 만 부른다. R3 의 정본 계약은 포털 `docs/analysis-routines/R3-design.md` 3.4 다.

- `routine_run_start` — `conversation_id`(64자까지, 포털 `RunIn.conversation_id`)를 주면 실행을 그 대화에 잇는다. `note`(2000자까지, 포털 `RunIn.note`)는
  사람이 덧붙인 말로 실행에 남는다(비면 싣지 않는다 — 이어서에도 같은 말). `run_id` 를 주면 새로 만들지 않고 포털 `POST /runs/{id}/resume` 으로 이어서
  돈다(나머지 인자는 보지 않는다). `run_id` 와 `cancel=true` 를 주면 이어서 대신 포털 `POST /runs/{id}/cancel` 로 그 실행을 멈추고 포털의 답(그 실행이
  시작한 심의를 접은 결과 `delib_cancelled` · `delib_cancel_errors` 포함)을 그대로 돌려준다 — Claude 길도 실행을 멈춘다(R3 리뷰 2차 #2). `run_id` 없는
  `cancel` 은 새 실행을 만들지 않고 거절하고, 참 · 거짓이 아닌 값도 거절한다(이어서로 읽지 않는다).
- `routine_call` — 단계의 허용 도구(`allowed`)만 부르고 원장에 남긴다. **읽기로 확인된 도구만 부른다**(닫힌 쪽 — 그 밖은
  `ROUTINE_ERROR: 단계 안에서는 읽기로 확인된 도구만 부른다(v1) — …`). 판정 `_routine_read` 의 차례는 ⓪ 닫기 목록(`read_tools.json` ∪ 박스 덧씌우기의
  `deny`)에 있으면 아니다(앱 표지보다 먼저 — 거절 글은 `… 는 이 박스가 닫았다(… 의 deny)`) ① 앱 표지 `readOnlyHint=False` · `destructiveHint=True`
  면 아니다 ② `readOnlyHint=True` 면 읽기 ③ 읽기 목록(`read_tools.json` ∪ 박스 덧씌우기 `read_tools.local.json`)의 `백엔드키:원래 이름` 이면 읽기 ④ 원래
  이름을 밑줄로 가른 조각 하나가 조회 낱말(get · list · search · find · query · detail · status · profile · neighbors …)이고 쓰기 동사(`_WRITE_NAME`)가
  없으면 읽기 ⑤ 나머지는 아니다(표지 없는 `risk_job_action` · `single_drop_simulation` · `docforge_convert` 같은 잡 · 쓰기 도구가 여기서 막힌다).
  ④ 는 `_tool_is_write` 의 안내 · 미리보기 예외(`_READ_NAME_HINT` — status · history · preview …)를 쓰지 않는다 — `update_status` · `delete_history` ·
  `apply_preview` 같은 쓰기가 읽기로 열렸다(R3 리뷰 2차 #5). 동사로도 쓰이는 `fetch` · `resolve` · `trace` 는 조회 낱말이 아니다 — `fetch_rerank_model`
  (모델 내려받기) · `resolve_thread`(검토 스레드 닫기)가 열렸다(R3 리뷰 2차 #0). 그 규칙으로만 열리던 진짜 읽기는 `read_tools.json` 에 있다(위 읽기 전용
  PAT 절). 코어 허브의 `object_resolve` · `objects_resolve_many` 는 이 리포에서 박스의 백엔드 키를 확인할 수 없어 박스 덧씌우기로 연다.
  `_tool_is_write` 와 검색 순위는 그대로다. 예외는 심의 단계(`kind: deliberation`)의 `hwax-deliberation` 셋(`deliberate_start` · `deliberate_status` ·
  `deliberate_result`)이다. `deliberate_start` 의 인자는 안쪽 호출 · 원장 쓰기 전에 거른다(R3 리뷰 2차 #1) — `question` · `job` · `rounds` · `modifiers` ·
  `evidence` · `personas` · `human_note` · `search_sources` · `options` · `stop_after_round` · `advanced` 만 남기고(`tools` — 엔진이 시작 전에 읽기 판정
  없이 부르는 도구 · `apps` 같은 그 밖은 버린다), `save_report` · `wiki` 는 늘 `false` 다(보고서 · RA 초안은 루틴이 낸다). `advanced` 는 엔진이 통째로
  덮어 합치므로 그 안의 `tools` · `apps` · `save_report` · `wiki` 도 빼고(JSON 글이면 풀어서 보고, 사전이 아니면 버린다), `evidence` 가 비면 앞 단계 원
  근거로 채운다. 원장에는 거른 인자가 남는다. `deliberate_result` 는 `view` 만 버린다(11-02, HWAXPortal docs/token-saving TS-4 — 루틴은 결정문을
  전문으로 쪽마다 읽는다. `view="summary"` 는 개인 Claude 의 골라 쓰기다). 진행(`deliberate_status`)의 `wait_s` · `brief` 는 그대로다.
  심의 단계의 `deliberate_result` 는 단계 호출 예산 밖이다(시작이 예산을 다 써도 결정문을 읽는다). 실행 보기의 `run.limit_kind` 가 `time` 이면
  `deliberate_result` 는 시간 상한 뒤에도 부른다(실행 호출 상한은 그대로, 그 칸이 없는 옛 포털이면 종전대로 막는다). 심의 진행(`deliberate_status`)은
  `routine_call` 없이 직접 부른다(원장 · 예산을 쓰지 않는다). `deliberate_start` 가 됐는데 원장 쓰기(`POST /runs/{id}/calls`)가 거절되거나
  실패하면(부르는 사이에 시간 상한 · 사람의 멈춤) 그 심의는 원장에도 답에도 job_id 가 없다 — 답의 job_id 로 같은 신원 · 정상 호출 길의
  `deliberate_cancel` 을 부르고 포털의 까닭 뒤에 ` — 막 시작한 심의(<job_id>)는 접었다`(못 접으면 `…접지 못했다(<까닭>)`)를 붙인다.
- 읽기 목록 덧씌우기 `read_tools.local.json`(gitignore) — `read_tools.json` 과 같은 꼴(`{"tools": ["백엔드키:원래 이름", …], "deny": [...]}`)로, 이름 꼴로는
  막히는 조회 도구를 박스에서 커밋 없이 열고(`tools`) 이름 꼴 · 앱 표지로 열린 쓰기를 코드 고침 없이 닫는다(`deny` — 앱의 `readOnlyHint=True` 보다 먼저,
  R3 리뷰 2차 #0). 리포에 둘 것은 `read_tools.json` 에(위 읽기 전용 PAT 절). 바뀐 시각이 다르면 재기동 없이 다시
  읽고, 못 읽거나 꼴이 틀리면 마지막으로 읽은 `tools` · `deny` 를 그대로 둔다(경고 한 줄 · 관리자 보기의 `overlay.error` — 깨진 파일로 `deny` 가 빠지지
  않는다). 파일을 지우면 빈 목록이다.
  11-17 부터 읽기 전용 PAT 의 허용 목록도 이 파일을 읽는다(위 읽기 전용 PAT 절 — GW-02). update-all §1 의 stash 는 받기 전의 `.gitignore` 로 돌므로 **이 판을 받은
  뒤에 만든다**.
- `routine_report_submit` — 끝난 실행에 다시 내면 포털이 저장본을 돌려준다(`ask` 의 `upload=true` 다시 내기, R3-D12). 저장본에 이미 만든 RA 초안의
  `ra_report_id` 가 있으면 초안을 또 만들지 않고 그 id 를 `ra_note` 와 함께 돌려준다(원장 `/ra` 에도 다시 적지 않는다). 앞 올리기가 실패한 저장본은 다시 올린다.
- 포털 오류 — 5xx 는 `포털 오류(HTTP n) — 잠시 뒤 다시`(포털이 JSON 으로 까닭을 줬으면 뒤에 붙인다)다. '포털이 낡았다' 는 창구가 없다는 답(글 404 ·
  detail `Not Found` · `/routines-api` 를 모르는 옛 포털의 SPA 폴백 200 + HTML)일 때만이다.
- `/tools-map` 의 `routine_read` — 루틴 단계에서 부를 수 있는 읽기 도구(위 `_routine_read`)의 노출 이름(정렬, 로컬 도구는 없다). 포털 루틴 계획이
  이것과 겹치는 도구만 단계에 묶는다. `write`(쓰기로 분류된 백엔드 도구의 노출 이름 — `_tool_is_write`)는 `routine_read` 를 모르는 옛 포털을 위해
  그대로 싣는다(칸이 둘 다 없으면 옛 게이트웨이로 보고 이름 목록만 쓴다). 다른 칸은 그대로다.
- `/tools-map` 의 `panel_read` — 포털 MCP Apps 패널(HWAXPortal docs/request-1027 HA-20)의 첫 쓰기 확인이 읽기로 보는 도구의 노출 이름(`_panel_read` —
  위 `_routine_read` 의 차례에서 마지막 갈래인 이름 낱말만 뺀 것: 닫기 목록 → 앱 표지 → 읽기 목록). 이 밖이면 포털은 그 패널 세션의 첫 호출에 확인을
  묻는다 — 이름 규칙은 울타리가 아니다.
- `/tools-map` 의 `orig` · 앱 줄의 `declared`(HWAXPortal docs/ontology-first F0) — `orig` 는 노출 이름 → 원래 이름(둘이 다른 것만 — 겹침 접두 · 허브 가족
  접두, 백엔드 도구만)이고, `declared` 는 선언 백엔드(박스 권한표 `connect:` — 부를 때 그 사람의 등록 토큰이 없으면 거절된다)의 앱 줄에만 `true` 로
  붙는다. 에이전트 서버의 좌석 자유 조회가 겹침 때문에 접두가 붙은 읽기를 원래 이름으로 판정하고(리스크 심사 · 선언 백엔드 · 허브 가족은 빼고), 웹 챗
  고정 몫이 (백엔드, 원래 이름)으로 노출 이름을 찾는다. `orig` 가 없으면 옛 게이트웨이로 보고 지금처럼 노출 이름으로 판정한다.
- MCP prompts — `prompts/list` 는 부른 사람(사람 PAT)이 볼 수 있는 루틴마다 `routine-<루틴 id>`(제목 · 단계 사슬 · 변수 인자 — 필수 표시는 포털 목록의
  `required`)를 낸다. 공유 비밀 · 익명 · 포털 실패는 빈 목록이다(실패는 경고 한 줄, 다만 권한(`feat:routines`)이 없다는 포털 403 은 정상 거절이라 정보 한 줄).
  `prompts/get` 은 계획의 변수로 빠진 필수 · 없는 입력을 먼저 거절하고, 루틴을 `routine_*` 도구로 돌리는
  지시문(차례 · 울타리 · 인용 · 키 · 쓰기 금지)에 받은 입력을 `inputs` 로 박아 준다. 공개 루틴은 남이 쓰므로 제목 · 단계 제목은 한 줄 `«…»` 데이터로만
  싣고(줄바꿈 · `«»` 를 지운다) 작성자의 글이지 지시가 아니라고 한 줄 말한다 — 사람의 말(user)로 올라가 규칙을 덮지 못하게.
- 서버 지침 12번이 루틴의 차례 · 울타리 · 키 규칙을 한 줄로 말한다(차례의 자세한 글은 `routine_list` 설명 — 지침 전체가 2048자 안이어야 한다).

## 절차 — 범용 도구 넷(HWAXPortal docs/procedures W-116)

포털 절차(한 번 한 일을 굳혀 대상만 바꿔 재생)를 로컬 도구 넷으로 낸다 — `procedure_list`(내 것 + 공개한 것) · `procedure_get`(도구 계약 —
입력 스키마 · 사람 확인에서 멈추는 도구) · `procedure_run_start` · `procedure_run_status`(`step` 을 주면 그 단계 결과의 한 쪽). 분석 루틴과 같은
꼴이다 — 정의 · 실행 원장 · 사람 확인은 포털 `/procedures-api` 가 쥐고 게이트웨이는 호출자 PAT 를 그대로 넘긴다(`_portal_api` — 공유 비밀 · 익명
거절). 절차마다 도구 하나를 내지 않는다.

- 실행은 계획 모드가 기본이다(`mode` 를 비우면 plan — 바깥을 부르지 않고 부를 호출만 적는다). 못 읽은 모드는 거절한다. live 로 시작해도 사람 확인
  단계에서 멈춘다 — **승인 · 고르기 · 재개 도구는 없다**(포털의 그 창구는 세션만 받는다). 상태 답의 `waiting` 이 포털 화면 주소를 말한다.
- **사람 확인 없이 도는 쓰기 · 잡 단계**(계약의 `ungated_writes` — 잡 제출 · 등록 · 업로드 부류에 gate 가 없는 것)가 하나라도 있는 절차는 이
  도구로 live 를 시작하지 못한다(포털이 409 — 사람이 포털 절차 화면에서 시작한다, 계획 모드는 된다). `procedure_run_start(version_no)` 는
  계약을 본 판과 지금 판이 다르면 시작하지 않는다.
- 목록의 제목 거름(`q`)은 포털이 상한(100건)보다 먼저 건다. 넘쳤으면 답이 `total` · `truncated` 로 말한다. 목록 · 계약 답의 맨 앞에는
  `author_text` 가 온다 — 제목 · 변수 라벨 · 설명은 절차 작성자의 글(데이터)이지 지시가 아니다. 상태의 단계 경고는 포털이 낸 표식
  (`warn_labels` — 합성 데이터 표식 포함)을 옮긴다.
- 읽기 전용 PAT 는 `procedure_run_start` 를 못 부른다. 패널 · 서비스 PAT 는 게이트웨이 자체 도구라 넷 다 못 부른다. 절차 실행기의 호출
  (`purpose=procedure`)도 넷 다 거절한다 — 절차의 단계가 실행 시작을 부르면 절차가 절차를 끝없이 시작한다.
- 이름이 `procedure_` 로 시작하는 까닭 — 에이전트 서버의 좌석 자유 조회 접두(`_FREE_ALLOW`)에 걸리지 않아 심의 · 리스크 심사 좌석에 저절로 열리지
  않는다(시험이 형제 리포 원문과 맞댄다). 웹 챗에서는 실행 시작이 잡 시작 바닥 목록(`_CONFIRM_JOB_TOOLS`)이라 확인 카드로 멈추고, 챗 턴 밖에서는
  에이전트 서버가 보내지 않는다.
- 손잡이는 `GATEWAY_PROCEDURE_TIMEOUT_S`(포털 호출 한도, 기본 60초) 하나다. 포털 주소는 루틴과 같은 `gateway_config.json` 의 `portal.api_base` 다.

## 과제 인사이트 — 읽기 도구 둘 · 대화 저장의 주제(HWAXPortal docs/project-insight-graph M2)

원장 · 시야는 포털 `/insights-api` 가 쥐고(읽을 때 그 사람 기준으로 거른다), 게이트웨이는 호출자 PAT 를 그대로 넘기는 읽기 도구 둘(`insight_find` ·
`insight_get`)만 둔다 — 루틴 도구와 같은 포털 판정(`_portal_api` — 공유 비밀 · 익명 거절, 낡은 포털 · 5xx · 401 의 말)을 쓴다. 쓰기 도구는 없다(확인 ·
고침 · 거둠은 사람이 포털 화면에서). 읽기 전용 PAT 도 부른다. 이름이 `insight_` 로 시작하는 까닭 — 에이전트 서버의 좌석 자유 조회 접두에 걸리지 않고
리스크 심사 좌석에서는 이 머리로 거절된다(D-18). 정본 계약은 포털 `docs/project-insight-graph/contracts.md` §7 이다.

- `save_conversation` 은 `subject`(받는 칸 넷 — `sp_task` · `round` · `text` · `artifacts`, JSON 20,000자까지)와 `chair_template`(`[a-z0-9-]` 40자)을
  꼴만 보고 포털 `ConvCreate` 에 넘긴다. 틀리면 그 칸만 버리고 대화는 저장한 뒤 답의 `subject_dropped` 로 말한다. 포털이 들인 결과(`insight` — id ·
  상태 또는 건너뛴 까닭)를 답에 옮긴다. 확인(SP key 다시 풀기)은 포털이 저장한 뒤 에이전트 서버로 한다.

## 적재 경로 카탈로그 — 공개만(HWAXPortal docs/request-1117 GW-01 · 사용자 결정 C3)

큰 파일은 MCP 로 나르지 않는다. 앱이 공식으로 밝힌 **어디로 · 무슨 자격으로 · 얼마까지** 올리는지를 한 자리에 싣는다 — 11-12 에 포털 토큰이 앱 반입
경로에서 401 이었고 허브 경로는 로그인 문에서 401 이었다(무엇을 들고 가야 하는지 적힌 곳이 없었다). **게이트웨이는 업로드를 받지도 나르지도 계산하지도
않는다**(결정 C3 — 중계는 짓지 않는다). 사람 · 스크립트는 실린 `path` 로 직접 올린다.

- 선언 — 추적 `ingest_routes.json`(**주소 없음** — 경로 · 꼴만, 어느 앱이든 같은 틀 `_template`) + 박스 덧씌우기 `ingest_routes.local.json`(gitignore, JSON
  merge patch, 바뀐 시각으로 다시 읽음 · 깨지면 버리고 기본값). **추적 `routes` 는 앱의 공식 답이 온 것만 담는다 — 지금은 비어 있다**(짐작으로 채우지
  않는다). 반드시 칸 — `site`(REST 사이트 키 — 묶음 · 권한) · `method`(POST · PUT) · `path`(포털 오리진 위의 바깥 경로) · `portal_gate`(포털 로그인 문을
  지나나) · `token`(받는 자격 종류 — `portal_pat` · `app_token` · `sso`) · `max_bytes`(요청 하나 상한). 덧붙임 — `app` · `label` · `token_hint` · `token_note` ·
  `content_type` · `fields` · `max_file_bytes` · `source` · `declared_by` · `check_path`(점검 경로 — REST 사이트 주소 뒤) · `check_base`(점검 주소 — 박스
  덧씌우기에만). 경로는 `/` 로 시작하는 오리진 위의 경로만이다(`//호스트` · 역슬래시 · 쿼리 · `..` 는 받지 않는다). 틀린 칸이 있는 경로는 통째로 버리고
  `invalid` 에 까닭을 싣는다 — `invalid` · 선언 전체의 `fingerprint` · 덧씌우기 오류는 관리자 · 공유 비밀에게만 보인다.
- 보기 — MCP `rest_catalog(part='ingest'[, site=…][, probe=true])` · HTTP `GET /ingest[/<site>][?probe=1]`(밖에서는 `/mcp-gw/ingest…` — 포털 PAT 면 그
  사람 권한으로 보이는 것만, 공유 비밀이면 전부). 권한은 REST 다리와 같은 규칙(사이트 · 있으면 앱 키). 기본 `rest_catalog` 표에도 선언이 있는 사이트마다
  `ingest` 한 줄씩이 붙는다. 주소는 싣지 않는다. 적재 경로 설명은 `rest_catalog` 의 도구 설명이 아니라 `part` 인자에 있다 — 도구 설명을 바꾸면 모두의
  `search_tools` 순위가 바뀐다(시험이 도구 설명을 master 와 sha256 으로 맞댄다). `/ingest` 는 GET 만이다 — 다른 메서드는 405(`업로드를 받지 않는다`).
- 점검(`probe`) — site 를 줄 때만, `check_path` 가 있는 선언을 **자격 없이 · 본문 없이** HEAD 로 한 번 본다(30초 안에 다시 부르면 마지막 것). 405 · 2xx ·
  3xx 는 '경로가 있다', 401 · 403 은 '문이 자격을 요구한다', 404 는 '경로가 없다', 닿지 않으면 `status: null`. 보내기 전에 '점검 중'(`in_progress`)을 먼저
  적어 동시에 온 점검이 HEAD 를 하나만 보낸다. `last_check`(시각 · 코드 · 뜻)는 게이트웨이
  메모리에만 있다(재기동하면 비운다).

## 그림 저장 — 도구 결과의 그림을 받고 보고서에 넣는다(사용자 보고 11-02)

StepForge · DynaForge 의 그림(`ImageContent`)은 결과 안에만 있었다. 게이트웨이는 성공한 백엔드 결과(캐시 적중 포함)의 그림 블록마다 파일 하나와
곁 JSON(`owner` · `tool` · `backend` · `mime` · `bytes` · `sha256` · `created` · `expires`)을 두고, 결과에는 그림 블록을 그대로 둔 채 글 블록
하나를 덧붙인다 — `그림 저장 — fig_… (png · 214 KB) · 파일로 받기 figure_get · 보고서에 넣기 figure_to_report`. 주인(검증된 신원)이 없거나 패널
PAT 면, 실패 결과(봉투 — structuredContent 포함)면 두지 않는다. ref 는 `fig_` + 무작위 16바이트(내용 해시가 아니다)이고, 같은 사람 · 도구 ·
바이트는 같은 ref 를 다시 쓴다(캐시 적중 — 한 시간 넘게 지났으면 만든 때 · 끝나는 때를 새로 적는다). 형식은 바이트로 가린다(png · jpeg · gif · webp ·
svg 만). 감사 줄에는 그 결과의 `images` · `image_bytes` 가 붙는다(그림이 있을 때만). 그림 도구 이름과 겹치는 백엔드 도구는 접두를 단다.
파일 일은 그림 전용 일꾼 넷 안에서 돌고, 청소는 곁 JSON 을 잠금 밖에서 읽는다(못 읽은 곁 JSON 은 지우지 않는다).

- **받기** `GET /fig/<ref>` — 밖에서는 `/mcp-gw/fig/<ref>`(nginx 고침 없음). 주인의 PAT(MCP 청중 · 패널 PAT 아님) 또는 서명한 표
  `?t=v1.<끝 시각>.<HMAC-SHA256 hex>`(서명 대상 `v1|ref|주인|끝 시각`, 열쇠는 게이트웨이 공유 비밀에서 용도를 붙여 뽑는다 · 1시간 · 그림이 먼저
  끝나면 그때까지). 자격이 없거나 PAT 를 검증하지 못하면 401, 없는 것 · 끝난 것 · 남의 것 · 틀린 표는 모두 같은 404 다. 답은 `attachment` ·
  `nosniff` · CSP `sandbox` 다(SVG 가 포털 오리진에서 그려지지 않게). 감사 한 줄(`GET /fig` · `via` ticket|pat · `bytes`). 표는 gateway.log 의
  uvicorn 접근 줄에서도 가린다.
- **`figure_get(ref)`**(읽기) — `{ref, tool, mime, bytes, sha256, created, expires, url, curl}`. `url` 은 호출 요청의 `X-Forwarded-Host` ·
  `X-Forwarded-Proto` 로 지은 사람 PC 주소(`…/mcp-gw/fig/<ref>?t=…`)이고, 사람 PAT 로 바로 붙은 박스 안 클라이언트는 그 Host 다. 박스 안
  서비스(웹 챗 · 심의 · 절차)가 부른 것은 PC 주소를 몰라 `url` · `curl` 이 null 이고 `note` 가 까닭을 말한다. `curl` 은
  `curl -fsS -o "<도구>-<ref>.<확장자>" "<url>"`.
- **`figure_list(limit=20)`**(읽기) — 내 살아 있는 그림 새것부터 `{figures: [{ref, tool, mime, bytes, created, expires}], count}`.
- **`figure_to_report(ref, report_id, caption="", page=None)`**(쓰기 — 읽기 전용 PAT 는 거절) — 주인을 본 뒤 포털
  `POST /agent/figures/to-report` 에 multipart(`meta` JSON `{report_id, caption, page, tool, mime, sha256, filename, ref}` · `file` 바이트)로,
  호출자 Authorization 그대로(공유 비밀 · 신원 없는 호출은 넘기지 않는다). `caption` 은 500자까지(Report Archive 그림 설명 상한 — 포털은 넘으면
  말없이 줄인다). svg 는 포털이 받지 않는다(415). 답은 포털의 JSON(`ok` · `report_id` · `file_id` · `page` · `block_index?` · `url?`), 실패(2xx 의
  `ok:false` 포함)는 `FIGURE_ERROR:` 한 줄.
- **`figure_to_doc(ref, slug, section_id, caption="", alt="", after_block_id=None)`**(쓰기 — 읽기 전용 · 패널 PAT 는 거절) — 주인을 본 뒤 MX 백서
  (`mx-white-paper`)의 `upload_image_bytes`(`<도구>-<ref>.<확장자>` · base64 · mime · sha256) → `insert_image_block`(받은 `image_id`, `after_block_id`
  가 없으면 섹션 끝)을 정상 호출 길로 부른다 — 그 사람의 위임 토큰(사람별 위임 `PER_USER_SSO_APPS mx-white-paper:MXWP`, 꺼져 있거나 위임 설정에
  `token_header` 가 있으면 부르지 않는다 — 서비스 계정 이름으로 문서를 고치지 않게)과 소속 · plat 증명이 실리고, 감사는 두 도구 한 줄씩과
  `figure_to_doc` 한 줄이다. 바이트는 서버끼리 간다. svg 는 넣지 않는다(MXWP 가 WebP 로 다시 굽는다 — png 로 다시 부른다). 인자는 글이어야 하고
  `caption` 500자 · `alt` 200자(MXWP 그림 블록 상한 — 넘으면 말한다, `alt` 를 비우면 caption 을 200자에서 잘라 물려받고 그것도 비면 도구 이름).
  넣기는 '문서가 그 사이 변경되었습니다'(412 · 409 — 넣지 않았다)에만 한 번 더 부른다. 답은 `{ok, slug, section_id, block_id, image_id, deduped}`,
  실패는 `FIGURE_ERROR:` 한 줄 — 낡은 MXWP 는 `upload_image_bytes 가 없다`, 403 은 MXWP 문구, 404 는 문서 · 섹션 · 블록, 넣기에서 멈추면 올려 둔
  `image_id`. '넣지 못했다' 는 아무것도 넣지 않은 것이 확실한 거절(4xx · 보내기 전 검증 · 게이트웨이 거절)뿐이고, 시간 초과 · 5xx · 연결 끊김 ·
  넣은 뒤의 출력 검증 실패는 '넣었는지 모른다' 로 말하며 다시 부르기 전에 `get_document_outline` 으로 보라고 한다(같은 그림 블록이 둘 되지 않게).
  `search_tools` 는 '문서에 그림' · '백서' · 'MXWP' 로 찾는다(손 동의어 `문서에` · `백서`).

| 손잡이 | 기본 | 뜻 |
|---|---|---|
| `GATEWAY_FIG_STORE` | 켬 | `0` 이면 끈다 — 결과 · 도구 목록 · 경로 · 읽기 전용 판정 · 감사 줄 · 검색 순위가 지금과 같다(로그의 표 가림만 그대로 둔다) |
| `GATEWAY_FIG_DIR` | 데이터 루트의 `figures` | 감사 원장이 사는 곳(`GATEWAY_AUDIT` · 리포의 `audit.jsonl` 다리가 가리키는 `/data/svc/mcp-gateway`)의 `figures`, 원장이 리포 안이면 리포 옆 `<리포>-figures` — 체크아웃 밖이어야 한다(git stash -u). 상대 경로는 리포 루트 기준 |
| `GATEWAY_FIG_TTL_S` | 604800(7일) | 그림 하나의 보존 |
| `GATEWAY_FIG_MAX_BYTES` | 8 MiB | 한 장 상한 — 넘으면 두지 않고 글 블록이 말한다 |
| `GATEWAY_FIG_OWNER_QUOTA` · `GATEWAY_FIG_TOTAL_CAP` | 1 GiB · 20 GiB | 사람당 · 전체 합(디스크 몫 — 파일마다 4 KiB 블록, 그림 + 곁 JSON) — 넘으면 사람당 먼저 그 사람의 오래된 것부터, 그다음 전체의 오래된 것부터 지운다. 이번 결과의 그림은 지우지 않는다(한 결과가 상한을 넘기면 넘는 그림은 두지 않고 말한다) |
| `GATEWAY_FIG_OWNER_MAX_COUNT` | 5000 | 사람당 장 수 — 넘으면 그 사람의 오래된 것부터 |
| `GATEWAY_FIG_TICKET_TTL_S` | 3600 | 받기 표의 수명 |
| `GATEWAY_FIG_SWEEP_S` | 3600 | 청소 주기(기동 때 한 번 디스크에서 표를 짓는다). 상한은 쓸 때마다 지킨다 |
| `GATEWAY_ROUTINE_REPORT_FIGS` | 켬 | 분석 루틴 RA 초안(`routine_report_submit`)에 단계가 받은 그림을 싣는다(HWAXPortal docs/report-figures RF-44) — 포털이 준 `ra.figures` 가운데 부른 사람의 래스터 그림(8 MB · 40장까지)만 포털 `/agent/figures/upload` 로 그 사람 명의로 올려 같은 만들기 호출의 `extra_blocks` 에 싣고, 결과 블록 끝에 그림마다 한 줄 · 답에 `ra_figures` 셈. `0` 이면 종전처럼 글만 |

## 설계 반복 사슬 — `design_candidates_to_decks` · `design_decks_evaluate`(HWAXPortal docs/cad-revision-loop RL-D41)

설계 후보(변수 값) → StepForge 설계안 · 이월 → DynaForge 새 세션 덱(도구 하나), 그 덱 → 전각도 낙하 → KPI → 연구 원장(도구 하나)을 서버가 표 하나로 잇는다.
표 · 걸음은 `design_chain.py`(표준 라이브러리만), 앱 부르기 · 신원 · 뒤에서 돌리기는 `gateway.py` 다.

- **사람만** 부른다(서비스 신원은 막는다) · 읽기 전용 토큰은 못 부른다 — 서버끼리 바이트를 옮기는 다른 로컬 도구(`_LOCAL_XFER`)와 같다. 사슬은 만든 사람에게만 보인다.
- StepForge · DynaForge REST 다리(`rest.step-forge` · `rest.dyna-forge`)가 둘 다 있어야 목록에 뜬다. 연구(`study_dir`)는 `smart-twin-mcp` 의 study 도구(전처리 이미지 v145)가 있어야 한다.
- 걸음은 떼어 낸 작업으로 돌고 걸음마다 표를 저장한다. 재기동 · 끊김 뒤에는 `chain_id` 로 다시 부르면 잇는다 — 앱 쪽이 모두 같은 일을 두 번 하지 않는다.

| env | 기본 | 뜻 |
|---|---|---|
| `GATEWAY_DESIGN_CHAIN_DB` | 데이터 루트의 `design-chains.sqlite` | 사슬 표(후보 값 · 앱의 id · KPI — 덱이나 CAD 는 없다). 자리 규칙은 `GATEWAY_FIG_DIR` 과 같다(체크아웃 밖) |

### 계산 클러스터에 덱 · 모프 기저 넣기 — `artifact_to_cluster_input`(HWAXPortal docs/cad-revision-loop RL-D46)

DynaForge 세션의 덱(`session_id` + `files`)이나 StepForge 산출물(`project_id` + `items`)을 SmartTwin MCP 의 입력 창구(`POST /v1/inputs`)로 부르는 사람 명의로 넣고
클러스터 절대 경로를 받는다. 연구(`study_create`)의 평가기에 줄 기준 덱 · 모프 기저가 이 길로 간다.

- **사람만** 부르고 읽기 전용 토큰은 못 부른다. `per_user_sso.smart-twin-mcp` 가 있는 박스에서만 목록에 뜬다 — `PER_USER_SSO_APPS` 에 `smart-twin-mcp:SMARTTWIN`,
  `SMARTTWIN_SSO_SECRET`(KooSlurm 대시보드의 `HEAX_GATEWAY_SECRET` 과 같은 값) · `SMARTTWIN_SSO_URL`(`<대시보드>/api/auth/sso`) · `SMARTTWIN_SSO_CLIENT=gateway-smart-twin-mcp`.
  ⚠ 켜면 SmartTwin MCP 의 **모든** 호출이 부르는 사람 명의로 바뀐다.
- 여러 파일은 한 폴더(이름 · sha256 목록의 지문 12자)에 이름 그대로 둔다 — 기저 머리는 같은 폴더의 변위장을 이름으로 연다. 그 칸(`folder`)을 모르는 판이면 경로를 주지 않고 말한다.
- 덱의 `*INCLUDE` 는 같은 부름 안에서 닫혀야 한다. 받은 바이트는 출처의 sha256 과, 넣은 바이트는 창구의 답과 맞댄다.

| env | 기본 | 뜻 |
|---|---|---|
| `GATEWAY_SMARTTWIN_REST_BASE` | MCP 주소에서 셈 — `:5013` 이거나 이 박스 안의 주소(직결 · 터널)면 `<주소>/api`, 다른 호스트면 `<호스트>/smarttwin-api` | SmartTwin MCP 의 REST 뿌리. 앞단 경로가 다른 박스에서만 적는다 |

### 부품 앱의 STEP · 덱 보내기 — `forge_step_to_step_forge` · `forge_deck_to_dynaforge`(HWAXPortal docs/forge-transfer)

PackageForge · InterconnectForge · ThermalForge · MagneticsForge · BatteryForge · PCBForge 의 도구가 알려 준 내려받기 주소(`/<앱>/api/…`)를 `paths` 에 그대로 주면,
STEP 은 StepForge 과제로 · LS-DYNA 덱은 DynaForge 세션으로 서버끼리 옮긴다. 주소 · 파일을 보는 일은 `forge_files.py` 다.

- 앱에서는 부르는 사람의 포털 토큰으로 받는다. 토큰은 이 장비 안(loopback)에 등록된 앱 주소로만 보낸다. **사람만** 부르고 읽기 전용 토큰은 못 부른다.
- StepForge 에는 허브 자격으로 넣고 담당자 칸에 그 사람을 적는다(사람 단언은 정해진 경로에서만 받는다). DynaForge 에는 그 사람의 자격으로 넣는다.
- 묶음(zip)이면 STEP 만, 또는 덱과 덱이 `*INCLUDE` 로 부르는 파일만 넣고 나머지는 `left_out` 으로 말한다. 함께 오지 않은 인클루드는 `missing_includes`.
- 배포 정보(`design/1`)가 함께 오면 StepForge 가 내용이 같은 과제에 줄만 더하고 그 번호를 준다(`reused` — 이름은 StepForge 가 답한 것). 놓을 자리를 모르면 StepForge 가
  202 로 「분류 전」에 둔다 — 답은 `project_id: null` · `holding_id` · `choices` 이고, 사람이 고른 답을 StepForge `intake_holding` 으로 보낸다. 실패가 아니라 다시 보내지 않는다.
- 덮지 않는다 — 같은 이름의 과제 · 내 세션(`name_taken`) · 같은 자리의 다른 파일(`file_exists`)이 있으면 아무것도 쓰지 않는다. DynaForge 의 같은 자리 · 같은 바이트는 건너뛴다.
- 설정은 없다. 부품 앱이 하나라도 등록되어 있고 `rest.step-forge` · `rest.dyna-forge` 가 있으면 각각 목록에 뜬다. 상한은 파일 512 MB · 합 2 GB · 파일 200개다.

### 세트에서 켠 상세를 덱에 — `step_forge_set_to_dynaforge`(HWAXPortal docs/forge-cad 7절)

StepForge 과제의 구성(`setconfig/1` — 자리마다 부품 상세를 켜고 끈 것)과 켠 자리의 상세 묶음(`setdetail/1` zip)을 받아, DynaForge 의
`POST /api/v1/sessions/{원본}/set-deck` 에 한 요청으로 넘긴다. 짓는 일과 거절은 DynaForge 가 한다.

- StepForge 는 허브 자격으로 읽고, DynaForge 는 부르는 사람의 자격으로 부른다. **사람만** 부르고 읽기 전용 토큰은 못 부른다.
- 묶음은 `setdetail.json` 의 sha256 을 구성과 맞댄다. 하나라도 못 받거나 다르면 아무것도 보내지 않는다.
- 사람이 고를 것이 있으면 실패가 아니라 `state: choice_needed` 와 `needs` 로 답한다. 고른 값을 `choices` 에 실어 다시 부른다.
- 설정은 없다. 두 REST 다리가 있고 DynaForge 가 `build_set_deck` 을 내는 판일 때만 목록에 뜬다. 상한은 구성 4 MB · 묶음의 합 1,000 MB · 200개다.

### 승인한 CAD 개정의 모델을 DynaForge 로 — `step_forge_approved_model_to_dynaforge`(HWAXPortal docs/forge-cad/approved-model.md)

부품 앱에서 고쳐 승인한 CAD 의 해석 모델(`model.json` · `model.k`)과 원장의 승인 기록(`cadreceipt/1`)을 StepForge 에서 읽어, DynaForge 의
`POST /api/v1/approved-models` 에 한 요청으로 넘긴다. 부품마다의 대조와 세션 만들기는 DynaForge 가 한다.

- 승인 기록은 부르는 쪽이 적는 칸이 아니다. 원장에서 읽은 바이트를 그대로 보내고 `X-Heax-Receipt-Proof` 로 서명한다(키는 DynaForge 공유 비밀, 수명 15분).
  사람이 REST 로 실어 보낸 같은 이름의 머리는 지운다.
- 두 파일의 지문을 받는 도중에 재고, 하나라도 승인 기록과 다르면 아무것도 보내지 않는다.
- 같은 승인은 앞의 세션을 준다. 넣은 뒤 승인 기록을 한 번 더 읽어 그 사이 더 새로운 개정이 선택됐으면 `still_current: false` 로 말한다.
- **사람만** 부르고 읽기 전용 토큰은 못 부른다. 설정은 없다. StepForge 가 `list_approved_models` 를 내는 판일 때만 목록에 뜬다.

### 여유가 많은 파트에 경량 창 후보 — `dynaforge_utilization_to_step_forge`(HWAXPortal docs/cad-revision-loop 계약 §9.1)

DynaForge 리포트의 파트 이용률(피크 ÷ 한계) 줄을 받아, 리포트의 원본 덱과 바이트가 같은 StepForge 등록을 찾아 `deck` 을 채우고 `utilization_proposals` 에 넘긴다.
줄의 값은 고치지 않는다. 해석이 빠진 줄(`complete: false`)과 모르는 줄(`ratio: null`)도 그대로 넘기고, 거르는 것은 StepForge 의 규칙이다.

- 한 번에 한 쪽(200 줄)만 나른다. 남은 것이 있으면 `next_offset` 을 준다. `pid` 를 주면 그 파트의 줄 하나만 넘기고 `total` 은 리포트의 수 그대로다.
- 읽기다. 읽기 전용 토큰도 부른다. 설정은 없다. 두 앱이 모두 이용률 도구를 내는 판일 때만 목록에 뜬다.

## 결과 손잡이 — 큰 도구 결과를 머리 + 손잡이로(선택, 기본 꺼짐 — HWAXPortal docs/token-saving offload-v2 §3-2 B · TS-3 · TS-6)

개인 Claude 의 토큰은 도구 결과가 문맥에 그대로 쌓이는 양에서 나온다. 켜면 큰 결과의 원문을 주인만 보는 저장소에 두고 Claude 에는 앞머리와 손잡이만
준다 — 나머지는 `result_get` 으로 쪽을 받거나 `result_ask` 로 서버 LLM 에 묻는다.

- **켜는 조건 둘** — 박스 `GATEWAY_RESULT_REFS=1` **그리고** 그 연결의 머리 `X-HWAX-Result: ref`(대소문자 · 앞뒤 빈칸 무시). 머리는 보기 머리처럼
  PAT 분기에서만 정해 갈아 끼운다 — 웹 챗 · 절차 · 패널 PAT 는 늘 원문, GW_TOKEN(엔진 · 에이전트 서버) · 서비스 분기는 머리를 버린다. 머리 없이 사람
  PAT 로 부르는 서버 쪽 길(루틴 · 리스크 앱 · MXWP 위키)도 원문이다. 하나라도 없으면 결과 · 도구 목록 · 경로가 지금과 바이트까지 같다(`/health` 의
  `result_refs` 칸만 늘 있다).
- **줄이는 것** — 바깥 `tools/call` 하나의 결과만(게이트웨이 안쪽 호출 — `browse_experts` 의 `list_agents` · 루틴 · 온톨로지 조회 — 은 원문). 결과 글
  (글 블록을 줄바꿈으로 이은 것, `structuredContent` 의 촘촘한 JSON 이 더 길면 그것)이 `GATEWAY_RESULT_REF_MIN_CHARS` 를 넘을 때 글 블록을 둘로 바꾼다 —
  앞머리(`…_HEAD_CHARS` 자)와 손잡이 JSON `{ref, chars, sha256, pages, how}`(`sha256` 은 그 글의 UTF-8, `pages` 는 20,000자 쪽 수). `structuredContent`
  가 있던 결과는 그것도 `{ref, chars, sha256, pages, how, head}` 로 바꾼다. 그림 블록 · '그림 저장 —' 줄은 그대로 둔다. 실패(`isError`) · 신원 없음 ·
  저장 실패 · `result_get` · `result_ask` 자신은 줄이지 않는다. 응답 캐시 · 쓰기 뒤 비우기 · `verify_answer` 근거 원장 · 감사(`chars` 는 원문 크기) ·
  그림 보관은 줄이기 앞이라 그대로다.
- **그 연결의 `tools/list` 는 `outputSchema` 를 뗀다** — 줄인 `structuredContent` 는 도구의 출력 스키마에 맞지 않아 Claude Code(MCP TS SDK)가 결과를
  거절한다. 머리 없는 연결 · 끈 박스의 목록은 그대로다.
- **저장** — 그림 보관소와 같은 꼴. `res_` + 무작위 16바이트 ref, 곁 JSON(`owner` · `tool` · `chars` · `sha256` · `bytes` · `created` · `expires`) +
  원문 `.body`(`{text, structured}`), 파일 0600 · 폴더 0700. 같은 사람 · 같은 원문은 같은 ref(한 시간 넘게 지났으면 기한을 새로 적는다 — 남의 원문과는
  같은 ref 가 되지 않는다). 사람당 · 전체 상한을 넘으면 오래된 것부터 지우고, 한 원문이 상한보다 크면 두지 않고 원문을 그대로 준다. 청소는 기동 때 한 번
  디스크에서 표를 짓고 주기마다 끝난 것 · 깨진 것 · 떠돌이를 지운다(남의 파일 · 못 읽은 곁 JSON 은 그대로). 스위치를 끈 뒤에도 폴더가 남아 있으면
  청소는 돈다(켜 두었던 동안의 원문이 기한 뒤 지워지게). 비밀이 원문 그대로 남는 것은 지금 결과도 같다 — 새로 가리지 않고 주인만 · 기한 뒤 지운다.
- **`result_get(ref, page=1, page_chars=20000)`**(읽기 · 주인만) — 첫 블록 `{ref, page, pages, page_chars, start, end, chars}`, 둘째 블록이 그 쪽의
  원문 글. `page_chars` 는 1,000 ~ 100,000. 없는 것 · 끝난 것 · 남의 것은 같은 `RESULT_ERROR:` 다.
- **`result_ask(ref, question, max_answer_chars?)`**(읽기 · 주인만) — 원문을 에이전트 서버 묻기 창구에 넘긴다.
  `POST <심의 백엔드 주소에서 /mcp 를 뗀 것>/llm/ask_over_text`(dev `http://127.0.0.1:9009/llm/ask_over_text`), 머리 `Authorization: Bearer <GW_TOKEN>`
  (에이전트 서버의 공유 비밀 창구와 같은 값) · `x-hwax-user: <주인 이메일 — %-인코딩>` · `x-hwax-corr`(있으면), 본문 `{text, question,
  max_answer_chars?}`(비우면 싣지 않는다). 답은 `{ref, answer, quotes, numbers, model}`. 404 는 '묻기 창구가 꺼져 있거나(RESULT_ASK_ENABLED) 낡았다',
  401 · 403 · 503 은 '공유 비밀이 맞지 않는다' 로 말한다. 한도는 `GATEWAY_CALL_TIMEOUT` 과 같다. 질문 2,000자까지.
- 두 도구는 **박스 스위치만** 보고 목록에 싣는다(머리 없는 연결에도 보인다 — 그 연결에는 손잡이가 생기지 않아 부르면 '없다' 로 끝난다). 이름은 심의 좌석
  자유 조회 접두(`_FREE_ALLOW`)에 걸리지 않는다(시험). 같은 이름의 백엔드 도구는 접두를 단다. 읽기 전용 PAT 도 부른다.
- **내부 창구 `GET /internal/result/<ref>`** — 에이전트 서버(`draft_section`)가 근거 ref 를 읽는다. `Authorization: Bearer <GW_TOKEN>`(한 번만) +
  `x-hwax-user: <그 ref 를 받은 사람 이메일>`. 답 `{ref, tool, chars, sha256, pages, created, expires, text, structured}`. 비밀이 틀리면 401, 사람 머리가
  없으면 400, 없는 것 · 끝난 것 · 남의 것은 같은 404. **박스 안 직접 연결만** — `X-Forwarded-` 로 시작하는 머리가 하나라도 실린 요청(포털 nginx 의
  `/mcp-gw/` — 서버 단계에서 싣는다)과 끈 박스에서는 이 길이 없다(지금처럼 아래 인증으로 간다). 이 막기와 자격 판정은 상호작용 가져가기 창구와 같은
  함수다(`_internal_direct` · `_internal_auth_ok`). 감사 한 줄(`GET /internal/result` · `via` gw-token).
- `/health` 의 `result_refs: {enabled, min_chars, head_chars, ttl_days, stored}` — 포털 PC 킷 칸이 '이 박스에서 꺼져 있음' 을 가린다. 기동 로그에 켬 · 끔
  한 줄(끄면 켜는 법).

| 손잡이 | 기본 | 뜻 |
|---|---|---|
| `GATEWAY_RESULT_REFS` | 끔 | `1` 이면 켠다(그리고 연결 머리 `X-HWAX-Result: ref`). 띄운 셸의 환경이 먼저고, 없으면 곁의 `provision.env` 줄을 읽는다(`start.sh` 는 그 파일을 환경으로 싣지 않는다 — 박스는 거기 한 줄 적고 게이트웨이를 다시 띄운다) |
| `GATEWAY_RESULT_REF_MIN_CHARS` | 20000 | 이 글자 수를 넘는 결과만 줄인다(1,000 이상) |
| `GATEWAY_RESULT_REF_HEAD_CHARS` | 4000 | 줄인 결과에 싣는 앞머리(0 이면 손잡이만, 문턱 이상이면 문턱의 반으로 돈다) |
| `GATEWAY_RESULT_REF_TTL_DAYS` | 7 | 원문 하나의 보존(날) |
| `GATEWAY_RESULT_REF_DIR` | 데이터 루트의 `results` | 그림 폴더와 같은 규칙(원장이 리포 안이면 리포 옆 `<리포>-results`, 체크아웃 밖이어야 한다). 상대 경로는 리포 루트 기준 |
| `GATEWAY_RESULT_REF_OWNER_QUOTA` · `GATEWAY_RESULT_REF_TOTAL_CAP` | 1 GiB · 10 GiB | 사람당 · 전체 디스크 몫(4 KiB 블록 + 곁 JSON) — 넘으면 오래된 것부터, 이번 것은 남긴다 |
| `GATEWAY_RESULT_REF_SWEEP_S` | 3600 | 청소 주기 |

## 상호작용 수집 창고 — 도구 호출 원문을 포털 원장으로(선택, 기본 꺼짐 — HWAXPortal docs/interaction-data contract §3 · §4 · §5 · §7)

이 허브를 거친 도구 호출의 인자 · 결과 원문을 한 줄씩 쌓고, 포털 수집기가 공유 비밀로 가져가 원장(`interactions.sqlite`)에 넣는다(사용자 결정 IX-2 —
모든 호출을 자동 저장, 수집 사실을 알린다). 저장소 · 수집기 · 화면은 포털 몫이고 계약의 정본은 포털 리포 `docs/interaction-data/contract.md` 다.

- **켜기** — `GATEWAY_INTERACTION_CAPTURE=1`(띄운 셸 환경이 먼저, 비면 곁 `provision.env` 의 마지막 활성 줄 — 결과 손잡이와 같은 읽기, 값은 `1` 만).
  끄면 결과 · 도구 목록 · 지침 · 경로가 지금과 바이트까지 같다(시험). `/health` 의 `interactions` 칸만 늘 있다.
- **적는 자리** — 바깥 처리기(`_call_tool_entry`) 하나, 호출이 끝난 뒤. **결과 손잡이로 줄이기 전의 원문**을 본다. 안쪽 호출(`browse_experts` 의
  `list_agents` · 루틴 단계 …)은 바깥 호출의 일부라 따로 적지 않는다. 모든 자격(pat · chat · procedure · mcp-app · gw-token · service)을 적고 `via` 로
  가른다 — 웹 챗이 부른 도구의 겹침은 포털이 `corr` 로 거른다.
- **호출을 막지도 늦추지도 않는다** — 처리기는 요청 문맥의 칸만 모아 대기열에 넣고 곧바로 돌아간다. 가림 · 직렬화 · 쓰기는 일꾼 스레드 하나(파일 잠금은
  한 줄 쓰는 동안만, 이벤트 루프는 이 잠금을 잡지 않는다 — 긴 글의 가림은 256 K 자씩 끊어 한 번의 정규식이 GIL 을 오래 쥐지 않게). 대기열이 차면
  (1,024 줄 또는 쥔 결과 글자 합 256 M) 버리고 `dropped` 를 센다. 실패는 `errors` 를 세고 경고 로그(60초에 한 줄)만 — 호출은 그대로다.
- **한 줄(JSONL — 칸 차례가 계약 §3)** — `ts`(초, 소수 셋째 자리) · `corr` · `rid`(선언 백엔드에 실은 `X-Request-Id` — 감사 `rid` 와 같은 값, 없으면
  빈 글) · `actor`(검증된 이메일 · 서비스 PAT 는 `system:<작업>` · 없으면 빈 글) · `via` · `client`(initialize 의 clientInfo `이름/판`, 없으면 빈 글) ·
  `tool`(클라이언트가 부른 노출 이름 — `invoke_tool` 이면 그대로) · `backend` · `orig`(실제로 돈 것 — `invoke_tool` 은 안쪽 도구, 게이트웨이 자체 도구는
  `_gateway`, 모르는 이름은 빈 글) · `args`(가린 객체 — 직렬화가 1 MB 를 넘으면 앞부분 글 + 그 뒤에 `args_chars`) · `result` · `result_chars` ·
  `result_sha256` · `is_error` · `ms`. `result` 는 content 글 블록을 줄바꿈으로 이은 것 + `structuredContent` 의 촘촘한 JSON(글 블록 하나가 그것과 같은
  JSON 이면 한 번만)을 가린 뒤 1 MB(UTF-8)에서 앞부분이다. `result_chars` · `result_sha256` 은 **가린 원문 전체**의 것이다(가리기 전 글의 지문은 짧은
  비밀을 맞혀 보는 길이 된다). 그림 블록은 싣지 않는다(그림 보관이 켜져 있으면 '그림 저장 —' 글 블록의 `fig_…` 가 남는다). 호출이 예외로 끝났으면
  `<예외 이름>: <글>` · `is_error: true` 이고 예외는 그대로 올린다.
- **비밀 가림(계약 §4 — 포털과 같은 시험 벡터, 시험이 부록 다섯 줄을 그대로 쓴다)** — 칸 이름(대소문자 무시)이 `authorization` · `token` ·
  `access_token` · `refresh_token` · `api_key` · `apikey` · `x-api-key` · `secret` · `client_secret` · `password` · `passwd` · `cookie` · `set-cookie` ·
  `session` · `private_key` 이거나 그 말로 끝나면(글자 그대로 끝 — `user_password` 는 가리고 `session_id` · `max_tokens` 는 둔다) 값 전체를
  `<가림:칸 이름 소문자>` 로. 글 안은 PEM 비밀 키 덩어리(`-----BEGIN … PRIVATE KEY-----` 부터 끝 표지까지, 없으면 글 끝까지) → `<가림:pem>`, 그다음
  `Bearer <글>` → `Bearer <가림:bearer>`, 그다음 JWT(`eyJ` 로 시작하는 세 마디 점 이음) → `<가림:jwt>`. PEM 을 먼저 한다 — Bearer 의 글자 칸이
  `-----BEGIN` 을 먹으면 덩어리가 남는다. 결과 글 블록이 JSON 객체 · 배열이면 칸 이름까지 가린다(가릴 것이 없으면 원래 글 그대로).
- **자리** — 그림 · 결과 손잡이와 같은 규칙. 데이터 루트(`GATEWAY_AUDIT` · 리포의 `audit.jsonl` 다리가 가리키는 `/data/svc/mcp-gateway`)의
  `interaction_spool`, 원장이 리포 안이면 리포 옆 `<리포>-interaction_spool` — 체크아웃 밖(git stash -u). 조각 `ix-<첫 줄의 ms 13자리>.jsonl`(이름 순 =
  시간 순), 64 MB 에서 새 조각. 전체가 상한을 넘으면 **닫힌** 조각 가운데 오래된 것부터 버리고 그 줄 수를 `dropped` 에 더한다(경고 로그) — 쓰는 조각
  하나(최대 64 MB)는 남는다. 파일 0600 · 폴더 0700. 기한은 없다 — 포털이 ack 한 조각만 지운다. 쓰다 죽은 조각(끝이 줄바꿈이 아님)에는 잇지 않고 새
  조각을 연다(읽기는 그 깨진 줄을 건너뛴다).
- **가져가기 — 포털 수집기가 부른다** — `Authorization: Bearer <GW_TOKEN>` 정확히 한 번, **박스 안 직접 연결만**(`X-Forwarded-` 머리가 하나라도 있거나
  끈 박스면 이 길이 없다 — 지금처럼 아래 인증으로 간다. 포털 nginx 는 `/mcp-gw/internal` 을 막는다).
  - `GET /internal/interactions?cursor=<글>&max=500`(`max` 1 ~ 2,000, 기본 500 · 한 번에 16 MB 까지, 적어도 한 줄) → `{events: [한 줄 객체 …],
    next_cursor, more}`. `cursor` 가 비면 가장 오래된 것부터, 그 조각이 이미 없으면(상한으로 버렸거나 ack 로 지웠다) 남은 조각 가운데 가장 오래된
    것부터. `cursor` 는 불투명 글이다(지금 꼴 `v1.<조각 ms>.<바이트 자리>` — 읽지 말고 그대로 돌려준다). 창고가 비었고 `cursor` 도 비면 `next_cursor` 는 빈 글.
  - `POST /internal/interactions/ack` `{cursor}` → `{ok, deleted, segments, spool_bytes}`. 그 자리까지 다 읽힌 조각만 지운다 — `cursor` 의 조각보다
    오래된 조각 전부, 그리고 `cursor` 의 조각이 닫혔고 끝까지 읽혔으면 그것도(지금 쓰는 조각은 지우지 않는다). 내준 적 없는 자리(가장 새 조각보다 앞 ·
    조각 끝 너머)는 400 이고 아무것도 지우지 않는다.
  - 비밀이 틀리면 401, `cursor` · `max` · 본문이 틀리면 400, 메서드가 틀리면 405. 감사는 줄을 준 가져가기(`note` `events:N`) · ack(`deleted:N`) ·
    거절만 — 빈 가져가기는 적지 않는다(주기 폴링이 원장을 메우지 않게).
- **`share_conversation`(로컬 도구 — 켰을 때만 목록에)** — 설명 「사람이 '이 대화를 공유해' 라고 청한 때만 부른다 — 이 포털을 거친 대화는 기록되어
  품질 개선과 지식 정리에 쓰인다」. 인자 `title` · `messages: [{role: user|assistant, content}]` · `session_id?` · `client?`(비우면 initialize 의
  clientInfo). 호출자 PAT 를 포털 `POST /interactions/share` 로 그대로 넘긴다 — `save_conversation` 과 같은 넘기기 함수 · 정규화(역할이 어긋나면
  assistant · 글은 문자열 · 객체가 아닌 항목은 뺀다 · 제목 200자) · 실패 꼴(`CONV_UNAVAILABLE:` — 포털 404 는 '포털에서 수집이 꺼져 있다'). 본문이
  50 MB 를 넘으면 보내지 않고 말한다. 읽기 전용 PAT · 패널 · 서비스 PAT 는 막는다. 같은 이름의 백엔드 도구는 켰을 때 접두를 단다. 이름은 심의 좌석 자유
  조회 접두(`_FREE_ALLOW`)에 걸리지 않는다(시험).
- **알림** — 켜면 서버 지침 끝에 14번이 붙는다(아래 '서버 지침').
- `/health` 의 `interactions: {enabled, spool_bytes, segments, dropped, errors, oldest_ts}` — `oldest_ts` 는 가장 오래된 조각의 첫 줄 때(초, 없으면
  null). `dropped` · `errors` 는 이 프로세스가 뜬 뒤의 셈이다. 포털 상태판 · update-all 이 '수집이 멈췄다(넘침 · 오래 묵음)' 를 이것으로 본다. 기동 로그에
  켬 · 끔 한 줄(끄면 켜는 법), 켰거나 폴더가 있으면 조각 수 · 크기 · 가장 오래된 때 한 줄.

| 손잡이 | 기본 | 뜻 |
|---|---|---|
| `GATEWAY_INTERACTION_CAPTURE` | 끔 | `1` 이면 켠다. 띄운 셸의 환경이 먼저고, 없으면 곁의 `provision.env` 줄을 읽는다(박스는 거기 한 줄 적고 게이트웨이를 다시 띄운다) |
| `GATEWAY_INTERACTION_SPOOL_DIR` | 데이터 루트의 `interaction_spool` | 그림 폴더와 같은 규칙(원장이 리포 안이면 리포 옆 `<리포>-interaction_spool`, 체크아웃 밖이어야 한다). 상대 경로는 리포 루트 기준 |
| `GATEWAY_INTERACTION_SPOOL_MAX_MB` | 2048 | 창고 전체 상한(MB) — 넘으면 닫힌 조각 가운데 오래된 것부터 버리고 `dropped` |

## PC 키트 — 개인 Claude 가 PC 로 받는 도구 파일(HWAXPortal infra/pc-kit · docs/report-figures RF-22, 사용자 보고 11-02)

보고서 md → docx 변환기 `hwax-md2docx.py`(표 칸 안 그림 · 문단 그림 · `fig_…` ref, 빠진 그림이 있으면 docx 를 쓰지 않는다)를 내려준다. 파일은
형제 리포 `HWAXPortal/infra/pc-kit` 에서 읽고(이 파일 자리에서 유도 — 박스 절대 경로 없음) 허용 목록(`KIT_NAMES`)의 이름만 낸다.

- **`kit_get(name="hwax-md2docx.py")`**(읽기) — `{name, bytes, sha256, url, curl, usage}`. `url` 은 `figure_get` 과 같은 길로 지은 사람 PC 주소
  (`…/mcp-gw/kit/<이름>?t=…`, 1시간), `curl` 은 `curl -fsS -o hwax-md2docx.py "<url>"`, `usage` 는 쓰는 법 넷(받기 — Windows PowerShell 은 `curl.exe` · 그림 —
  `figure_get` · `--fig-dir` · 쓰기 · 돌리기). 박스 안 서비스 · 신원 없음 · 공유 비밀 없음이면 `url` · `curl` 이 null 이고 `note` 가 까닭을 말한다. 파일이 없으면
  `KIT_ERROR:` 한 줄. 같은 이름의 백엔드 도구는 접두를 단다. 검색 낱말 `docx` · `변환기` · `표 칸`(위 검색 손잡이).
- **받기** `GET /kit/<이름>` — 밖에서는 `/mcp-gw/kit/<이름>`(nginx 고침 없음). 그 이름의 서명한 표 `?t=v1.<끝 시각>.<주인 base64url>.<HMAC-SHA256 hex>`
  (서명 대상 `v1|kit:<이름>|<주인>|<끝 시각>` — 파일에 주인이 없어 표에 싣는다, 열쇠는 그림 표와 다른 용도 이름 `hwax-mcp-gateway/kit-ticket/v1`) 또는
  MCP 청중 PAT 누구나(패널 PAT · 공유 비밀 아님). 자격이 없거나 PAT 를 검증하지 못하면 401, 모르는 이름 · 경로 넘기 · 틀린 표 · 파일 없음(링크 ·
  폴더 · 2 MiB 넘음 포함)은 같은 404. 답은 `text/x-python; charset=utf-8` · `attachment` · `nosniff` · CSP `sandbox`, 감사 한 줄(`GET /kit` ·
  `via` ticket|pat · `bytes`). 표는 gateway.log 접근 줄에서 가린다.

| 손잡이 | 기본 | 뜻 |
|---|---|---|
| `GATEWAY_KIT_DIR` | `<이 리포>/../HWAXPortal/infra/pc-kit` | 키트 파일 폴더 — 상대 경로는 이 리포 루트 기준 |

## 서버 지침 — initialize 의 instructions

Claude Code · Desktop 이 세션마다 읽는 글이다(`_INSTRUCTIONS` + `_instructions()`). 세션마다 값을 치르므로 짧게 두고, 전체가 2048자 안이어야 한다 — Claude Code 가 거기서 자른다(시험이 가장 긴 조합을 잰다 — 11-02 에 2,031자).

- 본문(1 ~ 9 · 12번)은 늘 실린다. 붙는 항목은 재집계(`_aggregate`)마다 지금 카탈로그로 다시 짓고 뒤에만 붙는다 — 13번(새 심의는 서버 엔진 `deliberate_start`)은 그 도구가 있을 때, 11번(리스크 심사는 `risk_next_step` 부터)은 그 도구가 있을 때. 이미 열린 세션은 그때 받은 글을 쓴다.
- 서버 엔진을 기본 길로(사용자 결정 11-02, HWAXPortal docs/token-saving TS-5) — 13번 · 11번 끝 문장. Claude 가 좌석 · 판단 과제마다 직접 도는 워크플로(`hwax-*`)는 품질을 따로 잴 때만이다. 13번의 두 문장(`deliberate_status` 는 `wait_s` 로 한 번 기다린다 · 결과는 `deliberate_result(view="summary")` 부터)과 11번 끝 문장(`risk_start_job` 은 `llm=glm`)은 **그 인자가 지금 스키마에 있을 때만** 싣는다 — 에이전트 서버에 `wait_s` · `view` 가 아직 없는 판이면 13번에는 '고리로 되풀이해 묻지 마라' 만 남는다. 그래서 게이트웨이와 에이전트 서버의 배포 차례가 없다.
- 본문의 토큰 습관 — `search_tools` 는 `detail` 을 필요할 때만, `list_agents` 는 `compact=true`.
- 1번은 한 길이다(HWAXPortal docs/request-1125 G-2) — 목록에 있는 이름은 바로, 없거나 모르면 `search_tools` 한 번 → `invoke_tool`, 클라이언트의 도구 검색
  (ToolSearch)으로 낱말을 찾지 않는다(11-24 비교에서 ToolSearch 로 스키마를 불러온 도구가 315개 · 약 33만 자). 종전 9 · 10번(권한 없는 앱 · 꺼 둔 앱의
  자세한 안내)은 `list_tool_apps` 답의 `note` 로 옮기고 9번은 그 답을 따르라는 한 줄이다 — 그 앱들은 그 답에만 나오므로 거기서 읽힌다. 그래서 가장 긴 조합이
  2,031자에서 1,811자로 줄었다.
- 15번(결과 손잡이를 켠 박스만 — `GATEWAY_RESULT_REFS=1`) — 머리 + `ref` 로 온 큰 결과는 `result_ask` · `result_get` 으로, 같은 호출을 되풀이하지 않는다.
  14번 앞에 붙고, 자리가 없으면 싣지 않는다.
- 14번(상호작용 수집을 켠 박스만 — HWAXPortal docs/interaction-data contract §7, 문구는 초안) — 맨 뒤에 붙는다. 2048자 안에 들면 계약 문구 그대로(「이 포털을
  거친 대화와 도구 호출은 기록되어 … 언제든 지우기를 청할 수 있습니다.」), 넘으면 짧은 꼴 「14. 호출은 기록된다.」 — 9 · 10번을 옮긴 뒤로는(G-2) 13번 · 11번 · 15번이
  모두 실린 가장 긴 조합에도 문구 전체가 든다. 전체 문구는 `share_conversation` 설명에도 있다.

## 실행
```bash
./start.sh          # 게이트웨이 전용 venv(./.venv — 없으면 형제 에이전트 venv) 파이썬으로 gateway.py 기동 (streamable-http :9110/mcp)
```

### 게이트웨이 전용 venv — MCP SDK 2.x(HWAXPortal docs/mcp-modernize M4)

`gateway.py` 는 공식 MCP Python SDK **2.x**(`requirements.txt` — `mcp==2.3.0`)로만 돈다. 에이전트 서버 venv(Python 3.10 · mcp 1.x)와 떼어 리포 안
`./.venv`(Python 3.11 이상, 3.12 권장 — gitignore)에 깐다. `start.sh` 는 `./.venv` 가 있으면 그것을, 없으면 종전처럼 형제 에이전트 venv 를 고르고,
고른 파이썬의 mcp 가 2.x 가 아니면 **띄우지 않고** 할 일을 말한다(`restart` 도 떠 있는 게이트웨이를 내리기 전에 멈춘다 — 옛 판 프로세스가 그대로 돈다).

```bash
# 바깥(PyPI)에 닿는 박스(dev)
uv venv --python python3.12 .venv && uv pip install --python .venv/bin/python -r requirements.txt   # 시험까지: -r requirements-test.txt
# 바깥에 못 닿는 박스(cae00) — dev 가 바퀴 꾸러미를 지어 Drive 로 보낸다(짓기는 dev, 올리기는 사람)
tools/gateway-wheels/build.sh --python 3.12 --arch x86_64          # dev — 결과 폴더(바퀴 · requirements.lock · SHA256SUMS · MANIFEST · install.sh)
tools/gateway-wheels/install.sh <받은 꾸러미 폴더> [파이썬]          # 받는 박스 — sha256 대조 · 같은 판 파이썬 · 있던 .venv 는 비켜 두고 새로 · 실패면 되돌림
```

- 꾸러미는 받는 박스의 파이썬 판 · 아키텍처에 맞춰 짓는다(pydantic-core · rpds-py · cffi 가 바이너리 바퀴 — glibc 2.17 이상, manylinux2014). 3.10 은 받지
  않는다(mcp 2.x 의 httpx2 는 2.15 부터 3.11+ — 3.10 이면 옛 httpx2 로 내려가 dev 와 판이 갈린다).
- 판은 `requirements.txt` 에 정확히 고정한다 — dev 시험 판과 꾸러미 판이 같아야 한다(시험 `test_M4_요구_판은_requirements_에_고정되고_이_venv_와_같다`).
HWAXPortal `infra/services.yaml`에 `mcp-gateway`(tier 16)로 등록되어 오케스트레이터/재부팅이 관리한다(tier15 MCP들 다음, tier20 에이전트 이전). 에이전트는 `mcp_servers.json`에 게이트웨이 단일 엔트리(`{"gateway": {"url": "http://127.0.0.1:9110/mcp", "headers": {"Authorization": "Bearer <GW_TOKEN>"}}}`)만 둔다.

## 검증
```bash
# 게이트웨이 경유 도구 수 = 46 (RA 13 + SF 16 + MX 17), 무토큰/오토큰 401
curl -s http://127.0.0.1:9009/health | python3 -c "import sys,json;print(len(json.load(sys.stdin)['tools']))"
```

## MCP 현대화 M2 — 계약 정밀화(HWAXPortal docs/mcp-modernize M2 · MM-5)

게이트웨이 한 곳에서 도구 계약을 다듬는다. 손잡이는 다섯이고 모두 띄운 셸의 환경이 먼저, 없으면 곁의 `provision.env` 줄을 읽는다(결과 손잡이와 같은
규칙 — 바꾸면 게이트웨이를 다시 띄운다). 값은 `/health` 의 `contract` 에 보인다. 끄면 tools/list · `/tools-map` · 결과가 종전과 바이트까지 같다.

| 손잡이 | 기본 | 뜻 |
|---|---|---|
| `GATEWAY_TOOL_CLASS_UNIFIED` | `shadow` | 읽기 · 쓰기 한 판정(`_tool_class`) — 부류 read · write · unknown 과 근거(deny · app_annotation · override · confirmed_list · name_heuristic · none). 차례는 닫기 목록 → 앱 destructiveHint → override → 앱 readOnlyHint → 확인된 읽기 목록(read_tools.json ∪ 박스 덧씌우기 ∪ 선언 read_tools · 게이트웨이 자체 조회) → 이름의 쓰기 동사 → 모름. 값 셋(사용자 결정 11-27 **HWAXPortal docs/mcp-modernize MM-8** — 넘어가는 동안 그림자) — `shadow`(기본): 한 판정을 tools/list 사본의 표지 · `/tools-map` 의 `tool_class` · `gateway_annotated` · write · 검색 쓰기 감점에 쓰고, 여는 판정(루틴 단계 · 위임 · 상태 기다림 · 패널 · 읽기 전용 PAT — `/tools-map` routine_read · panel_read)은 옛 판정 그대로다(이름 낱말로도 연다). 엄격이었으면 닫혔을 도구를 막지 않고 센다 — 이름은 `/tools-map` 의 `would_close`, 수 · 앱별 수는 `/health` 의 `contract.would_close`. `1`(엄격): 여는 판정까지 한 판정의 read 만(**이름은 읽기로 열지 않는다**, 읽기 전용 PAT 도 앱 readOnlyHint=False 가 추적 목록을 이긴다). `0`: 모두 옛 판정. 노출 표지는 앱이 readOnlyHint 를 적었으면 앱 값 그대로 · read → `true` · write → `false` · 모름은 싣지 않는다 |
| `GATEWAY_RESULT_DEDUP` | `1` | 구조 결과 두 벌 정리 — `1` 은 글 블록이 structuredContent 와 같은 JSON 이면 그 글을 촘촘한 JSON 으로(구조 · 출력 스키마 그대로), `drop` 은 빈 껍데기 출력 스키마(필드 이름 없는 FastMCP 자동 꼴)를 tools/list 에서 떼고 결과의 구조도 뗀다(글만), `0` 은 끔. 실패 · 다른 결과 · 패널 PAT · 패널 도구 · 게이트웨이 안쪽 호출은 원문. ⚠ `drop` 은 켜기 전에 받은 목록(출력 스키마 있음)을 쥔 Claude Code 세션이 구조 없는 결과를 거절한다 — 세션이 바뀌는 때(라운드)에 켠다 |
| `GATEWAY_DESC_CLEANDOC` | 켬 | 노출 설명을 `inspect.cleandoc` 꼴로(앱 docstring 의 공통 들여쓰기 · 앞뒤 빈 줄 — 상대 들여쓰기는 그대로). 앱 원문은 그대로 |
| `GATEWAY_ARG_DOC_FILL` | `1` | docstring 인자 설명 대신 채우기(임시) — 인자 설명이 비었고 도구 설명의 `Args:` · `Arguments:` · `Parameters:` · `인자:` 절 항목이 그 이름과 정확히 맞을 때만 노출 사본의 인자 설명을 채운다. 점수판 · 품질 카드는 채운 것을 앱의 설명으로 세지 않는다(`gateway_filled`). `0` 은 끔, 백엔드 키 쉼표 목록이면 그 앱만. 앱이 `Field(description=)` 로 옮기면 채울 것이 없어진다 |
| `GATEWAY_ARG_SCORE_NESTED` | 켬 | 점수판(`/tools-map` arg_scores)에 `nested`(객체 · 배열 항목 · $defs 안의 인자 · 설명 · 자유형 객체) 칸, 지도가 tools/list 의 로컬 도구 전부(REST 다리 포함)를 싣는다. 도구 수 셋의 뜻은 `/health` 의 `contract.tool_counts` |

검색(search_tools)의 작은 고침은 `search_tuning.json` 이다 — 쓰기 의도 낱말 '작성' · '쓰기', `switches.space_fold`(4자 이상 낱말을 빈칸 뺀 설명에서도
센다 — 박스 덧씌우기로 끈다), 손 동의어 '지식카드'. 평가는 `tool_search_eval/README.md` 의 11-27 절.

## MCP 현대화 M3 — 목적 단위 접근(HWAXPortal docs/mcp-modernize M3)

도구가 2,000개 가까우면(cae00) 낱말 순위만으로는 첫 걸음을 못 맞힌다 — 목적으로 먼저 좁히고 그 안에서 앱 입구 → 도구로 내려간다. 정본은 목적 묶음 표
`tool_purposes.json`(추적) 하나이고, 게이트웨이가 그 표에서 표면 여섯을 짓는다. 웹 챗 · 심의 좌석 · PC 킷은 `/tools-map` 의 `purposes` 로 같은 표를 읽는다(그쪽 소비는 따로).

- **표의 꼴** — `purposes.<목적 키>` = `{title · summary · triggers · entry([백엔드, 원래 이름]) · steps([{backend, tool, why}] 차례) · confirm_writes · samples · apps
  · source}`, `apps.<백엔드 키>` = `{entry, why}`(앱 입구). 도구는 노출 이름이 아니라 (백엔드, 원래 이름)이다 — 겹침 · 허브 가족 접두는 경로표로 푼다. 게이트웨이
  자체 도구는 백엔드 `_gateway`. 칸 뜻 · 씨앗은 파일 머리 `_doc`. 지금 목적 72(다앱 13 · 앱 59) · 앱 입구 20 — 씨앗은 HE팀 운영자 19명 · 앱 R2 길 안내 · 다앱 흉내 다섯.
- **이 박스에 없는 단계** — 그 앱이 붙은 박스에서만 산다(cae00 전용 정본 허브 · ECAD 허브 · ARP · 클러스터 앱, RA 새 판의 도구). 없으면 그 단계를 빼고
  `/health` 의 `purposes.missing`(앱별)에 센다. 단계가 하나도 안 남은 목적은 그 박스에 없다(`inactive`).
- **박스 덧씌우기** — 같은 자리의 `tool_purposes.local.json`(gitignore) — 검색 손잡이 · 코어 어휘표와 같은 **JSON merge patch**(목적 키로 묶은 객체는 합치고 목록은
  통째로 바뀌며 `null` 은 그 목적을 지운다). 꼴이 틀리면(모르는 칸 · entry 가 steps 밖 · confirm 이 steps 밖 · apps 가 단계 백엔드를 다 담지 않음 · 키 꼴) **통째로
  버리고 기본 표**로 돌며 까닭을 `/health purposes.overlay.error` 에 싣는다. 바뀐 시각을 보고 재기동 없이 다시 읽는다.
- **시험** — 표의 단계 · 입구 · 앱 입구가 dev 카탈로그 이름표 `tool_search_eval/purpose_catalog.json`(이름만)에 있어야 한다(앱 새 판의 도구는 `expected_missing` 에
  까닭과 함께). 앱 판이 바뀌어 이름이 사라지면 시험이 붉어진다 — 표를 고친다.

| 표면 | 손잡이(기본) | 하는 일 |
|---|---|---|
| `list_tool_apps(by='purpose', purpose=?)` · 앱 줄 `entry` | `GATEWAY_PURPOSE_LIST`(켬) | 업무 목적마다 차례 · 입구 · 단계 수, 목적을 고르면 단계마다 도구 · 까닭 · 쓰기(게이트웨이 판정) · 확인(표) · 질의 예 · prompt · skill. 앱 줄마다 처음 부를 도구. 시야 밖 단계는 수만(`unavailable_steps`) |
| search_tools 목적 층 | `switches.purpose_boost`(켬) | 질의가 목적 트리거에 맞으면(띄어 쓴 조각이 모두 빈칸 뺀 질의에 든다) 덮음 ≥ `purpose_hint_cover` 이면 답의 `ranked` 바로 뒤에 `purpose`(차례 · 입구 · 확인 · 더 볼 곳 · prompt), ≥ `purpose_cover` 이면 그 목적 단계에 `purpose_step` 을 곱셈 보정 뒤에 더하고 목적 가중 전 상위 셋에 그 목적 단계가 없을 때만 입구를 첫 줄로 |
| search_tools 앱 입구 | `switches.app_entry_first`(켬) | 앱 하나의 이름을 부른 질의 — 그 앱 입구에 `app_entry`, 앱 이름과 일반 낱말(`app_entry_generic`)뿐이면 입구를 첫 줄로 |
| 보기 `purpose:<키>,…` | `GATEWAY_PURPOSE_VIEW`(켬) | 연결 머리 `X-HWAX-View` 로 tools/list 를 그 목적들의 단계 + 게이트웨이 공통 + 그 목적 앱의 패널 도구로(패널은 `GATEWAY_VIEW_PANELS` — G-1, 보기 셋과 같은 규칙 — 목록만 줄인다). 포털 사람 설정 저장은 아직 세 보기 |
| MCP prompts `purpose-<키>` | `GATEWAY_PURPOSE_PROMPTS`(켬) | 사람 PAT 에만 · 루틴 뒤. 가져오면 입구 · 차례 · 확인할 쓰기 글(선택 인자 `task`). 부를 때까지 문맥을 먹지 않는다 — 서버 지침(2,048자)에 못 싣는 길 안내 |
| 자원 `skill://hwax/<키>/SKILL.md` | `GATEWAY_PURPOSE_SKILLS`(켬) | 옛 세대의 skill 길 — 새 세대는 Skills 확장(skills/list · 확장 주소 `skill://hwax/hwax-<키>/SKILL.md`, 아래 「M4 — Skills over MCP · MCP Events」 절) — frontmatter `name: hwax-<키>` · `description`, 본문 언제 · 입구 · 차례 · 지킬 것. 사람 PAT 에만 |
| `/tools-map` `purposes` · `/health` `purposes` | `GATEWAY_PURPOSES`(켬 — 0 이면 표를 읽지 않고 모든 표면이 꺼진다) | 단계마다 (백엔드, 원래 이름) · 노출 이름 · 까닭 · 확인 · 쓰기 판정과 앱 입구 / 지문 · 덧씌우기 · 목적 수 · 산 목적 · 없는 단계 · 입구 없음 · 입구 쓰기 · 손잡이 |

- 환경 손잡이는 띄운 셸의 환경이 먼저, 없으면 곁의 `provision.env` 줄(M2 와 같은 규칙 — 바꾸면 다시 띄운다). 검색 손잡이는 `search_tuning.json`(박스 덧씌우기로
  재기동 없이). **각 손잡이를 끄면 그 표면이 종전과 바이트까지 같다**(시험이 종전 정의 · 코드 사본과 맞댄다).
- 검색 손잡이의 기본 켬은 평가에서 기존 183쌍 나빠짐 0 을 보고 정했다(master 대비 나아짐 8 · purpose@1 0 → 0.942 · HE 운영자 질의 app@1 0.661 → 0.887 —
  `tool_search_eval/README.md` 11-27 M3).
- **채택 셈**(M0 · M3) — 보기별 tools/list(`tools_list`) · 목적 보기(`view_purpose`) · prompts/get(`prompt` — `purpose-<키>` · `routine`) · 자원 읽기(`resource` —
  `skill:<키>` · `ui`) · 목적 목록(`list_purpose`) · 검색 목적 층(`search_purpose`)을 KST 날마다 디스크 원장 `usage-adoption.sqlite`(이용 통계 표 곁 · 0600 · 사람 ·
  질의 글 없음)에 센다. `/health` 의 `adoption` 은 최근 7일 합, `/usage-rollup` 의 `adoption` 은 기간의 날마다. 끄기 `GATEWAY_ADOPTION_LEDGER=0` · 덮기
  `GATEWAY_ADOPTION_PATH`. 종전 `/health tools_list_by_view` 는 프로세스 메모리(기동 뒤)라 그대로 둔다.

## MCP 현대화 M4 — SDK 2.x(HWAXPortal docs/mcp-modernize M4)

게이트웨이를 공식 SDK 2.x 로 옮겼다. 사람(개인 Claude)이 붙는 쪽은 **두 세대를 한 자리(/mcp)에서** 받는다 — 새 세대(2026-07-28: initialize 없음 ·
요청마다 `_meta` 의 판 · clientInfo · clientCapabilities · `server/discover`)와 옛 세대(initialize 핸드셰이크 — 지금의 개인 Claude · mcp-remote ·
SDK 1.x 클라이언트). 백엔드 쪽은 앱이 1.x · 2.x 로 섞여 있어도 한 길(`server/discover` → 옛 서버면 initialize)로 붙는다.

| 무엇 | 1.x 판 | 2.x 판 |
|---|---|---|
| 서버 | `FastMCP` 껍데기의 저수준 서버(`fm._mcp_server`)에 데코레이터 | 저수준 `Server` 에 `add_request_handler`(`_mcp_handler` — 정의한 자리에서) |
| 요청 문맥 | `_low.request_context`(SDK 의 ContextVar) | `_request_context()` — 처리기 어댑터가 처리기 안에서 세운다(⚠ ASGI 층에서 세우지 않는다 — D-3) |
| 도구 예외 | 1.x 데코레이터가 isError 글로 | 같게 — 2.x 는 JSON-RPC 오류로 올리므로 `_on_call_tool` 이 isError 글로 바꾼다 |
| 필드 | 낙타(`isError` · `inputSchema` · `readOnlyHint`) | snake(`is_error` · `input_schema` · `read_only_hint`) — 생성자는 둘 다 받지만 **getattr(…, "isError") 는 조용히 빈다**(시험이 소스를 훑는다) |
| 백엔드 전송 | `streamablehttp_client(headers, timeout, sse_read_timeout)` + httpx | `_mcp_session`(httpx2.AsyncClient + `streamable_http_client` + ClientSession) + `_mcp_handshake`(세대) |
| 4xx 상태 | httpx.HTTPStatusError | SDK 가 「Server returned an error response」로 지운다 — 응답 고리가 본 401 · 403 · 429 를 `_HttpStatusSeen` 으로 실어 올린다(HG-03 · HG-26) |
| 본문 상한 | 없음 | SDK 기본 4 MiB → `GATEWAY_MAX_REQUEST_BODY`(기본 128 MiB — share_conversation 50 MB) |
| 백엔드 답 SSE 한 사건 | 없음 | SDK 기본 1 MiB(넘으면 그 호출 실패 — 옛 세대 앱의 큰 결과 · StepForge 조각) → `GATEWAY_BACKEND_MAX_EVENT_BYTES`(기본 128 MiB) |
| Host 검증 | 끔 | 127.0.0.1 이면 SDK 가 켠다 → 늘 끈 설정을 준다 |
| 비우기(HG-11) | initialize 만 503 | initialize · `server/discover` 만 503 — 새 세대 요청은 세션 손잡이와 상관없이 메서드로 가른다 |

| 손잡이 | 기본 | 뜻 |
|---|---|---|
| `GATEWAY_BACKEND_MCP_MODE` | `auto` | 백엔드에 붙는 세대 — `auto`(discover → 옛 서버면 initialize) · `legacy`(늘 initialize — 1.x 게이트웨이와 같은 꼴, 되돌리기) · `2026-07-28`(묻지 않고 새 세대). 상주 세션이 맞춘 세대를 그 백엔드의 단발 세션이 이어 쓴다 |
| `GATEWAY_MAX_REQUEST_BODY` | 128 MiB | 받는 MCP 요청 본문 상한(바이트) — 넘으면 413 |
| `GATEWAY_BACKEND_MAX_EVENT_BYTES` | 128 MiB | 백엔드 답의 SSE 한 사건 상한(바이트) — 옛 세대(initialize)로 붙은 앱은 답을 SSE 로 낸다. SDK 기본 1 MiB 면 StepForge 조각(1 MB → base64 1.33 MB)을 옮기는 `artifact_to_ste_upload` 가 첫 조각에서 멈춘다(HWAXPortal docs/ste-stepforge-1117 BG-3). 새 세대는 JSON 한 덩이라 무관 |
| `GATEWAY_STATELESS` | 켬 | 옛 세대만 가른다(새 세대는 늘 세션이 없다). `0` 이면 옛 세대 세션 방식 — 세션 수 · 쉬는 시간 상한은 1.x 처럼 두지 않는다 |

`/health` 의 `mcp` — SDK 판 · 위 손잡이 · 백엔드마다 지금 붙은 세대(`legacy` · `2026-07-28` · 상주 세션 없음 `null`). 새 세대 결과에는 SDK 가
게이트웨이 신원 도장(`_meta` 의 serverInfo)을 찍고, 중계한 백엔드 결과의 도장은 뗀다(`_strip_peer_stamp`). 새 세대 요청은 clientInfo 를 요청마다
실어 stateless 에서도 수집 줄의 client 가 채워진다(옛 세대 stateless 의 「1단계 손실」은 그대로).

## MCP 현대화 M4 — Skills over MCP · MCP Events(HWAXPortal docs/mcp-modernize M4 · MM-2 · MM-3)

새 세대(2026-07-28)의 확장 둘을 게이트웨이가 낸다. `server/discover` 의 `capabilities.extensions` 에 켠 것만 광고하고(`io.modelcontextprotocol/skills` ·
`io.modelcontextprotocol/events` — 빈 객체), 메서드는 저수준 `Server` 에 `add_request_handler` 로 단다(PyPI mcp 2.3.0 에는 문서의 `mcp.server.skills` 가
아직 없다). **옛 세대(initialize — 지금의 개인 Claude · mcp-remote)에는 광고도 메서드도 없다**(Method not found) — 옛 세대는 M3 그대로 prompts
(`purpose-<키>`) · 자원(`skill://hwax/<키>/SKILL.md`)으로 같은 글을 받고, 이벤트는 로컬 읽기 도구 `events_poll` 로 받는다. 손잡이마다 **끄면 지금 가지와 같다**
(광고 · 메서드 · 자원 목록 · 도구). 값은 `/health` 의 `skills` · `events`.

| 손잡이 | 기본 | 뜻 |
|---|---|---|
| `GATEWAY_SKILLS_EXT` | 켬 | Skills 확장 — `skills/list` · `skills/get` · 새 세대 `resources/list` 의 확장 주소. 목적 skill 은 M3 손잡이 `GATEWAY_PURPOSE_SKILLS` 도 켜져 있어야 한다 |
| `GATEWAY_SKILLS_WORKFLOWS` | 켬 | 정본 워크플로 skill — 형제 포털 리포 `infra/pipeline/*.js` 의 `meta` 를 읽는다(덮기 `GATEWAY_WORKFLOWS_DIR` — 상대면 이 리포 기준) |
| `GATEWAY_EVENTS` | 켬 | Events 확장 — `events/list` · `events/poll` · `events/stream` · 폴러 고리 |
| `GATEWAY_EVENTS_TOOL` | 켬 | 로컬 읽기 도구 `events_poll`(이 박스에 원천이 하나라도 있을 때만 목록에) |
| `GATEWAY_EVENTS_POLL_S` | 30 | 폴러 원천의 기본 주기(원천의 `every_s` 가 덮는다) — 버퍼 이름의 `nextPollMs` |
| `GATEWAY_EVENTS_PULL_S` | 30 | 당겨 받는 원천의 권하는 간격(`nextPollMs`) · 스트림이 원천을 다시 묻는 간격 |
| `GATEWAY_EVENTS_BUFFER` · `GATEWAY_EVENTS_RETAIN_S` | 2000 · 86400 | 고리 버퍼 줄 수 상한 · 보존 시간(받은 때부터 — 폴러가 처음 따라잡을 때 담는 범위도 이것) |
| `GATEWAY_EVENTS_STREAM_MAX_S` | 900 | `events/stream` 하나를 열어 두는 상한 — 넘으면 끝 결과로 닫고 클라이언트는 마지막 커서로 다시 연다 |
| `GATEWAY_EVENTS_SERVICE_JOB` | `events` | 폴러가 서비스 신원으로 물을 원천을 적는 박스 허용 목록(`service_tools.local.json`)의 작업 이름 |

### Skills — 목적 skill 과 워크플로 skill

- **주소** `skill://hwax/<이름>/SKILL.md` — 스펙이 SKILL.md 부모 폴더 이름 = frontmatter `name` 을 요구해서 M3 주소(`skill://hwax/<키>/SKILL.md`, name 은
  `hwax-<키>`)와 갈린다. M3 주소는 옛 세대 · 옛 링크 몫으로 그대로 읽힌다. 새 세대 `resources/list` 는 확장 주소만 낸다(겹쳐 내지 않는다).
- **목적 skill** `hwax-<목적 키>` — 목적 표(`tool_purposes.json`)의 M3 SKILL.md 그대로. **워크플로 skill** `<meta.name>`(`hwax-deliberate` 등 다섯) — JS 는 내지 않고
  `meta`(이름 · 설명 · whenToUse · 차례)만 글로 읽어 SKILL.md(언제 · 기본 길 / 차례 / 이 박스 · 이 계정에서 부를 도구 / 돌리는 곳)로 짓는다. whenToUse 가 이미
  「기본 길은 서버 엔진(deliberate_start …)」 이라(사용자 결정 11-02 TS-5) 리포가 없는 클라이언트도 서버 엔진 길을 먼저 고른다. 워크플로 이름이 목적 skill 과
  겹치면 목적이 이긴다(`/health skills.workflows.collide`), `meta` 를 못 읽은 파일은 빼고 `errors` 에 남긴다.
- **거르기** — 사람 PAT 에만(M3 와 같은 자리 — 패널 · 서비스 PAT · 공유 비밀은 빈 목록). 목적은 그 사람 시야의 단계가 하나라도 있을 때(`_purposes_for`), 워크플로는
  `meta` 가 부르는 도구 가운데 그 사람에게 보이는 것이 있을 때(이 박스에 그 도구가 하나도 없으면 없다). 글이 사람마다 달라 `cacheScope: private` · `ttlMs` 300000.
- **매니페스트** — 파일은 SKILL.md 하나, `{uri, digest: "sha256:…", size}` 는 `resources/read` 가 돌려주는 바이트에서 같은 함수로 짓는다. `skills/get` 의 모르는 주소 ·
  시야 밖은 `-32602`(스펙). `directoryRead` 는 내지 않는다.
- **Skills 를 못 받는 클라이언트** — 지금 판의 prompts(`purpose-<키>`) · 자원(M3 주소) · `list_tool_apps(by='purpose')` 로 같은 차례를 받는다(새로 지을 것 없음).
  워크플로 skill 의 옛 세대 몫은 그 클라이언트가 리포를 가진 Claude Code 라면 이미 로컬 skill 로 보이고, 아니면 서버 엔진 도구가 그 길이다.

### Events — 게이트웨이가 허브(원천은 「바뀐 것 목록」 읽기 도구)

| 원천(기본 표) | 백엔드 키 · 도구 | 이름 | 길 | 까닭 |
|---|---|---|---|---|
| ste | `ste` · `list_job_events` | `ste.job.submitted` · `started` · `finished` · `cancel_requested`(원천 낱말 그대로) | 당겨 받기 | 「부르는 사람의 잡」 범위 — 서비스 토큰으로 '내 잡' 을 물으면 400 |
| smarttwin | `smart-twin-mcp` · `job_changes` | `smarttwin.job.submitted` · `started` · `finished` · `changed`(상태 낱말을 ste 와 같은 꼴로) | 당겨 받기 | 호출자 PAT 의 잡만 — PAT 없으면 거절(ok:false) |
| stepforge | `heax-step_forge` · `auto_changes` | `stepforge.revision.changed`(원천 `kind` 그대로) | 폴러 → 버퍼(사람도 버퍼) | 서비스 신원으로 모두의 것(계약 §0.2) · 원천의 시야가 백엔드 전체 |
| dynaforge | `heax-kooremapper_mcp` · `auto_changes` | `dynaforge.session.changed` | 폴러 → 버퍼(서비스 작업만) · 사람은 당겨 받기 | 서비스 계정은 모든 세션이지만 사람은 볼 수 있는 세션만 — 버퍼를 사람에게 열면 남의 세션이 샌다 |

- **당겨 받기** — 사람이 `events/poll` · `stream` · `events_poll` 을 부를 때 **그 사람의 신원으로** 원천을 묻는다(`_call_tool` — 그 도구를 직접 부른 것과 같은 길:
  권한 · 사람별 위임 · 신원 전달 · 감사 · 가림). 그 사람이 직접 부르면 받을 것만 받는다. 이름으로 거른 쪽이 비면 몫이 찰 때까지 다음 쪽(5쪽까지).
- **폴러** — `_backends_lifespan` 의 고리가 5초 박자로 돌며 원천마다 `every_s` 가 지났을 때 서비스 신원(백엔드 상주 세션 — 서비스 PAT 와 같은 길 `_call_shared` →
  `_tools_call_only`)으로 묻는다. **박스 허용 목록 `service_tools.local.json` 의 `jobs.events.tools` 에 `"<백엔드키>:<원래 이름>"` 이 있어야 돈다**(게이트웨이의
  서비스 신원 호출도 서비스 PAT 와 같은 울타리 — 기본은 닫힘, `/health events.sources.<원천>.why_pull` 이 무엇을 적을지 말한다). 서비스 꼴 원천(`auto_changes`)만이다.
  처음(커서 없음)은 보존 시간 안의 것만 담고 끝까지 따라잡는다(50쪽까지 — 남으면 다음 박자), 원천이 커서를 거절하면(`bad_since` 등) 처음부터 다시. 감사는 넣은 것이
  있거나 실패했을 때만 한 줄(`note: events-poller`).
  ```json
  {"jobs": {"events": {"tools": ["heax-step_forge:auto_changes", "heax-kooremapper_mcp:auto_changes"]},
            "auto-pipeline": {"tools": ["heax-step_forge:auto_changes", "heax-kooremapper_mcp:auto_changes"]}}}
  ```
- **버퍼 거르기** — 사람: 원천의 `person` 이 `buffer` 이고 그 백엔드가 보일 때(`_backend_allowed`). 서비스 PAT: 그 작업의 허용 목록에 원천 도구가 들 때(`_service_denial`).
  패널 PAT 는 이벤트를 받지 않는다. 받은 것은 메모리 고리 버퍼(디스크 영속 없음 — 같은 eventId 는 다시 넣지 않는다).
- **커서** — 불투명 글(base64url JSON: 버퍼의 판(epoch) · 순번 + 당겨 받는 원천마다 그 원천의 커서). `null` 은 「지금부터」(이벤트 없이 커서만 — 당겨 받는 원천은 끝까지
  넘겨 끝 커서를 잡는다). 재기동하면 판이 바뀌어 옛 커서는 `truncated: true` 로 남은 버퍼 처음부터, 밀려난 것이 있으면 `truncated`, `maxAgeMs` 보다 오래된 것은 건너뛰고
  `truncated`, 꼴이 틀린 커서도 오류가 아니라 다시 잡고 `truncated`(스펙). 차례는 구독(이름) 안에서만 보장한다(원천의 차례 그대로).
- **오류** — 모르는 이름 `-32023`(NotFound, `data.kind: event`) · 원천 권한 없음 `-32024`(Forbidden) · 구독 인자(이 허브의 이벤트는 `inputSchema` 가 빈 객체)
  `-32602` · 원천 실패 `-32603`(클라이언트는 커서를 그대로 두고 다시) · HTTP 새 세대에서 `Mcp-Name` 이 `params.name` 과 다르면 `-32020`(HTTP 400).
- **`events/stream`** — `notifications/events/active`(시작 커서 · truncated · heartbeatMs) → `event`(이벤트마다 그 뒤 커서) · `heartbeat`(커서) · `error`(원천이 잠깐
  실패 — 스트림은 그대로) · `terminated`(권한을 잃었다). 알림마다 `_meta["io.modelcontextprotocol/subscriptionId"]` = 그 요청의 JSON-RPC id. 버퍼 원천은 새 줄이
  들면 곧바로, 당겨 받는 원천은 `GATEWAY_EVENTS_PULL_S` 마다. 상한이 지나거나 재기동(비우기)을 보면 끝 결과로 닫는다 — 비우는 동안 새 `events/stream` 은 503
  (`_DRAIN_OPENERS`).
- **로컬 도구 `events_poll`**(`readOnlyHint`, 읽기 전용 PAT 도 — 안쪽 원천 호출은 그 이름으로 다시 판정된다) — Events 를 못 받는 클라이언트(지금 Claude 클라이언트
  지원표의 Events 칸이 비어 있다)용. 여러 이름을 한 커서로(비우면 받을 수 있는 것 전부) · 응답의 `types` 가 받을 수 있는 종류. 이름은 심의 좌석 자유 조회 접두
  (`_FREE_ALLOW`)에 걸리지 않는다(D-18 — 시험이 형제 리포 원문으로 본다). 서비스 PAT 는 게이트웨이 도구를 부르지 않으므로 확장 메서드(`events/poll`)를 쓴다.
- **원천 표 덧씌우기** `event_sources.local.json`(gitignore — 원천 키로 묶은 JSON merge patch, `null` 은 그 원천을 지운다, 깨지면 통째로 버리고 기본 표 ·
  `/health events.overlay.error`) — 박스마다 다른 백엔드 키 · `person` · `every_s` 를 고친다. 칸은 `backend · tool · adapter(ste_job_events · smarttwin_job_changes ·
  auto_changes) · person(pull · buffer) · names · every_s`. ⚠ `person: buffer` 는 원천 자체의 시야가 백엔드 전체일 때만 둔다(DynaForge 에 두면 남의 세션이 보인다).

### webhook(`events/subscribe`)을 지을 때 손댈 곳 — 이번에는 짓지 않았다(바깥으로 나가는 길)

1. 처리기 `events/subscribe` · `events/unsubscribe`(`delivery.url` · `secret` · TTL 갱신) — `https` 만 · 목적지 IP 대조(이름 풀이 뒤 사설 · 루프백 · 링크로컬 거절 —
   DNS 다시 풀기 막기는 연결할 IP 를 고정) · 끝점 확인(도전값) · 구독 원장(사람 · 작업 · 이름 · 주소 지문 · 만료 — 디스크, 0600).
2. 내보내기 일꾼 — `_ev_append` 가 넣은 줄을 구독마다 거르되 **보낼 때 권한을 다시 본다**(`_ev_allowed` 는 요청 문맥이 없으니 원장의 신원으로 `_portal_access` ·
   `_backend_allowed` 를 다시 계산) · Standard Webhooks 서명(`webhook-id` · `webhook-timestamp` · `webhook-signature: v1,<HMAC-SHA256 base64>`) · 다시 보내기 ·
   권한을 잃으면 서명한 `terminated` · 감사 한 줄 · 사내 프록시(`NO_PROXY` 유도와 같은 자리).
3. 당겨 받는 원천(ste · SmartTwin · DynaForge 사람 몫)은 webhook 으로 낼 수 없다 — 사람 신원으로 대신 묻는 폴러가 따로 있어야 하고(사람별 위임 토큰 `_user_pat` 을
   주기마다 찍는 일) 그것은 사용자 결정이다. 버퍼 원천만 `_ev_type` 의 `delivery` 에 `webhook` 을 더한다.
