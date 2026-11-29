#!/usr/bin/env bash
# 바퀴 꾸러미(build.sh 가 지은 폴더)로 게이트웨이 전용 venv(<게이트웨이 리포>/.venv)를 짓는다 — 바깥에 못 닿아도 된다(HWAXPortal docs/mcp-modernize M4).
#
#   tools/gateway-wheels/install.sh <꾸러미 폴더> [파이썬 실행 파일]
#   예) R=…/tools/gateway-wheels-py3.12-x86_64; T=$(mktemp -d); rclone copy "$R" "$T" && ~/Projects/HWAXMcpGateway/tools/gateway-wheels/install.sh "$T"
#
# 하는 일 — ① 꾸러미 sha256 대조 ② 파이썬 고르기(인자 > python<꾸러미 판> > python3 — 꾸러미의 판과 같아야 한다, MQ-8 의 HEAXHub standalone 파이썬도 된다)
# ③ 있던 .venv 는 .venv.old-<시각> 으로 비켜 두고 새로 짓는다(실패하면 되돌린다 — venv 는 옮기면 깨지므로 제자리에 짓는다) ④ 잠금 판만 --no-index 로
# ⑤ import 확인(mcp 2.x · httpx2 · httpx · uvicorn · jwt). 게이트웨이를 다시 띄우지는 않는다 — 띄우는 것은 update-all · start.sh restart 다.
# 이 스크립트는 꾸러미 안에도 들어 있다 — 그때는 리포를 위치로 찾지 못하니 GATEWAY_DIR 로 리포를 준다(기본: 이 파일의 두 칸 위, 없으면 ~/Projects · ~/claude 아래).
set -euo pipefail
BUNDLE="${1:-}"
[ -n "$BUNDLE" ] && [ -d "$BUNDLE" ] || { echo "쓰임: $0 <꾸러미 폴더> [파이썬]" >&2; exit 2; }
BUNDLE="$(cd "$BUNDLE" && pwd)"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

GW="${GATEWAY_DIR:-}"
if [ -z "$GW" ]; then
  for c in "$HERE/../.." "$HOME/Projects/HWAXMcpGateway" "$HOME/claude/HWAXMcpGateway"; do
    if [ -f "$c/gateway.py" ] && [ -f "$c/start.sh" ]; then GW="$(cd "$c" && pwd)"; break; fi
  done
fi
[ -n "$GW" ] && [ -f "$GW/gateway.py" ] || { echo "✗ 게이트웨이 리포를 찾지 못했다 — GATEWAY_DIR=<리포> 로 준다" >&2; exit 2; }

echo "· ① 꾸러미 대조 — $BUNDLE"
( cd "$BUNDLE" && sha256sum -c --quiet SHA256SUMS ) || { echo "✗ sha256 이 맞지 않는다 — 받기를 다시 한다(꾸러미를 고치지 않는다)" >&2; exit 1; }
WANT="$(sed -n 's/^python=\([0-9.]*\).*/\1/p' "$BUNDLE/MANIFEST.txt" | head -1)"
[ -n "$WANT" ] || { echo "✗ MANIFEST.txt 에 python= 줄이 없다 — build.sh 가 지은 꾸러미가 아니다" >&2; exit 1; }

PY="${2:-}"
if [ -z "$PY" ]; then
  for c in "python$WANT" python3; do
    if command -v "$c" >/dev/null 2>&1; then PY="$(command -v "$c")"; break; fi
  done
fi
[ -n "$PY" ] && [ -x "$PY" ] || { echo "✗ 파이썬 $WANT 를 찾지 못했다 — 둘째 인자로 실행 파일을 준다(MQ-8)" >&2; exit 1; }
HAVE="$("$PY" -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
if [ "$HAVE" != "$WANT" ]; then
  echo "✗ $PY 는 파이썬 $HAVE 다 — 이 꾸러미는 $WANT 용이다(바이너리 바퀴가 판마다 다르다). 그 판 파이썬을 주거나 build.sh --python $HAVE 로 다시 짓는다" >&2
  exit 1
fi
echo "· ② 파이썬 — $PY ($HAVE)"

VENV="$GW/.venv"
OLD=""
if [ -e "$VENV" ]; then
  OLD="$GW/.venv.old-$(date +%Y%m%d-%H%M%S)"
  mv "$VENV" "$OLD"
  echo "· ③ 있던 venv 를 비켜 둔다 — $OLD(새 venv 가 서면 지워도 된다)"
fi
restore() {
  echo "✗ venv 짓기 실패 — 되돌린다" >&2
  rm -rf "$VENV"
  [ -n "$OLD" ] && mv "$OLD" "$VENV"
  exit 1
}
trap restore ERR
"$PY" -m venv "$VENV"
echo "· ④ 잠금 판 설치(--no-index) — $(wc -l < "$BUNDLE/requirements.lock")개"
"$VENV/bin/python" -m pip install --disable-pip-version-check --no-input --no-index --find-links "$BUNDLE" \
  -r "$BUNDLE/requirements.lock" >"$VENV/.install.log" 2>&1 || { tail -5 "$VENV/.install.log" >&2; false; }
"$VENV/bin/python" - <<'EOF'
import importlib.metadata as m
import httpx, httpx2, jwt, uvicorn                     # noqa: F401 — import 확인
from mcp.server.lowlevel import Server                 # noqa: F401
v = m.version("mcp")
assert v.split(".")[0] == "2", f"mcp {v} — 2.x 가 아니다"
print(f"· ⑤ import 확인 — mcp {v} · httpx2 {m.version('httpx2')} · httpx {m.version('httpx')}")
EOF
trap - ERR
echo "✓ 게이트웨이 전용 venv — $VENV. 다음은 게이트웨이 다시 띄우기(update-all 또는 cd $GW && ./start.sh restart)"
