#!/usr/bin/env bash
# 게이트웨이 전용 venv 의 바퀴 꾸러미를 짓는다 — 바깥(PyPI)에 못 닿는 박스(cae00)가 Drive 로 받아 install.sh 로 깐다(HWAXPortal docs/mcp-modernize M4 · MQ-8 · MQ-9).
#
#   tools/gateway-wheels/build.sh                       # 파이썬 3.12 · x86_64 · glibc 2.17 이상(manylinux2014) — 기본
#   tools/gateway-wheels/build.sh --python 3.11         # 받는 박스의 파이썬 판(MQ-8 의 답) — 바이너리 바퀴(pydantic-core · rpds-py · cffi)가 판마다 다르다
#   tools/gateway-wheels/build.sh --arch aarch64 --out /tmp/gw-wheels
#
# 짓기만 한다 — Drive 올리기는 사람이 한다(HWAXPortal 의 drive 올리기 길 · 받은 편지함 차례). 결과 폴더:
#   *.whl              requirements.txt 를 그 판 · 아키텍처로 푼 바퀴 전부(소스 꾸러미 없음 — 받는 박스에 컴파일러가 없어도 된다)
#   requirements.lock  바퀴 이름==판(install.sh 가 이것만 깐다 — dev venv 와 같은 판)
#   SHA256SUMS         바퀴 · 잠금 · install.sh 의 sha256(받은 뒤 `sha256sum -c SHA256SUMS`)
#   MANIFEST.txt       파이썬 판 · 아키텍처 · glibc 하한 · 지은 때 · 게이트웨이 커밋
#   install.sh         받는 박스에서 venv 를 짓는 스크립트(리포의 것과 같다 — 꾸러미만 받아도 돈다)
# 내려받기는 pip download(--only-binary · 받는 박스 판 지정)라 짓는 박스의 파이썬 판과 상관없다. pip 는 PIP 로 고른다(기본 python3 -m pip).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"                       # 게이트웨이 리포 루트(tools/gateway-wheels/ 의 두 칸 위)

PYV="3.12"
ARCH="x86_64"
OUT="$HERE/out"
while [ $# -gt 0 ]; do
  case "$1" in
    --python) PYV="$2"; shift 2 ;;
    --arch) ARCH="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    -h|--help) sed -n '2,16p' "$0"; exit 0 ;;
    *) echo "✗ 모르는 인자: $1 (--python · --arch · --out)" >&2; exit 2 ;;
  esac
done
case "$PYV" in
  3.11|3.12|3.13) ;;
  *) echo "✗ --python 은 3.11 · 3.12 · 3.13 — MCP SDK 2.x 의 httpx2 는 3.11 이상이다(3.10 은 옛 httpx2 로 내려가 dev 와 판이 갈린다)" >&2; exit 2 ;;
esac
PYTAG="cp${PYV/./}"
PIP="${PIP:-python3 -m pip}"

if [ -e "$OUT" ] && [ -n "$(ls -A "$OUT" 2>/dev/null)" ]; then
  echo "✗ $OUT 이 비어 있지 않다 — 지난 꾸러미와 섞이지 않게 비운 뒤(또는 --out 으로 새 폴더) 다시 돈다" >&2
  exit 1
fi
mkdir -p "$OUT"

echo "· 바퀴 받기 — 파이썬 $PYV($PYTAG) · $ARCH · glibc 2.17+(manylinux2014) · $ROOT/requirements.txt"
# shellcheck disable=SC2086 — PIP 는 명령과 인자다
$PIP download --disable-pip-version-check --no-input --only-binary=:all: \
  --python-version "$PYV" --implementation cp --abi "$PYTAG" --abi abi3 --abi none \
  --platform "manylinux2014_$ARCH" --platform "manylinux_2_17_$ARCH" --platform any \
  -r "$ROOT/requirements.txt" -d "$OUT" >"$OUT/.download.log" 2>&1 || {
    echo "✗ 바퀴를 받지 못했다 — $OUT/.download.log 끝:" >&2; tail -5 "$OUT/.download.log" >&2; exit 1; }
rm -f "$OUT/.download.log"

# 잠금 — 받은 바퀴 이름에서(이름의 '_' 는 배포 이름에서 '-' · '_' 어느 쪽이든 pip 가 같은 것으로 읽는다)
( cd "$OUT" && for w in *.whl; do n="${w%%-*}"; rest="${w#*-}"; echo "${n}==${rest%%-*}"; done | sort ) > "$OUT/requirements.lock"
install -m 0755 "$HERE/install.sh" "$OUT/install.sh"
COMMIT="$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)"
cat > "$OUT/MANIFEST.txt" <<EOF
hwax-mcp-gateway venv 바퀴 꾸러미
python=$PYV ($PYTAG)
arch=$ARCH
glibc>=2.17 (manylinux2014)
built_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
gateway_commit=$COMMIT
wheels=$(ls "$OUT"/*.whl | wc -l)
설치: ./install.sh <이 폴더> [파이썬 실행 파일]   — 게이트웨이 리포의 ./.venv 를 짓는다
EOF
( cd "$OUT" && sha256sum ./*.whl requirements.lock install.sh MANIFEST.txt | sed 's# \./# #' > SHA256SUMS )
echo "✓ $(ls "$OUT"/*.whl | wc -l)개 바퀴 · $(du -sh "$OUT" | cut -f1) → $OUT"
echo "  Drive 에는 이 폴더째 올린다(예: tools/gateway-wheels-py$PYV-$ARCH/) — 받는 박스는 sha256sum -c SHA256SUMS 뒤 install.sh"
