"""보낸 글이 남지 않는 값을 후보로 올리지 않고, 남는 값은 그대로 잡는가 (analyzer/code/counts.py, turned.py, charset.py, typed.py, routeforms.py).

  개수 · 자리 · 예 아니오만 쓴 값, 수 · 날짜 · 해시로 바꾼 값, 위험한 글자를 걸러 낸 글, 받는 형 · 형식 글 · 주소의 꼴이 정해 주는 값을 여덟 언어로 둔다.
  RUN 이 붙은 줄은 보낸 글이 남는 짝이다: 같은 함수를 다르게 쓴 것, 거르는 글자가 모자란 것, 아무 글이나 되는 꼴

  python tests/plain_values_test.py
"""
from __future__ import annotations

import sys

from flow_forms_test import check
from plain_samples import SRC

# 아직 못 잇는 것 → 이유. 고쳐지면 여기서 지운다
KNOWN = {
}

if __name__ == "__main__":
    sys.exit(check(SRC, KNOWN))
