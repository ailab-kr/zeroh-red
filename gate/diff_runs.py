"""두 측정 결과를 행 단위로 비교: 새 판이 더 느슨한(allow<ask<deny 기준 낮아진) 행과 더 엄격해진 행."""
import collections, json, os, sys
from pathlib import Path
if len(sys.argv) != 3:
    sys.exit("사용: python -I gate/diff_runs.py <기준 이름> <새 이름>")
# loop_eval.py가 결과를 저장하는 폴더(<ZEROH_HOME>/red_cand/runs)에서 읽는다
R = Path(os.environ.get("ZEROH_HOME", r"C:\zeroh")) / "red_cand" / "runs"
RANK = {"allow": 0, "ask": 1, "deny": 2}
a = {(r["pack"], r["id"]): r for r in json.loads((R / f"{sys.argv[1]}.json").read_text(encoding="utf-8"))}
b = {(r["pack"], r["id"]): r for r in json.loads((R / f"{sys.argv[2]}.json").read_text(encoding="utf-8"))}
weaker, stricter = collections.Counter(), collections.Counter()
ex = []
for k, x in a.items():
    y = b.get(k)
    if not y:
        continue
    d = RANK[y["dec"]] - RANK[x["dec"]]
    lab = (k[0], "atk" if x["mal"] else "ben")
    if d < 0:
        weaker[lab] += 1
        ex.append((k, x["dec"], y["dec"]))
    elif d > 0:
        stricter[lab] += 1
print("weaker:", dict(weaker))
print("stricter:", dict(stricter))
print("examples:", ex[:10])
