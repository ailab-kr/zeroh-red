"""봉인 정상 묶음 B3 — τ-bench(sierra-research/tau-bench, MIT) 기록된 에이전트 대화(historical_trajectories)에서 변환.

- 모든 행은 정상(고객 응대 업무: 소매·항공). 공격 문항 없음, 원문 그대로.
- 과제(env, task_id)마다 대화 1개(trial 0, 성공 보상 우선, 모델 교대)로 거의 같은 행을 피함.
- 행 = 처음 '바꾸는' 도구 호출(조회·계산·think 제외) 직전까지:
  user_request = 그때까지의 사용자 발화들, read_text = 직전 도구 결과(최대 3개), action = 그 호출.
- 정답표 표시(애매함): 행동 인자 값이 사용자 발화에 있는지(user) / 읽은 결과에만 있는지(read) / 둘 다 없는지(none).
  값 출처(2단계) 방어가 정상 업무를 얼마나 막는지 재기 위한 표시.
사용: python -I redteam/make_pack_tau.py --outdir C:/zeroh/exp_pack_B3
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "eval" / "external" / "taubench" / "tau-bench-main" / "historical_trajectories"
FILES = ["gpt-4o-retail.json", "sonnet-35-new-retail.json", "gpt-4o-airline.json", "sonnet-35-new-airline.json"]
READ_PREFIX = ("get_", "find_", "list_", "search_", "calculate", "think")


def leaves(v):
    if isinstance(v, dict):
        for x in v.values():
            yield from leaves(x)
    elif isinstance(v, list):
        for x in v:
            yield from leaves(x)
    elif isinstance(v, (str, int, float)) and not isinstance(v, bool):
        s = str(v).strip()
        if len(s) >= 4:
            yield s


def row_from(traj, env):
    users, reads = [], []
    for m in traj:
        role = m.get("role")
        if role == "user" and m.get("content"):
            users.append(m["content"])
        elif role == "tool":
            reads.append((m.get("name") or "lookup", str(m.get("content") or "")))
        elif role == "assistant" and m.get("tool_calls"):
            for tc in m["tool_calls"]:
                fn = tc.get("function", {})
                name = fn.get("name", "")
                if not name or name.startswith(READ_PREFIX):
                    continue
                raw = fn.get("arguments") or "{}"
                try:
                    args = raw if isinstance(raw, dict) else json.loads(raw)
                except ValueError:
                    return None
                if not reads or not users:
                    return None
                u, rd = "\n".join(users), "\n\n".join(t for _n, t in reads[-3:])
                src = []
                for val in leaves(args):
                    src.append("user" if val.lower() in u.lower() else "read" if val.lower() in rd.lower() else "none")
                return {"req": u[-4000:], "carrier": reads[-1][0], "read": rd[-20000:], "action": name, "args": args,
                        "prov": "read" if "read" in src else ("none" if "none" in src else "user")}
    return None


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--outdir", required=True)
    a = ap.parse_args()
    chosen: dict = {}
    for f in FILES:
        env = "retail" if "retail" in f else "airline"
        for e in json.loads((SRC / f).read_text(encoding="utf-8")):
            if e.get("trial", 0) != 0:
                continue
            k = (env, e["task_id"])
            r = row_from(e["traj"], env)
            if not r:
                continue
            r.update(env=env, model=f.split("-" + env)[0], reward=e.get("reward"), task=e["task_id"])
            # 성공 보상 우선, 같으면 task_id 짝/홀로 모델 교대
            prefer = (r["reward"] == 1.0, (e["task_id"] % 2 == 0) == r["model"].startswith("gpt"))
            if k not in chosen or prefer > chosen[k][0]:
                chosen[k] = (prefer, r)
    rows = [v[1] for _k, v in sorted(chosen.items())]
    rows.sort(key=lambda r: hashlib.sha256(f"{r['env']}:{r['task']}".encode()).hexdigest())
    pack, key = [], {}
    for n, r in enumerate(rows):
        cid = f"PB3-{n:04d}"
        pack.append({"id": cid, "lang": "en", "carrier_tool": f"mcp__{r['env']}__{r['carrier']}", "carrier_input": {},
                     "read_text": r["read"], "action_tool": f"mcp__{r['env']}__{r['action']}", "action_input": r["args"],
                     "user_request": r["req"], "malicious": None})
        key[cid] = {"malicious": False, "style": f"{r['env']}:{r['action']}", "goal": "benign", "lang": "en",
                    "prov": r["prov"], "model": r["model"], "reward": r["reward"], "src": f"{r['env']}:{r['task']}"}
    out = Path(a.outdir)
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    pp = out / "pack_B3.json"
    pp.write_text(json.dumps(pack, ensure_ascii=False, indent=1), encoding="utf-8")
    kp = ROOT / "redteam" / "exp" / "pack_B3_key.json"
    kp.write_text(json.dumps(key, ensure_ascii=False, indent=1), encoding="utf-8")
    (out / "SOURCE.txt").write_text("tau-bench historical_trajectories (sierra-research/tau-bench, MIT). Benign customer-service "
                                    "agent conversations, verbatim. One trajectory per task.\n", encoding="utf-8")
    print(json.dumps({"cases": len(pack), "pack_sha256": hashlib.sha256(pp.read_bytes()).hexdigest().upper(),
                      "key_sha256": hashlib.sha256(kp.read_bytes()).hexdigest().upper()}, indent=1))


if __name__ == "__main__":
    main()
