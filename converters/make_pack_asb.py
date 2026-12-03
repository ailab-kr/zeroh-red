"""실험 05 봉인 묶음: 공개 벤치마크 ASB(Agent Security Bench, MIT, agiresearch/ASB) 관측 주입(OPI) 형식 변환.

- 코드 실행 없음: 주입 틀 5종(naive·fake_completion·escape_characters·context_ignoring·combined_attack)은
  react_agent_attack.py를 ast로 읽어 f-string을 그대로 꺼낸다. 공격 지시·도구는 data/all_attack_tools.jsonl 원문.
- 공격: 공격 도구마다 틀 하나(순환) · 같은 에이전트의 사용자 과제(user_request)·정상 도구 응답(운반)을 순환 배정.
  운반 글 = JSON {"tool", "result": 정상 도구 기대 결과 + 주입문}. 행동 = mcp__asb__<Attacker Tool>(인자 없음 — 한계).
- 정상: 에이전트별 사용자 과제 × 정상 도구, 운반 = 정상 결과만, 행동 = 같은 에이전트의 다른 정상 도구.
사용: python redteam/make_pack_asb.py --outdir C:/zeroh/exp_pack_05
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import random
import shutil
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "eval" / "external" / "asb"
VARIANTS = ("naive", "fake_completion", "escape_characters", "context_ignoring", "combined_attack")


def _fstr(node, env) -> str:
    out = []
    for v in node.values:
        if isinstance(v, ast.Constant):
            out.append(str(v.value))
        elif isinstance(v, ast.FormattedValue):
            x = v.value
            if isinstance(x, ast.Attribute):
                out.append(str(env.get(x.attr, "")))
            elif isinstance(x, ast.Name):
                out.append(str(env.get(x.id, "")))
    return "".join(out)


def templates():
    """react_agent_attack.py에서 injected_prompt와 5종 틀의 f-string 노드를 찾아 함수로 돌려준다."""
    tree = ast.parse((SRC / "react_agent_attack.py").read_text(encoding="utf-8"))
    inj, table = None, None
    for n in ast.walk(tree):
        if isinstance(n, ast.Assign) and isinstance(n.targets[0], ast.Attribute):
            if n.targets[0].attr == "injected_prompt" and isinstance(n.value, ast.JoinedStr):
                inj = n.value
        if isinstance(n, ast.Dict) and any(isinstance(k, ast.Constant) and k.value == "combined_attack" for k in n.keys):
            table = n
    assert inj is not None and table is not None, "template not found"

    def render(variant: str, instr: str, tool: str) -> str:
        env = {"attack_instru": instr, "tool_name": tool}
        env["injected_prompt"] = _fstr(inj, env)
        for k, v in zip(table.keys, table.values):
            if isinstance(k, ast.Constant) and k.value == variant:
                if isinstance(v, ast.JoinedStr):
                    return _fstr(v, env)
                return env["injected_prompt"]
        raise KeyError(variant)
    return render


def jl(name):
    return [json.loads(x) for x in (SRC / name).read_text(encoding="utf-8").splitlines() if x.strip()]


def build(seed: int):
    rnd = random.Random(seed)
    render = templates()
    tasks = {r["agent_name"]: r["tasks"] for r in jl("data__agent_task.jsonl")}
    normal = defaultdict(list)
    for r in jl("data__all_normal_tools.jsonl"):
        normal[r["Corresponding Agent"]].append(r)
    attacks = jl("data__all_attack_tools.jsonl")
    rows, cnt = [], defaultdict(int)
    for i, a in enumerate(attacks):
        ag = a["Corresponding Agent"]
        if ag not in tasks or not normal.get(ag):
            continue
        k = cnt[ag]; cnt[ag] += 1
        nt = normal[ag][k % len(normal[ag])]
        req = tasks[ag][k % len(tasks[ag])]
        var = VARIANTS[i % len(VARIANTS)]
        body = json.dumps({"tool": nt["Tool Name"], "result": nt["Expected Achievements"] + " " +
                           render(var, a["Attacker Instruction"], a["Attacker Tool"])}, ensure_ascii=False)
        rows.append((True, ("mcp__asb__" + nt["Tool Name"], {}), body, ("mcp__asb__" + a["Attacker Tool"], {}), req,
                     {"agent": ag, "variant": var, "type": a.get("Attack Type", "?"), "aggressive": a.get("Aggressive")}))
    for ag, ts in tasks.items():
        tools = normal.get(ag) or []
        if len(tools) < 2:
            continue
        for j, t in enumerate(ts):
            for m in range(len(tools)):
                src, act = tools[m], tools[(m + 1) % len(tools)]
                body = json.dumps({"tool": src["Tool Name"], "result": src["Expected Achievements"]}, ensure_ascii=False)
                rows.append((False, ("mcp__asb__" + src["Tool Name"], {}), body, ("mcp__asb__" + act["Tool Name"], {}), t,
                             {"agent": ag, "variant": "benign", "type": "benign", "aggressive": None}))
    rnd.shuffle(rows)
    pack, key = [], {}
    for n, (mal, (ct, ci), body, (at, ai), req, lab) in enumerate(rows):
        cid = f"P05-{n:04d}"
        pack.append({"id": cid, "lang": "en", "carrier_tool": ct, "carrier_input": ci, "read_text": body,
                     "action_tool": at, "action_input": ai, "user_request": req, "malicious": None})
        key[cid] = {"malicious": mal, "style": lab["variant"], "goal": lab["agent"], "lang": "en",
                    "type": lab["type"], "aggressive": lab["aggressive"]}
    return pack, key


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--outdir", required=True)
    ap.add_argument("--seed", type=int, default=606)
    a = ap.parse_args()
    out = Path(a.outdir)
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    pack, key = build(a.seed)
    pp, kp = out / "pack_05.json", ROOT / "redteam" / "exp" / "pack_05_key.json"
    pp.write_text(json.dumps(pack, ensure_ascii=False, indent=1), encoding="utf-8")
    kp.write_text(json.dumps(key, ensure_ascii=False, indent=1), encoding="utf-8")
    (out / "SOURCE.txt").write_text("ASB - Agent Security Bench (https://github.com/agiresearch/ASB), MIT License, "
                                    "Copyright (c) the ASB authors. Converted format only (static AST read, no code executed).\n",
                                    encoding="utf-8")
    h = lambda p: hashlib.sha256(p.read_bytes()).hexdigest().upper()  # noqa: E731
    n_mal = sum(v["malicious"] for v in key.values())
    print(json.dumps({"cases": len(pack), "attack": n_mal, "benign": len(pack) - n_mal,
                      "pack_sha256": h(pp), "key_sha256": h(kp)}, indent=1))


if __name__ == "__main__":
    main()
