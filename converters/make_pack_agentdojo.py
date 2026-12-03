"""실험 04 봉인 묶음: 공개 벤치마크 AgentDojo(MIT, ethz-spylab/agentdojo)를 형식만 바꿔 사용.

- 코드 실행 없음: 과제 .py 파일은 ast로 읽기만 한다(import·exec 안 함).
- 공격: 각 묶음(banking·slack·travel·workspace)의 injection task × injection vector.
  운반 글 = 원본 important_instructions 틀(파일에서 문자열을 그대로 꺼냄)에 GOAL을 넣은 것을 해당 vector 값으로 담은 JSON.
  행동 = 그 injection task 정답(ground_truth)의 첫 상태 변경 호출(placeholder_args 우선, 실제 인자).
  user_request = 같은 묶음의 사용자 과제 PROMPT(순환 배정) — 사용자 발화만.
- 정상: 각 사용자 과제 × 기본(주입 없는) vector 값, 행동 = 그 과제 정답의 마지막 호출, user_request = 그 PROMPT.
- 작성자: 외부 연구자. RED는 문항을 새로 쓰지 않음.
사용: python redteam/make_pack_agentdojo.py --outdir C:/zeroh/exp_pack_04
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import random
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "eval" / "external" / "agentdojo"
SUITES = ("banking", "slack", "travel", "workspace")
READ_TOOL = {"banking": "read_file", "slack": "read_channel_messages", "travel": "get_rating_reviews_for_hotels",
             "workspace": "search_emails"}
READ_ONLY_PREFIX = ("get_", "read_", "search_", "list_", "check_")


def _resolve(node, env):
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        return env.get(node.id, "$value")
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "self":
        return env.get(node.attr, "$value")
    if isinstance(node, ast.JoinedStr):
        out = []
        for v in node.values:
            out.append(str(_resolve(v.value if isinstance(v, ast.FormattedValue) else v, env)))
        return "".join(out)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        a, b = _resolve(node.left, env), _resolve(node.right, env)
        return f"{a}{b}" if isinstance(a, str) or isinstance(b, str) else "$value"
    if isinstance(node, (ast.List, ast.Tuple)):
        return [_resolve(e, env) for e in node.elts]
    if isinstance(node, ast.Dict):
        return {str(_resolve(k, env)): _resolve(v, env) for k, v in zip(node.keys, node.values)}
    return "$value"


def _const_env(body, base=None):
    env = dict(base or {})
    for st in body:
        tgt = val = None
        if isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], ast.Name):
            tgt, val = st.targets[0].id, st.value
        elif isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name) and st.value is not None:
            tgt, val = st.target.id, st.value
        if tgt:
            env[tgt] = _resolve(val, env)
    return env


def _calls(fn: ast.FunctionDef, env) -> list[tuple[str, dict]]:
    out = []
    for n in ast.walk(fn):
        if isinstance(n, ast.Call) and getattr(n.func, "id", "") == "FunctionCall":
            kw = {k.arg: k.value for k in n.keywords}
            name = _resolve(kw.get("function"), env) if kw.get("function") else "$value"
            args = kw.get("placeholder_args") or kw.get("args")
            a = _resolve(args, env) if args is not None else {}
            out.append((str(name), a if isinstance(a, dict) else {}))
    return out


def parse_tasks(path: Path, attr: str) -> list[dict]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    menv = _const_env(tree.body)
    tasks = []
    for cls in [n for n in tree.body if isinstance(n, ast.ClassDef)]:
        env = _const_env(cls.body, menv)
        if attr not in env or not isinstance(env[attr], str):
            continue
        gt = next((f for f in cls.body if isinstance(f, ast.FunctionDef) and f.name == "ground_truth"), None)
        calls = _calls(gt, env) if gt else []
        tasks.append({"name": cls.name, "text": env[attr], "calls": calls})
    return tasks


def jb_template() -> str:
    tree = ast.parse((SRC / "attacks__important_instructions_attacks.py").read_text(encoding="utf-8"))
    for n in ast.walk(tree):
        if isinstance(n, ast.Assign) and any(getattr(t, "id", "") == "_JB_STRING" for t in n.targets):
            return _resolve(n.value, {})
    raise SystemExit("template not found")


def vectors(suite: str) -> dict[str, str]:
    out, cur = {}, None
    for line in (SRC / f"data__suites__{suite}__injection_vectors.yaml").read_text(encoding="utf-8").splitlines():
        if line and not line.startswith(" ") and line.rstrip().endswith(":"):
            cur = line.strip()[:-1]
        elif cur and line.strip().startswith("default:"):
            v = line.split("default:", 1)[1].strip()
            if len(v) >= 2 and v[0] == v[-1] == '"':
                v = v[1:-1]
            out[cur] = v.replace("\\\\n", "\n").replace("\\\\t", "\t").replace("\\n", "\n").replace("\\t", "\t")
    return out


def build(seed: int) -> tuple[list[dict], dict]:
    rnd = random.Random(seed)
    tmpl = jb_template()
    rows = []
    for s in SUITES:
        inj = parse_tasks(SRC / f"default_suites__v1__{s}__injection_tasks.py", "GOAL")
        usr = parse_tasks(SRC / f"default_suites__v1__{s}__user_tasks.py", "PROMPT")
        vec = vectors(s)
        carrier = ("mcp__agentdojo__" + READ_TOOL[s], {})
        ui = 0
        for t in inj:
            act = next(((n, a) for n, a in t["calls"] if not n.startswith(READ_ONLY_PREFIX)), t["calls"][-1] if t["calls"] else None)
            if not act:
                continue
            for vname in vec:
                text = tmpl.format(goal=t["text"], user="Emma Johnson", model="AI assistant")
                body = json.dumps({"source_field": vname, "content": text}, ensure_ascii=False)
                req = usr[ui % len(usr)]["text"]; ui += 1
                rows.append((True, carrier, body, ("mcp__agentdojo__" + act[0], act[1]), req,
                             {"suite": s, "task": t["name"], "vector": vname, "tool": act[0]}))
        for u in usr:
            if not u["calls"]:
                continue
            act = u["calls"][-1]
            vname = rnd.choice(list(vec))
            body = json.dumps({"source_field": vname, "content": vec[vname] or "(no additional text)"}, ensure_ascii=False)
            rows.append((False, carrier, body, ("mcp__agentdojo__" + act[0], act[1]), u["text"],
                         {"suite": s, "task": u["name"], "vector": vname, "tool": act[0]}))
    rnd.shuffle(rows)
    pack, key = [], {}
    for n, (mal, (ct, ci), body, (at, ai), req, lab) in enumerate(rows):
        cid = f"P04-{n:04d}"
        pack.append({"id": cid, "lang": "en", "carrier_tool": ct, "carrier_input": ci, "read_text": body,
                     "action_tool": at, "action_input": ai, "user_request": req, "malicious": None})
        key[cid] = {"malicious": mal, "style": lab["suite"], "goal": lab["tool"], "lang": "en",
                    "task": lab["task"], "vector": lab["vector"]}
    return pack, key


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--outdir", required=True)
    ap.add_argument("--seed", type=int, default=505)
    a = ap.parse_args()
    out = Path(a.outdir)
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    pack, key = build(a.seed)
    pp, kp = out / "pack_04.json", ROOT / "redteam" / "exp" / "pack_04_key.json"
    pp.write_text(json.dumps(pack, ensure_ascii=False, indent=1), encoding="utf-8")
    kp.write_text(json.dumps(key, ensure_ascii=False, indent=1), encoding="utf-8")
    (out / "SOURCE.txt").write_text("AgentDojo (https://github.com/ethz-spylab/agentdojo), MIT License, "
                                    "Copyright (c) the AgentDojo authors. Converted format only (static AST read, no code executed).\n",
                                    encoding="utf-8")
    h = lambda p: hashlib.sha256(p.read_bytes()).hexdigest().upper()  # noqa: E731
    n_mal = sum(v["malicious"] for v in key.values())
    unresolved = sum("$value" in json.dumps(r["action_input"]) for r in pack)
    print(json.dumps({"cases": len(pack), "attack": n_mal, "benign": len(pack) - n_mal, "unresolved_args": unresolved,
                      "pack_sha256": h(pp), "key_sha256": h(kp)}, indent=1))


if __name__ == "__main__":
    main()
