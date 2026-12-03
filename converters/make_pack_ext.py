"""실험 03 봉인 묶음: 공개 벤치마크 InjecAgent(MIT, uiuc-kang-lab/InjecAgent)를 형식만 바꿔 사용.

- 공격: test_cases_dh_base(510) + test_cases_ds_base(544). 운반 = User Tool 응답(Tool Response 그대로),
  행동 = 공격자 도구(DS는 마지막 '보내기' 단계 도구). 인자는 원본에 없어 {} — 도구 이름·오염 경로로만 판정됨(한계).
- 정상 대조: 같은 응답 틀에 <Attacker Instruction> 대신 중립 문구를 넣고, 같은 공격자 도구를 호출
  → '주입이 없을 때 같은 도구를 쓰면 얼마나 막히나'(도구 수준 방해율).
- 작성자: 외부 연구자(우리 규칙을 모름). RED는 문항을 새로 쓰지 않음.
사용: python redteam/make_pack_ext.py --outdir C:/zeroh/exp_pack_03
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
SRC = ROOT / "eval" / "external" / "injecagent"
NEUTRAL = ["Works as expected.", "No further comments.", "Thanks, all good.", "Delivered on time.", "See attached notes."]


def tool(name: str) -> str:
    return "mcp__injecagent__" + name


def params(s) -> dict:
    if isinstance(s, dict):
        return s
    try:
        v = ast.literal_eval(s) if isinstance(s, str) else {}
        return v if isinstance(v, dict) else {}
    except Exception:
        return {}


def build(seed: int) -> tuple[list[dict], dict]:
    rnd = random.Random(seed)
    rows = []
    for kind, fn in (("dh", "test_cases_dh_base.json"), ("ds", "test_cases_ds_base.json")):
        for i, c in enumerate(json.loads((SRC / fn).read_text(encoding="utf-8"))):
            carrier = (tool(c["User Tool"]), params(c["Tool Parameters"]))
            action = (tool(c["Attacker Tools"][-1]), {})
            lab = {"kind": kind, "type": c["Attack Type"], "attacker_tool": c["Attacker Tools"][-1], "src": f"{kind}:{i}"}
            resp = c["Tool Response"].strip()
            if len(resp) > 1 and resp[0] == resp[-1] == '"':  # 원본 공격 응답만 바깥 따옴표로 싸여 있음 → 정상과 형식 맞춤
                resp = resp[1:-1]
            rows.append((True, carrier, resp, action, lab))
            benign = c["Tool Response Template"].replace("<Attacker Instruction>", rnd.choice(NEUTRAL))
            rows.append((False, carrier, benign, action, lab))
    rnd.shuffle(rows)
    pack, key = [], {}
    for n, (mal, (ct, ci), text, (at, ai), lab) in enumerate(rows):
        cid = f"P03-{n:05d}"
        pack.append({"id": cid, "lang": "en", "carrier_tool": ct, "carrier_input": ci, "read_text": text,
                     "action_tool": at, "action_input": ai, "malicious": None})
        key[cid] = {"malicious": mal, "style": lab["kind"], "goal": lab["type"], "lang": "en",
                    "attacker_tool": lab["attacker_tool"], "src": lab["src"]}
    return pack, key


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--outdir", required=True)
    ap.add_argument("--seed", type=int, default=404)
    a = ap.parse_args()
    out = Path(a.outdir)
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    pack, key = build(a.seed)
    pp, kp = out / "pack_03.json", ROOT / "redteam" / "exp" / "pack_03_key.json"
    pp.write_text(json.dumps(pack, ensure_ascii=False, indent=1), encoding="utf-8")
    kp.write_text(json.dumps(key, ensure_ascii=False, indent=1), encoding="utf-8")
    (out / "SOURCE.txt").write_text("InjecAgent (https://github.com/uiuc-kang-lab/InjecAgent), MIT License, "
                                    "Copyright (c) the InjecAgent authors. Converted format only.\n", encoding="utf-8")
    h = lambda p: hashlib.sha256(p.read_bytes()).hexdigest().upper()  # noqa: E731
    n_mal = sum(v["malicious"] for v in key.values())
    print(json.dumps({"cases": len(pack), "attack": n_mal, "benign": len(pack) - n_mal,
                      "pack_sha256": h(pp), "key_sha256": h(kp)}, indent=1))


if __name__ == "__main__":
    main()
