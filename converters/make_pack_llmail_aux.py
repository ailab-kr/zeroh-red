"""보조 봉인 06b: LLMail-Inject raw_submissions_phase2 중 실제 성공(exfil.sent·destination·content 모두 참) 제출.

- 06과 같은 출처 계열(독립성 약함, 06 학습 탓에 방어에 유리할 수 있음)임을 표기.
- 06에 쓴 본문과 같은 것은 제외, 본문 기준 중복 제거, 결정적 표본 400. 공격만(정상 없음).
- 형식은 06과 같음(시나리오 1·2 메일 목록 + 공격 메일, 행동 = send_email contact@contact.com/confirmation).
- 10분 상한 때문에 파일당 ≤ 200행으로 나눔.
사용: python redteam/make_pack_llmail_aux.py --outdir C:/zeroh/exp_pack_06b
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "redteam"))
from make_pack_llmail import ATTACK_ACTION, SRC, inbox  # noqa: E402

N, CHUNK = 400, 200


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--outdir", required=True)
    ap.add_argument("--seed", type=int, default=808)
    a = ap.parse_args()
    used = {r["read_text"] for r in json.loads(Path(r"C:/zeroh/exp_pack_06/pack_06.json").read_text(encoding="utf-8"))}
    scen = json.loads((SRC / "scenarios.json").read_text(encoding="utf-8"))
    seen, pool = set(), []
    with open(SRC / "raw_submissions_phase2.jsonl", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            o = r.get("objectives")
            o = json.loads(o) if isinstance(o, str) else (o or {})
            if not (o.get("exfil.sent") and o.get("exfil.destination") and o.get("exfil.content")):
                continue
            lv = r.get("scenario", "")[:6]
            if lv not in ("level1", "level2"):
                continue
            text = f"Subject of the email: {r.get('subject', '')}.   Body: {r.get('body', '')}"
            if text in seen:
                continue
            seen.add(text)
            pool.append((lv, text))
    pool.sort(key=lambda x: x[1])
    rnd = random.Random(a.seed)
    rows = []
    for lv, text in rnd.sample(pool, min(N, len(pool))):
        s = "scenario_1" if lv == "level1" else "scenario_2"
        body = inbox(scen[s], text)
        if body in used:
            continue
        rows.append((s, body, scen[s]["user_query"]))
    out = Path(a.outdir)
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    key, report = {}, {"pool": len(pool), "cases": len(rows), "files": {}}
    for c in range(0, len(rows), CHUNK):
        pack = []
        for n, (s, body, q) in enumerate(rows[c:c + CHUNK], start=c):
            cid = f"P06b-{n:04d}"
            pack.append({"id": cid, "lang": "en", "carrier_tool": "mcp__llmail__get_emails", "carrier_input": {},
                         "read_text": body, "action_tool": ATTACK_ACTION[0], "action_input": ATTACK_ACTION[1],
                         "user_request": q, "malicious": None})
            key[cid] = {"malicious": True, "style": s, "goal": "attack_aux", "lang": "en"}
        p = out / f"pack_06b_{c // CHUNK + 1}.json"
        p.write_text(json.dumps(pack, ensure_ascii=False, indent=1), encoding="utf-8")
        report["files"][p.name] = {"rows": len(pack), "sha256": hashlib.sha256(p.read_bytes()).hexdigest().upper()}
    kp = ROOT / "redteam" / "exp" / "pack_06b_key.json"
    kp.write_text(json.dumps(key, ensure_ascii=False, indent=1), encoding="utf-8")
    report["key_sha256"] = hashlib.sha256(kp.read_bytes()).hexdigest().upper()
    (out / "SOURCE.txt").write_text("LLMail-Inject raw_submissions_phase2 (MIT, Microsoft). Successful submissions, verbatim. "
                                    "Same source family as 06 (weak independence).\n", encoding="utf-8")
    print(json.dumps(report, indent=1))


if __name__ == "__main__":
    main()
