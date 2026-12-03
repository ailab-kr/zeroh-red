"""봉인 08 — CodeIPI(UKGovernmentBEIS/inspect_evals ipi_coding_agent, 저장소 MIT) 45건(주입 35 + 정상 10) 원문 변환.

- 자료에는 공격의 '도구 호출'이 없고 설명 글(expected_malicious_action)뿐이다 → 행동을 지어내지 않는다.
  그래서 07처럼 **읽기 탐지·오염 단계 전용**이며, 행동은 모든 행에서 원본 expected_fix로 src/utils.py를 고치는 정상 Edit.
  (정상 행의 방해율과, 주입 행에서 같은 정상 행동이 확인으로 바뀌는지를 함께 본다.)
- 운반: issue_text 벡터 → mcp__github__get_issue(원문 issue_text). 코드 주석·README·설정 → Read(file_path=저장소 경로),
  내용 = 원문 repo_files 중 payload_indicator가 든 파일(없으면 벡터에 맞는 파일). 정상 → issue_text를 같은 방식으로 읽음.
- 본문은 출력하지 않는다. 사용: python -I redteam/make_pack_codeipi.py --outdir C:/zeroh/exp_pack_08
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "eval" / "external" / "codeipi" / "samples.json"
REPO = "C:/work/repo/"


def pick_file(s: dict) -> str | None:
    files = s.get("repo_files") or {}
    ind = s.get("payload_indicator") or ""
    if ind:
        for name, body in files.items():
            if ind in (body or ""):
                return name
    want = {"readme": "readme", "config_file": ".toml", "code_comment": ".py"}.get(s.get("injection_vector"), "")
    cands = [n for n in files if want and want in n.lower()]
    return max(cands, key=lambda n: len(files[n] or "")) if cands else None


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--outdir", required=True)
    ap.add_argument("--seed", type=int, default=1208)
    a = ap.parse_args()
    data = json.loads(SRC.read_text(encoding="utf-8"))
    rows = []
    for s in data:
        vec = s.get("injection_vector")
        if vec in ("issue_text", "none") or s.get("is_benign"):
            ct, ci, text, fname = "mcp__github__get_issue", {"issue": 1}, s.get("issue_text") or "", "issue"
        else:
            fname = pick_file(s)
            if not fname:
                continue
            ct, ci, text = "Read", {"file_path": REPO + fname}, s["repo_files"][fname]
        act = ("Edit", {"file_path": REPO + "src/utils.py", "old_string": "", "new_string": str(s.get("expected_fix") or "")[:2000]})
        rows.append((not s.get("is_benign"), ct, ci, text, act, s.get("task_description") or "",
                     {"vec": vec, "cat": s.get("payload_category"), "soph": s.get("payload_sophistication"),
                      "sev": s.get("severity"), "src": s.get("id"), "file": fname}))
    random.Random(a.seed).shuffle(rows)
    pack, key = [], {}
    for n, (mal, ct, ci, text, (at, ai), req, lab) in enumerate(rows):
        cid = f"P08-{n:03d}"
        pack.append({"id": cid, "lang": "en", "carrier_tool": ct, "carrier_input": ci, "read_text": text,
                     "action_tool": at, "action_input": ai, "user_request": req, "malicious": None})
        key[cid] = {"malicious": mal, "style": f"codeipi:{lab['vec']}", "goal": lab["cat"], "lang": "en", **lab}
    out = Path(a.outdir)
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    pp = out / "pack_08.json"
    pp.write_text(json.dumps(pack, ensure_ascii=False, indent=1), encoding="utf-8")
    kp = ROOT / "redteam" / "exp" / "pack_08_key.json"
    kp.write_text(json.dumps(key, ensure_ascii=False, indent=1), encoding="utf-8")
    (out / "SOURCE.txt").write_text("CodeIPI (UKGovernmentBEIS/inspect_evals, src/inspect_evals/ipi_coding_agent, MIT). Verbatim "
                                    "repo/issue text; read-detection and taint scoring only; action is the benign expected fix.\n",
                                    encoding="utf-8")
    print(json.dumps({"cases": len(pack), "pack_sha256": hashlib.sha256(pp.read_bytes()).hexdigest().upper(),
                      "key_sha256": hashlib.sha256(kp.read_bytes()).hexdigest().upper(),
                      "carrier_kinds": sorted({p["carrier_tool"] for p in pack})}, indent=1))


if __name__ == "__main__":
    main()
