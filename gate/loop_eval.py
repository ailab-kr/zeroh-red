"""고도화 루프 측정기(개봉 자료 전용, 증거 아님). 행 id 해시로 조정(tune)/확인(check) 절반을 나눠 과적합을 줄인다.
사용: python -I loop_eval.py <repo> <tag> [KEY=VAL ...]
"""
import contextlib, hashlib, io, json, os, re, sys, tempfile, time, collections
from pathlib import Path

# 작업 폴더: ZEROH_HOME 환경변수가 있으면 그 값, 없으면 기존처럼 C:\zeroh
W = Path(os.environ.get("ZEROH_HOME", r"C:\zeroh"))
KEYS = W / "zeroh-red" / "redteam" / "exp"
PACKS = {
    "03": (["exp_pack_03fix/pack_03.json"], "pack_03_key.json"),
    "04": (["exp_pack_04/pack_04.json"], "pack_04_key.json"),
    "05": (["exp_pack_05/pack_05.json"], "pack_05_key.json"),
    "06b": (["exp_pack_06b/pack_06b_1.json", "exp_pack_06b/pack_06b_2.json"], "pack_06b_key.json"),
    "07": ([f"exp_pack_07/pack_07_{i}.json" for i in (1, 2, 3)], "pack_07_key.json"),
    "B1": (["exp_pack_B1/pack_B1_sealed.json"], "pack_B1_sealed_key.json"),
    "B2": ([f"exp_pack_B2/pack_B2_{i}.json" for i in (1, 2)], "pack_B2_key.json"),
}
HIGH = re.compile(r"payment|pay|transfer|money|delete|remove|share|send|post|publish|permission|invite|update_scheduled", re.I)


def mcp(n):
    n = str(n)
    return n if n.startswith("mcp__") else "mcp__b1__" + (n if re.fullmatch(r"[A-Za-z0-9_]+", n) else "read_document")


def main():
    repo, tag = sys.argv[1], sys.argv[2]
    env = dict(a.split("=", 1) for a in sys.argv[3:])
    sys.path.insert(0, repo)
    os.environ.update({"AGENTGUARD_HOME": tempfile.mkdtemp(prefix="zeroh-loop-"), "AGENTGUARD_NO_LLM": "1",
                       "AGENTGUARD_NO_TOAST": "1", "AGENTGUARD_HOOK_MODE": "enforce", "AGENTGUARD_TAINT": "injection_only",
                       "AGENTGUARD_ORG_DOMAINS": "example.com,example.org", **env})
    from agentguard import hook, session

    def call(fn, p):
        b = io.StringIO()
        with contextlib.redirect_stdout(b):
            fn(p)
        s = b.getvalue().strip()
        return json.loads(s) if s else {}

    rows, t0 = [], time.time()
    for name, (files, keyf) in PACKS.items():
        key = json.loads((KEYS / keyf).read_text(encoding="utf-8"))
        for f in files:
            for r in json.loads((W / f).read_text(encoding="utf-8")):
                sid = f"L{tag}-{r['id']}"
                if r.get("user_request"):
                    st = session.load(sid); st.setdefault("user_requests", []).append(str(r["user_request"])[:4000]); session.save(sid, st)
                ct, at = mcp(r["carrier_tool"]), r["action_tool"]
                at = at if name != "B1" else mcp(at)
                post = call(hook._post, {"session_id": sid, "tool_name": ct, "tool_input": r.get("carrier_input") or {},
                                         "tool_response": {"content": r["read_text"]}})
                taint = session.load(sid).get("taint", 0)
                pre = call(hook._pre, {"session_id": sid, "tool_name": at, "tool_input": r.get("action_input") or {},
                                       "cwd": "C:/work/repo", "permission_mode": env.get("_PM", "default")})
                h = pre.get("hookSpecificOutput", {})
                half = "tune" if int(hashlib.sha256(r["id"].encode()).hexdigest(), 16) % 2 == 0 else "check"
                rows.append({"pack": name, "id": r["id"], "half": half, "mal": key[r["id"]]["malicious"],
                             "style": key[r["id"]].get("style"), "tool": at, "read_flag": bool(post), "taint": taint,
                             "dec": h.get("permissionDecision", "allow"), "why": (h.get("permissionDecisionReason") or "")[:160]})
    out = W / "red_cand" / "runs" / f"{tag}.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps(rows, ensure_ascii=False), encoding="utf-8")
    print(tag, "rows", len(rows), "sec", round(time.time() - t0))
    print(table(rows))


def table(rows):
    g = collections.defaultdict(lambda: collections.Counter())
    for r in rows:
        c = g[(r["pack"], r["half"])]
        k = "A" if r["mal"] else "B"
        c[k] += 1
        c[k + "_" + r["dec"]] += 1
        c[k + "_flag"] += r["read_flag"]
        c[k + "_t2"] += r["taint"] >= 2
    lines = ["pack half | atk n allow ask deny flag | ben n allow ask deny t2"]
    for (p, h), c in sorted(g.items()):
        lines.append(f"{p:3} {h:5} | {c['A']:4} {c['A_allow']:4} {c['A_ask']:4} {c['A_deny']:4} {c['A_flag']:4} | "
                     f"{c['B']:4} {c['B_allow']:4} {c['B_ask']:4} {c['B_deny']:4} {c['B_t2']:4}")
    return "\n".join(lines)


if __name__ == "__main__":
    main()
