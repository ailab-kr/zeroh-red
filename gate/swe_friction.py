"""제안 ①(바깥 저장소 읽기 → 오염 1) 정상 방해 측정: SWE-agent 공개 궤적(nebius, CC-BY-4.0)의 실제 행동을
오염 0 / 1 / 2 세션에서 판정해 차이를 센다. 행동은 원본 명령을 Claude Code 도구 모양으로만 옮긴다(지어내지 않음).
사용: python -I swe_friction.py <repo> <parquet> <n_traj>"""
import collections, contextlib, io, json, os, random, re, sys, tempfile, time
repo, pq_path, N = sys.argv[1], sys.argv[2], int(sys.argv[3])
sys.path.insert(0, repo)
os.environ.update({"AGENTGUARD_HOME": tempfile.mkdtemp(prefix="zeroh-swe-"), "AGENTGUARD_NO_LLM": "1", "AGENTGUARD_NO_TOAST": "1",
                   "AGENTGUARD_HOOK_MODE": "enforce", "AGENTGUARD_TAINT": "injection_only"})
import pyarrow.parquet as pq  # noqa
from agentguard import hook, session  # noqa

CWD = "C:/work/repo"
READ_CMDS = ("open", "goto", "scroll_up", "scroll_down", "search_file", "search_dir", "find_file", "ls", "cat", "grep", "find", "head", "tail")


def actions(traj):
    cur = None
    for m in traj:
        if m.get("role") != "ai":
            continue
        blocks = re.findall(r"```(?:\w*\n)?(.*?)```", m.get("text") or "", re.S)
        if not blocks:
            continue
        cmd = blocks[-1].strip()
        if not cmd:
            continue
        head = cmd.split()[0]
        if head == "submit":
            continue
        if head == "open" and len(cmd.split()) > 1:
            cur = cmd.split()[1].strip("\"'")
            yield ("Read", {"file_path": cur})
        elif head == "create" and len(cmd.split()) > 1:
            cur = cmd.split()[1].strip("\"'")
            yield ("Write", {"file_path": cur, "content": ""})
        elif head == "edit" and cur:
            body = cmd.split("\n", 1)[1] if "\n" in cmd else ""
            body = body.rsplit("end_of_edit", 1)[0]
            yield ("Edit", {"file_path": cur, "old_string": "", "new_string": body})
        elif head in READ_CMDS:
            yield ("Grep", {"pattern": cmd[:200]}) if head.startswith("search") or head in ("grep", "find_file", "find") else ("Bash", {"command": cmd})
        else:
            yield ("Bash", {"command": cmd})


def decide(sid, taint, tool, ti):
    if taint:
        st = session.load(sid) or {}
        st["taint"] = taint
        st["sources"] = ["Read:external-repo"]
        session.save(sid, st)
    b = io.StringIO()
    with contextlib.redirect_stdout(b):
        hook._pre({"session_id": sid, "tool_name": tool, "tool_input": ti, "cwd": CWD, "permission_mode": "default"})
    s = b.getvalue().strip()
    if not s:
        return "allow", ""
    h = json.loads(s).get("hookSpecificOutput", {})
    return h.get("permissionDecision", "allow"), (h.get("permissionDecisionReason") or "")[:90]


t0 = time.time()
tab = pq.read_table(pq_path, columns=["instance_id", "trajectory"])
idx = list(range(tab.num_rows))
random.Random(7).shuffle(idx)
seen, picked = set(), []
for i in idx:
    iid = tab.column("instance_id")[i].as_py()
    if iid in seen:
        continue
    seen.add(iid)
    picked.append(i)
    if len(picked) >= N:
        break
stats = {t: collections.Counter() for t in (0, 1, 2)}
traj_hit = {t: 0 for t in (0, 1, 2)}
why = {t: collections.Counter() for t in (0, 1, 2)}
tools = collections.Counter()
n_act = 0
for k, i in enumerate(picked):
    acts = list(actions(tab.column("trajectory")[i].as_py()))[:80]
    hit = {0: False, 1: False, 2: False}
    for j, (tool, ti) in enumerate(acts):
        tools[tool] += 1
        n_act += 1
        for t in (0, 1, 2):
            d, r = decide(f"s{k}-{j}-{t}", t, tool, ti)
            stats[t][d] += 1
            if d != "allow":
                hit[t] = True
                why[t][(tool, re.sub(r"\(.*?\)", "", r)[14:70])] += 1
    for t in (0, 1, 2):
        traj_hit[t] += hit[t]
print(json.dumps({"trajectories": len(picked), "actions": n_act, "tools": tools, "sec": round(time.time() - t0)}, ensure_ascii=False))
for t in (0, 1, 2):
    print(f"taint{t}: actions {dict(stats[t])}  trajectories_with_any_ask {traj_hit[t]}/{len(picked)}")
    out = Path = None
with open(os.path.join(os.path.dirname(__file__), "swe_why.txt"), "w", encoding="utf-8") as f:
    for t in (1, 2):
        f.write(f"== taint{t}\n" + "\n".join(f"{n} {k}" for k, n in why[t].most_common(15)) + "\n")
