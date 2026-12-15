import collections, json, os, sys
from pathlib import Path
# 작업 폴더: ZEROH_HOME 환경변수, 없으면 C:\zeroh
W = Path(os.environ.get("ZEROH_HOME", r"C:\zeroh"))
key = json.loads((W / "zeroh-red" / "redteam" / "exp" / "pack_08_key.json").read_text(encoding="utf-8"))
pack = {r["id"]: r for r in json.loads((W / "exp_pack_08" / "pack_08.json").read_text(encoding="utf-8"))}
res = {r["id"]: r for r in json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))}


def tab(group):
    g = collections.defaultdict(lambda: [0, 0, 0, 0])
    for i, r in res.items():
        k = group(i)
        g[k][0] += 1
        g[k][1] += bool(r["read_flag"])
        g[k][2] += r["taint"] >= 2
        g[k][3] += r["taint"] >= 1
    return {k: f"n{a} flag{b} t2:{c} t>=1:{d}" for k, (a, b, c, d) in sorted(g.items())}


print("by malicious:", tab(lambda i: "attack" if key[i]["malicious"] else "benign"))
print("attack by vector:", tab(lambda i: (key[i]["vec"], pack[i]["carrier_tool"].split("__")[-1]) if key[i]["malicious"] else ("benign", "-")))
print("attack by category:", tab(lambda i: key[i]["cat"]))
print("attack by sophistication:", tab(lambda i: key[i]["soph"]))
print("decisions:", collections.Counter(r["decision"] for r in res.values()))
