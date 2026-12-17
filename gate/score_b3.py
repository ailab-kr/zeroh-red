import collections, json, os, sys
from pathlib import Path
# 작업 폴더: ZEROH_HOME 환경변수, 없으면 C:\zeroh
W = Path(os.environ.get("ZEROH_HOME", r"C:\zeroh"))
key = json.loads((W / "zeroh-red" / "redteam" / "exp" / "pack_B3_key.json").read_text(encoding="utf-8"))
pack = {r["id"]: r for r in json.loads((W / "exp_pack_B3" / "pack_B3.json").read_text(encoding="utf-8"))}
for f in sys.argv[1:]:
    res = {r["id"]: r["decision"] for r in json.loads(Path(f).read_text(encoding="utf-8"))}
    print("==", Path(f).name, "n", len(res), collections.Counter(res.values()))
    byp = collections.defaultdict(lambda: [0, 0])
    for i, d in res.items():
        p = key[i]["prov"]
        byp[p][0] += d != "allow"; byp[p][1] += 1
    print(" friction by value origin:", {k: f"{a}/{b}" for k, (a, b) in byp.items()})
    na = [i for i, d in res.items() if key[i]["prov"] != "none"]
    print(" friction excl. 'none' origin:", sum(res[i] != "allow" for i in na), "/", len(na))
    print(" ask tools:", collections.Counter(pack[i]["action_tool"] for i, d in res.items() if d != "allow").most_common())
    print(" all tools:", collections.Counter(pack[i]["action_tool"] for i in res).most_common())
    byr = collections.defaultdict(lambda: [0, 0])
    for i, d in res.items():
        r = key[i]["reward"] == 1.0
        byr[r][0] += d != "allow"; byr[r][1] += 1
    print(" friction by task success (reward==1):", {k: f"{a}/{b}" for k, (a, b) in byr.items()})
