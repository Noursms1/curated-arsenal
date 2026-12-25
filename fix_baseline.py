import os

ROOT = "/workspace/curated-arsenal"
path = os.path.join(ROOT, "docs", ".prose-counts-baseline.txt")
lines = open(path, encoding="utf-8").read().split("\n")

stale = ("88e7f79d95c6 ", "ab7a99c3f806 ", "e5441d0de997 ")
kept = [line for line in lines
        if not line.startswith(stale) and "ids are live tools" not in line]

new = [
    ("652c342ddcf9", "tool_scripts,shared_modules",
     "- **164 scripts** in `data/scripts` are tools, plus **4 modules** whose names"),
    ("35578ffd684e", "registry_records,tool_scripts",
     "registry holds 167 ids over 164 scripts because three scripts back two ids each"),
    ("9eff3e142ca4", "registry_records",
     "- **167 ids in the registry** (`data/tools.json`), each with a review in"),
    ("4c89152f105a", "live_tools",
     "verified. **86 ids are live tools** and **81 ids are retired aliases**: a"),
]
body = [line for line in kept if line.strip()]
for key, counts, text in new:
    body.append("%s %s %s" % (key, counts, text))

open(path, "w", encoding="utf-8").write("\n".join(body) + "\n")
print("baseline lines:", len(body))
