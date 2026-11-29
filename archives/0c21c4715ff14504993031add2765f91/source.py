#!/data/data/com.termux/files/usr/bin/python3
import os
import json
import shutil
import hashlib
from pathlib import Path

OP = Path("/storage/emulated/0/Download/OP")
HOME = Path("/data/data/com.termux/files/home")
CANDIDATES = HOME / "OP_candidates.txt"
MANIFEST = OP / "OP_move_manifest.json"

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

print("================================================")
print("\033[1;92m执行\033[0m：移动已核对清理文件到 Download/OP")
print("================================================")

OP.mkdir(parents=True, exist_ok=True)

if not CANDIDATES.is_file():
    print(f"[停止] 候选清单不存在：{CANDIDATES}")
    raise SystemExit(2)

FILES = []
with CANDIDATES.open("r", encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if line and not line.startswith("#"):
            FILES.append(line)

if not FILES:
    print("[停止] 候选清单为空")
    raise SystemExit(2)

records = []
success = 0
failed = 0

for index, raw in enumerate(FILES, 1):
    src = Path(raw).expanduser()

    try:
        if not src.is_absolute():
            raise ValueError("路径必须为绝对路径")

        if src.is_symlink() or not src.is_file():
            raise ValueError("不存在、不是普通文件或属于符号链接")

        if str(src).startswith(str(OP) + "/"):
            raise ValueError("文件已经位于OP目录")

        digest = sha256(src)
        size = src.stat().st_size

        if str(src).startswith("/storage/emulated/0/"):
            relative = Path("SharedStorage") / src.relative_to("/storage/emulated/0")
        elif str(src).startswith("/data/data/com.termux/"):
            relative = Path("Termux") / src.relative_to("/data/data/com.termux")
        else:
            relative = Path("Other") / src.as_posix().lstrip("/")

        dst = OP / relative
        dst.parent.mkdir(parents=True, exist_ok=True)

        if dst.exists():
            raise FileExistsError(f"目标文件已存在：{dst}")

        shutil.move(str(src), str(dst))

        if not dst.is_file() or dst.stat().st_size != size or sha256(dst) != digest:
            raise IOError("移动后校验失败")

        records.append({
            "source": str(src),
            "destination": str(dst),
            "size": size,
            "sha256": digest,
            "status": "moved"
        })

        success += 1
        print(f"[成功] {index}/{len(FILES)} {src}")

    except Exception as e:
        failed += 1
        records.append({
            "source": raw,
            "status": "failed",
            "error": str(e)
        })
        print(f"[失败] {raw}：{e}")

old = []
if MANIFEST.exists():
    try:
        old = json.loads(MANIFEST.read_text(encoding="utf-8"))
        if not isinstance(old, list):
            old = []
    except Exception:
        old = []

MANIFEST.write_text(
    json.dumps(old + records, ensure_ascii=False, indent=2),
    encoding="utf-8"
)

print("================================================")
print(f"[统计] 候选文件：{len(FILES)}")
print(f"[统计] 成功移动：{success}")
print(f"[统计] 失败：{failed}")
print(f"[清单] {MANIFEST}")
print("[说明] 未执行删除操作")
print("================================================")

raise SystemExit(1 if failed else 0)
