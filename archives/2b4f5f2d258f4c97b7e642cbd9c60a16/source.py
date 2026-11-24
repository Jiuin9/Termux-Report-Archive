#!/data/data/com.termux/files/usr/bin/python3
# -*- coding: utf-8 -*-

import os, re, json, glob, shutil, hashlib, subprocess, datetime

REPORT = os.path.expanduser(
    "~/ONEUI_ELF_FINAL_VERDICT_20261125_031953/FINAL_COMPATIBILITY_VERDICT.json"
)
SOURCE = "/storage/emulated/0/Dumpling_OneUI_Project/_OneUI_Final_Native_HAL/20261121_212547/work/extract_0"

def stop(s):
    print("[安全停止] " + s)
    raise SystemExit(2)

def run(cmd):
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, text=True,
                           errors="replace", timeout=20)
        return p.stdout if p.returncode == 0 else ""
    except Exception:
        return ""

def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1024 * 1024), b""):
            h.update(b)
    return h.hexdigest()

def clean_name(name):
    return re.sub(r"^\d+_", "", name)

def main():
    print("================================================")
    print("\033[1;92m执行\033[0m")
    print("================================================")
    print("[安全] 只读搜索 Samsung 提取目录，不修改任何文件")

    if not os.path.isfile(REPORT):
        stop("最终判定报告不存在")
    if not os.path.isdir(SOURCE):
        stop("Samsung 提取目录不存在")

    readelf = shutil.which("llvm-readelf") or shutil.which("readelf")
    if not readelf:
        stop("未找到现有 llvm-readelf/readelf，停止，不安装依赖")

    with open(REPORT, encoding="utf-8") as f:
        report = json.load(f)

    missing = [
        x["dependency"] for x in report["dependency_verdicts"]
        if x.get("classification") == "MISSING"
    ]
    if not missing:
        stop("报告中没有 MISSING 项")

    print("[目标] 缺失依赖：" + str(len(missing)))
    for x in missing:
        print("  - " + x)

    targets = set(missing)
    found = {x: [] for x in missing}
    scanned = 0

    print("[1/4] 按真实文件名搜索 Samsung 原始提取目录")
    for root, dirs, files in os.walk(SOURCE):
        dirs[:] = [d for d in dirs if d not in (".git",)]
        for name in files:
            normalized = clean_name(name)
            if normalized in targets:
                path = os.path.join(root, name)
                found[normalized].append(path)
        scanned += len(files)

    print("[扫描] 文件数：" + str(scanned))
    for dep in missing:
        print("[文件名匹配] %s：%d" % (dep, len(found[dep])))

    print("[2/4] 验证候选 ELF、SONAME 和 Machine")
    providers = []
    for dep in missing:
        for path in found[dep]:
            header = run([readelf, "-h", path])
            dynamic = run([readelf, "-d", path])
            if not header or "ELF" not in header:
                continue

            machine = ""
            for line in header.splitlines():
                if "Machine:" in line:
                    machine = line.split("Machine:", 1)[1].strip()
                    break

            sonames = re.findall(
                r"\(SONAME\).*?\[(.*?)\]", dynamic
            )
            soname = sonames[0] if sonames else ""

            symbols = run([readelf, "-Ws", path])
            exports = []
            for line in symbols.splitlines():
                parts = line.split()
                if len(parts) >= 8 and parts[3] == "FUNC":
                    if parts[4] in ("GLOBAL", "WEAK") and parts[6] != "UND":
                        exports.append(parts[7].split("@")[0])

            item = {
                "dependency": dep,
                "path": path,
                "file_name": os.path.basename(path),
                "soname": soname,
                "machine": machine,
                "elf_valid": True,
                "export_count": len(set(exports)),
                "export_examples": sorted(set(exports))[:40],
                "sha256": sha(path)
            }
            providers.append(item)

    print("[3/4] 生成缺失依赖提供库清单")
    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    out = os.path.expanduser("~/ONEUI_MISSING_PROVIDER_SEARCH_" + stamp)
    os.makedirs(out, exist_ok=False)

    summary = []
    for dep in missing:
        items = [x for x in providers if x["dependency"] == dep]
        exact_soname = [x for x in items if x["soname"] == dep]
        summary.append({
            "dependency": dep,
            "filename_matches": len(found[dep]),
            "valid_elf_providers": len(items),
            "exact_soname_matches": len(exact_soname),
            "provider_status": (
                "FOUND_EXACT_SONAME" if exact_soname else
                "FOUND_ELF_BUT_SONAME_UNCONFIRMED" if items else
                "NOT_FOUND_BY_FILENAME"
            )
        })

    result = {
        "task": "Samsung missing dependency provider discovery",
        "source": SOURCE,
        "source_report": REPORT,
        "missing_dependencies": missing,
        "summary": summary,
        "providers": providers,
        "safety": {
            "source_modified": False,
            "images_modified": False,
            "components_copied": False,
            "components_replaced": False,
            "mount_performed": False
        }
    }

    jp = os.path.join(out, "MISSING_PROVIDER_DISCOVERY.json")
    with open(jp, "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=2)

    tp = os.path.join(out, "MISSING_PROVIDER_RESULT.txt")
    with open(tp, "w", encoding="utf-8") as f:
        f.write("Samsung 缺失依赖提供库搜索结果\n")
        f.write("=" * 60 + "\n")
        for x in summary:
            f.write("\n依赖：" + x["dependency"] + "\n")
            f.write("文件名匹配：" + str(x["filename_matches"]) + "\n")
            f.write("有效 ELF：" + str(x["valid_elf_providers"]) + "\n")
            f.write("精确 SONAME：" + str(x["exact_soname_matches"]) + "\n")
            f.write("状态：" + x["provider_status"] + "\n")
            for p in providers:
                if p["dependency"] == x["dependency"]:
                    f.write("路径：" + p["path"] + "\n")
                    f.write("Machine：" + p["machine"] + "\n")
                    f.write("SONAME：" + p["soname"] + "\n")
                    f.write("导出符号数：" + str(p["export_count"]) + "\n")
        f.write("\n只读搜索；未修改原始文件或镜像。\n")

    print("[4/4] 搜索完成")
    for x in summary:
        print("[%s] %s：文件=%d ELF=%d SONAME=%d" % (
            x["provider_status"], x["dependency"],
            x["filename_matches"], x["valid_elf_providers"],
            x["exact_soname_matches"]
        ))

    print("[输出] " + out)
    print("[文件] MISSING_PROVIDER_DISCOVERY.json")
    print("[文件] MISSING_PROVIDER_RESULT.txt")
    print("[安全] Samsung 原始提取文件未修改")
    print("================================================")

if __name__ == "__main__":
    main()
