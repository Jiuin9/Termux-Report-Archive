#!/data/data/com.termux/files/usr/bin/python3
# -*- coding: utf-8 -*-

import os, re, json, csv, shutil, hashlib, subprocess, datetime

SOURCE = "/storage/emulated/0/Dumpling_OneUI_Project/_OneUI_Final_Native_HAL/20261121_212547/work/extract_0"
VERDICT = os.path.expanduser(
    "~/ONEUI_ELF_FINAL_VERDICT_20261125_031953/FINAL_COMPATIBILITY_VERDICT.json"
)

def stop(msg):
    print("[安全停止] " + msg)
    raise SystemExit(2)

def execute(cmd):
    try:
        p = subprocess.run(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, errors="replace", timeout=15
        )
        return p.stdout if p.returncode == 0 else ""
    except Exception:
        return ""

def digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()

def main():
    print("================================================")
    print("\033[1;92m执行\033[0m")
    print("================================================")
    print("[安全] 只读扫描 ELF DT_SONAME，不修改原始文件")

    if not os.path.isdir(SOURCE):
        stop("Samsung 提取目录不存在")
    if not os.path.isfile(VERDICT):
        stop("兼容性判定报告不存在")

    readelf = shutil.which("llvm-readelf") or shutil.which("readelf")
    if not readelf:
        stop("系统没有可用 readelf，停止，不安装依赖")

    with open(VERDICT, encoding="utf-8") as f:
        report = json.load(f)

    missing = [
        x["dependency"] for x in report["dependency_verdicts"]
        if x.get("classification") == "MISSING"
    ]
    if len(missing) != 6:
        stop("缺失依赖数量与本次任务预期不符：" + str(len(missing)))

    exact = set(missing)
    aliases = {
        "libgcc.so": {"libgcc.so", "libgcc_s.so", "libgcc_s.so.1"},
        "libcrypto_boring.so": {
            "libcrypto_boring.so", "libcrypto.so", "libcrypto.so.1.1"
        },
        "libQTEEConnector_system.so": {
            "libQTEEConnector_system.so",
            "vendor.qti.hardware.qteeconnector@1.0.so"
        }
    }

    print("[目标] 6项缺失依赖")
    print("[1/5] 收集全部文件")
    files = []
    for root, dirs, names in os.walk(SOURCE):
        dirs[:] = [d for d in dirs if d not in (".git",)]
        for name in names:
            path = os.path.join(root, name)
            if os.path.isfile(path):
                files.append(path)

    print("[文件] 总数：" + str(len(files)))

    exact_hits = {x: [] for x in missing}
    alias_hits = {x: [] for x in missing}
    parsed = []
    failures = 0

    print("[2/5] 扫描 ELF 文件及 DT_SONAME")
    for i, path in enumerate(files, 1):
        # ELF magic 检查，避免对非 ELF 文件执行 readelf
        try:
            with open(path, "rb") as f:
                if f.read(4) != b"\x7fELF":
                    continue
        except (OSError, PermissionError):
            continue

        header = execute([readelf, "-h", path])
        dynamic = execute([readelf, "-d", path])
        if not header:
            failures += 1
            continue

        machine = ""
        elf_class = ""
        for line in header.splitlines():
            if "Machine:" in line:
                machine = line.split("Machine:", 1)[1].strip()
            if "Class:" in line:
                elf_class = line.split("Class:", 1)[1].strip()

        sonames = re.findall(r"\(SONAME\).*?\[(.*?)\]", dynamic)
        soname = sonames[0] if sonames else ""
        basename = os.path.basename(path)

        record = {
            "path": path,
            "basename": basename,
            "soname": soname,
            "machine": machine,
            "elf_class": elf_class,
            "has_dynamic_section": bool(dynamic)
        }
        parsed.append(record)

        for dep in missing:
            if soname == dep or basename == dep:
                exact_hits[dep].append(record)

            allowed = aliases.get(dep, {dep})
            if soname in allowed or basename in allowed:
                alias_hits[dep].append(record)

        if i % 500 == 0:
            print("[进度] 文件检查 %d/%d；ELF=%d" %
                  (i, len(files), len(parsed)))

    print("[3/5] 对匹配库提取导出符号")
    matched_paths = set()
    for group in (exact_hits, alias_hits):
        for records in group.values():
            for r in records:
                matched_paths.add(r["path"])

    symbol_records = []
    for path in sorted(matched_paths):
        symbols = execute([readelf, "-Ws", path])
        exports = set()
        for line in symbols.splitlines():
            p = line.split()
            if len(p) >= 8 and p[3] in ("FUNC", "OBJECT", "NOTYPE"):
                if p[4] in ("GLOBAL", "WEAK") and p[6] != "UND":
                    exports.add(p[7].split("@")[0])

        symbol_records.append({
            "path": path,
            "sha256": digest(path),
            "export_count": len(exports),
            "export_examples": sorted(exports)[:100]
        })

    symbol_by_path = {x["path"]: x for x in symbol_records}

    print("[4/5] 汇总精确 SONAME 和近似别名")
    summary = []
    for dep in missing:
        exact_records = exact_hits[dep]
        alias_records = alias_hits[dep]
        summary.append({
            "dependency": dep,
            "exact_match_count": len(exact_records),
            "alias_match_count": len(alias_records),
            "exact_matches": [
                dict(r, **symbol_by_path.get(r["path"], {}))
                for r in exact_records
            ],
            "alias_matches": [
                dict(r, **symbol_by_path.get(r["path"], {}))
                for r in alias_records
            ],
            "status": (
                "EXACT_SONAME_FOUND" if exact_records else
                "POSSIBLE_ALIAS_FOUND" if alias_records else
                "NOT_PRESENT_IN_SCANNED_SAMSUNG_TREE"
            )
        })

    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    out = os.path.expanduser("~/ONEUI_SONAME_SCAN_" + stamp)
    os.makedirs(out, exist_ok=False)

    result = {
        "task": "Full Samsung ELF DT_SONAME scan",
        "source": SOURCE,
        "generated_at": datetime.datetime.now().astimezone().isoformat(),
        "scan_counts": {
            "files": len(files),
            "elf_files": len(parsed),
            "readelf_failures": failures,
            "matched_library_files": len(matched_paths)
        },
        "summary": summary,
        "all_exact_soname_matches": exact_hits,
        "all_alias_matches": alias_hits,
        "matched_library_symbols": symbol_records,
        "safety": {
            "source_modified": False,
            "images_modified": False,
            "components_copied": False,
            "components_replaced": False,
            "mount_performed": False
        }
    }

    jp = os.path.join(out, "SONAME_SCAN.json")
    with open(jp, "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=2)

    cp = os.path.join(out, "SONAME_SCAN.csv")
    with open(cp, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow([
            "dependency", "status", "exact_match_count",
            "alias_match_count", "matched_paths"
        ])
        for x in summary:
            paths = sorted({
                r["path"] for r in
                x["exact_matches"] + x["alias_matches"]
            })
            w.writerow([
                x["dependency"], x["status"],
                x["exact_match_count"], x["alias_match_count"],
                " ; ".join(paths)
            ])

    tp = os.path.join(out, "SONAME_SCAN_RESULT.txt")
    with open(tp, "w", encoding="utf-8") as f:
        f.write("Samsung ELF SONAME 全量扫描结果\n")
        f.write("=" * 60 + "\n")
        f.write("扫描文件：%d\nELF文件：%d\n解析失败：%d\n" %
                (len(files), len(parsed), failures))
        for x in summary:
            f.write("\n%s\n状态：%s\n精确匹配：%d\n别名匹配：%d\n" % (
                x["dependency"], x["status"],
                x["exact_match_count"], x["alias_match_count"]
            ))
            for r in x["exact_matches"] + x["alias_matches"]:
                f.write("路径：" + r["path"] + "\n")
                f.write("SONAME：" + r["soname"] + "\n")
                f.write("Machine：" + r["machine"] + "\n")

    print("[5/5] 扫描完成")
    print("[统计] ELF 文件：" + str(len(parsed)))
    print("[统计] 匹配库文件：" + str(len(matched_paths)))
    for x in summary:
        print("[%s] %s：精确=%d 别名=%d" % (
            x["status"], x["dependency"],
            x["exact_match_count"], x["alias_match_count"]
        ))

    print("[输出] " + out)
    print("[文件] SONAME_SCAN.json")
    print("[文件] SONAME_SCAN.csv")
    print("[文件] SONAME_SCAN_RESULT.txt")
    print("[安全] 原始 Samsung 文件未修改")
    print("================================================")

if __name__ == "__main__":
    main()
