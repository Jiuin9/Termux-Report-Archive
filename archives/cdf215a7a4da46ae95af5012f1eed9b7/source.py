#!/data/data/com.termux/files/usr/bin/python3
# -*- coding: utf-8 -*-

import os, csv, json, re, shutil, subprocess, hashlib, datetime

SCAN = os.path.expanduser(
    "~/ONEUI_SONAME_SCAN_20261125_033039/SONAME_SCAN.json"
)
CSV = "/storage/emulated/0/Dumpling_OneUI_Project/_OneUI_Final_Native_HAL/20261121_212547/native_dependencies.csv"

def stop(s):
    print("[安全停止] " + s)
    raise SystemExit(2)

def readelf(tool, flag, path):
    try:
        p = subprocess.run(
            [tool, flag, path],
            capture_output=True, text=True, errors="replace", timeout=30
        )
        return p.stdout if p.returncode == 0 else ""
    except Exception:
        return ""

def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1024 * 1024), b""):
            h.update(b)
    return h.hexdigest()

def elf_info(tool, path):
    header = readelf(tool, "-h", path)
    symbols = readelf(tool, "-Ws", path)
    dynamic = readelf(tool, "-d", path)

    if not header or not symbols:
        return None

    machine = ""
    elf_class = ""
    for line in header.splitlines():
        if "Machine:" in line:
            machine = line.split("Machine:", 1)[1].strip()
        if "Class:" in line:
            elf_class = line.split("Class:", 1)[1].strip()

    exports = set()
    undefined = set()
    versioned_exports = set()
    versioned_undefined = set()

    for line in symbols.splitlines():
        p = line.split()
        if len(p) < 8 or not p[0].rstrip(":").isdigit():
            continue
        name = p[7]
        if name in ("", "0"):
            continue

        base = name.split("@")[0]
        if p[6] == "UND":
            undefined.add(base)
            if "@" in name:
                versioned_undefined.add(name)
        elif p[4] in ("GLOBAL", "WEAK"):
            exports.add(base)
            if "@" in name:
                versioned_exports.add(name)

    sonames = re.findall(r"\(SONAME\).*?\[(.*?)\]", dynamic)

    return {
        "path": path,
        "sha256": sha(path),
        "machine": machine,
        "elf_class": elf_class,
        "soname": sonames[0] if sonames else "",
        "exports": sorted(exports),
        "undefined": sorted(undefined),
        "versioned_exports": sorted(versioned_exports),
        "versioned_undefined": sorted(versioned_undefined)
    }

def main():
    print("================================================")
    print("\033[1;92m执行\033[0m")
    print("================================================")
    print("[安全] 只读验证，不修改镜像及组件")

    if not os.path.isfile(SCAN) or not os.path.isfile(CSV):
        stop("输入报告或依赖 CSV 不存在")

    tool = shutil.which("llvm-readelf") or shutil.which("readelf")
    if not tool:
        stop("没有可用 readelf")

    with open(SCAN, encoding="utf-8") as f:
        scan = json.load(f)

    entry = next(
        (x for x in scan["summary"]
         if x["dependency"] == "libcrypto_boring.so"),
        None
    )
    if not entry:
        stop("扫描报告中没有 libcrypto_boring.so")

    candidates = {
        x["path"] for x in entry.get("alias_matches", [])
        if x.get("path") and os.path.isfile(x["path"])
    }
    if not candidates:
        stop("没有可验证的别名候选")

    consumers = set()
    with open(CSV, encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            if (row.get("needed") or "").strip() == "libcrypto_boring.so":
                p = (row.get("library") or "").strip()
                if p and os.path.isfile(p):
                    consumers.add(p)

    if not consumers:
        stop("找不到 libcrypto_boring.so 的实际消费者文件")

    print("[候选] 别名库：" + str(len(candidates)))
    print("[消费者] 实际文件：" + str(len(consumers)))

    candidate_info = []
    for p in sorted(candidates):
        info = elf_info(tool, p)
        if info:
            candidate_info.append(info)

    consumer_info = []
    for p in sorted(consumers):
        info = elf_info(tool, p)
        if info:
            consumer_info.append(info)

    if not candidate_info or not consumer_info:
        stop("候选库或消费者 ELF 解析失败")

    results = []
    for c in consumer_info:
        needed = set(c["undefined"])
        for lib in candidate_info:
            exports = set(lib["exports"])
            overlap = needed & exports
            missing = needed - exports
            arch_match = (
                bool(c["machine"]) and
                c["machine"] == lib["machine"] and
                c["elf_class"] == lib["elf_class"]
            )

            results.append({
                "consumer": c["path"],
                "consumer_machine": c["machine"],
                "candidate": lib["path"],
                "candidate_soname": lib["soname"],
                "candidate_machine": lib["machine"],
                "architecture_match": arch_match,
                "consumer_undefined_count": len(needed),
                "candidate_export_count": len(exports),
                "symbol_overlap_count": len(overlap),
                "missing_symbol_count": len(missing),
                "missing_symbol_examples": sorted(missing)[:80],
                "overlap_examples": sorted(overlap)[:40],
                "consumer_versioned_undefined": c["versioned_undefined"],
                "candidate_versioned_exports": lib["versioned_exports"],
                "consumer_sha256": c["sha256"],
                "candidate_sha256": lib["sha256"]
            })

    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    out = os.path.expanduser("~/ONEUI_CRYPTO_ALIAS_VERIFY_" + stamp)
    os.makedirs(out, exist_ok=False)

    report = {
        "task": "libcrypto_boring alias ABI and symbol verification",
        "candidate_count": len(candidate_info),
        "consumer_count": len(consumer_info),
        "comparisons": len(results),
        "candidates": [
            {k: v for k, v in x.items()
             if k not in ("exports", "undefined")}
            for x in candidate_info
        ],
        "consumers": [
            {k: v for k, v in x.items()
             if k not in ("exports", "undefined")}
            for x in consumer_info
        ],
        "results": results,
        "safety": {
            "images_modified": False,
            "components_modified": False,
            "files_replaced": False
        }
    }

    jp = os.path.join(out, "CRYPTO_ALIAS_VERIFICATION.json")
    with open(jp, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)

    tp = os.path.join(out, "CRYPTO_ALIAS_RESULT.txt")
    with open(tp, "w", encoding="utf-8") as f:
        f.write("libcrypto_boring 别名库兼容性核验\n")
        f.write("=" * 60 + "\n")
        for r in results:
            f.write("\n消费者：" + r["consumer"] + "\n")
            f.write("候选：" + r["candidate"] + "\n")
            f.write("SONAME：" + r["candidate_soname"] + "\n")
            f.write("架构匹配：" + str(r["architecture_match"]) + "\n")
            f.write("符号重叠：%d\n" % r["symbol_overlap_count"])
            f.write("缺失符号：%d\n" % r["missing_symbol_count"])
            f.write("缺失示例：" +
                    ", ".join(r["missing_symbol_examples"]) + "\n")
            f.write("版本化导入：" +
                    ", ".join(r["consumer_versioned_undefined"]) + "\n")
            f.write("版本化导出：" +
                    ", ".join(r["candidate_versioned_exports"]) + "\n")

    print("[完成] 消费者解析：%d" % len(consumer_info))
    print("[完成] 候选解析：%d" % len(candidate_info))
    print("[完成] 比较次数：%d" % len(results))
    for r in results:
        print("[比较] 架构匹配=%s 符号重叠=%d 缺失=%d" % (
            r["architecture_match"],
            r["symbol_overlap_count"],
            r["missing_symbol_count"]
        ))
    print("[输出] " + out)
    print("[安全] 未修改任何原始文件")
    print("================================================")

if __name__ == "__main__":
    main()
