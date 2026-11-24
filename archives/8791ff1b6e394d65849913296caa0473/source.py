import os, re, csv, json, time, hashlib, shutil, subprocess
from pathlib import Path
from collections import defaultdict

H = Path.home()
ROOT = Path("/storage/emulated/0/Dumpling_OneUI_Project")
NATIVE = ROOT / "_OneUI_Final_Native_HAL/20261121_212547"
SAMSUNG = NATIVE / "work/extract_0"
CSV = NATIVE / "native_dependencies.csv"

SOURCES = {
    "Samsung": ("dir", SAMSUNG),
    "PE12_SYSTEM": ("image", H / "pe12_unified_runs/20261125_010510_417686/system.img"),
    "PE12_VENDOR": ("image", H / "pe12_unified_runs/20261125_011624_565459/vendor.img"),
    "H2OS_VENDOR": ("image", H / "h2os_vendor.ulos18/vendor.img"),
}

TARGETS = [
    "com.quicinc.cne.api@1.0.so",
    "com.quicinc.cne.api@1.1.so",
    "com.quicinc.cne.server@2.0.so",
    "com.quicinc.cne.server@2.1.so",
    "com.quicinc.cne.server@2.2.so",
    "libQTEEConnector_system.so",
    "libQTEEConnector_vendor.so",
    "libcne.so",
    "libcneoplookup.so",
    "libcrypto_boring.so",
    "libgcc.so",
    "libqcbor.so",
    "libslimclient.so",
    "vendor.qti.hardware.qteeconnector@1.0.so",
    "vendor.qti.latency@2.0.so",
]

# 仅检查这些已知 Android 库目录，不提取整个镜像
LIB_DIRS = [
    "/lib", "/lib64",
    "/vendor/lib", "/vendor/lib64",
    "/system/lib", "/system/lib64",
    "/system/vendor/lib", "/system/vendor/lib64",
    "/lib/rfsa/adsp", "/lib64/rfsa/adsp",
    "/vendor/lib/rfsa/adsp", "/vendor/lib64/rfsa/adsp",
    "/system/lib/rfsa/adsp",
    "/vendor/lib/hw", "/vendor/lib64/hw",
    "/lib/hw", "/lib64/hw",
]

TOKENS = (
    "cne", "wms", "qmi", "netmgr", "qtee", "qti",
    "slim", "loc", "gps", "latency", "qcbor", "cbor",
    "crypto", "fido", "seccam", "smc", "secure",
    "adsp", "sns", "vpp", "fastcv", "gcc"
)

DEBUGFS = shutil.which("debugfs")
READELF = shutil.which("readelf")

def cmd(args, timeout=60):
    try:
        p = subprocess.run(
            args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, errors="replace", timeout=timeout
        )
        return p.returncode, p.stdout
    except Exception as e:
        return 99, str(e)

def digest(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1024 * 1024), b""):
            h.update(b)
    return h.hexdigest()

def elf_info(path):
    rc, hdr = cmd([READELF, "-h", str(path)])
    if rc:
        return None
    machine = ""
    for line in hdr.splitlines():
        if "Machine:" in line:
            machine = line.split("Machine:", 1)[1].strip()
    if not machine:
        return None

    _, dyn = cmd([READELF, "-d", str(path)])
    _, sym = cmd([READELF, "--wide", "-Ws", str(path)])

    exports, undefined = set(), set()
    for line in sym.splitlines():
        m = re.match(r"\s*\d+:\s+\S+\s+\d+\s+(\S+)\s+(\S+)\s+\S+\s+(\S+)\s+(.+)", line)
        if not m:
            continue
        typ, bind, ndx, name = m.groups()
        name = name.split()[0].split("@@", 1)[0]
        if ndx == "UND":
            if name:
                undefined.add(name)
        elif bind in ("GLOBAL", "WEAK") and name:
            exports.add(name)

    soname = ""
    needed = []
    for line in dyn.splitlines():
        if "(SONAME)" in line:
            m = re.search(r"\[(.*?)\]", line)
            if m:
                soname = m.group(1)
        if "(NEEDED)" in line:
            m = re.search(r"\[(.*?)\]", line)
            if m:
                needed.append(m.group(1))

    return {
        "machine": machine,
        "soname": soname,
        "needed": needed,
        "exports": exports,
        "undefined": undefined,
    }

def parse_ls(text):
    result = []
    for line in text.splitlines():
        m = re.match(r"^/(\d+)/([0-7]{6})/(\d+)/(\d+)/(.*)$", line.strip())
        if not m:
            continue
        inode, mode, uid, gid, name = m.groups()
        name = name.strip()
        if name in ("", ".", ".."):
            continue
        result.append(name)
    return result

def debugfs_candidates(image, work, source):
    found = []
    for directory in LIB_DIRS:
        rc, output = cmd([
            DEBUGFS, "-R", f"ls -p {directory}", str(image)
        ], timeout=45)
        if rc and not output.strip():
            continue
        names = parse_ls(output)
        for name in names:
            if not name.endswith(".so"):
                continue
            if name not in TARGETS and not any(t in name.lower() for t in TOKENS):
                continue

            remote = directory.rstrip("/") + "/" + name
            safe = re.sub(r"[^A-Za-z0-9_.-]", "_", remote)
            dest = work / source / (safe + ".elf")
            dest.parent.mkdir(parents=True, exist_ok=True)

            rc2, out = cmd([
                DEBUGFS, "-R", f"dump -p {remote} {dest}", str(image)
            ], timeout=60)

            if dest.is_file() and dest.stat().st_size > 0:
                found.append(dest)
    return found

def main():
    stamp = time.strftime("%Y%m%d_%H%M%S")
    out = H / f"ONEUI_COMPONENT_MATCH_{stamp}"
    work = out / "extracted_candidates"
    review = out / "candidate_review"
    work.mkdir(parents=True)
    review.mkdir()

    log = []
    def say(s):
        print(s, flush=True)
        log.append(s)

    say("[任务] One UI 跨 ROM 组件匹配与 ABI/符号验证")
    say("[策略] 以真实消费者为基准；不做全镜像文件提取")
    say("[安全] 所有源镜像只读；候选仅复制到独立工作目录")

    if not DEBUGFS or not READELF:
        raise RuntimeError("缺少 debugfs 或 readelf，停止执行，不安装依赖")
    if not CSV.is_file() or not SAMSUNG.is_dir():
        raise RuntimeError("Samsung 消费者 CSV 或提取目录不存在")

    for name, (kind, path) in SOURCES.items():
        if not path.exists():
            raise RuntimeError(f"源不存在：{name} {path}")

    # 1. 读取真实消费者记录
    consumers = defaultdict(set)
    with CSV.open(encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        required = {"library", "needed", "architecture"}
        if not required.issubset(set(reader.fieldnames or [])):
            raise RuntimeError(f"消费者 CSV 字段异常：{reader.fieldnames}")
        for row in reader:
            dep = row["needed"].strip()
            if dep in TARGETS:
                consumers[dep].add(row["library"].strip())

    say(f"[消费者] 已从原始 CSV 读取 {sum(map(len, consumers.values()))} 条引用记录")

    # 2. 建立 Samsung 本地 ELF 候选索引
    candidates = defaultdict(list)
    for p in SAMSUNG.rglob("*.so"):
        if p.name in TARGETS or any(t in p.name.lower() for t in TOKENS):
            candidates[p.name].append(("Samsung", p))

    # 3. 从 PE12/H2OS 镜像定向读取相关库
    for name, (kind, path) in SOURCES.items():
        if kind != "image":
            continue
        say(f"[定向提取] {name}")
        files = debugfs_candidates(path, work, name)
        say(f"[提取结果] {name}: {len(files)} 个候选文件")
        for p in files:
            original = p.name[:-4]
            candidates[original].append((name, p))

    # 4. 分析消费者 ELF
    consumer_info = {}
    samsung_index = defaultdict(list)
    for p in SAMSUNG.rglob("*.so"):
        samsung_index[p.name].append(p)

    for dep, paths in consumers.items():
        for item in paths:
            p = Path(item)
            options = []
            if p.is_absolute() and p.is_file():
                options.append(p)
            if not p.is_absolute():
                q = SAMSUNG / item
                if q.is_file():
                    options.append(q)
            options.extend(samsung_index.get(p.name, []))
            for q in options:
                key = str(q.resolve())
                if key not in consumer_info:
                    info = elf_info(q)
                    if info:
                        consumer_info[key] = info

    # 5. 对每项依赖进行架构和符号覆盖率排序
    results = []
    staged = set()

    for dep in TARGETS:
        refs = consumers.get(dep, set())
        ref_infos = []
        for item in refs:
            p = Path(item)
            options = []
            if p.is_absolute() and p.is_file():
                options.append(p)
            if not p.is_absolute() and (SAMSUNG / item).is_file():
                options.append(SAMSUNG / item)
            options.extend(samsung_index.get(p.name, []))
            for q in options:
                info = consumer_info.get(str(q.resolve()))
                if info:
                    ref_infos.append((q, info))

        # 去重消费者
        unique = {}
        for p, info in ref_infos:
            unique[str(p)] = (p, info)
        ref_infos = list(unique.values())

        ref_machines = {i["machine"] for _, i in ref_infos}
        ref_undefined = set()
        for _, info in ref_infos:
            ref_undefined.update(info["undefined"])

        pool = []
        for source, path in candidates.get(dep, []):
            pool.append((source, path))
        # 相关名称候选
        family_tokens = [x for x in TOKENS if x in dep.lower()]
        for name, entries in candidates.items():
            if name == dep:
                continue
            if any(t in name.lower() for t in family_tokens):
                pool.extend(entries)

        seen = set()
        ranked = []
        for source, path in pool:
            key = str(path.resolve())
            if key in seen or not path.is_file():
                continue
            seen.add(key)
            info = elf_info(path)
            if not info:
                continue

            abi_match = not ref_machines or info["machine"] in ref_machines
            overlap = ref_undefined & info["exports"]
            coverage = (
                len(overlap) / len(ref_undefined) * 100
                if ref_undefined else 0
            )
            exact = path.name == dep or path.name == dep + ".elf"
            score = (1000 if exact else 0) + (500 if abi_match else 0) + coverage

            ranked.append({
                "source": source,
                "path": str(path),
                "machine": info["machine"],
                "soname": info["soname"],
                "needed": info["needed"],
                "exact_name": exact,
                "abi_match": abi_match,
                "matched_symbols": len(overlap),
                "consumer_undefined_symbols": len(ref_undefined),
                "symbol_coverage_percent": round(coverage, 2),
                "score": round(score, 2),
                "matched_symbol_examples": sorted(overlap)[:40],
            })

        ranked.sort(key=lambda x: x["score"], reverse=True)
        best = ranked[:5]

        if not ranked:
            status = "NO_CANDIDATE"
        elif not any(x["abi_match"] for x in ranked):
            status = "ABI_MISMATCH"
        elif any(x["exact_name"] and x["abi_match"] for x in ranked):
            status = "EXACT_NAME_ABI_MATCH_REQUIRES_LINK_TEST"
        else:
            status = "ALTERNATIVE_CANDIDATE_REQUIRES_SOURCE_AND_LINK_VALIDATION"

        # 只暂存每项前3个候选，不写入 ROM
        for index, item in enumerate(best[:3], 1):
            src = Path(item["path"])
            tag = re.sub(r"[^A-Za-z0-9_.-]", "_", item["source"])
            dst = review / f"{dep}.{index}.{tag}.candidate.so"
            if src.is_file() and not dst.exists():
                shutil.copy2(src, dst)
                item["review_copy"] = str(dst)
                item["review_sha256"] = digest(dst)
                staged.add(str(dst))

        results.append({
            "dependency": dep,
            "consumer_count": len(refs),
            "consumer_elf_count_resolved": len(ref_infos),
            "consumer_machines": sorted(ref_machines),
            "status": status,
            "candidate_count": len(ranked),
            "top_candidates": best,
        })

        say(f"[匹配] {dep}: {status} | 候选 {len(ranked)}")

    # 6. 生成修复决策清单
    summary = {
        "task": "One UI dependency component matching",
        "timestamp": stamp,
        "target_count": len(TARGETS),
        "consumer_records": sum(len(x) for x in consumers.values()),
        "consumer_elf_resolved": len(consumer_info),
        "candidate_review_copies": len(staged),
        "original_images_modified": False,
        "automatic_installation": False,
        "results": results,
    }

    (out / "COMPONENT_MATCH.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2),
        encoding="utf-8"
    )

    with (out / "COMPONENT_MATCH.csv").open(
        "w", newline="", encoding="utf-8"
    ) as f:
        w = csv.writer(f)
        w.writerow([
            "dependency", "status", "consumer_count",
            "consumer_elf_resolved", "candidate_count",
            "best_source", "best_path", "machine",
            "symbol_coverage_percent"
        ])
        for r in results:
            b = r["top_candidates"][0] if r["top_candidates"] else {}
            w.writerow([
                r["dependency"], r["status"], r["consumer_count"],
                r["consumer_elf_count_resolved"], r["candidate_count"],
                b.get("source", ""), b.get("path", ""),
                b.get("machine", ""),
                b.get("symbol_coverage_percent", "")
            ])

    lines = [
        "ONE UI COMPONENT MATCH REPORT",
        f"目标依赖：{len(TARGETS)}",
        f"消费者 ELF 已解析：{len(consumer_info)}",
        f"候选暂存副本：{len(staged)}",
        "",
        "各依赖处理结果："
    ]
    for r in results:
        lines.append(
            f"{r['dependency']} | {r['status']} | candidates={r['candidate_count']}"
        )
        for c in r["top_candidates"][:3]:
            lines.append(
                f"  -> {c['source']} | {c['machine']} | "
                f"coverage={c['symbol_coverage_percent']}% | {c['path']}"
            )
    lines += [
        "",
        "重要说明：符号覆盖率是候选排序指标，不等同于完整链接兼容。",
        "候选库尚未安装或注入 ROM；仍需验证符号版本、DT_NEEDED、VINTF、SELinux 和运行时行为。",
        "原始镜像未修改。"
    ]
    (out / "COMPONENT_MATCH_REPORT.txt").write_text(
        "\n".join(lines) + "\n", encoding="utf-8"
    )

    (out / "execution.log").write_text(
        "\n".join(log) + "\n", encoding="utf-8"
    )

    say("========== 匹配结果 ==========")
    say(f"[目标] {len(TARGETS)}")
    say(f"[消费者 ELF] {len(consumer_info)}")
    say(f"[候选暂存] {len(staged)}")
    say(f"[JSON] {out / 'COMPONENT_MATCH.json'}")
    say(f"[CSV] {out / 'COMPONENT_MATCH.csv'}")
    say(f"[报告] {out / 'COMPONENT_MATCH_REPORT.txt'}")
    say(f"[目录] {out}")
    say("[安全] 未修改原始镜像；未安装任何候选库")

if __name__ == "__main__":
    main()
