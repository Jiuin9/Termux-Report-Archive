#!/data/data/com.termux/files/usr/bin/python3
import os
import re
import csv
import json
import hashlib
import shutil
import subprocess
from pathlib import Path
from datetime import datetime
from collections import defaultdict

SEP = "=" * 48
HOME = Path.home()

SOURCE_JSON = HOME / "ONEUI_ELF_COMPATIBILITY_FIXED_20261125_030211" / "ELF_COMPATIBILITY.json"
CSV_SOURCE = Path("/storage/emulated/0/Dumpling_OneUI_Project/_OneUI_Final_Native_HAL/20261121_212547/native_dependencies.csv")
CANDIDATE_DIR = HOME / "ONEUI_TARGETED_QUERY_20261125_025403/extracted"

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

OUT = HOME / ("ONEUI_ELF_DEEP_AUDIT_FINAL_" + datetime.now().strftime("%Y%m%d_%H%M%S"))
OUT.mkdir(parents=True, exist_ok=False)

def log(s):
    print(s, flush=True)

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1024 * 1024), b""):
            h.update(b)
    return h.hexdigest()

def find_readelf():
    for n in ("llvm-readelf", "readelf"):
        p = shutil.which(n)
        if p:
            return p
    raise RuntimeError("找不到 llvm-readelf/readelf")

READELF = find_readelf()

def readelf(args, path):
    try:
        p = subprocess.run(
            [READELF] + args + [str(path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            timeout=60
        )
        return p.stdout if p.returncode == 0 else ""
    except Exception:
        return ""

def machine_family(value):
    s = (value or "").lower()
    if "aarch64" in s:
        return "AARCH64"
    if "hexagon" in s:
        return "HEXAGON"
    if "arm" in s:
        return "ARM"
    if "x86-64" in s or "x86_64" in s:
        return "X86_64"
    if "80386" in s or "i386" in s:
        return "X86"
    return "OTHER:" + (value or "UNKNOWN")

def strip_prefix(name):
    return re.sub(r"^\d+_", "", name)

def parse_elf(path):
    header = readelf(["-h"], path)
    dynamic = readelf(["-d"], path)
    symbols = readelf(["--dyn-syms", "--wide"], path)
    versions = readelf(["-V"], path)

    if not header or "ELF" not in header:
        return None

    machine = "UNKNOWN"
    elf_class = "UNKNOWN"
    for line in header.splitlines():
        if "Machine:" in line:
            machine = line.split("Machine:", 1)[1].strip()
        if "Class:" in line:
            elf_class = line.split("Class:", 1)[1].strip()

    soname = None
    needed = []
    for line in dynamic.splitlines():
        m = re.search(r"\(SONAME\).*?\[(.*?)\]", line)
        if m:
            soname = m.group(1)
        m = re.search(r"\(NEEDED\).*?\[(.*?)\]", line)
        if m:
            needed.append(m.group(1))

    imports = set()
    exports = set()
    for line in symbols.splitlines():
        m = re.match(
            r"\s*\d+:\s+\S+\s+\d+\s+\S+\s+(\S+)\s+\S+\s+(\S+)\s+(.+?)\s*$",
            line
        )
        if not m:
            continue
        bind, ndx, name = m.groups()
        name = name.split(" (", 1)[0]
        if ndx == "UND":
            imports.add(name)
        elif ndx not in ("ABS", "UND") and bind in ("GLOBAL", "WEAK", "GNU_UNIQUE"):
            exports.add(name)

    return {
        "path": str(path.resolve()),
        "basename": path.name,
        "sha256": sha256(path),
        "class": elf_class,
        "machine": machine,
        "machine_family": machine_family(machine),
        "soname": soname,
        "needed": sorted(set(needed)),
        "imports": sorted(imports),
        "exports": sorted(exports),
        "import_count": len(imports),
        "export_count": len(exports),
        "version_info_present": bool(versions.strip()),
    }

def self_test():
    assert strip_prefix("1843_libabc.so") == "libabc.so"
    assert strip_prefix("libabc.so") == "libabc.so"
    assert machine_family("AArch64") == "AARCH64"
    assert machine_family("ARM") == "ARM"
    assert machine_family("Qualcomm Hexagon") == "HEXAGON"
    return True

def collect_inputs():
    if not SOURCE_JSON.is_file():
        raise FileNotFoundError("第一阶段 JSON 不存在：" + str(SOURCE_JSON))
    if not CSV_SOURCE.is_file():
        raise FileNotFoundError("原始 CSV 不存在：" + str(CSV_SOURCE))
    if not CANDIDATE_DIR.is_dir():
        raise FileNotFoundError("候选目录不存在：" + str(CANDIDATE_DIR))

    data = json.loads(SOURCE_JSON.read_text(encoding="utf-8"))
    if not isinstance(data.get("dependencies"), list):
        raise RuntimeError("JSON 缺少 dependencies 数组")

    json_consumers = set()
    json_pairs = set()

    for dep in data["dependencies"]:
        if not isinstance(dep, dict):
            continue
        for item in dep.get("comparisons", []):
            if not isinstance(item, dict):
                continue
            consumer = item.get("consumer")
            dependency = item.get("dependency") or dep.get("dependency")
            if isinstance(consumer, str) and isinstance(dependency, str):
                p = Path(consumer)
                if p.is_file():
                    resolved = str(p.resolve())
                    json_consumers.add(resolved)
                    json_pairs.add((resolved, dependency))

    csv_consumers = set()
    csv_pairs = set()
    csv_records = 0
    csv_target_records = 0

    with CSV_SOURCE.open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        required = {"library", "needed", "architecture"}
        if not required.issubset(set(reader.fieldnames or [])):
            raise RuntimeError("CSV列名不符合预期：" + repr(reader.fieldnames))

        for row in reader:
            csv_records += 1
            needed = (row.get("needed") or "").strip()
            library = (row.get("library") or "").strip()
            if needed not in TARGETS or not library:
                continue
            csv_target_records += 1
            p = Path(library)
            if p.is_file():
                resolved = str(p.resolve())
                csv_consumers.add(resolved)
                csv_pairs.add((resolved, needed))

    consumers = json_consumers | csv_consumers
    pairs = json_pairs | csv_pairs

    candidates = sorted(
        str(p.resolve())
        for p in CANDIDATE_DIR.rglob("*.so")
        if p.is_file()
    )

    return data, sorted(consumers), sorted(pairs), candidates, {
        "json_consumer_count": len(json_consumers),
        "csv_consumer_count": len(csv_consumers),
        "union_consumer_count": len(consumers),
        "json_pair_count": len(json_pairs),
        "csv_pair_count": len(csv_pairs),
        "csv_records": csv_records,
        "csv_target_records": csv_target_records,
    }

def compare_pair(consumer, candidate, dependency):
    same_arch = consumer["machine_family"] == candidate["machine_family"]
    exact = set(consumer["imports"]) & set(candidate["exports"])

    if not same_arch:
        status = "ARCH_MISMATCH"
    elif not consumer["imports"]:
        status = "NO_IMPORTS"
    elif len(exact) == len(consumer["imports"]):
        status = "ALL_IMPORT_NAMES_MATCH"
    elif exact:
        status = "PARTIAL_SYMBOL_MATCH"
    else:
        status = "ZERO_SYMBOL_MATCH"

    return {
        "dependency": dependency,
        "consumer": consumer["path"],
        "candidate": candidate["path"],
        "consumer_sha256": consumer["sha256"],
        "candidate_sha256": candidate["sha256"],
        "consumer_class": consumer["class"],
        "candidate_class": candidate["class"],
        "consumer_machine": consumer["machine"],
        "candidate_machine": candidate["machine"],
        "architecture_match": same_arch,
        "consumer_needed": consumer["needed"],
        "consumer_import_count": consumer["import_count"],
        "candidate_export_count": candidate["export_count"],
        "symbol_match_count": len(exact),
        "symbol_match_examples": sorted(exact)[:30],
        "unmatched_import_count": len(set(consumer["imports"]) - set(candidate["exports"])),
        "unmatched_import_examples": sorted(set(consumer["imports"]) - set(candidate["exports"]))[:30],
        "status": status,
        "warning": "单库符号匹配不能证明完整链接兼容；未进行Android linker运行时验证"
    }

def main():
    log(SEP)
    log("执行")
    log(SEP)
    log("[安全] 只读审计；不挂载、不修改镜像、不复制或替换组件")
    if not self_test():
        raise RuntimeError("自检失败")
    log("[自检] PASS")

    log("[1/7] 按真实 JSON/CSV 结构读取消费者")
    source, consumer_paths, pairs, candidate_paths, counts = collect_inputs()
    log("[JSON] 消费者路径：" + str(counts["json_consumer_count"]))
    log("[CSV] 消费者路径：" + str(counts["csv_consumer_count"]))
    log("[CSV] 目标依赖记录：" + str(counts["csv_target_records"]))
    log("[合并] 消费者去重数量：" + str(counts["union_consumer_count"]))
    log("[合并] 消费者-依赖关系：" + str(len(pairs)))

    expected = int(source.get("consumer_files_resolved", 0))
    if len(consumer_paths) != expected:
        raise RuntimeError(
            "消费者数量校验失败：预期 "
            + str(expected) + "，实际 " + str(len(consumer_paths))
            + "；停止审计，避免生成不完整报告"
        )

    log("[2/7] 验证消费者文件")
    missing = [p for p in consumer_paths if not Path(p).is_file()]
    if missing:
        raise RuntimeError("存在无法访问的消费者文件：" + repr(missing))
    log("[消费者] 文件验证通过：" + str(len(consumer_paths)) + "/" + str(expected))

    log("[3/7] 解析全部消费者 ELF")
    consumers = {}
    failures = []
    for i, p in enumerate(consumer_paths, 1):
        info = parse_elf(Path(p))
        if info is None:
            failures.append(p)
        else:
            consumers[p] = info
        if i % 5 == 0 or i == len(consumer_paths):
            log("[消费者] " + str(i) + "/" + str(len(consumer_paths)))

    if failures:
        raise RuntimeError("消费者 ELF 解析失败：" + repr(failures))
    if len(consumers) != expected:
        raise RuntimeError("消费者 ELF 解析数量不完整，停止生成报告")
    log("[消费者] 全部解析成功：" + str(len(consumers)))

    log("[4/7] 解析28个候选 ELF")
    candidate_infos = []
    candidate_failures = []
    for i, p in enumerate(candidate_paths, 1):
        info = parse_elf(Path(p))
        if info is None:
            candidate_failures.append(p)
        else:
            candidate_infos.append(info)
        if i % 5 == 0 or i == len(candidate_paths):
            log("[候选] " + str(i) + "/" + str(len(candidate_paths)))

    if candidate_failures:
        log("[警告] 候选解析失败：" + str(len(candidate_failures)))

    log("[5/7] 建立候选 SONAME 索引")
    soname_index = defaultdict(list)
    for c in candidate_infos:
        aliases = {c["basename"], strip_prefix(c["basename"])}
        if c["soname"]:
            aliases.add(c["soname"])
        for alias in aliases:
            soname_index[alias].append(c)

    alias_conflicts = {
        k: sorted(set(x["path"] for x in v))
        for k, v in soname_index.items()
        if len(set(x["path"] for x in v)) > 1
    }
    log("[索引] 别名数量：" + str(len(soname_index)))
    log("[索引] 冲突别名：" + str(len(alias_conflicts)))

    log("[6/7] 按每个消费者实际 DT_NEEDED 依赖进行匹配")
    comparisons = []
    pair_without_candidate = []
    for consumer_path, dependency in pairs:
        c = consumers.get(consumer_path)
        if not c:
            continue

        options = soname_index.get(dependency, [])
        # 同时只接受目标依赖本身 SONAME/文件名相符的候选
        unique = {x["path"]: x for x in options}
        options = list(unique.values())

        if not options:
            pair_without_candidate.append({
                "consumer": consumer_path,
                "dependency": dependency,
                "status": "NO_CANDIDATE"
            })
            continue

        for candidate in options:
            comparisons.append(compare_pair(c, candidate, dependency))

    log("[比较] 关系数：" + str(len(pairs)))
    log("[比较] 实际候选比较数：" + str(len(comparisons)))
    log("[比较] 无候选关系：" + str(len(pair_without_candidate)))

    log("[7/7] 生成完整报告")
    status_counts = defaultdict(int)
    for x in comparisons:
        status_counts[x["status"]] += 1

    dependency_summary = []
    for target in TARGETS:
        rels = [x for x in pairs if x[1] == target]
        comps = [x for x in comparisons if x["dependency"] == target]
        no_cand = [x for x in pair_without_candidate if x["dependency"] == target]
        dependency_summary.append({
            "dependency": target,
            "consumer_count": len(set(x[0] for x in rels)),
            "candidate_comparison_count": len(comps),
            "no_candidate_consumer_count": len(no_cand),
            "candidate_paths": sorted(set(x["candidate"] for x in comps)),
            "statuses": dict(
                (s, sum(1 for x in comps if x["status"] == s))
                for s in sorted(set(x["status"] for x in comps))
            )
        })

    report = {
        "task": "OneUI ELF deep audit final corrected",
        "created": datetime.now().astimezone().isoformat(),
        "source_json": str(SOURCE_JSON),
        "source_csv": str(CSV_SOURCE),
        "candidate_directory": str(CANDIDATE_DIR),
        "readelf_tool": READELF,
        "target_count": len(TARGETS),
        "targets": TARGETS,
        "input_counts": counts,
        "consumer_file_count": len(consumers),
        "consumer_elf_parsed": len(consumers),
        "candidate_file_count": len(candidate_paths),
        "candidate_elf_parsed": len(candidate_infos),
        "candidate_parse_failures": candidate_failures,
        "consumer_elf": list(consumers.values()),
        "candidate_elf": candidate_infos,
        "dependency_pairs": [
            {"consumer": p, "dependency": d} for p, d in pairs
        ],
        "comparisons": comparisons,
        "pair_without_candidate": pair_without_candidate,
        "comparison_status_counts": dict(status_counts),
        "dependency_summary": dependency_summary,
        "soname_alias_conflicts": alias_conflicts,
        "limitations": [
            "本报告仅为静态 ELF 初筛，不证明二进制兼容",
            "候选库未命中的符号可能由消费者其他 DT_NEEDED 库提供",
            "SONAME匹配不等于ABI兼容",
            "符号版本未进行完整GNU版本索引关系验证",
            "候选目录仅包含当前28个候选，依赖闭包不完整",
            "未执行Android linker、HAL、VINTF、SELinux及设备运行时测试",
            "未挂载或修改任何原始镜像、OTA或系统组件"
        ],
        "safety": {
            "original_images_modified": False,
            "original_components_modified": False,
            "compatibility_claimed": False
        }
    }

    jp = OUT / "ELF_DEEP_AUDIT_FINAL.json"
    cp = OUT / "ELF_SYMBOL_COMPARISONS.csv"
    tp = OUT / "ELF_DEEP_AUDIT_REPORT.txt"

    jp.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    fields = [
        "dependency", "consumer", "candidate",
        "consumer_class", "candidate_class",
        "consumer_machine", "candidate_machine",
        "architecture_match", "consumer_import_count",
        "candidate_export_count", "symbol_match_count",
        "unmatched_import_count", "status"
    ]
    with cp.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        for x in comparisons:
            w.writerow({k: x.get(k) for k in fields})

    lines = [
        SEP,
        "OneUI ELF 深度审计最终修复报告",
        SEP,
        "消费者文件：" + str(len(consumers)),
        "消费者 ELF 解析成功：" + str(len(consumers)),
        "候选文件：" + str(len(candidate_paths)),
        "候选 ELF 解析成功：" + str(len(candidate_infos)),
        "依赖关系：" + str(len(pairs)),
        "候选比较数：" + str(len(comparisons)),
        "无候选依赖关系：" + str(len(pair_without_candidate)),
        "",
        "比较状态统计："
    ]
    lines += [k + ": " + str(v) for k, v in sorted(status_counts.items())]
    lines += ["", "15项依赖汇总："]
    for x in dependency_summary:
        lines.append(
            x["dependency"]
            + " | consumers=" + str(x["consumer_count"])
            + " | comparisons=" + str(x["candidate_comparison_count"])
            + " | no_candidate=" + str(x["no_candidate_consumer_count"])
        )
    lines += ["", "结论：静态结果不能证明兼容，禁止据此直接替换或刷写组件。", SEP]
    tp.write_text("\n".join(lines) + "\n", encoding="utf-8")

    manifest = {
        "output_directory": str(OUT),
        "files": {
            p.name: {
                "size": p.stat().st_size,
                "sha256": sha256(p)
            }
            for p in (jp, cp, tp)
        }
    }
    (OUT / "SHA256_MANIFEST.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2),
        encoding="utf-8"
    )

    log(SEP)
    log("[完成] 全部消费者 ELF 深度审计完成")
    log("[确认] 消费者解析：" + str(len(consumers)) + "/" + str(expected))
    log("[确认] 候选解析：" + str(len(candidate_infos)) + "/" + str(len(candidate_paths)))
    log("[结果] 依赖关系：" + str(len(pairs)))
    log("[结果] 比较数：" + str(len(comparisons)))
    log("[输出] " + str(OUT))
    log("[安全] 原始镜像、OTA及系统组件均未修改")
    log(SEP)

if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        log("[停止] " + type(e).__name__ + ": " + str(e))
        raise
