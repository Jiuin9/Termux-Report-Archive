#!/data/data/com.termux/files/usr/bin/python3
# OneUI ELF 深度审计修复版
# 只读分析：不挂载、不修改镜像、不复制或替换系统组件

import os
import re
import csv
import json
import glob
import hashlib
import shutil
import subprocess
from pathlib import Path
from datetime import datetime

SEP = "=" * 48
HOME = Path.home()

SOURCE_JSON = HOME / "ONEUI_ELF_COMPATIBILITY_FIXED_20261125_030211" / "ELF_COMPATIBILITY.json"
CANDIDATE_DIR = HOME / "ONEUI_TARGETED_QUERY_20261125_025403" / "extracted"
CSV_SOURCE = Path(
    "/storage/emulated/0/Dumpling_OneUI_Project/"
    "_OneUI_Final_Native_HAL/20261121_212547/native_dependencies.csv"
)

OUT = HOME / ("ONEUI_ELF_DEEP_AUDIT_FIXED_" + datetime.now().strftime("%Y%m%d_%H%M%S"))
OUT.mkdir(parents=True, exist_ok=False)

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

def log(s):
    print(s, flush=True)

def run_readelf(tool, args, path):
    try:
        p = subprocess.run(
            [tool] + args + [str(path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            timeout=45
        )
        return p.stdout if p.returncode == 0 else ""
    except Exception:
        return ""

def find_readelf():
    for name in ("llvm-readelf", "readelf"):
        p = shutil.which(name)
        if p:
            return p
    raise RuntimeError("找不到 llvm-readelf/readelf；未安装或修改任何依赖")

READELF = find_readelf()

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()

def norm_path(value):
    if not isinstance(value, str):
        return None
    value = value.strip()
    if not value or not value.endswith(".so"):
        return None
    p = Path(value)
    if p.is_file():
        return str(p.resolve())
    return None

def strip_extract_prefix(name):
    # 例如 1843_libQTEEConnector_vendor.so -> libQTEEConnector_vendor.so
    return re.sub(r"^\d+_", "", name)

def walk_consumer_paths(obj, found, schema_keys, parent_key=""):
    """
    递归读取 JSON 中消费者字段。
    不把候选文件路径误当成消费者路径。
    """
    if isinstance(obj, dict):
        for key, value in obj.items():
            k = str(key).lower()
            schema_keys.add(k)
            if any(x in k for x in ("candidate", "provider", "replacement")):
                continue

            if isinstance(value, str):
                if (
                    any(x in k for x in ("consumer", "client", "source_elf"))
                    or k in ("path", "file", "elf", "consumer_path", "file_path")
                    and any(x in parent_key for x in ("consumer", "client"))
                ):
                    p = norm_path(value)
                    if p:
                        found.add(p)

            elif isinstance(value, (dict, list)):
                if any(x in k for x in ("consumer", "client", "consumer_files", "consumers")):
                    walk_consumer_paths(value, found, schema_keys, k)
                elif k not in ("comparisons", "candidates", "candidate_files", "providers"):
                    walk_consumer_paths(value, found, schema_keys, k)

    elif isinstance(obj, list):
        for item in obj:
            walk_consumer_paths(item, found, schema_keys, parent_key)

def collect_comparison_paths(obj, candidates):
    if isinstance(obj, dict):
        for key, value in obj.items():
            k = str(key).lower()
            if isinstance(value, str) and any(x in k for x in ("candidate", "provider")):
                p = norm_path(value)
                if p:
                    candidates.add(p)
            elif isinstance(value, (dict, list)):
                collect_comparison_paths(value, candidates)
    elif isinstance(obj, list):
        for item in obj:
            collect_comparison_paths(item, candidates)

def csv_consumer_fallback(path):
    found = set()
    if not path.is_file():
        return found, [], "CSV_NOT_FOUND"

    try:
        with path.open("r", encoding="utf-8-sig", newline="") as f:
            reader = csv.DictReader(f)
            headers = reader.fieldnames or []
            consumer_cols = [
                h for h in headers
                if any(x in h.lower() for x in ("consumer", "client", "source_file", "source_elf"))
            ]
            for row in reader:
                for col in consumer_cols:
                    p = norm_path(row.get(col, ""))
                    if p:
                        found.add(p)
        return found, headers, "OK"
    except Exception as e:
        return found, [], "CSV_ERROR:" + str(e)

def parse_elf(path):
    header = run_readelf(READELF, ["-h"], path)
    dynamic = run_readelf(READELF, ["-d"], path)
    symbols = run_readelf(READELF, ["--dyn-syms", "--wide"], path)
    versions = run_readelf(READELF, ["-V"], path)

    if not header or "ELF" not in header:
        return None

    machine = None
    for line in header.splitlines():
        if "Machine:" in line:
            machine = line.split("Machine:", 1)[1].strip()
            break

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
    import_versions = set()
    export_versions = set()

    for line in symbols.splitlines():
        # Num: Value Size Type Bind Vis Ndx Name
        m = re.match(
            r"\s*\d+:\s+\S+\s+\d+\s+\S+\s+(\S+)\s+\S+\s+(\S+)\s+(.+?)\s*$",
            line
        )
        if not m:
            continue

        bind, ndx, raw_name = m.groups()
        if ndx == "UND":
            name = raw_name.split(" (", 1)[0]
            imports.add(name)
            if "@" in name:
                import_versions.add(name)
        elif ndx not in ("ABS", "UND") and bind in ("GLOBAL", "WEAK", "GNU_UNIQUE"):
            name = raw_name.split(" (", 1)[0]
            exports.add(name)
            if "@" in name:
                export_versions.add(name)

    return {
        "path": str(path),
        "basename": Path(path).name,
        "sha256": sha256(path),
        "machine": machine or "UNKNOWN",
        "soname": soname,
        "needed": sorted(set(needed)),
        "imports": sorted(imports),
        "exports": sorted(exports),
        "import_count": len(imports),
        "export_count": len(exports),
        "version_imports": sorted(import_versions),
        "version_exports": sorted(export_versions),
        "version_table_present": "Version symbols section" in versions or "Version needs section" in versions,
    }

def machine_family(machine):
    m = (machine or "").lower()
    if "aarch64" in m:
        return "AARCH64"
    if "aarch" in m or "arm" in m:
        return "ARM"
    if "hexagon" in m:
        return "HEXAGON"
    if "x86-64" in m or "x86_64" in m:
        return "X86_64"
    if "80386" in m or "i386" in m:
        return "X86"
    return "OTHER:" + (machine or "UNKNOWN")

def version_base(symbol):
    # 保留版本信息用于精确匹配；基础名称仅用于辅助展示
    return symbol.split("@", 1)[0]

def compare_consumer(consumer, candidates):
    results = []
    for candidate in candidates:
        same_arch = machine_family(consumer["machine"]) == machine_family(candidate["machine"])
        exact = set(consumer["imports"]) & set(candidate["exports"])
        base_exports = {version_base(x) for x in candidate["exports"]}
        base_imports = {version_base(x) for x in consumer["imports"]}
        base_match = base_imports & base_exports
        version_exact = {
            x for x in consumer["imports"]
            if x in candidate["exports"]
        }

        if not same_arch:
            status = "ARCH_MISMATCH"
        elif not consumer["imports"]:
            status = "NO_IMPORTS_TO_COMPARE"
        elif not exact and not base_match:
            status = "ZERO_SYMBOL_MATCH"
        elif len(exact) == len(consumer["imports"]):
            status = "ALL_IMPORT_NAMES_MATCH"
        else:
            status = "PARTIAL_SYMBOL_MATCH"

        results.append({
            "consumer": consumer["path"],
            "candidate": candidate["path"],
            "consumer_machine": consumer["machine"],
            "candidate_machine": candidate["machine"],
            "same_architecture_family": same_arch,
            "consumer_import_count": len(consumer["imports"]),
            "candidate_export_count": len(candidate["exports"]),
            "exact_symbol_matches": len(exact),
            "base_name_matches": len(base_match),
            "exact_versioned_matches": len(version_exact),
            "unmatched_import_count": len(set(consumer["imports"]) - set(candidate["exports"])),
            "status": status,
            "warning": "单库符号比较不等于完整链接兼容；未执行Android linker运行时验证"
        })
    return results

def build_soname_index(infos):
    index = {}
    conflicts = {}
    for info in infos:
        aliases = set()
        if info.get("soname"):
            aliases.add(info["soname"])
        aliases.add(info["basename"])
        aliases.add(strip_extract_prefix(info["basename"]))

        for alias in aliases:
            index.setdefault(alias, []).append(info["path"])

    for alias, paths in index.items():
        unique = sorted(set(paths))
        if len(unique) > 1:
            conflicts[alias] = unique
        index[alias] = unique
    return index, conflicts

def resolve_needed(elf, soname_index):
    resolved = []
    missing = []
    ambiguous = []
    for needed in elf["needed"]:
        matches = soname_index.get(needed, [])
        if len(matches) == 1:
            resolved.append({"needed": needed, "path": matches[0], "status": "UNIQUE_MATCH"})
        elif len(matches) > 1:
            ambiguous.append({"needed": needed, "paths": matches, "status": "AMBIGUOUS"})
        else:
            missing.append(needed)
    return resolved, missing, ambiguous

def self_test():
    assert strip_extract_prefix("1843_libabc.so") == "libabc.so"
    assert strip_extract_prefix("libabc.so") == "libabc.so"
    assert version_base("foo@VER_1") == "foo"
    assert machine_family("AArch64") == "AARCH64"
    assert machine_family("Qualcomm Hexagon") == "HEXAGON"
    idx, conflicts = build_soname_index([
        {"path": "/a/123_libx.so", "basename": "123_libx.so", "soname": "libx.so"},
        {"path": "/b/456_liby.so", "basename": "456_liby.so", "soname": "liby.so"},
    ])
    assert idx["libx.so"] == ["/a/123_libx.so"]
    assert idx["liby.so"] == ["/b/456_liby.so"]
    assert not conflicts
    return True

def main():
    log(SEP)
    log("执行")
    log(SEP)
    log("[安全] 只读审计；不挂载、不修改镜像、不复制或替换组件")
    log("[自检] " + ("PASS" if self_test() else "FAIL"))

    if not SOURCE_JSON.is_file():
        raise FileNotFoundError("第一阶段 JSON 不存在：" + str(SOURCE_JSON))
    if not CANDIDATE_DIR.is_dir():
        raise FileNotFoundError("候选目录不存在：" + str(CANDIDATE_DIR))

    log("[1/7] 读取第一阶段报告并检查 JSON 结构")
    with SOURCE_JSON.open("r", encoding="utf-8") as f:
        source = json.load(f)

    consumer_paths = set()
    schema_keys = set()
    walk_consumer_paths(source, consumer_paths, schema_keys)

    candidate_paths = set()
    collect_comparison_paths(source, candidate_paths)

    # 候选目录是第一阶段定向提取目录；纳入其中全部有效 ELF 文件
    for p in CANDIDATE_DIR.rglob("*.so"):
        if p.is_file():
            candidate_paths.add(str(p.resolve()))

    csv_paths, csv_headers, csv_status = csv_consumer_fallback(CSV_SOURCE)
    consumer_paths |= csv_paths

    log("[结构] JSON 顶层字段：" + ", ".join(source.keys()) if isinstance(source, dict) else "[结构] JSON 顶层不是对象")
    log("[结构] 已发现字段数：" + str(len(schema_keys)))
    log("[路径] JSON消费者路径：" + str(len(consumer_paths - csv_paths)))
    log("[路径] CSV补充消费者路径：" + str(len(csv_paths)))
    log("[路径] 候选 ELF 路径：" + str(len(candidate_paths)))
    log("[CSV] " + csv_status)

    log("[2/7] 检查消费者与候选文件")
    consumers = sorted(p for p in consumer_paths if Path(p).is_file())
    candidates = sorted(p for p in candidate_paths if Path(p).is_file())

    # CSV有时只含镜像内路径，不是宿主机真实路径；不把不可访问路径计为已解析
    log("[文件] 可读取消费者：" + str(len(consumers)))
    log("[文件] 可读取候选：" + str(len(candidates)))

    log("[3/7] 解析消费者 ELF")
    consumer_info = []
    failed_consumers = []
    for i, p in enumerate(consumers, 1):
        info = parse_elf(p)
        if info:
            consumer_info.append(info)
        else:
            failed_consumers.append(p)
        if i % 5 == 0 or i == len(consumers):
            log("[消费者] " + str(i) + "/" + str(len(consumers)))

    log("[4/7] 解析候选 ELF")
    candidate_info = []
    failed_candidates = []
    for i, p in enumerate(candidates, 1):
        info = parse_elf(p)
        if info:
            candidate_info.append(info)
        else:
            failed_candidates.append(p)
        if i % 5 == 0 or i == len(candidates):
            log("[候选] " + str(i) + "/" + str(len(candidates)))

    log("[5/7] 建立 SONAME / 文件名别名索引")
    soname_index, soname_conflicts = build_soname_index(candidate_info)
    dependency_resolution = []
    for elf in consumer_info:
        resolved, missing, ambiguous = resolve_needed(elf, soname_index)
        dependency_resolution.append({
            "consumer": elf["path"],
            "needed_count": len(elf["needed"]),
            "resolved": resolved,
            "unresolved": missing,
            "ambiguous": ambiguous,
        })

    log("[索引] SONAME/文件名别名：" + str(len(soname_index)))
    log("[索引] 冲突别名：" + str(len(soname_conflicts)))

    log("[6/7] 执行符号与架构对照")
    comparisons = []
    for consumer in consumer_info:
        comparisons.extend(compare_consumer(consumer, candidate_info))

    target_summary = []
    for target in TARGETS:
        related = [
            x for x in candidate_info
            if target == x["soname"]
            or target == x["basename"]
            or target == strip_extract_prefix(x["basename"])
        ]
        target_summary.append({
            "target": target,
            "candidate_count": len(related),
            "candidate_paths": [x["path"] for x in related],
            "consumer_count": sum(
                1 for c in consumer_info
                if target in c["needed"]
            ),
            "note": "未找到候选不代表系统中不存在；需结合原始CSV和镜像提取证据判断"
        })

    log("[7/7] 生成审计报告")
    report = {
        "audit": "OneUI ELF deep audit fixed",
        "created": datetime.now().astimezone().isoformat(),
        "readelf": READELF,
        "source_json": str(SOURCE_JSON),
        "candidate_directory": str(CANDIDATE_DIR),
        "csv_source": str(CSV_SOURCE),
        "csv_status": csv_status,
        "csv_headers": csv_headers,
        "json_schema_keys": sorted(schema_keys),
        "target_count": len(TARGETS),
        "target_dependencies": TARGETS,
        "consumer_paths_found": len(consumer_paths),
        "consumer_files_found": len(consumers),
        "consumer_elf_parsed": len(consumer_info),
        "consumer_parse_failures": failed_consumers,
        "candidate_files_found": len(candidates),
        "candidate_elf_parsed": len(candidate_info),
        "candidate_parse_failures": failed_candidates,
        "comparison_count": len(comparisons),
        "consumer_elf": consumer_info,
        "candidate_elf": candidate_info,
        "soname_alias_index": soname_index,
        "soname_alias_conflicts": soname_conflicts,
        "consumer_needed_resolution": dependency_resolution,
        "comparisons": comparisons,
        "target_summary": target_summary,
        "limitations": [
            "本报告为静态 ELF 初筛，不构成二进制兼容结论",
            "单个候选库未命中消费者的全部导入符号，不等于这些符号无法由其他 DT_NEEDED 库提供",
            "SONAME/文件名匹配只用于定位候选，不证明 ABI 兼容",
            "符号版本采用名称级初步核对，未完整解析 GNU version index 与版本定义关系",
            "未执行 Android linker、HAL、VINTF、SELinux 或设备运行时验证",
            "没有对原始镜像进行挂载或修改"
        ]
    }

    json_path = OUT / "ELF_DEEP_AUDIT_FIXED.json"
    csv_path = OUT / "ELF_SYMBOL_COMPARISONS.csv"
    txt_path = OUT / "ELF_DEEP_AUDIT_REPORT.txt"

    with json_path.open("w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)

    fields = [
        "consumer", "candidate", "consumer_machine", "candidate_machine",
        "same_architecture_family", "consumer_import_count",
        "candidate_export_count", "exact_symbol_matches",
        "base_name_matches", "exact_versioned_matches",
        "unmatched_import_count", "status", "warning"
    ]
    with csv_path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(comparisons)

    status_counts = {}
    for item in comparisons:
        status_counts[item["status"]] = status_counts.get(item["status"], 0) + 1

    lines = [
        SEP,
        "OneUI ELF 深度审计修复版报告",
        SEP,
        "消费者路径发现：" + str(len(consumer_paths)),
        "消费者 ELF 文件：" + str(len(consumers)),
        "消费者 ELF 解析成功：" + str(len(consumer_info)),
        "消费者解析失败：" + str(len(failed_consumers)),
        "候选 ELF 文件：" + str(len(candidates)),
        "候选 ELF 解析成功：" + str(len(candidate_info)),
        "候选解析失败：" + str(len(failed_candidates)),
        "符号比较总数：" + str(len(comparisons)),
        "SONAME别名冲突：" + str(len(soname_conflicts)),
        "",
        "比较状态统计："
    ]
    lines.extend(k + ": " + str(v) for k, v in sorted(status_counts.items()))
    lines += ["", "15项依赖候选统计："]
    for item in target_summary:
        lines.append(
            item["target"] + " | candidates=" + str(item["candidate_count"])
            + " | consumers=" + str(item["consumer_count"])
        )
    lines += [
        "",
        "限制：静态分析不能证明兼容；不得据此直接复制、替换或刷写组件。",
        SEP
    ]
    txt_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    manifest = {
        "output_directory": str(OUT),
        "files": {
            p.name: {"size": p.stat().st_size, "sha256": sha256(p)}
            for p in (json_path, csv_path, txt_path)
        }
    }
    (OUT / "SHA256_MANIFEST.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2),
        encoding="utf-8"
    )

    log(SEP)
    log("[完成] 修复版深度审计报告已生成")
    log("[结果] 消费者解析：" + str(len(consumer_info)) + "/" + str(len(consumers)))
    log("[结果] 候选解析：" + str(len(candidate_info)) + "/" + str(len(candidates)))
    log("[结果] 比较总数：" + str(len(comparisons)))
    log("[结果] 输出目录：" + str(OUT))
    log("[结果] JSON：" + str(json_path))
    log("[结果] CSV：" + str(csv_path))
    log("[结果] TXT：" + str(txt_path))
    log("[安全] 未修改镜像、OTA或系统文件")
    log(SEP)

if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        log("[失败] " + type(e).__name__ + ": " + str(e))
        raise
