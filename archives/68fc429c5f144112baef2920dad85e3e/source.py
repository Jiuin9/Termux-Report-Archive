import os
import re
import csv
import json
import time
import shutil
import hashlib
import subprocess
from pathlib import Path
from collections import defaultdict

H = Path.home()

CANDIDATE_DIR = H / "ONEUI_TARGETED_QUERY_20261125_025403/extracted"
CONSUMER_DIR = H / "ONEUI_15_DEPENDENCY_DEEP_AUDIT_20261125_022655/elf_details"

TARGETS = {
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
    "vendor.qti.latency@2.0.so"
}

READELF = shutil.which("readelf")

def run(args, timeout=60):
    try:
        p = subprocess.run(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            timeout=timeout
        )
        return p.returncode, p.stdout
    except Exception as e:
        return 99, str(e)

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()

def elf_header(path):
    rc, out = run([READELF, "-h", str(path)])
    if rc:
        return None

    result = {
        "class": "",
        "machine": "",
        "type": ""
    }

    for line in out.splitlines():
        if "Class:" in line:
            result["class"] = line.split("Class:", 1)[1].strip()
        elif "Machine:" in line:
            result["machine"] = line.split("Machine:", 1)[1].strip()
        elif "Type:" in line:
            result["type"] = line.split("Type:", 1)[1].strip()

    if not result["machine"]:
        return None

    return result

def dynamic_info(path):
    rc, out = run([READELF, "-d", str(path)])
    if rc:
        return None

    soname = ""
    needed = []

    for line in out.splitlines():
        m = re.search(r"\[(.*?)\]", line)
        if not m:
            continue

        if "(SONAME)" in line:
            soname = m.group(1)
        elif "(NEEDED)" in line:
            needed.append(m.group(1))

    return {
        "soname": soname,
        "needed": needed
    }

def symbol_info(path):
    rc, out = run([
        READELF, "--dyn-syms", "--wide", str(path)
    ])

    if rc:
        return None

    exports = set()
    undefined = set()
    versioned_exports = set()
    versioned_undefined = set()

    for line in out.splitlines():
        parts = line.split()

        if len(parts) < 8 or not parts[0].endswith(":"):
            continue

        bind = parts[4]
        visibility = parts[5]
        ndx = parts[6]
        name = parts[7]

        if name in ("", "0"):
            continue

        base_name = name.split("@", 1)[0]

        if ndx == "UND":
            undefined.add(base_name)
            if "@" in name:
                versioned_undefined.add(name)
        elif bind in ("GLOBAL", "WEAK", "GNU_UNIQUE") and visibility in (
            "DEFAULT", "PROTECTED"
        ):
            exports.add(base_name)
            if "@" in name:
                versioned_exports.add(name)

    return {
        "exports": exports,
        "undefined": undefined,
        "versioned_exports": versioned_exports,
        "versioned_undefined": versioned_undefined
    }

def version_info(path):
    rc, out = run([
        READELF, "--version-info", "--wide", str(path)
    ])

    if rc:
        return {
            "available": False,
            "raw": out[:3000],
            "requirements": [],
            "definitions": []
        }

    requirements = []
    definitions = []
    section = ""

    for line in out.splitlines():
        if "Version needs section" in line:
            section = "needs"
        elif "Version definition section" in line:
            section = "definitions"

        m = re.search(r"\bName:\s*(\S+)", line)
        if not m:
            continue

        if section == "needs":
            requirements.append(m.group(1))
        elif section == "definitions":
            definitions.append(m.group(1))

    return {
        "available": True,
        "requirements": sorted(set(requirements)),
        "definitions": sorted(set(definitions)),
        "raw": out[:5000]
    }

def inspect_file(path, role):
    header = elf_header(path)
    if not header:
        return None

    dyn = dynamic_info(path)
    symbols = symbol_info(path)

    if dyn is None or symbols is None:
        return None

    versions = version_info(path)

    return {
        "path": str(path),
        "filename": path.name,
        "role": role,
        "sha256": sha256(path),
        "size": path.stat().st_size,
        "class": header["class"],
        "machine": header["machine"],
        "type": header["type"],
        "soname": dyn["soname"],
        "needed": dyn["needed"],
        "exports": symbols["exports"],
        "undefined": symbols["undefined"],
        "versioned_exports": symbols["versioned_exports"],
        "versioned_undefined": symbols["versioned_undefined"],
        "version_info": versions
    }

def collect_files(directory):
    result = []
    if not directory.is_dir():
        return result

    for root, dirs, files in os.walk(directory):
        dirs.sort()
        for name in sorted(files):
            path = Path(root) / name
            if path.is_file():
                result.append(path)

    return result

def machine_compatible(a, b):
    if a == b:
        return True

    arm = {
        "ARM",
        "ARM EABI",
        "Advanced Micro Devices X86-64"
    }

    return False

def main():
    if not READELF:
        raise RuntimeError("找不到 readelf")

    if not CANDIDATE_DIR.is_dir():
        raise RuntimeError(f"候选目录不存在：{CANDIDATE_DIR}")

    if not CONSUMER_DIR.is_dir():
        raise RuntimeError(f"消费者目录不存在：{CONSUMER_DIR}")

    stamp = time.strftime("%Y%m%d_%H%M%S")
    out = H / f"ONEUI_ELF_COMPATIBILITY_{stamp}"
    out.mkdir(parents=True)

    print("[任务] OneUI 15项原生依赖 ELF 兼容性分析")
    print("[模式] 复用现有 ELF 文件，不扫描镜像")
    print("[安全] 不修改、不复制、不覆盖原始组件")

    candidate_paths = collect_files(CANDIDATE_DIR)
    consumer_paths = collect_files(CONSUMER_DIR)

    candidates = []
    consumers = []
    rejected = []

    print(f"[候选] 现有文件 {len(candidate_paths)}")
    print(f"[消费者] 现有文件 {len(consumer_paths)}")

    for path in candidate_paths:
        item = inspect_file(path, "candidate")
        if item:
            candidates.append(item)
        else:
            rejected.append({
                "path": str(path),
                "reason": "不是可解析的 ELF 或 readelf 失败"
            })

    for path in consumer_paths:
        item = inspect_file(path, "consumer")
        if item:
            consumers.append(item)
        else:
            rejected.append({
                "path": str(path),
                "reason": "不是可解析的 ELF 或 readelf 失败"
            })

    print(f"[解析] 候选 ELF：{len(candidates)}")
    print(f"[解析] 消费者 ELF：{len(consumers)}")

    candidate_index = defaultdict(list)

    for item in candidates:
        keys = {
            item["filename"],
            item["soname"]
        }
        for key in keys:
            if key:
                candidate_index[key].append(item)

    consumer_results = []
    dependency_results = []

    for target in sorted(TARGETS):
        matched_consumers = [
            c for c in consumers
            if target in c["needed"]
        ]

        target_candidates = candidate_index.get(target, [])

        print(
            f"[分析] {target}："
            f"候选 {len(target_candidates)}，"
            f"消费者 {len(matched_consumers)}"
        )

        candidate_rows = []

        for candidate in target_candidates:
            for consumer in matched_consumers:
                same_machine = (
                    candidate["machine"] == consumer["machine"]
                )
                same_class = (
                    candidate["class"] == consumer["class"]
                )

                common = (
                    candidate["exports"] &
                    consumer["undefined"]
                )

                missing_from_candidate = (
                    consumer["undefined"] -
                    candidate["exports"]
                )

                candidate_rows.append({
                    "dependency": target,
                    "candidate": candidate["path"],
                    "consumer": consumer["path"],
                    "candidate_machine": candidate["machine"],
                    "consumer_machine": consumer["machine"],
                    "candidate_class": candidate["class"],
                    "consumer_class": consumer["class"],
                    "architecture_match": same_machine and same_class,
                    "consumer_undefined_count": len(
                        consumer["undefined"]
                    ),
                    "candidate_export_count": len(
                        candidate["exports"]
                    ),
                    "symbol_name_overlap_count": len(common),
                    "overlap_examples": sorted(common)[:100],
                    "unmatched_consumer_symbol_count": len(
                        missing_from_candidate
                    ),
                    "unmatched_examples": sorted(
                        missing_from_candidate
                    )[:100],
                    "candidate_version_requirements":
                        candidate["version_info"]["requirements"],
                    "candidate_version_definitions":
                        candidate["version_info"]["definitions"],
                    "consumer_version_requirements":
                        consumer["version_info"]["requirements"],
                    "consumer_version_definitions":
                        consumer["version_info"]["definitions"],
                    "candidate_sha256": candidate["sha256"]
                })

        for consumer in matched_consumers:
            consumer_results.append({
                "dependency": target,
                "consumer": consumer["path"],
                "machine": consumer["machine"],
                "class": consumer["class"],
                "needed": consumer["needed"],
                "undefined_count": len(consumer["undefined"]),
                "undefined_symbols": sorted(
                    consumer["undefined"]
                ),
                "version_requirements":
                    consumer["version_info"]["requirements"]
            })

        if not target_candidates:
            status = "NO_CANDIDATE"
        elif not matched_consumers:
            status = "CANDIDATE_NO_CONSUMER_MATCH"
        elif any(x["architecture_match"] for x in candidate_rows):
            status = "ARCH_MATCH_SYMBOL_REVIEW_REQUIRED"
        else:
            status = "ARCH_MISMATCH"

        dependency_results.append({
            "dependency": target,
            "candidate_count": len(target_candidates),
            "consumer_count": len(matched_consumers),
            "status": status,
            "candidate_comparisons": candidate_rows
        })

    result = {
        "task": "OneUI ELF compatibility audit",
        "target_count": len(TARGETS),
        "candidate_files_found": len(candidate_paths),
        "candidate_elf_parsed": len(candidates),
        "consumer_files_found": len(consumer_paths),
        "consumer_elf_parsed": len(consumers),
        "rejected_files": rejected,
        "dependencies": dependency_results,
        "consumer_details": consumer_results,
        "safety": {
            "original_images_modified": False,
            "original_components_modified": False,
            "compatibility_claimed": False
        }
    }

    def json_default(value):
        if isinstance(value, set):
            return sorted(value)
        return str(value)

    json_path = out / "ELF_COMPATIBILITY.json"
    json_path.write_text(
        json.dumps(
            result,
            ensure_ascii=False,
            indent=2,
            default=json_default
        ),
        encoding="utf-8"
    )

    csv_path = out / "ELF_COMPATIBILITY.csv"

    with csv_path.open("w", newline="", encoding="utf-8") as f:
        fields = [
            "dependency",
            "candidate",
            "consumer",
            "candidate_machine",
            "consumer_machine",
            "candidate_class",
            "consumer_class",
            "architecture_match",
            "consumer_undefined_count",
            "candidate_export_count",
            "symbol_name_overlap_count",
            "unmatched_consumer_symbol_count",
            "candidate_sha256"
        ]

        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()

        for dependency in dependency_results:
            for row in dependency["candidate_comparisons"]:
                writer.writerow({
                    key: row.get(key, "")
                    for key in fields
                })

    report = [
        "ONEUI ELF COMPATIBILITY AUDIT",
        f"目标依赖：{len(TARGETS)}",
        f"候选 ELF：{len(candidates)}",
        f"消费者 ELF：{len(consumers)}",
        "",
        "逐项分析："
    ]

    for item in dependency_results:
        report += [
            "",
            item["dependency"],
            f"状态：{item['status']}",
            f"候选数量：{item['candidate_count']}",
            f"消费者数量：{item['consumer_count']}"
        ]

        for row in item["candidate_comparisons"]:
            report.append(
                f"候选：{Path(row['candidate']).name}"
            )
            report.append(
                f"消费者：{Path(row['consumer']).name}"
            )
            report.append(
                f"架构匹配：{row['architecture_match']}"
            )
            report.append(
                f"符号名称重合：{row['symbol_name_overlap_count']}"
            )
            report.append(
                f"消费者未匹配符号数量："
                f"{row['unmatched_consumer_symbol_count']}"
            )

    report += [
        "",
        "重要限制：",
        "1. 符号名称重合不等于动态链接器实际符号绑定成功。",
        "2. 消费者的全部未定义符号不一定由当前候选库提供。",
        "3. 需要结合其他 DT_NEEDED 库、符号版本和链接命名空间验证。",
        "4. 架构匹配不代表 Android API、HAL 或运行时兼容。",
        "5. 本程序不执行组件替换，不修改任何镜像。"
    ]

    report_path = out / "ELF_COMPATIBILITY_REPORT.txt"
    report_path.write_text(
        "\n".join(report) + "\n",
        encoding="utf-8"
    )

    print("\n========== 兼容性分析汇总 ==========")
    print(f"[目标] {len(TARGETS)}")
    print(f"[候选 ELF] {len(candidates)}")
    print(f"[消费者 ELF] {len(consumers)}")

    for item in dependency_results:
        print(
            f"[结果] {item['dependency']} | "
            f"{item['status']} | "
            f"候选 {item['candidate_count']} | "
            f"消费者 {item['consumer_count']}"
        )

    print(f"[JSON] {json_path}")
    print(f"[CSV] {csv_path}")
    print(f"[报告] {report_path}")
    print(f"[目录] {out}")
    print("[安全] 原始镜像及组件未修改")

if __name__ == "__main__":
    main()
