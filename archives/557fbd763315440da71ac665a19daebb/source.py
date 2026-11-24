#!/data/data/com.termux/files/usr/bin/python3
# -*- coding: utf-8 -*-

import os, sys, csv, json, glob, hashlib, datetime
from collections import defaultdict

BASE = os.path.expanduser("~/")
SOURCE_JSON = BASE + "ONEUI_ELF_COMPATIBILITY_FIXED_20261125_030211/ELF_COMPATIBILITY.json"
SOURCE_CSV = "/storage/emulated/0/Dumpling_OneUI_Project/_OneUI_Final_Native_HAL/20261121_212547/native_dependencies.csv"
DEEP_DIR = BASE + "ONEUI_ELF_DEEP_AUDIT_FINAL_20261125_031607"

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
    "vendor.qti.latency@2.0.so",
}

def stop(msg):
    print("[安全停止] " + msg)
    sys.exit(2)

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1024 * 1024), b""):
            h.update(b)
    return h.hexdigest()

def main():
    print("================================================")
    print("\033[1;92m执行\033[0m")
    print("================================================")
    print("[安全] 只读兼容性判定；不修改任何镜像或组件")

    if not os.path.isfile(SOURCE_JSON):
        stop("第一阶段 ELF 报告不存在：" + SOURCE_JSON)
    if not os.path.isfile(SOURCE_CSV):
        stop("原始依赖 CSV 不存在：" + SOURCE_CSV)
    if not os.path.isdir(DEEP_DIR):
        stop("本次深度审计目录不存在：" + DEEP_DIR)

    with open(SOURCE_JSON, encoding="utf-8") as f:
        source = json.load(f)

    deps = source.get("dependencies")
    if not isinstance(deps, list) or len(deps) != 15:
        stop("第一阶段报告结构异常，未找到完整15项依赖")

    print("[1/6] 读取15项依赖及80条比较记录")

    comparisons = []
    dep_data = {}
    for d in deps:
        name = d.get("dependency")
        if not name:
            stop("依赖报告缺少 dependency 字段")
        dep_data[name] = d
        rows = d.get("comparisons", [])
        if not isinstance(rows, list):
            stop("比较记录格式异常：" + name)
        for r in rows:
            r = dict(r)
            r["_dependency"] = name
            comparisons.append(r)

    if len(comparisons) != 80:
        stop("比较记录数量异常，预期80，实际%d" % len(comparisons))

    print("[2/6] 读取CSV，核对39条真实依赖关系")
    relations = set()
    consumers = set()
    with open(SOURCE_CSV, encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        required = {"library", "needed", "architecture"}
        if not required.issubset(set(reader.fieldnames or [])):
            stop("CSV列名不符合已确认结构")
        for row in reader:
            needed = (row.get("needed") or "").strip()
            library = (row.get("library") or "").strip()
            arch = (row.get("architecture") or "").strip()
            if needed in TARGETS and library:
                relations.add((library, needed, arch))
                consumers.add(library)

    if len(relations) != 39 or len(consumers) != 19:
        stop("CSV核对失败：关系=%d，消费者=%d" %
             (len(relations), len(consumers)))

    print("[核对] 消费者19个；依赖关系39条")

    print("[3/6] 按依赖汇总候选、架构和符号证据")
    results = []
    for name in sorted(TARGETS):
        d = dep_data.get(name)
        if d is None:
            stop("报告缺少目标依赖：" + name)

        rows = [r for r in comparisons if r["_dependency"] == name]
        candidate_count = int(d.get("candidate_count", 0) or 0)
        matched_arch = [r for r in rows if r.get("architecture_match") is True]
        mismatched_arch = [r for r in rows if r.get("architecture_match") is False]
        unknown_arch = [r for r in rows if r.get("architecture_match") is None]

        overlaps = []
        for r in rows:
            try:
                overlaps.append(int(r.get("symbol_overlap_count", 0) or 0))
            except (TypeError, ValueError):
                overlaps.append(0)

        max_overlap = max(overlaps, default=0)
        total_overlap = sum(overlaps)
        missing_symbols = sum(
            int(r.get("unmatched_symbol_count", 0) or 0)
            for r in rows
        )

        related = sorted({
            (p, a) for p, n, a in relations if n == name
        })
        relation_count = len(related)

        if candidate_count == 0 or not rows:
            verdict = "缺失：当前候选库没有该依赖"
            action = "需要寻找对应版本和架构的原始组件；禁止用同名库直接替代"
            level = "MISSING"
        elif not matched_arch and mismatched_arch:
            verdict = "不兼容：现有候选架构不匹配"
            action = "寻找目标消费者所需架构的构建版本；禁止跨架构替代"
            level = "ARCH_MISMATCH"
        elif matched_arch and max_overlap == 0:
            verdict = "未通过：架构匹配，但没有符号重叠证据"
            action = "核对完整导出符号、版本符号及真实接口；当前候选不可判定为可用"
            level = "NO_SYMBOL_EVIDENCE"
        elif matched_arch:
            verdict = "待适配：存在架构匹配及部分符号重叠"
            action = "继续核对缺失符号、版本节点、接口定义和运行时依赖；不能直接移植"
            level = "PARTIAL_SYMBOLS"
        else:
            verdict = "证据不足：无法确认架构兼容"
            action = "补充 ELF machine、ABI 和符号版本证据"
            level = "INSUFFICIENT"

        results.append({
            "dependency": name,
            "consumer_dependency_relations": relation_count,
            "candidate_count": candidate_count,
            "comparison_count": len(rows),
            "architecture_match_count": len(matched_arch),
            "architecture_mismatch_count": len(mismatched_arch),
            "architecture_unknown_count": len(unknown_arch),
            "max_symbol_overlap": max_overlap,
            "total_symbol_overlap": total_overlap,
            "unmatched_symbol_total": missing_symbols,
            "verdict": verdict,
            "classification": level,
            "required_action": action,
            "comparison_evidence": [
                {
                    "candidate": r.get("candidate"),
                    "consumer": r.get("consumer"),
                    "candidate_machine": r.get("candidate_machine"),
                    "consumer_machine": r.get("consumer_machine"),
                    "architecture_match": r.get("architecture_match"),
                    "candidate_soname": r.get("candidate_soname"),
                    "symbol_overlap_count": r.get("symbol_overlap_count"),
                    "unmatched_symbol_count": r.get("unmatched_symbol_count"),
                    "symbol_overlap_examples": r.get("symbol_overlap_examples", []),
                    "unmatched_symbol_examples": r.get("unmatched_symbol_examples", []),
                    "candidate_version_names": r.get("candidate_version_names", []),
                    "consumer_version_names": r.get("consumer_version_names", [])
                }
                for r in rows
            ]
        })

    print("[4/6] 生成39条消费者依赖关系明细")
    relation_details = []
    for path, needed, arch in sorted(relations):
        d = dep_data[needed]
        rows = [
            r for r in comparisons
            if r["_dependency"] == needed and r.get("consumer") == path
        ]
        if not rows:
            status = "无对应候选比较记录"
        elif any(r.get("architecture_match") is True and
                 int(r.get("symbol_overlap_count", 0) or 0) > 0
                 for r in rows):
            status = "存在部分架构及符号证据，仍需进一步验证"
        elif any(r.get("architecture_match") is True for r in rows):
            status = "架构匹配，但无符号重叠证据"
        else:
            status = "没有架构匹配证据"

        relation_details.append({
            "consumer": path,
            "needed": needed,
            "consumer_architecture": arch,
            "candidate_comparisons": len(rows),
            "assessment": status
        })

    print("[5/6] 统计缺失依赖及整改优先级")
    missing = [x for x in results if x["classification"] == "MISSING"]
    arch_bad = [x for x in results if x["classification"] == "ARCH_MISMATCH"]
    partial = [x for x in results if x["classification"] == "PARTIAL_SYMBOLS"]
    no_symbols = [x for x in results if x["classification"] == "NO_SYMBOL_EVIDENCE"]

    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    outdir = os.path.expanduser("~/ONEUI_ELF_FINAL_VERDICT_" + stamp)
    os.makedirs(outdir, exist_ok=False)

    report = {
        "task": "OneUI ELF dependency final compatibility verdict",
        "generated_at": datetime.datetime.now().astimezone().isoformat(),
        "source_report": SOURCE_JSON,
        "source_csv": SOURCE_CSV,
        "deep_audit_directory": DEEP_DIR,
        "input_sha256": {
            "source_json": sha256(SOURCE_JSON),
            "source_csv": sha256(SOURCE_CSV)
        },
        "verified_counts": {
            "target_dependencies": len(results),
            "unique_consumers": len(consumers),
            "consumer_dependency_relations": len(relations),
            "candidate_comparisons": len(comparisons)
        },
        "summary": {
            "missing_dependencies": len(missing),
            "architecture_mismatch_dependencies": len(arch_bad),
            "partial_symbol_evidence_dependencies": len(partial),
            "zero_symbol_overlap_dependencies": len(no_symbols),
            "directly_confirmed_compatible_dependencies": 0
        },
        "dependency_verdicts": results,
        "consumer_dependency_details": relation_details,
        "safety": {
            "images_modified": False,
            "ota_modified": False,
            "components_copied_or_replaced": False,
            "mount_performed": False,
            "compatibility_claim": "No dependency is declared directly compatible from these static comparisons."
        }
    }

    json_path = os.path.join(outdir, "FINAL_COMPATIBILITY_VERDICT.json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)

    csv_path = os.path.join(outdir, "DEPENDENCY_REMEDIATION.csv")
    with open(csv_path, "w", encoding="utf-8-sig", newline="") as f:
        fields = [
            "dependency", "consumer_dependency_relations", "candidate_count",
            "comparison_count", "architecture_match_count",
            "architecture_mismatch_count", "max_symbol_overlap",
            "unmatched_symbol_total", "classification", "verdict",
            "required_action"
        ]
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        for item in results:
            w.writerow({k: item.get(k) for k in fields})

    txt_path = os.path.join(outdir, "FINAL_RESULT.txt")
    with open(txt_path, "w", encoding="utf-8") as f:
        f.write("ONEUI ELF 最终兼容性判定\n")
        f.write("=" * 60 + "\n")
        f.write("消费者：19/19\n依赖关系：39\n候选比较：80\n")
        f.write("缺失依赖项：%d\n架构不匹配依赖项：%d\n" %
                (len(missing), len(arch_bad)))
        f.write("部分符号证据：%d\n零符号重叠：%d\n" %
                (len(partial), len(no_symbols)))
        f.write("\n逐项判定：\n")
        for x in results:
            f.write("\n[%s] %s\n" % (x["classification"], x["dependency"]))
            f.write("关系数：%d；候选：%d；比较：%d\n" %
                    (x["consumer_dependency_relations"],
                     x["candidate_count"], x["comparison_count"]))
            f.write("架构匹配：%d；最大符号重叠：%d；未匹配符号总数：%d\n" %
                    (x["architecture_match_count"], x["max_symbol_overlap"],
                     x["unmatched_symbol_total"]))
            f.write("结论：%s\n整改：%s\n" %
                    (x["verdict"], x["required_action"]))

        f.write("\n\n安全声明：只读分析，未修改镜像、OTA或系统组件。\n")
        f.write("静态符号比较不能单独证明运行时兼容。\n")

    manifest = {}
    for p in (json_path, csv_path, txt_path):
        manifest[os.path.basename(p)] = {
            "size": os.path.getsize(p),
            "sha256": sha256(p)
        }

    with open(os.path.join(outdir, "SHA256_MANIFEST.json"),
              "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)

    print("[6/6] 最终报告生成完成")
    print("================================================")
    print("[结果] 依赖项：15")
    print("[结果] 消费者：19")
    print("[结果] 依赖关系：39")
    print("[结果] 候选比较：80")
    print("[结果] 无候选依赖项：%d" % len(missing))
    print("[结果] 架构不匹配依赖项：%d" % len(arch_bad))
    print("[结果] 部分符号证据依赖项：%d" % len(partial))
    print("[结果] 零符号重叠依赖项：%d" % len(no_symbols))
    print("[结论] 当前没有任何依赖可仅凭现有静态证据确认直接兼容")
    print("[输出] " + outdir)
    print("[文件] FINAL_COMPATIBILITY_VERDICT.json")
    print("[文件] DEPENDENCY_REMEDIATION.csv")
    print("[文件] FINAL_RESULT.txt")
    print("[安全] 原始镜像、OTA及组件未修改")
    print("================================================")

if __name__ == "__main__":
    main()
