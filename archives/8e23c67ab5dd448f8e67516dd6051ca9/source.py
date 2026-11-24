#!/data/data/com.termux/files/usr/bin/python3
import os
import re
import sys
import csv
import json
import shutil
import hashlib
import subprocess
from pathlib import Path
from collections import defaultdict

BASE = Path.home()
SOURCE = BASE / "ONEUI_ELF_COMPATIBILITY_FIXED_20261125_030211"
INPUT = SOURCE / "ELF_COMPATIBILITY.json"

def stop(msg):
    print("[安全停止] " + str(msg))
    raise SystemExit(1)

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()

def find_readelf():
    names = [
        "llvm-readelf",
        "readelf",
        str(Path(os.environ.get("PREFIX", "/data/data/com.termux/files/usr")) / "bin/llvm-readelf"),
        str(Path(os.environ.get("PREFIX", "/data/data/com.termux/files/usr")) / "bin/readelf"),
    ]
    for name in names:
        p = shutil.which(name) if "/" not in name else name
        if p and Path(p).is_file():
            return p
    stop("未找到 readelf / llvm-readelf；不自动安装软件")

def run_readelf(tool, path):
    cmd = [
        tool, "-h", "-d", "-W", "--dyn-syms", "-V", str(path)
    ]
    p = subprocess.run(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, errors="replace"
    )
    if p.returncode != 0:
        raise RuntimeError(p.stderr.strip() or "readelf执行失败")
    return p.stdout

def split_symbol(raw):
    raw = re.sub(r"\s+\(\d+\)$", "", raw.strip())
    if not raw or raw == "0":
        return None, None
    if "@@" in raw:
        name, version = raw.split("@@", 1)
        return name, version
    if "@" in raw:
        name, version = raw.split("@", 1)
        return name, version
    return raw, None

def parse_elf(tool, path):
    text = run_readelf(tool, path)

    cls = re.search(r"^\s*Class:\s*(.+)$", text, re.M)
    machine = re.search(r"^\s*Machine:\s*(.+)$", text, re.M)

    if not cls or not machine:
        raise RuntimeError("无法解析 ELF Header")

    soname = None
    needed = []

    for line in text.splitlines():
        m = re.search(r"\(NEEDED\).*Shared library: \[(.*?)\]", line)
        if m:
            needed.append(m.group(1))
        m = re.search(r"\(SONAME\).*Library soname: \[(.*?)\]", line)
        if m:
            soname = m.group(1)

    imports = {}
    exports = {}

    for line in text.splitlines():
        m = re.match(
            r"^\s*\d+:\s+[0-9a-fA-F]+\s+\d+\s+"
            r"(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s*(.*)$",
            line
        )
        if not m:
            continue

        typ, bind, visibility, ndx, raw_name = m.groups()
        name, version = split_symbol(raw_name)

        if not name or bind == "LOCAL":
            continue

        item = {
            "name": name,
            "version": version,
            "type": typ,
            "bind": bind,
            "visibility": visibility,
            "raw": raw_name.strip()
        }

        if ndx == "UND":
            imports[name + ("@" + version if version else "")] = item
        elif visibility in ("DEFAULT", "PROTECTED") and bind in ("GLOBAL", "WEAK", "GNU_UNIQUE"):
            exports[name + ("@" + version if version else "")] = item

    return {
        "path": str(path),
        "sha256": sha256(path),
        "class": cls.group(1).strip(),
        "machine": machine.group(1).strip(),
        "arch_key": (cls.group(1).strip(), machine.group(1).strip()),
        "soname": soname,
        "needed": sorted(set(needed)),
        "imports": imports,
        "exports": exports
    }

def symbol_match(imp, exports):
    same_name = [
        x for x in exports.values()
        if x["name"] == imp["name"]
    ]
    if not same_name:
        return False, False

    if imp["version"] is None:
        return True, False

    for exp in same_name:
        if exp["version"] == imp["version"]:
            return True, False

    return False, True

def main():
    print("[任务] OneUI ELF 第二阶段深度兼容性审计")
    print("[模式] 只读；不修改镜像、不复制组件、不刷写设备")

    if not INPUT.is_file():
        stop("找不到上一阶段 ELF_COMPATIBILITY.json：" + str(INPUT))

    data = json.loads(INPUT.read_text(encoding="utf-8"))
    deps = data.get("dependencies", [])
    if len(deps) != 15:
        stop("输入报告依赖数量异常")

    tool = find_readelf()
    print("[工具] " + tool)

    candidate_paths = {}
    consumer_paths = {}

    for dep in deps:
        for pair in dep.get("comparisons", []):
            c = pair.get("candidate")
            u = pair.get("consumer")
            if c:
                candidate_paths[str(Path(c))] = Path(c)
            if u:
                consumer_paths[str(Path(u))] = Path(u)

    if not candidate_paths or not consumer_paths:
        stop("输入报告中没有找到候选 ELF 或消费者 ELF")

    print("[输入] 候选文件：", len(candidate_paths))
    print("[输入] 消费者文件：", len(consumer_paths))

    parsed = {}
    failures = []

    all_paths = list(candidate_paths.values()) + list(consumer_paths.values())
    unique_paths = list(dict.fromkeys(all_paths))

    for i, path in enumerate(unique_paths, 1):
        if not path.is_file():
            failures.append({"path": str(path), "error": "文件不存在"})
            continue
        try:
            parsed[str(path)] = parse_elf(tool, path)
        except Exception as e:
            failures.append({"path": str(path), "error": str(e)})

        if i % 5 == 0 or i == len(unique_paths):
            print("[解析] {}/{}".format(i, len(unique_paths)))

    if failures:
        print("[警告] ELF解析失败：", len(failures))
        for x in failures:
            print("  ", x["path"], x["error"])

    candidate_index = defaultdict(list)
    for p in candidate_paths:
        if p in parsed:
            candidate_index[Path(p).name].append(parsed[p])

    results = []
    dependency_summary = []

    for dep in deps:
        depname = dep["dependency"]
        pairs = dep.get("comparisons", [])
        dep_rows = []

        for pair in pairs:
            cp = str(Path(pair["candidate"]))
            up = str(Path(pair["consumer"]))

            cand = parsed.get(cp)
            cons = parsed.get(up)

            if not cand or not cons:
                continue

            imports = list(cons["imports"].values())
            exports = list(cand["exports"].values())

            matched = 0
            version_mismatch = 0
            unresolved = []

            for imp in imports:
                ok, version_bad = symbol_match(imp, cand["exports"])
                if ok:
                    matched += 1
                else:
                    unresolved.append(imp["raw"])
                    if version_bad:
                        version_mismatch += 1

            arch_match = cand["arch_key"] == cons["arch_key"]
            candidate_needed = cand["needed"]
            consumer_needed = cons["needed"]

            pool_names = set(candidate_index.keys())
            needed_in_pool = [
                x for x in candidate_needed if x in pool_names
            ]
            needed_outside_pool = [
                x for x in candidate_needed if x not in pool_names
            ]

            if not arch_match:
                status = "ARCH_MISMATCH"
            elif not imports:
                status = "NO_DYNAMIC_IMPORTS_REVIEW"
            elif matched == len(imports):
                status = "ALL_IMPORTS_MATCH_CANDIDATE_ONLY"
            elif matched > 0:
                status = "PARTIAL_SYMBOL_MATCH"
            else:
                status = "ZERO_SYMBOL_MATCH"

            row = {
                "dependency": depname,
                "candidate": cp,
                "consumer": up,
                "status": status,
                "architecture_match": arch_match,
                "candidate_class": cand["class"],
                "candidate_machine": cand["machine"],
                "consumer_class": cons["class"],
                "consumer_machine": cons["machine"],
                "candidate_sha256": cand["sha256"],
                "consumer_sha256": cons["sha256"],
                "candidate_soname": cand["soname"],
                "candidate_needed": candidate_needed,
                "consumer_needed": consumer_needed,
                "candidate_needed_in_candidate_pool": needed_in_pool,
                "candidate_needed_outside_candidate_pool": needed_outside_pool,
                "consumer_import_count": len(imports),
                "candidate_export_count": len(exports),
                "matched_symbol_count": matched,
                "unmatched_symbol_count": len(unresolved),
                "version_mismatch_count": version_mismatch,
                "unmatched_symbols": unresolved
            }

            results.append(row)
            dep_rows.append(row)

        dependency_summary.append({
            "dependency": depname,
            "previous_status": dep.get("status"),
            "candidate_count": dep.get("candidate_count", 0),
            "consumer_count": dep.get("resolved_consumer_count", 0),
            "deep_comparison_count": len(dep_rows),
            "statuses": dict(
                (s, sum(1 for x in dep_rows if x["status"] == s))
                for s in sorted(set(x["status"] for x in dep_rows))
            )
        })

    out = BASE / "ONEUI_ELF_DEEP_AUDIT_20261125"
    if out.exists():
        import datetime
        out = BASE / ("ONEUI_ELF_DEEP_AUDIT_" +
                      datetime.datetime.now().strftime("%Y%m%d_%H%M%S"))
    out.mkdir(parents=True)

    report = {
        "task": "OneUI ELF deep compatibility audit",
        "read_only": True,
        "input_report": str(INPUT),
        "readelf": tool,
        "target_count": len(deps),
        "candidate_files": len(candidate_paths),
        "consumer_files": len(consumer_paths),
        "parsed_elf_count": len(parsed),
        "parse_failures": failures,
        "comparison_count": len(results),
        "dependencies": dependency_summary,
        "comparisons": results,
        "limitations": [
            "单个候选库满足消费者全部导入符号，不代表完整动态链接成功。",
            "未在候选文件池找到的 DT_NEEDED 不代表系统中不存在。",
            "未执行 Android linker、HAL、VINTF 或设备运行时测试。",
            "符号版本按动态符号表名称进行初步核对。",
            "本次不修改、不复制、不替换任何组件。"
        ]
    }

    jp = out / "ELF_DEEP_AUDIT.json"
    cp = out / "ELF_DEEP_AUDIT.csv"
    tp = out / "ELF_DEEP_AUDIT_REPORT.txt"

    jp.write_text(
        json.dumps(report, ensure_ascii=False, indent=2),
        encoding="utf-8"
    )

    fields = [
        "dependency", "status", "architecture_match",
        "candidate", "consumer",
        "candidate_class", "candidate_machine",
        "consumer_class", "consumer_machine",
        "candidate_soname",
        "consumer_import_count", "candidate_export_count",
        "matched_symbol_count", "unmatched_symbol_count",
        "version_mismatch_count",
        "candidate_needed", "consumer_needed",
        "candidate_needed_in_candidate_pool",
        "candidate_needed_outside_candidate_pool"
    ]

    with cp.open("w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for row in results:
            x = dict(row)
            for k in (
                "candidate_needed", "consumer_needed",
                "candidate_needed_in_candidate_pool",
                "candidate_needed_outside_candidate_pool"
            ):
                x[k] = ";".join(x[k])
            w.writerow(x)

    lines = [
        "OneUI ELF 第二阶段深度兼容性审计",
        "=" * 60,
        "目标依赖：{}".format(len(deps)),
        "候选文件：{}".format(len(candidate_paths)),
        "消费者文件：{}".format(len(consumer_paths)),
        "成功解析 ELF：{}".format(len(parsed)),
        "解析失败：{}".format(len(failures)),
        "比较记录：{}".format(len(results)),
        "",
        "依赖汇总："
    ]

    for x in dependency_summary:
        lines.append(
            "{} | {} | 候选={} | 消费者={} | 比较={}".format(
                x["dependency"], x["previous_status"],
                x["candidate_count"], x["consumer_count"],
                x["deep_comparison_count"]
            )
        )
        lines.append("  深度状态：" + json.dumps(
            x["statuses"], ensure_ascii=False
        ))

    lines += ["", "比较详情："]
    for x in results:
        lines.append("-" * 60)
        lines.append("依赖：" + x["dependency"])
        lines.append("状态：" + x["status"])
        lines.append("候选：" + x["candidate"])
        lines.append("消费者：" + x["consumer"])
        lines.append(
            "架构匹配={} 导入={} 导出={} 匹配={} 未匹配={} 版本不匹配={}".format(
                x["architecture_match"],
                x["consumer_import_count"],
                x["candidate_export_count"],
                x["matched_symbol_count"],
                x["unmatched_symbol_count"],
                x["version_mismatch_count"]
            )
        )
        lines.append("候选 DT_NEEDED：" + ", ".join(x["candidate_needed"]))
        lines.append("消费者 DT_NEEDED：" + ", ".join(x["consumer_needed"]))
        if x["unmatched_symbols"]:
            lines.append("未匹配符号：" + ", ".join(x["unmatched_symbols"][:100]))

    lines += [
        "",
        "限制说明：",
        *report["limitations"],
        "",
        "[安全] 未修改任何原始镜像或组件。"
    ]

    tp.write_text("\n".join(lines), encoding="utf-8")

    print("\n========== 深度审计汇总 ==========")
    print("[目标依赖]", len(deps))
    print("[候选文件]", len(candidate_paths))
    print("[消费者文件]", len(consumer_paths))
    print("[成功解析]", len(parsed))
    print("[解析失败]", len(failures))
    print("[比较记录]", len(results))

    for x in dependency_summary:
        print("[结果]", x["dependency"], x["statuses"])

    print("[报告目录]", out)
    print("[JSON]", jp)
    print("[CSV]", cp)
    print("[TXT]", tp)
    print("[安全] 只读审计完成，未修改原始镜像及组件")

    # 输出报告正文，供 gpt-log 完整归档
    for f in (jp, cp, tp):
        print("\n" + "=" * 70)
        print("[归档报告] " + f.name)
        print("=" * 70)
        print(f.read_text(encoding="utf-8"))

if __name__ == "__main__":
    main()
