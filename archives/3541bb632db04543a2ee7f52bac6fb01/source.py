#!/data/data/com.termux/files/usr/bin/python3
# -*- coding: utf-8 -*-

import os, json, re, shutil, subprocess, datetime, hashlib

INPUT = os.path.expanduser(
    "~/ONEUI_CRYPTO_ALIAS_VERIFY_20261125_033248/CRYPTO_ALIAS_VERIFICATION.json"
)

def stop(msg):
    print("[安全停止] " + msg)
    raise SystemExit(2)

def run(tool, flag, path):
    try:
        p = subprocess.run(
            [tool, flag, path],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            timeout=30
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

def version_needs(text, target):
    result = []
    current_file = None

    for line in text.splitlines():
        m = re.search(r"\bFile:\s*(\S+)", line)
        if m:
            current_file = m.group(1)

        if current_file == target:
            n = re.search(r"\bName:\s*(\S+)", line)
            if n:
                result.append(n.group(1))

    return sorted(set(result))

def version_definitions(text):
    result = []
    active = False

    for line in text.splitlines():
        if "Version definition section" in line:
            active = True
            continue
        if "Version needs section" in line:
            active = False
        if active:
            m = re.search(r"\bName:\s*(\S+)", line)
            if m:
                result.append(m.group(1))

    return sorted(set(result))

def main():
    print("================================================")
    print("\033[1;92m执行\033[0m")
    print("================================================")
    print("[安全] 只读 ELF 版本审计，不修改任何组件")

    if not os.path.isfile(INPUT):
        stop("上一阶段比较报告不存在")

    tool = shutil.which("llvm-readelf") or shutil.which("readelf")
    if not tool:
        stop("找不到 readelf")

    with open(INPUT, encoding="utf-8") as f:
        data = json.load(f)

    consumers = data.get("consumers", [])
    candidates = data.get("candidates", [])

    if len(consumers) != 1 or len(candidates) != 3:
        stop("输入数量异常，预期1个消费者和3个候选")

    consumer = consumers[0]["path"]
    if not os.path.isfile(consumer):
        stop("消费者文件不存在")

    valid_candidates = [
        x for x in candidates
        if os.path.isfile(x["path"])
    ]
    if len(valid_candidates) != 3:
        stop("候选文件不完整")

    print("[1/4] 检查消费者对目标 SONAME 的版本需求")
    vneed_text = run(tool, "--version-info", consumer)
    needed_versions = version_needs(
        vneed_text, "libcrypto_boring.so"
    )

    if not vneed_text:
        stop("无法读取消费者 ELF 版本信息")

    print("[消费者] libcrypto_boring.so 版本需求：%d" %
          len(needed_versions))

    print("[2/4] 检查三个候选库的版本定义")
    results = []

    for item in valid_candidates:
        path = item["path"]
        dynamic = run(tool, "-d", path)
        version_text = run(tool, "--version-info", path)
        header = run(tool, "-h", path)

        soname_match = re.search(
            r"\(SONAME\).*?\[(.*?)\]", dynamic
        )
        soname = soname_match.group(1) if soname_match else ""

        machine_match = re.search(r"Machine:\s*(.+)", header)
        machine = machine_match.group(1).strip() if machine_match else ""

        definitions = version_definitions(version_text)
        exports = set()

        symbols = run(tool, "-Ws", path)
        for line in symbols.splitlines():
            p = line.split()
            if len(p) >= 8 and p[6] != "UND":
                if p[4] in ("GLOBAL", "WEAK"):
                    exports.add(p[7])

        missing_versions = sorted(
            set(needed_versions) - set(definitions)
        )
        matching_versions = sorted(
            set(needed_versions) & set(definitions)
        )

        results.append({
            "path": path,
            "sha256": sha(path),
            "original_architecture_match": item.get(
                "architecture_match"
            ),
            "machine": machine,
            "soname": soname,
            "version_definition_count": len(definitions),
            "version_definitions": definitions,
            "required_version_matches": matching_versions,
            "required_version_missing": missing_versions,
            "version_information_available": bool(version_text),
            "exported_symbol_count": len(exports),
            "exported_symbol_examples": sorted(exports)[:80]
        })

    print("[3/4] 生成版本兼容性判定")

    for r in results:
        if r["original_architecture_match"] is not True:
            r["verdict"] = "REJECT_ARCHITECTURE"
        elif not r["version_information_available"]:
            r["verdict"] = "INSUFFICIENT_VERSION_EVIDENCE"
        elif r["required_version_missing"]:
            r["verdict"] = "VERSION_REQUIREMENTS_UNSATISFIED"
        elif needed_versions:
            r["verdict"] = "VERSION_NAMES_MATCH_REQUIRES_SYMBOL_LEVEL_CHECK"
        else:
            r["verdict"] = "NO_VERSIONED_REQUIREMENTS_FOUND"

    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    out = os.path.expanduser("~/ONEUI_CRYPTO_VERSION_AUDIT_" + stamp)
    os.makedirs(out, exist_ok=False)

    report = {
        "task": "libcrypto_boring version compatibility audit",
        "consumer": consumer,
        "consumer_sha256": sha(consumer),
        "required_version_names": needed_versions,
        "candidate_results": results,
        "conclusion": (
            "Version-name matching is necessary evidence, not proof "
            "of runtime compatibility. Unversioned symbol ownership "
            "and transitive dependencies still require verification."
        ),
        "safety": {
            "images_modified": False,
            "components_modified": False,
            "files_replaced": False
        }
    }

    jp = os.path.join(out, "CRYPTO_VERSION_AUDIT.json")
    with open(jp, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)

    tp = os.path.join(out, "CRYPTO_VERSION_RESULT.txt")
    with open(tp, "w", encoding="utf-8") as f:
        f.write("libcrypto_boring ELF 版本兼容性审计\n")
        f.write("=" * 60 + "\n")
        f.write("消费者：" + consumer + "\n")
        f.write("目标版本需求数：%d\n" % len(needed_versions))
        for v in needed_versions:
            f.write("  " + v + "\n")

        for r in results:
            f.write("\n候选：" + r["path"] + "\n")
            f.write("SONAME：" + r["soname"] + "\n")
            f.write("Machine：" + r["machine"] + "\n")
            f.write("判定：" + r["verdict"] + "\n")
            f.write("满足版本数：%d\n" %
                    len(r["required_version_matches"]))
            f.write("缺失版本数：%d\n" %
                    len(r["required_version_missing"]))
            for v in r["required_version_missing"]:
                f.write("缺失版本：" + v + "\n")

    print("[4/4] 审计完成")
    print("[消费者] 版本需求：%d" % len(needed_versions))

    for r in results:
        print("[%s] SONAME=%s 匹配版本=%d 缺失版本=%d" % (
            r["verdict"], r["soname"],
            len(r["required_version_matches"]),
            len(r["required_version_missing"])
        ))

    print("[输出] " + out)
    print("[文件] CRYPTO_VERSION_AUDIT.json")
    print("[文件] CRYPTO_VERSION_RESULT.txt")
    print("[安全] 未修改原始文件")
    print("================================================")

if __name__ == "__main__":
    main()
