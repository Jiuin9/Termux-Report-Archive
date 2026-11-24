import os, re, json, csv, time, shutil, hashlib, subprocess, stat
from pathlib import Path

H = Path.home()
DEBUGFS = shutil.which("debugfs")
READELF = shutil.which("readelf")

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

SOURCES = {
    "PE12_SYSTEM": (
        H / "pe12_unified_runs/20261125_010510_417686/system.img",
        [
            "/system/lib", "/system/lib64",
            "/system_ext/lib", "/system_ext/lib64",
            "/product/lib", "/product/lib64",
            "/odm/lib", "/odm/lib64",
            "/vendor/lib", "/vendor/lib64"
        ]
    ),
    "PE12_VENDOR": (
        H / "pe12_unified_runs/20261125_011624_565459/vendor.img",
        [
            "/lib", "/lib64",
            "/odm/lib", "/odm/lib64",
            "/vendor/lib", "/vendor/lib64"
        ]
    ),
    "H2OS_VENDOR": (
        H / "h2os_vendor.ulos18/vendor.img",
        [
            "/lib", "/lib64",
            "/odm/lib", "/odm/lib64",
            "/vendor/lib", "/vendor/lib64"
        ]
    )
}

def run(args, timeout=90):
    try:
        p = subprocess.run(
            args, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True,
            errors="replace", timeout=timeout
        )
        return p.returncode, p.stdout
    except Exception as e:
        return 99, str(e)

def digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1024 * 1024), b""):
            h.update(b)
    return h.hexdigest()

def parse_listing(output):
    found = []
    for line in output.splitlines():
        line = line.strip()
        if not line.startswith("/"):
            continue
        parts = line.split("/")
        if len(parts) < 6:
            continue
        try:
            inode = int(parts[1])
            mode = int(parts[2], 8)
            name = parts[5]
        except (ValueError, IndexError):
            continue
        if not name or name in (".", ".."):
            continue
        found.append({
            "inode": inode,
            "name": name,
            "is_dir": stat.S_ISDIR(mode)
        })
    return found

def inspect_elf(path):
    rc, output = run([READELF, "-h", str(path)])
    if rc:
        return None
    machine = ""
    for line in output.splitlines():
        if "Machine:" in line:
            machine = line.split("Machine:", 1)[1].strip()
            break
    if not machine:
        return None
    _, dyn = run([READELF, "-d", str(path)])
    soname = ""
    needed = []
    for line in dyn.splitlines():
        m = re.search(r"\[(.*?)\]", line)
        if not m:
            continue
        if "(SONAME)" in line:
            soname = m.group(1)
        elif "(NEEDED)" in line:
            needed.append(m.group(1))
    return {"machine": machine, "soname": soname, "needed": needed}

def query_directory(image, directory, out, source):
    rc, output = run([
        DEBUGFS, "-R", f"ls -p {directory}", str(image)
    ])
    entries = parse_listing(output)
    matches = []
    errors = []

    if not entries:
        errors.append({
            "directory": directory,
            "return_code": rc,
            "output": output[:1200]
        })
        return matches, errors, 0

    for entry in entries:
        name = entry["name"]
        if name not in TARGETS or entry["is_dir"]:
            continue

        image_path = directory.rstrip("/") + "/" + name
        dest_dir = out / "extracted" / source
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = dest_dir / (str(entry["inode"]) + "_" + name)

        rc2, dump_output = run([
            DEBUGFS, "-R",
            f"dump -p {image_path} {dest}",
            str(image)
        ])

        if rc2 != 0 or not dest.is_file() or dest.stat().st_size == 0:
            errors.append({
                "directory": directory,
                "file": image_path,
                "error": dump_output[:1000]
            })
            continue

        info = inspect_elf(dest)
        if not info:
            errors.append({
                "file": image_path,
                "error": "提取成功，但不是可识别的 ELF"
            })
            dest.unlink(missing_ok=True)
            continue

        item = {
            "dependency": name,
            "source": source,
            "image_path": image_path,
            "inode": entry["inode"],
            "machine": info["machine"],
            "soname": info["soname"],
            "needed": info["needed"],
            "size": dest.stat().st_size,
            "sha256": digest(dest),
            "local_path": str(dest)
        }
        matches.append(item)
        print(f"[命中] {source} | {name} | {info['machine']} | {image_path}")

    return matches, errors, len(entries)

def main():
    if not DEBUGFS or not READELF:
        raise RuntimeError("缺少 debugfs/readelf，停止")

    stamp = time.strftime("%Y%m%d_%H%M%S")
    out = H / f"ONEUI_TARGETED_QUERY_{stamp}"
    out.mkdir(parents=True)

    all_matches = []
    source_results = []

    print("[任务] 15项原生依赖定向查询")
    print("[模式] 只查询固定原生库目录，不递归扫描整个镜像")
    print("[安全] 不挂载、不修改、不刷写镜像")

    for source, (image, directories) in SOURCES.items():
        print(f"\n[镜像] {source}")
        if not image.is_file():
            source_results.append({
                "source": source,
                "status": "IMAGE_MISSING",
                "matches": [],
                "errors": []
            })
            print("[错误] 镜像不存在")
            continue

        matches = []
        errors = []
        queried = 0
        entry_count = 0

        for directory in directories:
            queried += 1
            items, errs, count = query_directory(
                image, directory, out, source
            )
            matches.extend(items)
            errors.extend(errs)
            entry_count += count

        all_matches.extend(matches)
        status = "QUERY_ERRORS" if errors else "QUERIED"
        source_results.append({
            "source": source,
            "status": status,
            "queried_directories": queried,
            "directory_entries": entry_count,
            "matches": matches,
            "errors": errors
        })
        print(
            f"[结果] {source}：查询目录 {queried}，"
            f"目录记录 {entry_count}，命中 {len(matches)}，"
            f"异常 {len(errors)}"
        )

    by_target = {
        name: [
            item for item in all_matches
            if item["dependency"] == name
        ]
        for name in sorted(TARGETS)
    }

    summary = {
        "target_count": len(TARGETS),
        "matched_target_count": sum(bool(v) for v in by_target.values()),
        "matched_file_count": len(all_matches),
        "unmatched_targets": [
            name for name, items in by_target.items() if not items
        ],
        "sources": source_results,
        "samsung_previous_result": {
            "status": "NOT_RESCANNED",
            "previous_exact_matches": 0
        },
        "original_images_modified": False,
        "compatibility_verified": False
    }

    (out / "TARGETED_QUERY.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2),
        encoding="utf-8"
    )

    with (out / "TARGETED_QUERY.csv").open(
        "w", newline="", encoding="utf-8"
    ) as f:
        w = csv.writer(f)
        w.writerow([
            "dependency", "source", "machine", "soname",
            "image_path", "size", "sha256", "local_path"
        ])
        for item in all_matches:
            w.writerow([
                item["dependency"], item["source"],
                item["machine"], item["soname"],
                item["image_path"], item["size"],
                item["sha256"], item["local_path"]
            ])

    report = [
        "ONEUI TARGETED COMPONENT QUERY",
        f"目标数量：{len(TARGETS)}",
        f"命中种类：{summary['matched_target_count']}",
        f"命中文件：{len(all_matches)}",
        ""
    ]
    for name, items in by_target.items():
        report.append(name)
        if not items:
            report.append("  本次定向目录未命中")
        for item in items:
            report.append(
                f"  {item['source']} | {item['machine']} | "
                f"{item['image_path']} | {item['sha256']}"
            )
    for result in source_results:
        report.append("")
        report.append(
            f"{result['source']} 状态：{result['status']}"
        )
        for error in result["errors"]:
            report.append(
                f"  查询异常：{json.dumps(error, ensure_ascii=False)}"
            )
    report += [
        "",
        "注意：未命中只代表本次定向目录未找到，不代表整个镜像不存在。",
        "文件命中不代表 ABI、符号及运行时兼容性已经通过验证。",
        "原始镜像未修改。"
    ]
    (out / "TARGETED_QUERY_REPORT.txt").write_text(
        "\n".join(report) + "\n", encoding="utf-8"
    )

    print("\n========== 定向查询汇总 ==========")
    print(f"[目标] {len(TARGETS)}")
    print(f"[命中种类] {summary['matched_target_count']}")
    print(f"[命中文件] {len(all_matches)}")
    print(f"[结果目录] {out}")
    print("[安全] 原始镜像未修改")

if __name__ == "__main__":
    main()
