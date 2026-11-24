import os, re, csv, json, time, shutil, hashlib, subprocess
from pathlib import Path

H = Path.home()
ROOT = Path("/storage/emulated/0/Dumpling_OneUI_Project")
NATIVE = ROOT / "_OneUI_Final_Native_HAL/20261121_212547"
SAMSUNG = NATIVE / "work/extract_0"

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
    "vendor.qti.latency@2.0.so"
]

SOURCES = {
    "Samsung": ("dir", SAMSUNG),
    "PE12_SYSTEM": ("image", H / "pe12_unified_runs/20261125_010510_417686/system.img"),
    "PE12_VENDOR": ("image", H / "pe12_unified_runs/20261125_011624_565459/vendor.img"),
    "H2OS_VENDOR": ("image", H / "h2os_vendor.ulos18/vendor.img")
}

DEBUGFS = shutil.which("debugfs")
READELF = shutil.which("readelf")

def run(args, timeout=180):
    try:
        p = subprocess.run(
            args, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True,
            errors="replace", timeout=timeout
        )
        return p.returncode, p.stdout
    except Exception as e:
        return 99, str(e)

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1024 * 1024), b""):
            h.update(b)
    return h.hexdigest()

def elf_info(path):
    rc, hdr = run([READELF, "-h", str(path)])
    if rc:
        return None

    machine = ""
    for line in hdr.splitlines():
        if "Machine:" in line:
            machine = line.split("Machine:", 1)[1].strip()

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

    return {
        "machine": machine,
        "soname": soname,
        "needed": needed
    }

def parse_entries(output):
    entries = []
    for line in output.splitlines():
        line = line.strip()
        m = re.match(
            r"^/(\d+)/([0-7]{6})/(\d+)/(\d+)/(.*)$",
            line
        )
        if not m:
            continue
        inode, mode, uid, gid, name = m.groups()
        name = name.strip()
        if name and name not in (".", ".."):
            entries.append({
                "inode": int(inode),
                "mode": mode,
                "name": name
            })
    return entries

def inode_path(image, inode):
    rc, output = run([
        DEBUGFS, "-R", f"ncheck {inode}", str(image)
    ], timeout=30)

    for line in output.splitlines():
        m = re.match(r"^\s*" + str(inode) + r"\s+(/.*)$", line)
        if m:
            return m.group(1).strip()
    return None

def inspect_image(name, image, out):
    print(f"[索引] {name}", flush=True)

    rc, listing = run([
        DEBUGFS, "-R", "ls -p -r /", str(image)
    ], timeout=300)

    raw = out / f"{name}_recursive_listing.txt"
    raw.write_text(listing, encoding="utf-8")

    entries = parse_entries(listing)

    if not entries:
        print(f"[错误] {name}：递归目录输出无法解析")
        print(f"[诊断] 原始目录输出：{raw}")
        return {
            "source": name,
            "status": "INDEX_FAILED",
            "return_code": rc,
            "parsed_entries": 0,
            "matches": []
        }

    found = []
    for entry in entries:
        if entry["name"] not in TARGETS:
            continue

        path = inode_path(image, entry["inode"])
        if not path:
            continue

        dest = out / "extracted" / name / entry["name"]
        dest.parent.mkdir(parents=True, exist_ok=True)

        rc2, output = run([
            DEBUGFS, "-R",
            f"dump -p {path} {dest}",
            str(image)
        ], timeout=90)

        if not dest.is_file() or dest.stat().st_size == 0:
            continue

        info = elf_info(dest)
        if not info:
            dest.unlink()
            continue

        found.append({
            "dependency": entry["name"],
            "source": name,
            "image_path": path,
            "inode": entry["inode"],
            "machine": info["machine"],
            "soname": info["soname"],
            "needed": info["needed"],
            "size": dest.stat().st_size,
            "sha256": sha256(dest),
            "local_path": str(dest)
        })

        print(
            f"[找到] {name} | {entry['name']} | "
            f"{info['machine']} | {path}",
            flush=True
        )

    print(
        f"[完成] {name}：目录记录 {len(entries)}，"
        f"精确命中 {len(found)}",
        flush=True
    )

    return {
        "source": name,
        "status": "INDEXED",
        "return_code": rc,
        "parsed_entries": len(entries),
        "matches": found
    }

def inspect_samsung():
    found = []
    for base, dirs, files in os.walk(SAMSUNG):
        for name in files:
            if name not in TARGETS:
                continue

            path = Path(base) / name
            info = elf_info(path)
            if not info:
                continue

            found.append({
                "dependency": name,
                "source": "Samsung",
                "image_path": str(path),
                "machine": info["machine"],
                "soname": info["soname"],
                "needed": info["needed"],
                "size": path.stat().st_size,
                "sha256": sha256(path),
                "local_path": str(path)
            })
    return found

def main():
    stamp = time.strftime("%Y%m%d_%H%M%S")
    out = H / f"ONEUI_EXACT_COMPONENTS_{stamp}"
    out.mkdir(parents=True)

    if not DEBUGFS or not READELF:
        raise RuntimeError("缺少 debugfs/readelf，停止执行")
    if not SAMSUNG.is_dir():
        raise RuntimeError(f"Samsung 提取目录不存在：{SAMSUNG}")

    results = []
    print("[任务] 15项缺失依赖精确定位")
    print("[安全] 不挂载、不修改、不刷写任何镜像")

    samsung = inspect_samsung()
    results.append({
        "source": "Samsung",
        "status": "INDEXED",
        "parsed_entries": None,
        "matches": samsung
    })
    print(f"[Samsung] 精确命中 {len(samsung)}")

    for name, (kind, path) in SOURCES.items():
        if kind != "image":
            continue
        if not path.is_file():
            results.append({
                "source": name,
                "status": "SOURCE_MISSING",
                "matches": []
            })
            print(f"[缺失] {name}：{path}")
            continue
        results.append(inspect_image(name, path, out))

    all_matches = []
    for result in results:
        all_matches.extend(result.get("matches", []))

    by_target = {}
    for target in TARGETS:
        matches = [
            x for x in all_matches
            if x["dependency"] == target
        ]
        by_target[target] = matches

    summary = {
        "target_count": len(TARGETS),
        "exact_match_count": len(all_matches),
        "targets_found": sum(bool(by_target[x]) for x in TARGETS),
        "targets_missing": [
            x for x in TARGETS if not by_target[x]
        ],
        "index_results": results,
        "original_images_modified": False
    }

    (out / "EXACT_COMPONENTS.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2),
        encoding="utf-8"
    )

    with (out / "EXACT_COMPONENTS.csv").open(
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

    lines = [
        "ONE UI EXACT COMPONENT LOCATION REPORT",
        f"目标依赖：{len(TARGETS)}",
        f"找到依赖种类：{summary['targets_found']}",
        f"命中文件数量：{len(all_matches)}",
        "",
        "逐项结果："
    ]

    for target in TARGETS:
        matches = by_target[target]
        lines.append(f"{target}:")
        if not matches:
            lines.append("  NO_EXACT_MATCH")
        for item in matches:
            lines.append(
                f"  {item['source']} | {item['machine']} | "
                f"{item['image_path']} | {item['sha256']}"
            )

    lines += [
        "",
        "递归索引失败的镜像不得判定为依赖不存在。",
        "本次只提取精确同名文件，不代表已经通过兼容性验证。",
        "原始镜像未修改。"
    ]

    (out / "EXACT_COMPONENTS_REPORT.txt").write_text(
        "\n".join(lines) + "\n",
        encoding="utf-8"
    )

    print("========== 精确定位汇总 ==========")
    print(f"[目标] {len(TARGETS)}")
    print(f"[命中种类] {summary['targets_found']}")
    print(f"[命中文件] {len(all_matches)}")
    print(f"[JSON] {out / 'EXACT_COMPONENTS.json'}")
    print(f"[CSV] {out / 'EXACT_COMPONENTS.csv'}")
    print(f"[报告] {out / 'EXACT_COMPONENTS_REPORT.txt'}")
    print(f"[目录] {out}")
    print("[安全] 原始镜像未修改")

if __name__ == "__main__":
    main()
