#!/data/data/com.termux/files/usr/bin/python3
# OneUI Dumpling Final Compatibility Audit
# Read-only ROM audit; existing reports are never overwritten.

import os, sys, csv, json, re, time, glob, struct
import hashlib, shutil, subprocess, traceback
from pathlib import Path
from collections import Counter

PROJECT = Path("/storage/emulated/0/Dumpling_OneUI_Project")
STAMP = time.strftime("%Y%m%d_%H%M%S")
OUTROOT = PROJECT / "_OneUI_Final_Compatibility"
OUT = OUTROOT / STAMP
LOCK = OUTROOT / ".audit.lock"

def log(s):
    print(s, flush=True)

def run(cmd, timeout=180):
    try:
        p = subprocess.run(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, errors="replace", timeout=timeout
        )
        return p.returncode, p.stdout
    except Exception as e:
        return 127, str(e)

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1024 * 1024), b""):
            h.update(b)
    return h.hexdigest()

def save_json(name, data):
    (OUT / name).write_text(
        json.dumps(data, ensure_ascii=False, indent=2),
        encoding="utf-8"
    )

def find_files():
    result = []
    for root, dirs, files in os.walk(PROJECT):
        dirs[:] = [
            d for d in dirs
            if d not in (".git", "__pycache__", ".cache")
            and not d.startswith(".tmp")
        ]
        for name in files:
            p = Path(root) / name
            try:
                result.append(p)
            except Exception:
                pass
    return result

def find_index(files):
    candidates = []
    for p in files:
        if p.name == "summary.json" and "Framework_Index" in str(p):
            candidates.append(p.parent)
    for d in sorted(candidates, key=lambda x: str(x), reverse=True):
        if all((d / n).is_file() for n in (
            "classes.csv", "methods.csv", "dependency_edges.csv"
        )):
            return d
    return None

def read_csv_count(path):
    count = 0
    header = []
    samples = []
    with open(path, encoding="utf-8-sig", errors="replace", newline="") as f:
        reader = csv.DictReader(f)
        header = reader.fieldnames or []
        for row in reader:
            count += 1
            if len(samples) < 3:
                samples.append(row)
    return count, header, samples

def read_csv_rows(path):
    with open(path, encoding="utf-8-sig", errors="replace", newline="") as f:
        yield from csv.DictReader(f)

def image_header(path):
    result = {
        "path": str(path), "size": path.stat().st_size,
        "sha256": sha256(path), "format": "unknown"
    }
    with open(path, "rb") as f:
        h = f.read(4096)
    if h.startswith(b"ANDROID!"):
        result["format"] = "Android boot image"
        result["magic"] = "ANDROID!"
        if len(h) >= 44:
            result["kernel_size"] = struct.unpack_from("<I", h, 8)[0]
            result["ramdisk_size"] = struct.unpack_from("<I", h, 16)[0]
            result["second_size"] = struct.unpack_from("<I", h, 24)[0]
            result["page_size"] = struct.unpack_from("<I", h, 36)[0]
            result["header_version"] = (
                struct.unpack_from("<I", h, 40)[0]
                if len(h) >= 44 else None
            )
    elif h[:4] == b"\x3a\xff\x26\xed":
        result["format"] = "Android sparse image"
    elif len(h) >= 1082 and h[1080:1082] == b"\x53\xef":
        result["format"] = "ext filesystem (EXT2/3/4)"
    elif h.startswith(b"AVB0"):
        result["format"] = "Android Verified Boot"
    elif h.startswith(b"VNDRBOOT"):
        result["format"] = "Vendor boot image"
    return result

def elf_info(path, readelf):
    try:
        with open(path, "rb") as f:
            h = f.read(64)
        if h[:4] != b"\x7fELF":
            return None
        cls = {1: "ELF32", 2: "ELF64"}.get(h[4], "unknown")
        endian = "<" if h[5] == 1 else ">"
        machine = struct.unpack(endian + "H", h[18:20])[0]
        machines = {183: "AArch64", 40: "ARM", 62: "x86_64", 3: "x86"}
        item = {
            "path": str(path), "class": cls,
            "machine": machines.get(machine, str(machine)),
            "size": path.stat().st_size,
            "sha256": sha256(path),
            "needed": [], "soname": None
        }
        if readelf:
            rc, text = run([readelf, "-d", str(path)], 30)
            if rc == 0:
                item["needed"] = re.findall(
                    r"Shared library: \[(.*?)\]", text
                )
                m = re.search(r"Library soname: \[(.*?)\]", text)
                if m:
                    item["soname"] = m.group(1)
        return item
    except Exception:
        return None

def extract_ext4(image, debugfs, dest):
    result = {"image": str(image), "attempts": [], "extracted": []}
    if not debugfs:
        result["status"] = "debugfs_unavailable"
        return result

    targets = [
        "/lib", "/lib64", "/system/lib", "/system/lib64",
        "/vendor/lib", "/vendor/lib64",
        "/etc/vintf", "/vendor/etc/vintf",
        "/etc/init", "/vendor/etc/init"
    ]
    for i, target in enumerate(targets):
        out = dest / ("part_" + str(i))
        out.mkdir(parents=True, exist_ok=True)
        rc, text = run([
            debugfs, "-R", "rdump " + target + " " + str(out),
            str(image)
        ], 600)
        ok = rc == 0 and any(out.iterdir())
        result["attempts"].append({
            "directory": target, "return_code": rc,
            "extracted": ok, "output": text[-1200:]
        })
        if ok:
            result["extracted"].append(str(out))
    result["status"] = (
        "extracted" if result["extracted"] else "no_target_extracted"
    )
    return result

def main():
    if not PROJECT.is_dir():
        raise RuntimeError("项目目录不存在：" + str(PROJECT))

    OUTROOT.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(str(LOCK), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        raise RuntimeError("检测到审计锁，可能已有任务运行。请先确认没有旧任务。")
    os.write(fd, str(os.getpid()).encode())
    os.close(fd)

    try:
        OUT.mkdir(parents=True, exist_ok=False)
        log("================================================")
        log("\033[1;92m                  执行\033[0m")
        log("================================================")
        log("[项目] " + str(PROJECT))
        log("[报告] " + str(OUT))

        # 1. Environment and tools
        tools = {
            n: shutil.which(n)
            for n in ("debugfs", "e2fsck", "dumpe2fs",
                      "readelf", "llvm-readelf", "file")
        }
        readelf = tools["readelf"] or tools["llvm-readelf"]
        if not tools["debugfs"]:
            log("[依赖] 尝试安装 e2fsprogs")
            rc, output = run(["pkg", "install", "-y", "e2fsprogs"], 900)
            tools["debugfs_install"] = {
                "return_code": rc, "output": output[-3000:]
            }
            tools["debugfs"] = shutil.which("debugfs")

        if not readelf:
            log("[依赖] 尝试安装 binutils")
            rc, output = run(["pkg", "install", "-y", "binutils"], 900)
            tools["binutils_install"] = {
                "return_code": rc, "output": output[-3000:]
            }
            readelf = shutil.which("readelf") or shutil.which("llvm-readelf")

        # 2. Inventory
        log("[1/8] 项目文件清点")
        files = find_files()
        inventory = []
        for p in files:
            try:
                inventory.append({
                    "path": str(p.relative_to(PROJECT)),
                    "size": p.stat().st_size,
                    "suffix": p.suffix.lower()
                })
            except Exception:
                pass
        save_json("inventory.json", inventory)
        log("[文件] " + str(len(inventory)))

        # 3. Reuse framework index
        log("[2/8] 复用 Framework / Services 历史索引")
        index = find_index(files)
        framework = {
            "index": str(index) if index else None,
            "status": "not_found",
            "counts": {}, "samsung_namespaces": {},
            "duplicate_classes": [], "errors": []
        }
        if index:
            framework["status"] = "reused_existing_index"
            for name in (
                "classes.csv", "methods.csv", "dependency_edges.csv",
                "samsung_classes.csv", "package_summary.csv"
            ):
                p = index / name
                if p.exists():
                    try:
                        count, header, samples = read_csv_count(p)
                        framework["counts"][name] = {
                            "records": count, "columns": header,
                            "samples": samples
                        }
                    except Exception as e:
                        framework["errors"].append(name + ": " + str(e))

            summary = index / "summary.json"
            if summary.exists():
                framework["summary"] = json.loads(
                    summary.read_text(encoding="utf-8")
                )
            dep = index / "dependency_summary.json"
            if dep.exists():
                framework["dependency_summary"] = json.loads(
                    dep.read_text(encoding="utf-8")
                )

            cp = index / "classes.csv"
            if cp.exists():
                duplicates = Counter()
                samsung = Counter()
                for row in read_csv_rows(cp):
                    name = row.get("class_name", "")
                    if name:
                        duplicates[name] += 1
                        if name.startswith(("com.samsung.", "com.sec.")):
                            samsung[name.split(".")[1]] += 1
                framework["duplicate_classes"] = [
                    {"class": k, "count": v}
                    for k, v in duplicates.items() if v > 1
                ][:1000]
                framework["samsung_namespaces"] = dict(samsung)

        save_json("framework_reuse.json", framework)

        # 4. ART and image inventory
        log("[3/8] ART / Boot Image / 分区镜像")
        image_names = (
            "boot.img", "vendor_boot.img", "init_boot.img",
            "system.img", "system.img.ext4", "vendor.img",
            "vendor.img.ext4", "odm.img", "product.img"
        )
        images = []
        for p in files:
            if p.name.lower() in image_names or p.suffix.lower() in (
                ".oat", ".odex", ".vdex", ".art"
            ):
                try:
                    images.append(image_header(p))
                except Exception as e:
                    images.append({"path": str(p), "error": str(e)})
        save_json("art_boot_images.json", images)

        # 5. Native source files already present
        log("[4/8] Native ELF 初始扫描")
        extracted_root = OUT / "extracted"
        extracted_root.mkdir()
        native = []
        for p in files:
            try:
                if p.is_file() and p.stat().st_size >= 20:
                    if p.suffix.lower() in (".so", ".elf") or p.name.endswith(".so"):
                        item = elf_info(p, readelf)
                        if item:
                            native.append(item)
            except Exception:
                pass

        # 6. Ext4 extraction
        log("[5/8] ext4 镜像目录提取")
        ext4_results = []
        ext4_images = [
            Path(x["path"]) for x in images
            if x.get("format") == "ext filesystem (EXT2/3/4)"
        ]
        for i, image in enumerate(ext4_images):
            result = extract_ext4(
                image, tools["debugfs"], extracted_root / ("image_" + str(i))
            )
            ext4_results.append(result)

        # scan extracted libraries
        for root in extracted_root.rglob("*"):
            if root.is_file():
                try:
                    item = elf_info(root, readelf)
                    if item:
                        native.append(item)
                except Exception:
                    pass

        unique = {}
        for item in native:
            unique[item["path"]] = item
        native = list(unique.values())
        save_json("native_elf.json", native)
        save_json("ext4_extraction.json", ext4_results)

        # Native dependency report
        native_deps = []
        for item in native:
            for dep in item.get("needed", []):
                native_deps.append({
                    "library": item["path"],
                    "needed": dep,
                    "target_arch": item["machine"]
                })
        with open(OUT / "native_dependencies.csv", "w", newline="",
                  encoding="utf-8") as f:
            w = csv.DictWriter(
                f, fieldnames=("library", "needed", "target_arch")
            )
            w.writeheader()
            w.writerows(native_deps)

        # 7. VINTF / init configuration
        log("[6/8] HAL / VINTF / init 配置分析")
        configs = []
        hal_entries = []
        config_roots = [PROJECT, extracted_root]
        patterns = ("*.xml", "*.rc", "*.manifest", "*.matrix")
        seen = set()
        for root in config_roots:
            for pattern in patterns:
                for p in root.rglob(pattern):
                    try:
                        if p in seen or not p.is_file() or p.stat().st_size > 4*1024*1024:
                            continue
                        seen.add(p)
                        text = p.read_text(encoding="utf-8", errors="replace")
                        if not (
                            "vintf" in str(p).lower()
                            or "manifest" in p.name.lower()
                            or "hal" in text.lower()
                            or p.suffix.lower() == ".rc"
                        ):
                            continue
                        configs.append({
                            "path": str(p),
                            "size": p.stat().st_size,
                            "sha256": sha256(p)
                        })
                        for line_no, line in enumerate(text.splitlines(), 1):
                            s = line.strip()
                            if re.search(
                                r"<hal\b|<name>|<interface>|service\s+.*hal|"
                                r"interface\s+.*default|vendor\..*",
                                s, re.I
                            ):
                                hal_entries.append({
                                    "file": str(p),
                                    "line": line_no,
                                    "text": s[:500]
                                })
                    except Exception:
                        pass
        save_json("hal_vintf.json", {
            "config_files": configs,
            "hal_candidates": hal_entries
        })

        # 8. Summary and compatibility assessment
        log("[7/8] 生成最终兼容性结论")
        summary = {
            "project": str(PROJECT),
            "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "environment": {
                "python": sys.version,
                "platform": sys.platform,
                "tools": tools
            },
            "inventory_count": len(inventory),
            "framework": framework,
            "image_count": len(images),
            "images": images,
            "ext4_extraction": ext4_results,
            "native_count": len(native),
            "native_dependency_count": len(native_deps),
            "hal_config_count": len(configs),
            "hal_candidate_count": len(hal_entries),
            "limitations": [
                "静态结构分析不能证明 Android 12 真机运行兼容。",
                "Boot 镜像头信息不等同于完整内核兼容性验证。",
                "Native DT_NEEDED 不等同于完整运行时 ABI 验证。",
                "HAL 名称和 VINTF 声明需要与目标设备实际 HAL 服务逐项比对。",
                "无法读取的镜像目录会明确记录，不会伪报为零依赖。"
            ]
        }

        # Explicit anomaly flags
        flags = []
        if not index:
            flags.append("未找到可复用的 Framework 索引")
        if not images:
            flags.append("未发现镜像或 ART 文件")
        if not ext4_results:
            flags.append("未发现可识别的 ext4 镜像")
        if ext4_results and not any(
            x["status"] == "extracted" for x in ext4_results
        ):
            flags.append("ext4 目录提取未成功，Native/HAL 结果不完整")
        if not native:
            flags.append("没有读取到 ELF 文件，不能判定 Native 兼容")
        if not configs:
            flags.append("没有读取到 VINTF/init 配置")
        summary["warnings"] = flags
        save_json("FINAL_REPORT.json", summary)

        # CSV inventory
        with open(OUT / "image_inventory.csv", "w", newline="",
                  encoding="utf-8") as f:
            fields = ("path", "format", "size", "sha256")
            w = csv.DictWriter(f, fieldnames=fields)
            w.writeheader()
            for x in images:
                w.writerow({k: x.get(k, "") for k in fields})

        # Markdown
        lines = [
            "# OneUI / Dumpling 最终兼容性审计报告",
            "",
            "- 生成时间：" + summary["generated_at"],
            "- 项目文件数：" + str(len(inventory)),
            "- 历史 Framework 索引：" + str(framework["status"]),
            "",
            "## Framework / Services",
            "",
        ]
        if framework.get("summary"):
            s = framework["summary"]
            lines += [
                "- DEX 数量：" + str(s.get("dex_count")),
                "- 类记录：" + str(s.get("totals", {}).get("classes")),
                "- 唯一类名：" + str(s.get("unique_class_names")),
                "- 方法：" + str(s.get("totals", {}).get("methods")),
                "- 字段：" + str(s.get("totals", {}).get("fields")),
                "- 重复类：" + str(s.get("duplicate_class_names")),
            ]
        else:
            lines.append("未找到有效历史索引。")
        lines += [
            "", "## ART / Boot / 分区镜像", "",
            "| 文件 | 格式 | 大小 |",
            "|---|---|---:|"
        ]
        for x in images:
            lines.append(
                "| " + x["path"] + " | " + x.get("format", "unknown")
                + " | " + str(x.get("size", 0)) + " |"
            )
        lines += [
            "", "## Native / ELF", "",
            "- ELF 文件数：" + str(len(native)),
            "- DT_NEEDED 依赖记录：" + str(len(native_deps)),
            "", "## HAL / VINTF / init", "",
            "- 配置文件数：" + str(len(configs)),
            "- HAL 候选记录：" + str(len(hal_entries)),
            "", "## 警告与未完成项目", ""
        ]
        lines.extend(["- " + x for x in flags] or ["- 无明显扫描缺项。"])
        lines += ["", "## 分析限制", ""]
        lines.extend(["- " + x for x in summary["limitations"]])
        (OUT / "REPORT.md").write_text("\n".join(lines), encoding="utf-8")

        # Final integrity check
        log("[8/8] 报告完整性验证")
        required = (
            "inventory.json", "framework_reuse.json",
            "art_boot_images.json", "native_elf.json",
            "native_dependencies.csv", "ext4_extraction.json",
            "hal_vintf.json", "FINAL_REPORT.json", "REPORT.md",
            "image_inventory.csv"
        )
        missing = [x for x in required if not (OUT / x).is_file()]
        if missing:
            raise RuntimeError("报告文件缺失：" + repr(missing))

        checks = {}
        for name in required:
            p = OUT / name
            checks[name] = {
                "size": p.stat().st_size,
                "sha256": sha256(p)
            }
        save_json("integrity.json", checks)

        log("[完成] 最终报告目录：" + str(OUT))
        log("[Framework] 类记录：" + str(
            framework.get("summary", {}).get("totals", {}).get("classes", 0)
        ))
        log("[Framework] 方法记录：" + str(
            framework.get("summary", {}).get("totals", {}).get("methods", 0)
        ))
        log("[Native] ELF：" + str(len(native)))
        log("[HAL] 配置：" + str(len(configs)) +
            "；候选：" + str(len(hal_entries)))
        log("[警告] " + str(len(flags)))
        log("[校验] 所有必需报告文件已生成并计算 SHA256")
        log("[说明] 未修改原始 ROM、镜像和历史索引。")

    finally:
        try:
            LOCK.unlink()
        except Exception:
            pass

if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print("[失败] " + str(e), file=sys.stderr)
        traceback.print_exc()
        sys.exit(1)
