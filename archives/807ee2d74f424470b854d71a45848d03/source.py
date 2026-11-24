#!/data/data/com.termux/files/usr/bin/python3
# -*- coding: utf-8 -*-

import os
import re
import sys
import json
import time
import hashlib
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path
from collections import defaultdict

SEP = "=" * 48
HOME = Path.home()
PREFIX = Path(os.environ.get("PREFIX", "/data/data/com.termux/files/usr"))

PROJECT = Path("/storage/emulated/0/Dumpling_OneUI_Project")
SAMSUNG = PROJECT / "_OneUI_Final_Native_HAL/20261121_212547/work/extract_0"
PE12_OTA = Path("/storage/emulated/0/Download/QuarkDownloads/PixelExperience_Plus_dumpling-12.1-20221112-1603-OFFICIAL")
PE12_REBUILT = HOME / "PE12_Rebuilt_20261122_013445"
PE12_WORK = HOME / "PE12_ROM_REBUILD"
H2OS = HOME / "h2os_vendor.ulos18"

STAMP = time.strftime("%Y%m%d_%H%M%S")
OUT = HOME / f"ONEUI_ROM_UNIFIED_{STAMP}"
OUT.mkdir(parents=True, exist_ok=False)

REPORT = {
    "timestamp": STAMP,
    "device": "OnePlus 5T / dumpling / ONEPLUS A5010",
    "mode": "read_only",
    "source_roots": {},
    "local_source_candidates": [],
    "github": {},
    "device_configuration": [],
    "kernel_candidates": [],
    "build_configuration": [],
    "vintf": [],
    "init": [],
    "properties": [],
    "partition_files": [],
    "tools": {},
    "findings": [],
    "next_actions": []
}

def run(cmd, timeout=40):
    try:
        p = subprocess.run(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, timeout=timeout
        )
        return p.returncode, p.stdout.strip(), p.stderr.strip()
    except Exception as e:
        return 127, "", str(e)

def read_text(path, limit=2 * 1024 * 1024):
    try:
        p = Path(path)
        if not p.is_file() or p.stat().st_size > limit:
            return ""
        return p.read_text(errors="replace")
    except Exception:
        return ""

def add_unique(bucket, item):
    key = item.get("path", str(item))
    if not any(x.get("path", str(x)) == key for x in bucket):
        bucket.append(item)

def classify_file(p):
    n = p.name.lower()
    if n in ("boardconfig.mk", "androidproducts.mk", "device.mk",
             "vendorsetup.sh") or n.startswith("lineage_"):
        return "device"
    if n.startswith("fstab") or n.endswith(".fstab"):
        return "fstab"
    if n.endswith(".xml") and ("manifest" in n or "matrix" in n):
        return "vintf"
    if n.endswith(".rc"):
        return "init"
    if n in ("build.prop", "default.prop", "vendor.prop",
             "product.prop", "odm.prop"):
        return "property"
    if n.endswith(".transfer.list") or n in (
        "super_empty.img", "super.img", "misc_info.txt",
        "dynamic_partitions_op_list"
    ):
        return "partition"
    if n in ("makefile", "kernel.mk", "kernelconfig"):
        return "kernel"
    return None

def inspect_config(path, group):
    p = Path(path)
    data = read_text(p)
    if not data:
        return

    item = {
        "path": str(p),
        "size": p.stat().st_size if p.exists() else 0
    }

    if group == "vintf":
        try:
            root = ET.fromstring(data)
            hals = []
            for node in root.iter():
                tag = node.tag.split("}")[-1]
                if tag == "hal":
                    vals = {}
                    for child in node:
                        ctag = child.tag.split("}")[-1]
                        if ctag in ("name", "version", "transport",
                                    "fqname", "interface", "instance"):
                            vals.setdefault(ctag, []).append(
                                (child.text or "").strip()
                            )
                    if vals:
                        hals.append(vals)
            item["hal_count"] = len(hals)
            item["hal"] = hals
        except Exception as e:
            item["parse_error"] = str(e)

        add_unique(REPORT["vintf"], item)

    elif group == "init":
        services = re.findall(
            r"(?m)^\s*service\s+(\S+)\s+(\S+)", data
        )
        imports = re.findall(r"(?m)^\s*import\s+(\S+)", data)
        item["services"] = services
        item["imports"] = imports
        item["service_count"] = len(services)
        add_unique(REPORT["init"], item)

    elif group == "property":
        props = {}
        for line in data.splitlines():
            m = re.match(r"\s*(ro\.[\w.]+|persist\.[\w.]+|vendor\.[\w.]+)\s*=\s*(.*)", line)
            if m:
                props[m.group(1)] = m.group(2).strip()
        item["properties"] = props
        add_unique(REPORT["properties"], item)

    elif group == "device":
        item["content_markers"] = [
            x for x in (
                "TARGET_DEVICE", "TARGET_BOOTLOADER_BOARD_NAME",
                "BOARD_VENDOR", "BOARD_KERNEL", "TARGET_ARCH",
                "PRODUCT_NAME", "PRODUCT_DEVICE", "AB_OTA",
                "BOARD_BOOTIMAGE_PARTITION_SIZE",
                "BOARD_VENDORIMAGE_PARTITION_SIZE"
            ) if x in data
        ]
        item["preview"] = data[:12000]
        add_unique(REPORT["device_configuration"], item)

    elif group == "fstab":
        item["entries"] = [
            x.strip() for x in data.splitlines()
            if x.strip() and not x.lstrip().startswith("#")
        ]
        add_unique(REPORT["partition_files"], item)

    elif group == "partition":
        item["preview"] = data[:10000]
        add_unique(REPORT["partition_files"], item)

def scan_root(root, label, max_files=12000):
    root = Path(root)
    REPORT["source_roots"][label] = {
        "path": str(root),
        "exists": root.exists()
    }
    if not root.exists():
        return

    count = 0
    skip_names = {
        ".git", ".gradle", "node_modules", "__pycache__",
        "proc", "sys", "dev", "cache", "dalvik-cache"
    }

    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in skip_names]
        for name in files:
            count += 1
            if count > max_files:
                REPORT["findings"].append(
                    f"{label} 达到文件扫描上限 {max_files}"
                )
                return

            p = Path(base) / name
            kind = classify_file(p)
            if kind:
                inspect_config(p, kind)

            low = name.lower()
            if low in ("boardconfig.mk", "androidproducts.mk",
                       "device.mk", "vendorsetup.sh"):
                add_unique(REPORT["build_configuration"],
                           {"path": str(p), "type": kind or "build"})
            if low in ("kernel", "kernel.mk") or "kernel" in low:
                if p.is_file():
                    add_unique(REPORT["kernel_candidates"],
                               {"path": str(p), "name": name})

def scan_source_markers(root, label):
    root = Path(root)
    if not root.exists():
        return

    markers = {
        "AndroidProducts.mk", "BoardConfig.mk", "device.mk",
        "vendorsetup.sh", "Kconfig", "Makefile",
        "AndroidKernel.mk", "kernel_platform"
    }
    found = 0

    for base, dirs, files in os.walk(root):
        dirs[:] = [
            d for d in dirs
            if d not in {".git", "proc", "sys", "dev",
                         "node_modules", ".gradle"}
        ]
        for name in files:
            if name in markers:
                p = Path(base) / name
                add_unique(REPORT["local_source_candidates"], {
                    "root": label,
                    "path": str(p),
                    "type": name
                })
                found += 1
                if found >= 300:
                    return

def github_inventory():
    repo = "Jiuin9/OnePlus5T"
    branch = "Source_v1"
    endpoint = f"repos/{repo}/git/trees/{branch}?recursive=1"

    code, out, err = run(["gh", "api", endpoint], timeout=90)
    if code == 0:
        try:
            obj = json.loads(out)
            tree = obj.get("tree", [])
            paths = [x.get("path", "") for x in tree]
            relevant = [
                x for x in paths
                if re.search(
                    r"(boardconfig\.mk|androidproducts\.mk|device\.mk|"
                    r"kernel|dumpling|fstab|vendor\.mk|lineage_.*\.mk)",
                    x, re.I
                )
            ]
            REPORT["github"] = {
                "repo": repo,
                "branch": branch,
                "status": "accessible",
                "tree_count": len(paths),
                "truncated": obj.get("truncated", False),
                "relevant_paths": relevant[:1000]
            }
            return
        except Exception as e:
            REPORT["github"] = {
                "status": "parse_error", "error": str(e)
            }
            return

    code2, out2, err2 = run([
        "git", "ls-remote", "--heads",
        f"https://github.com/{repo}.git", branch
    ], timeout=60)

    REPORT["github"] = {
        "repo": repo,
        "branch": branch,
        "status": "gh_api_failed",
        "gh_error": err[:1500],
        "git_ls_remote_code": code2,
        "git_ls_remote": out2,
        "git_error": err2[:1000]
    }

def tool_check():
    names = [
        "git", "gh", "repo", "make", "ninja", "mka",
        "lunch", "clang", "clang++", "javac",
        "java", "adb", "fastboot", "readelf",
        "llvm-readelf", "python3", "curl", "zip"
    ]
    for name in names:
        code, out, _ = run(["sh", "-c", f"command -v {name}"])
        REPORT["tools"][name] = out if code == 0 else None

    REPORT["tools"]["python"] = sys.version
    REPORT["tools"]["platform"] = sys.platform

def summarize():
    device_paths = [
        x["path"] for x in REPORT["local_source_candidates"]
        if x["type"] in ("BoardConfig.mk", "AndroidProducts.mk",
                         "device.mk", "vendorsetup.sh")
    ]
    kernel_paths = [x["path"] for x in REPORT["kernel_candidates"]]

    if device_paths:
        REPORT["findings"].append(
            f"发现设备树构建文件 {len(device_paths)} 项，需核实是否属于 dumpling"
        )
    else:
        REPORT["findings"].append(
            "本次指定目录内尚未发现明确设备树构建入口"
        )

    if kernel_paths:
        REPORT["findings"].append(
            f"发现内核相关文件线索 {len(kernel_paths)} 项，需核实源码完整性"
        )
    else:
        REPORT["findings"].append(
            "本次指定目录内尚未发现明确内核源码入口"
        )

    if REPORT["github"].get("status") == "accessible":
        paths = REPORT["github"].get("relevant_paths", [])
        if paths:
            REPORT["findings"].append(
                f"GitHub Source_v1 中发现 {len(paths)} 个相关路径"
            )
        else:
            REPORT["findings"].append(
                "GitHub Source_v1 可访问，但未发现明显设备树/内核构建入口"
            )
    else:
        REPORT["findings"].append(
            "GitHub 源码树未能通过 API 完整读取，需检查访问结果"
        )

    if not REPORT["tools"].get("make") or not REPORT["tools"].get("ninja"):
        REPORT["findings"].append(
            "当前 Termux 缺少完整 Android ROM 构建工具链"
        )

    REPORT["next_actions"] = [
        "确认 dumpling 设备树源码及其分支、Android 版本和产品配置",
        "确认 OnePlus 5T 内核源码、 defconfig、clang 工具链和内核版本",
        "确认 Android 完整源码树及 manifest.xml / repo 清单",
        "建立 Samsung One UI 与 PE12 的 framework、VINTF、分区适配关系",
        "以 PE12/H2OS 原生硬件 HAL 为基础制定 dumpling 适配层",
        "在 x86_64 Linux 构建主机完成编译；Termux 本机不作为完整 ROM 编译环境"
    ]

def main():
    print(SEP)
    print("\033[1;92m执行\033[0m")
    print(SEP)
    print("[任务] One UI ROM 一次性工程诊断与源码定位")
    print("[设备] OnePlus 5T / dumpling")
    print("[安全] 只读；不挂载、不修改、不刷写原始镜像")

    tool_check()

    roots = [
        (SAMSUNG, "SAMSUNG"),
        (PE12_OTA, "PE12_OTA"),
        (PE12_REBUILT, "PE12_REBUILT"),
        (PE12_WORK, "PE12_WORK"),
        (H2OS, "H2OS_VENDOR"),
        (HOME, "TERMUX_HOME"),
        (PROJECT, "ONEUI_PROJECT")
    ]

    for root, label in roots:
        print(f"[扫描] {label}: {root}")
        scan_root(root, label)

    print("[源码] 定位设备树及内核源码标记")
    for root, label in [
        (HOME, "TERMUX_HOME"),
        (PROJECT, "ONEUI_PROJECT"),
        (Path("/storage/emulated/0/Download"), "DOWNLOAD")
    ]:
        scan_source_markers(root, label)

    print("[GitHub] 检查 Jiuin9/OnePlus5T Source_v1")
    github_inventory()

    summarize()

    json_path = OUT / "ONEUI_ROM_UNIFIED_REPORT.json"
    txt_path = OUT / "ONEUI_ROM_UNIFIED_REPORT.txt"

    json_path.write_text(
        json.dumps(REPORT, ensure_ascii=False, indent=2),
        encoding="utf-8"
    )

    lines = [
        "OnePlus 5T One UI ROM - Unified Engineering Report",
        f"Timestamp: {STAMP}",
        "",
        "=== 核心发现 ===",
        *[f"- {x}" for x in REPORT["findings"]],
        "",
        "=== 本地源码候选 ===",
        *[f'{x["type"]}: {x["path"]}'
          for x in REPORT["local_source_candidates"]],
        "",
        "=== 内核候选 ===",
        *[x["path"] for x in REPORT["kernel_candidates"]],
        "",
        "=== 设备配置 ==="
    ]

    for x in REPORT["device_configuration"]:
        lines.extend([
            f'\n文件: {x["path"]}',
            f'标记: {", ".join(x.get("content_markers", []))}',
            x.get("preview", "")[:5000]
        ])

    lines.extend(["", "=== VINTF ==="])
    for x in REPORT["vintf"]:
        lines.append(
            f'{x["path"]} | HAL={x.get("hal_count", "解析失败")}'
        )
        for h in x.get("hal", []):
            lines.append("  " + json.dumps(h, ensure_ascii=False))

    lines.extend(["", "=== INIT 配置 ==="])
    for x in REPORT["init"]:
        lines.append(
            f'{x["path"]} | services={x.get("service_count", 0)}'
        )
        for s in x.get("services", []):
            lines.append("  service " + " ".join(s))

    lines.extend(["", "=== 属性文件 ==="])
    for x in REPORT["properties"]:
        lines.append(f'\n{x["path"]}')
        for k, v in x.get("properties", {}).items():
            lines.append(f"{k}={v}")

    lines.extend(["", "=== 分区与 FSTAB ==="])
    for x in REPORT["partition_files"]:
        lines.append(f'\n{x["path"]}')
        lines.extend(x.get("entries", x.get("preview", "").splitlines()))

    lines.extend(["", "=== GitHub 源码仓库 ===",
                  json.dumps(REPORT["github"], ensure_ascii=False, indent=2),
                  "", "=== 构建工具 ===",
                  json.dumps(REPORT["tools"], ensure_ascii=False, indent=2),
                  "", "=== 建议执行事项 ===",
                  *[f"{i+1}. {x}" for i, x in enumerate(REPORT["next_actions"])],
                  "", SEP])

    txt_path.write_text("\n".join(lines), encoding="utf-8")

    print("[结果] 设备配置:", len(REPORT["device_configuration"]))
    print("[结果] 内核线索:", len(REPORT["kernel_candidates"]))
    print("[结果] VINTF:", len(REPORT["vintf"]))
    print("[结果] INIT:", len(REPORT["init"]))
    print("[结果] 属性文件:", len(REPORT["properties"]))
    print("[结果] 分区/FSTAB:", len(REPORT["partition_files"]))
    print("[GitHub]", REPORT["github"].get("status"))
    print("[输出]", OUT)
    print("[文件]", json_path.name)
    print("[文件]", txt_path.name)
    print("[安全] 原始资料未修改")
    print(SEP)

    for item in REPORT["findings"]:
        print("[判断]", item)

    print(SEP)

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[中止] 用户中断")
        sys.exit(130)
    except Exception as e:
        print("[错误]", repr(e))
        sys.exit(1)
