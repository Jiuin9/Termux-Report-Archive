#!/data/data/com.termux/files/usr/bin/python3
import os, json, time, hashlib
from pathlib import Path

T = time.strftime("%Y%m%d_%H%M%S")
H = Path.home()
O = H / f"ONEUI_ROM_PHASE2_{T}"
O.mkdir(parents=True)

ROOTS = {
    "SAMSUNG": Path("/storage/emulated/0/Dumpling_OneUI_Project/_OneUI_Final_Native_HAL/20261121_212547/work/extract_0"),
    "PE12_OTA": Path("/storage/emulated/0/Download/QuarkDownloads/PixelExperience_Plus_dumpling-12.1-20221112-1603-OFFICIAL"),
    "PE12_REBUILT": H / "PE12_Rebuilt_20261122_013445",
    "PE12_WORK": H / "PE12_ROM_REBUILD",
    "H2OS_VENDOR": H / "h2os_vendor.ulos18",
}

PRUNE = {".git", ".repo", "out", "cache", "node_modules"}
EXACT = {
    "build.prop", "default.prop", "fstab.qcom", "fstab.dumpling",
    "fstab.device", "AndroidProducts.mk", "BoardConfig.mk",
    "device.mk", "manifest.xml", "compatibility_matrix.xml",
    "ld.config.txt", "init.rc", "ueventd.rc", "file_contexts",
    "property_contexts", "sepolicy_version"
}
SUFFIX = (".img", ".dat", ".transfer.list", ".new.dat",
          ".new.dat.br", ".xml", ".rc", ".prop", ".mk",
          ".te", ".cil", ".json", ".txt")

def sha256(p):
    h = hashlib.sha256()
    with p.open("rb") as f:
        for b in iter(lambda: f.read(1024 * 1024), b""):
            h.update(b)
    return h.hexdigest()

def scan(name, root):
    result = {
        "root": str(root), "exists": root.exists(),
        "files": [], "errors": []
    }
    if not root.exists():
        return result

    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in PRUNE]
        for fn in files:
            p = Path(base) / fn
            try:
                rel = str(p.relative_to(root))
                lower = fn.lower()
                selected = (
                    fn in EXACT or lower.endswith(SUFFIX)
                    or lower.startswith("vendor_boot")
                    or lower.startswith("boot")
                    or lower.startswith("super")
                    or lower.startswith("vbmeta")
                )
                if not selected:
                    continue
                st = p.stat()
                rec = {"path": str(p), "relative": rel,
                       "size": st.st_size}
                if lower.endswith(".img"):
                    rec["sha256"] = sha256(p)
                result["files"].append(rec)
            except (OSError, PermissionError) as e:
                result["errors"].append(f"{p}: {e}")
    return result

def main():
    print("================================================")
    print("\033[1;92m执行\033[0m")
    print("================================================")
    print("[任务] One UI 第二阶段：分区、设备配置与组件映射")
    print("[安全] 只读；不挂载、不修改、不刷写原始镜像")

    report = {"timestamp": T, "device": "OnePlus 5T / dumpling",
              "roots": {}, "partition_candidates": [],
              "device_configs": [], "vintf": [],
              "init_files": [], "properties": [],
              "images": [], "missing_inputs": []}

    print("[1/5] 扫描已有工程资料")
    for name, root in ROOTS.items():
        print(f"[扫描] {name}: {root}")
        report["roots"][name] = scan(name, root)

    print("[2/5] 提取分区和镜像信息")
    for name, data in report["roots"].items():
        for f in data["files"]:
            n = Path(f["path"]).name.lower()
            if any(x in n for x in (
                "system", "vendor", "product", "odm", "system_ext",
                "boot", "vendor_boot", "recovery", "vbmeta",
                "super", "metadata", "dtbo", "persist"
            )):
                report["partition_candidates"].append({
                    "source": name, **f
                })
            if n.endswith(".img"):
                report["images"].append({"source": name, **f})

    print("[3/5] 定位设备配置、VINTF 和启动脚本")
    for name, data in report["roots"].items():
        for f in data["files"]:
            n = Path(f["path"]).name.lower()
            p = f["path"]
            if n in ("boardconfig.mk", "device.mk",
                     "androidproducts.mk", "lineage.dependencies"):
                report["device_configs"].append(f)
            if "manifest" in n or "compatibility_matrix" in n:
                report["vintf"].append(f)
            if n.endswith(".rc") or n.startswith("fstab"):
                report["init_files"].append(f)
            if n in ("build.prop", "default.prop"):
                report["properties"].append(f)

    print("[4/5] 标记仍缺少的工程输入")
    expected = [
        ("dumpling_device_tree", "独立 dumpling 设备树源码"),
        ("kernel_source", "OnePlus 5T 内核源码"),
        ("build_host", "x86_64 Linux Android 构建主机"),
        ("android_build_manifest", "完整 Android 构建源码清单")
    ]
    found_names = {
        Path(x["path"]).name.lower()
        for x in report["device_configs"]
    }
    for key, desc in expected:
        if key == "dumpling_device_tree" and found_names.intersection(
            {"boardconfig.mk", "androidproducts.mk", "device.mk"}
        ):
            continue
        report["missing_inputs"].append({"item": key, "description": desc})

    print("[5/5] 生成映射报告")
    for key, data in report["roots"].items():
        print(f"[结果] {key}: {len(data['files'])} 项")

    print(f"[镜像] 候选: {len(report['images'])}")
    print(f"[分区] 候选: {len(report['partition_candidates'])}")
    print(f"[设备配置] {len(report['device_configs'])}")
    print(f"[VINTF] {len(report['vintf'])}")
    print(f"[启动配置] {len(report['init_files'])}")
    print(f"[属性文件] {len(report['properties'])}")

    (O / "ROM_COMPONENT_MAPPING.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2),
        encoding="utf-8"
    )

    lines = [
        "OnePlus 5T One UI ROM - Phase 2",
        f"Timestamp: {T}", "",
        "ROOT INVENTORY"
    ]
    for k, v in report["roots"].items():
        lines += [f"{k}: {v['root']}",
                  f"  exists={v['exists']} files={len(v['files'])}"]

    lines += ["", "IMAGE INVENTORY"]
    for x in report["images"]:
        lines.append(
            f"{x['source']} | {x['relative']} | {x['size']} bytes"
        )

    lines += ["", "VINTF FILES"]
    lines += [x["path"] for x in report["vintf"]]
    lines += ["", "DEVICE CONFIGS"]
    lines += [x["path"] for x in report["device_configs"]]
    lines += ["", "INIT / FSTAB"]
    lines += [x["path"] for x in report["init_files"]]
    lines += ["", "MISSING INPUTS"]
    lines += [x["description"] for x in report["missing_inputs"]]

    (O / "ROM_COMPONENT_MAPPING.txt").write_text(
        "\n".join(lines) + "\n", encoding="utf-8"
    )

    print(f"[输出] {O}")
    print("[文件] ROM_COMPONENT_MAPPING.json")
    print("[文件] ROM_COMPONENT_MAPPING.txt")
    print("[安全] 原始资料未修改")
    print("================================================")

if __name__ == "__main__":
    main()
