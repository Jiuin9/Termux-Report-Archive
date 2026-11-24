#!/data/data/com.termux/files/usr/bin/python3
import os, sys, json, time, platform, shutil
from pathlib import Path

HOME = Path.home()
TS = time.strftime("%Y%m%d_%H%M%S")
OUT = HOME / f"ONEUI_ROM_PHASE1_{TS}"
OUT.mkdir(parents=True, exist_ok=False)

ROOTS = {
    "OneUI_Project": Path("/storage/emulated/0/Dumpling_OneUI_Project"),
    "Samsung_Extract": Path("/storage/emulated/0/Dumpling_OneUI_Project/_OneUI_Final_Native_HAL/20261121_212547/work/extract_0"),
    "Samsung_Source": Path("/storage/emulated/0/Dumpling_OneUI_Project/Samsung_Source"),
    "PE12_OTA": Path("/storage/emulated/0/Download/QuarkDownloads/PixelExperience_Plus_dumpling-12.1-20221112-1603-OFFICIAL"),
    "PE12_Rebuilt": HOME / "PE12_Rebuilt_20261122_013445",
    "PE12_Rebuild_Work": HOME / "PE12_ROM_REBUILD",
    "PE12_Base": HOME / "Dumpling_ROM_Work/PE12_Base",
    "H2OS_Vendor": HOME / "h2os_vendor.ulos18",
    "OnePlus5T_Source": HOME / "OnePlus5T",
}

BUILD_FILES = {
    "AndroidProducts.mk", "BoardConfig.mk", "device.mk",
    "vendorsetup.sh", "Android.bp", "Android.mk",
    "lineage.dependencies", "manifest.xml", "extract-files.sh",
    "extract-files.py", "proprietary-files.txt"
}
PRUNE = {".git", "out", "cache", ".repo", "node_modules"}

def emit(s):
    print(s, flush=True)

def inspect_root(name, root):
    item = {"path": str(root), "exists": root.exists(),
            "is_dir": root.is_dir(), "files": [], "build_files": [],
            "subdirs": [], "errors": []}
    if not root.exists():
        return item

    if root.is_file():
        st = root.stat()
        item["files"].append({
            "path": str(root), "size": st.st_size
        })
        return item

    for current, dirs, files in os.walk(root):
        rel = Path(current).relative_to(root)
        depth = len(rel.parts)
        dirs[:] = sorted(d for d in dirs if d not in PRUNE)
        if depth >= 5:
            dirs[:] = []

        for d in dirs:
            if depth == 0:
                item["subdirs"].append(str(rel / d))

        for filename in files:
            p = Path(current) / filename
            try:
                st = p.stat()
                rec = {"path": str(p), "size": st.st_size}
                if filename in BUILD_FILES:
                    item["build_files"].append(rec)
                if filename.lower().endswith(
                    (".img", ".zip", ".dat", ".list", ".xml", ".prop")
                ):
                    item["files"].append(rec)
            except OSError as e:
                item["errors"].append(str(p) + ": " + str(e))
    return item

def main():
    emit("================================================")
    emit("\033[1;92m执行\033[0m")
    emit("================================================")
    emit("[任务] OnePlus 5T One UI ROM 工程第一阶段基线")
    emit("[安全] 只读；不挂载、不刷写、不修改原始镜像")
    emit("[1/5] 检查已知工程输入")

    report = {
        "timestamp": TS,
        "device": "OnePlus 5T / dumpling / ONEPLUS A5010",
        "base_rom": "PixelExperience Plus 12.1 / Android 12",
        "target": "Samsung One UI port",
        "host": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "python": sys.version,
            "termux_prefix": os.environ.get("PREFIX", ""),
        },
        "roots": {},
        "tools": {},
        "build_configs": [],
        "decision": {}
    }

    for name, root in ROOTS.items():
        emit(f"[目录] {name}: {'存在' if root.exists() else '不存在'}")
        report["roots"][name] = inspect_root(name, root)

    emit("[2/5] 检查构建工具（不安装、不修改环境）")
    for tool in (
        "repo", "git", "make", "ninja", "clang", "clang++",
        "java", "javac", "mka", "adb", "fastboot",
        "lunch", "readelf", "llvm-readelf"
    ):
        path = shutil.which(tool)
        report["tools"][tool] = path
        emit(f"[工具] {tool}: {path or '未找到'}")

    emit("[3/5] 汇总设备树和 Android 构建配置")
    for root_name, data in report["roots"].items():
        for rec in data["build_files"]:
            report["build_configs"].append({
                "root": root_name,
                **rec
            })

    emit("[4/5] 判断当前工程阶段")
    samsung = report["roots"]["Samsung_Extract"]
    pe12 = report["roots"]["PE12_OTA"]
    h2os = report["roots"]["H2OS_Vendor"]

    report["decision"] = {
        "samsung_extracted": samsung["exists"],
        "pe12_ota_available": pe12["exists"],
        "h2os_vendor_available": h2os["exists"],
        "device_tree_files_found": any(
            Path(x["path"]).name in
            {"BoardConfig.mk", "AndroidProducts.mk", "device.mk"}
            for x in report["build_configs"]
        ),
        "host_is_x86_64": platform.machine().lower() in
            {"x86_64", "amd64"},
        "next_stage": "设备树与系统分区映射、移植边界确定"
    }

    emit("[5/5] 保存报告")
    jf = OUT / "ROM_ENGINEERING_BASELINE.json"
    tf = OUT / "ROM_ENGINEERING_BASELINE.txt"

    jf.write_text(json.dumps(report, ensure_ascii=False, indent=2),
                  encoding="utf-8")

    lines = [
        "OnePlus 5T One UI ROM Engineering Baseline",
        f"时间: {TS}",
        f"设备: {report['device']}",
        f"主机架构: {platform.machine()}",
        "",
        "目录检查:"
    ]
    for name, data in report["roots"].items():
        lines.append(
            f"{name}: {'存在' if data['exists'] else '不存在'}"
        )
        lines.append(f"  路径: {data['path']}")
        lines.append(f"  构建配置文件: {len(data['build_files'])}")
        lines.append(f"  镜像/压缩包/配置文件: {len(data['files'])}")

    lines += ["", "构建工具:"]
    for name, path in report["tools"].items():
        lines.append(f"{name}: {path or '未找到'}")

    lines += ["", "发现的构建配置:"]
    lines += [x["path"] for x in report["build_configs"]]
    lines += ["", "下一阶段: " + report["decision"]["next_stage"]]

    tf.write_text("\n".join(lines) + "\n", encoding="utf-8")

    emit("[完成] 工程基线报告已生成")
    emit(f"[输出] {OUT}")
    emit("[文件] ROM_ENGINEERING_BASELINE.json")
    emit("[文件] ROM_ENGINEERING_BASELINE.txt")
    emit("[安全] 原始资料未修改")
    emit("================================================")

if __name__ == "__main__":
    main()
