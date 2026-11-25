#!/data/data/com.termux/files/usr/bin/python3
import os
import re
import json
import hashlib
import datetime

BASE = os.path.expanduser("~")
SOURCE = os.path.join(
    BASE,
    "ONEUI_THREE_WAY_20261125_091723",
    "three_way_report.json"
)

OUT = os.path.join(
    BASE,
    "ONEUI_COMPONENT_EXTRACT_" +
    datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
)

os.makedirs(OUT, exist_ok=True)

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()

def unique(items):
    return list(dict.fromkeys(items))

print("================================================")
print("\033[1;92m执行\033[0m")
print("================================================")
print("[任务] Samsung One UI 可移植组件提取")
print("[安全] 只读现有报告，不挂载、不修改、不刷写")

if not os.path.isfile(SOURCE):
    raise SystemExit("[停止] 三方分析报告不存在：" + SOURCE)

with open(SOURCE, encoding="utf-8") as f:
    source = json.load(f)

result = {
    "task": "One UI Component Extraction",
    "source_report": SOURCE,
    "created": datetime.datetime.now().isoformat(),
    "devices": {},
    "candidate_components": {},
    "config_evidence": {},
    "initial_assessment": [],
}

patterns = {
    "samsung_framework": re.compile(
        r"(samsung|sec[-_]|framework|services|telephony|"
        r"systemui| Knox|knox|camera|ims)", re.I
    ),
    "samsung_hal": re.compile(
        r"(\.so\b|/hw/|android\.hardware|vendor\.|"
        r"camera|audio|radio|sensor|fingerprint)", re.I
    ),
    "vintf": re.compile(
        r"(manifest|matrix|vintf|\.xml\b)", re.I
    ),
    "init": re.compile(
        r"(\.rc\b|fstab|service\s+)", re.I
    ),
    "selinux": re.compile(
        r"(sepolicy|file_contexts|property_contexts|\.cil\b)", re.I
    ),
}

for name, item in source.get("images", {}).items():
    if not item.get("exists"):
        continue

    result["devices"][name] = {
        "path": item.get("path"),
        "size": item.get("size"),
        "sha256": item.get("sha256"),
        "properties": item.get("properties", {}),
        "evidence_counts": {
            k: len(v)
            for k, v in item.get("evidence", {}).items()
        },
    }

    evidence = item.get("evidence", {})
    result["candidate_components"][name] = {}

    for category, pattern in patterns.items():
        source_key = category
        if category == "samsung_framework":
            source_key = "framework"
        elif category == "samsung_hal":
            source_key = "hal"

        lines = evidence.get(source_key, [])
        selected = [
            x for x in lines if pattern.search(x)
        ]

        result["candidate_components"][name][category] = unique(
            selected
        )

    # 保留关键配置内容，避免把整个镜像内容写入报告
    configs = {}
    for path, content in item.get("files", {}).items():
        if not isinstance(content, str):
            continue

        lines = content.splitlines()
        configs[path] = {
            "line_count": len(lines),
            "content": "\n".join(lines[:120]),
            "truncated": len(lines) > 120,
        }

    result["config_evidence"][name] = configs

# 初步移植判断：仅作候选分类，不把文件名命中当作兼容证明
result["initial_assessment"] = [
    {
        "component": "Samsung Framework / One UI 应用与资源",
        "assessment": "候选移植对象",
        "reason": "需进一步核对 Android 12 API、依赖库和三星专有服务"
    },
    {
        "component": "Samsung HAL / Vendor",
        "assessment": "禁止直接整体替换",
        "reason": "Samsung Android 9 非 Treble，PE12 为 Treble 架构"
    },
    {
        "component": "PE12 Vendor",
        "assessment": "优先保留",
        "reason": "面向 OnePlus 5T msm8998 的 Android 12 硬件适配基础"
    },
    {
        "component": "H2OS Vendor",
        "assessment": "辅助参考",
        "reason": "用于核对 OnePlus 5T 原厂 HAL 和设备服务"
    },
]

json_path = os.path.join(OUT, "component_extract_report.json")
txt_path = os.path.join(OUT, "component_extract_summary.txt")

with open(json_path, "w", encoding="utf-8") as f:
    json.dump(result, f, ensure_ascii=False, indent=2)

summary = []
summary.append("ONE UI COMPONENT EXTRACTION")
summary.append("=" * 48)

for name, item in result["devices"].items():
    summary.append("\n[" + name + "]")
    for k, v in item["properties"].items():
        summary.append(k + "=" + str(v))

    for category, values in result["candidate_components"][name].items():
        summary.append(
            category + " : " + str(len(values)) + " 条证据"
        )
        for value in values:
            summary.append("  " + value)

    summary.append("\n[关键配置文件]")
    for path, cfg in result["config_evidence"][name].items():
        summary.append(
            path + " | " + str(cfg["line_count"]) + " 行"
        )

summary.append("\n[初步移植判断]")
for item in result["initial_assessment"]:
    summary.append(
        item["component"] + " | " + item["assessment"]
    )
    summary.append("原因：" + item["reason"])

with open(txt_path, "w", encoding="utf-8") as f:
    f.write("\n".join(summary))

print("[生成] " + json_path)
print("[生成] " + txt_path)
print("[JSON SHA256] " + sha256(json_path))
print("[TXT SHA256] " + sha256(txt_path))

print("\n========== 完整分析报告 ==========")
print(json.dumps(result, ensure_ascii=False, indent=2))
print("\n========== 本地报告摘要 ==========")
print("\n".join(summary))

print("\n[完成] 本地分析报告已生成")
print("[安全] 未访问或修改原始镜像")
print("================================================")
