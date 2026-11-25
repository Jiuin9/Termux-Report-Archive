#!/data/data/com.termux/files/usr/bin/python3
import os, re, json, hashlib, datetime
import xml.etree.ElementTree as ET

BASE = os.path.expanduser("~")
SOURCE = os.path.join(
    BASE, "ONEUI_THREE_WAY_20261125_091723",
    "three_way_report.json"
)
OUT = os.path.join(
    BASE, "ONEUI_VINTF_COMPARE_" +
    datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
)
os.makedirs(OUT, exist_ok=True)

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1024 * 1024), b""):
            h.update(b)
    return h.hexdigest()

def local(tag):
    return tag.split("}")[-1].lower()

def parse_xml(content):
    if not content:
        return None
    start = content.find("<")
    end = content.rfind(">")
    if start < 0 or end <= start:
        return None
    try:
        return ET.fromstring(content[start:end + 1])
    except Exception:
        return None

def parse_hal(root):
    records = []
    if root is None:
        return records

    for hal in root.iter():
        if local(hal.tag) != "hal":
            continue

        record = {
            "name": "",
            "versions": [],
            "interfaces": [],
            "transport": hal.attrib.get("transport", ""),
            "format": hal.attrib.get("format", ""),
            "optional": hal.attrib.get("optional", ""),
        }

        for node in hal.iter():
            tag = local(node.tag)
            value = (node.text or "").strip()

            if tag == "name" and value and not record["name"]:
                record["name"] = value
            elif tag == "version" and value:
                record["versions"].append(value)
            elif tag == "interface":
                interface = {"name": node.attrib.get("name", ""),
                             "instances": []}
                for child in node:
                    if local(child.tag) in ("instance", "regex-instance"):
                        interface["instances"].append(
                            (child.text or "").strip()
                        )
                record["interfaces"].append(interface)
            elif tag == "fqname" and value:
                record["interfaces"].append({"fqname": value})

        record["versions"] = sorted(set(record["versions"]))
        if record["name"]:
            records.append(record)

    return records

def summarize_file(path, content):
    root = parse_xml(content)
    if root is None:
        return None
    return {
        "path": path,
        "root": local(root.tag),
        "hal": parse_hal(root),
        "xml_valid": True,
    }

print("================================================")
print("\033[1;92m执行\033[0m")
print("================================================")
print("[任务] Samsung / PE12 / H2OS VINTF 与 HAL 对照")
print("[安全] 只读取现有报告，不访问或修改原始镜像")

if not os.path.isfile(SOURCE):
    raise SystemExit("[停止] 找不到三方分析报告：" + SOURCE)

with open(SOURCE, encoding="utf-8") as f:
    source = json.load(f)

result = {
    "task": "VINTF HAL Compatibility Comparison",
    "created": datetime.datetime.now().isoformat(),
    "source": SOURCE,
    "devices": {},
    "hal_name_comparison": {},
    "warnings": [],
}

for device, item in source.get("images", {}).items():
    if not item.get("exists"):
        continue

    configs = []
    for path, content in item.get("files", {}).items():
        if not re.search(r"vintf|manifest|matrix", path, re.I):
            continue
        parsed = summarize_file(path, content)
        if parsed:
            configs.append(parsed)
        else:
            result["warnings"].append(
                device + " XML解析失败：" + path
            )

    all_hal = []
    for cfg in configs:
        all_hal.extend(cfg["hal"])

    names = sorted(set(x["name"] for x in all_hal if x["name"]))

    result["devices"][device] = {
        "configs": configs,
        "config_count": len(configs),
        "hal_record_count": len(all_hal),
        "hal_unique_names": names,
    }

    print(
        "[完成] " + device +
        " | XML " + str(len(configs)) +
        " | HAL记录 " + str(len(all_hal)) +
        " | HAL名称 " + str(len(names))
    )

# 以 Samsung 声明为基准，对照两个 OnePlus Vendor
samsung = result["devices"].get("Samsung_Android9", {})
samsung_names = set(samsung.get("hal_unique_names", []))

for target in ("PE12_Vendor", "H2OS_Vendor"):
    item = result["devices"].get(target, {})
    target_names = set(item.get("hal_unique_names", []))
    result["hal_name_comparison"][target] = {
        "shared_names": sorted(samsung_names & target_names),
        "samsung_only_names": sorted(samsung_names - target_names),
        "target_only_names": sorted(target_names - samsung_names),
        "shared_count": len(samsung_names & target_names),
        "samsung_only_count": len(samsung_names - target_names),
        "target_only_count": len(target_names - samsung_names),
    }

# 同名 HAL 的版本、接口和实例详细记录
for target in ("PE12_Vendor", "H2OS_Vendor"):
    target_records = result["devices"].get(target, {}).get("configs", [])
    target_map = {}
    for cfg in target_records:
        for hal in cfg["hal"]:
            target_map.setdefault(hal["name"], []).append(hal)

    matches = {}
    for cfg in samsung.get("configs", []):
        for hal in cfg["hal"]:
            name = hal["name"]
            if name in target_map:
                matches.setdefault(name, {
                    "samsung": [],
                    "target": target_map[name],
                })["samsung"].append(hal)

    result["hal_name_comparison"][target]["matched_details"] = matches

json_path = os.path.join(OUT, "vintf_hal_comparison.json")
txt_path = os.path.join(OUT, "vintf_hal_summary.txt")

with open(json_path, "w", encoding="utf-8") as f:
    json.dump(result, f, ensure_ascii=False, indent=2)

lines = [
    "ONE UI VINTF / HAL COMPATIBILITY REPORT",
    "=" * 55,
]

for device, item in result["devices"].items():
    lines += [
        "",
        "[" + device + "]",
        "XML配置文件：" + str(item["config_count"]),
        "HAL记录：" + str(item["hal_record_count"]),
        "HAL唯一名称：" + str(len(item["hal_unique_names"])),
    ]
    for cfg in item["configs"]:
        lines.append(
            "XML: " + cfg["path"] +
            " | root=" + cfg["root"] +
            " | HAL=" + str(len(cfg["hal"]))
        )
    for name in item["hal_unique_names"]:
        lines.append("  " + name)

for target, comp in result["hal_name_comparison"].items():
    lines += [
        "",
        "[Samsung 对照 " + target + "]",
        "同名 HAL：" + str(comp["shared_count"]),
        "Samsung 独有：" + str(comp["samsung_only_count"]),
        target + " 独有：" + str(comp["target_only_count"]),
        "",
        "Samsung 独有 HAL 名称：",
    ]
    lines.extend("  " + x for x in comp["samsung_only_names"])
    lines.append("共同 HAL 名称：")
    lines.extend("  " + x for x in comp["shared_names"])

lines += [
    "",
    "[注意]",
    "同名 HAL 不代表版本、接口、实例或运行时兼容。",
    "本报告只进行静态 XML 声明对照，不代表已完成移植验证。",
]

with open(txt_path, "w", encoding="utf-8") as f:
    f.write("\n".join(lines))

print("\n========== 对照摘要 ==========")
print("\n".join(lines))
print("\n[JSON] " + json_path)
print("[摘要] " + txt_path)
print("[SHA256] " + sha256(json_path))
print("[完成] VINTF / HAL 静态对照结束")
print("[安全] 原始镜像未修改、未挂载、未刷写")
print("================================================")
