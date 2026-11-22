import os, sys, re, json, zipfile, hashlib, traceback
import xml.etree.ElementTree as ET
from pathlib import Path
from collections import Counter, defaultdict
from datetime import datetime

BASE = Path(os.environ["PHASE4_BASE"])
ZIP = Path(os.environ["PHASE4_ZIP"])
OUT = Path(os.environ["PHASE4_OUT"])
REPORT = OUT / "audit_report.json"
TEXT = OUT / "audit_report.txt"
INVENTORY = OUT / "source_inventory.json"
LOG = OUT / "run.log"

issues = []
inventory = []
xml_records = []
json_records = []
rc_records = []
text_records = []
stats = Counter()
seen = set()

def add_issue(level, category, message, source="", evidence=""):
    issues.append({
        "severity": level,
        "category": category,
        "message": message,
        "source": source,
        "evidence": str(evidence)[:1200]
    })

def read_bytes(zf, name):
    try:
        return zf.read(name)
    except Exception as e:
        add_issue("HIGH", "ZIP_READ", f"成员读取失败：{e}", name)
        return b""

def decode(data):
    return data.decode("utf-8", "replace")

def sha(data):
    return hashlib.sha256(data).hexdigest()

def local(tag):
    return tag.rsplit("}", 1)[-1].lower()

def norm(s):
    return re.sub(r"[^a-z0-9_.-]", "", str(s).lower())

def parse_xml(data, source):
    try:
        root = ET.fromstring(data)
        rec = {"source": source, "root": local(root.tag), "elements": [],
               "hals": [], "interfaces": [], "instances": []}
        for el in root.iter():
            tag = local(el.tag)
            attrs = {local(k): v for k, v in el.attrib.items()}
            rec["elements"].append({"tag": tag, "attrs": attrs,
                                    "text": (el.text or "").strip()[:300]})
            if tag == "hal":
                h = {
                    "name": attrs.get("name", ""),
                    "format": attrs.get("format", ""),
                    "optional": attrs.get("optional", ""),
                    "versions": [], "interfaces": []
                }
                for child in el.iter():
                    ct = local(child.tag)
                    ca = {local(k): v for k, v in child.attrib.items()}
                    tx = (child.text or "").strip()
                    if ct == "version" and tx:
                        h["versions"].append(tx)
                    elif ct == "interface":
                        iface = {"name": ca.get("name", ""),
                                 "instances": []}
                        for sub in child:
                            if local(sub.tag) == "instance" and (sub.text or "").strip():
                                iface["instances"].append(sub.text.strip())
                        h["interfaces"].append(iface)
                        rec["interfaces"].append(iface["name"])
                        rec["instances"].extend(iface["instances"])
                rec["hals"].append(h)
            elif tag == "name" and (el.text or "").strip():
                rec["interfaces"].append(el.text.strip())
        xml_records.append(rec)
        stats["xml_valid"] += 1
        return rec
    except Exception as e:
        stats["xml_invalid"] += 1
        add_issue("HIGH", "XML_PARSE", f"XML 解析失败：{e}", source)
        return None

def parse_json(data, source):
    try:
        obj = json.loads(decode(data))
        json_records.append({"source": source, "data": obj})
        stats["json_valid"] += 1
        return obj
    except Exception as e:
        stats["json_invalid"] += 1
        add_issue("MEDIUM", "JSON_PARSE", f"JSON 解析失败：{e}", source)
        return None

def parse_rc(data, source):
    lines = decode(data).splitlines()
    services = []
    current = None
    for n, line in enumerate(lines, 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        m = re.match(r"service\s+(\S+)\s+(.+)", s)
        if m:
            current = {"name": m.group(1), "command": m.group(2),
                       "source": source, "line": n, "options": []}
            services.append(current)
        elif current and re.match(
            r"(class|user|group|seclabel|disabled|oneshot|interface|"
            r"override|critical|socket|capabilities|onrestart|writepid)\b", s
        ):
            current["options"].append({"line": n, "value": s})
        elif re.match(r"(on|import)\b", s):
            current = None
    rc_records.extend(services)
    stats["rc_services"] += len(services)
    return services

def inspect_text(data, source):
    s = decode(data)
    text_records.append({"source": source, "size": len(data)})
    patterns = [
        ("HIGH", r"File not found by ext2_lookup|No such file or directory",
         "提取路径或文件缺失"),
        ("HIGH", r"failed to mount|mount failed|mount error",
         "挂载失败记录"),
        ("HIGH", r"permission denied|operation not permitted",
         "权限或系统调用受限"),
        ("MEDIUM", r"parse error|xml parse|invalid xml|malformed",
         "配置解析错误记录"),
        ("MEDIUM", r"not declared|undeclared|missing.*hal|hal.*missing",
         "HAL 声明缺失相关记录"),
        ("MEDIUM", r"vintf.*incompat|incompatible.*vintf|checkvintf.*fail",
         "VINTF 兼容性失败记录"),
        ("LOW", r"warning|deprecated|fallback",
         "警告或回退记录")
    ]
    lines = s.splitlines()
    for level, pat, label in patterns:
        matches = []
        for n, line in enumerate(lines, 1):
            if re.search(pat, line, re.I):
                matches.append(f"L{n}: {line.strip()[:350]}")
                if len(matches) >= 30:
                    break
        if matches:
            add_issue(level, "HISTORICAL_LOG", label, source, "\n".join(matches))

def walk_existing():
    roots = [
        BASE / "_OneUI_Final_Native_HAL",
        BASE / "_OneUI_Evidence_Diagnosis",
        BASE / "_Phase4_ExistingZIP_Analysis"
    ]
    for root in roots:
        if not root.exists():
            continue
        for p in root.rglob("*"):
            if not p.is_file() or p == ZIP or OUT in p.parents:
                continue
            try:
                size = p.stat().st_size
                if size > 30 * 1024 * 1024:
                    inventory.append({"source": str(p), "size": size,
                                      "status": "skipped_over_30MB"})
                    continue
                data = p.read_bytes()
                name = str(p)
                inventory.append({"source": name, "size": size, "sha256": sha(data)})
                ext = p.suffix.lower()
                if ext == ".xml" or data.lstrip().startswith(b"<?xml"):
                    parse_xml(data, name)
                elif ext == ".json" or data.lstrip()[:1] in (b"{", b"["):
                    obj = parse_json(data, name)
                    if obj is not None:
                        inspect_json_evidence(obj, name)
                elif ext in (".rc",):
                    parse_rc(data, name)
                elif ext in (".txt", ".log", ".out", ".err"):
                    inspect_text(data, name)
            except Exception as e:
                add_issue("LOW", "EXISTING_FILE", str(e), str(p))

def inspect_json_evidence(obj, source):
    if not isinstance(obj, (dict, list)):
        return
    raw = json.dumps(obj, ensure_ascii=False)
    keys = []
    def rec(x, prefix=""):
        if isinstance(x, dict):
            for k, v in x.items():
                keys.append(str(k))
                rec(v, prefix + "." + str(k))
        elif isinstance(x, list):
            for v in x:
                rec(v, prefix)
    rec(obj)
    if any(k in raw.lower() for k in ("hal_config_count", "hal_candidate_count",
                                      "vintf", "manifest", "matrix", "init")):
        stats["historical_structured_reports"] += 1
        # Preserve summary fields without copying arbitrary large data.
        summary = {}
        if isinstance(obj, dict):
            for k, v in obj.items():
                if isinstance(v, (str, int, float, bool)) or v is None:
                    summary[k] = v
        add_issue("INFO", "HISTORICAL_REPORT",
                  "发现历史结构化审计报告，已纳入交叉分析",
                  source, json.dumps(summary, ensure_ascii=False)[:1000])

def main():
    print("[1/8] 检查输入文件及 ZIP 完整性")
    if not ZIP.is_file():
        raise RuntimeError("指定 ZIP 不存在")
    with zipfile.ZipFile(ZIP) as zf:
        bad = zf.testzip()
        if bad:
            add_issue("CRITICAL", "ZIP_CRC", "ZIP CRC 校验失败", bad)
        infos = zf.infolist()
        names = [i.filename for i in infos]
        dup = [n for n, c in Counter(names).items() if c > 1]
        for n in dup:
            add_issue("HIGH", "ZIP_DUPLICATE", "ZIP 内存在重复成员路径", n)
        for i in infos:
            if i.filename.startswith("/") or ".." in Path(i.filename).parts:
                add_issue("HIGH", "ZIP_PATH", "发现不安全的归档成员路径", i.filename)
            inventory.append({
                "source": "ZIP:" + i.filename, "size": i.file_size,
                "compressed_size": i.compress_size,
                "crc": f"{i.CRC:08x}", "directory": i.is_dir()
            })
        print(f"[ZIP] 成员 {len(infos)}，重复路径 {len(dup)}，CRC：{'失败' if bad else '通过'}")

        print("[2/8] 自动枚举并解析 ZIP 全部证据")
        for i in infos:
            if i.is_dir():
                continue
            name = i.filename
            data = read_bytes(zf, name)
            ext = Path(name).suffix.lower()
            head = data.lstrip()[:100]
            lowname = name.lower()
            if ext == ".xml" or head.startswith(b"<?xml") or (
                b"<manifest" in head.lower() or b"<compatibility-matrix" in head.lower()
            ):
                parse_xml(data, "ZIP:" + name)
            elif ext == ".json" or head[:1] in (b"{", b"["):
                obj = parse_json(data, "ZIP:" + name)
                if obj is not None:
                    inspect_json_evidence(obj, "ZIP:" + name)
            elif ext == ".rc" or re.search(rb"(?m)^\s*service\s+\S+", data[:200000]):
                parse_rc(data, "ZIP:" + name)
            elif ext in (".txt", ".log", ".out", ".err", ".md", "") or any(
                x in lowname for x in ("diagnos", "extract", "vintf", "hal", "init", "matrix")
            ):
                inspect_text(data, "ZIP:" + name)

    print("[3/8] 检查项目中已有历史报告及审计资料")
    walk_existing()

    print("[4/8] 汇总 VINTF、HAL、Matrix 声明")
    hal_index = defaultdict(list)
    manifest_sources = []
    matrix_sources = []
    for rec in xml_records:
        src = rec["source"]
        root = rec["root"]
        if "manifest" in root or "vintf" in src.lower():
            manifest_sources.append(src)
        if "matrix" in root or "matrix" in src.lower():
            matrix_sources.append(src)
        for h in rec["hals"]:
            key = norm(h["name"])
            if key:
                hal_index[key].append({"source": src, **h})
            if not h["name"]:
                add_issue("HIGH", "HAL_NAME_EMPTY", "HAL 声明缺少 name 属性", src)
            if not h["versions"] and h["format"] == "hidl":
                add_issue("MEDIUM", "HAL_VERSION_MISSING",
                          "HIDL HAL 声明未提取到版本信息", src, h)
            if not h["interfaces"]:
                add_issue("MEDIUM", "HAL_INTERFACE_MISSING",
                          "HAL 声明未发现 interface", src, h)
    for name, entries in hal_index.items():
        if len(entries) > 1:
            # Duplicates across different manifests may be legitimate; flag for review.
            sources = sorted(set(x["source"] for x in entries))
            if len(sources) > 1:
                add_issue("MEDIUM", "HAL_DUPLICATE_DECLARATION",
                          f"同名 HAL 出现在多个文件：{name}",
                          "; ".join(sources))

    if not manifest_sources:
        add_issue("HIGH", "VINTF_MANIFEST_NOT_FOUND",
                  "当前收集证据中未识别到 VINTF manifest 文件")
    if not matrix_sources:
        add_issue("MEDIUM", "MATRIX_NOT_FOUND",
                  "当前收集证据中未识别到 compatibility matrix 文件")

    print("[5/8] 检查 INIT 服务定义及可执行文件映射")
    service_names = set()
    for svc in rc_records:
        service_names.add(svc["name"])
        cmd = svc["command"].split()
        if not cmd:
            add_issue("HIGH", "INIT_EMPTY_COMMAND", "init service 命令为空",
                      svc["source"], svc)
            continue
        exe = cmd[0]
        if not exe.startswith("/"):
            add_issue("MEDIUM", "INIT_NONABSOLUTE_EXEC",
                      "init service 可执行文件不是绝对路径",
                      svc["source"], f"L{svc['line']} {svc['command']}")
        if not any(o["value"].startswith("disabled") or
                   o["value"].startswith("oneshot") for o in svc["options"]):
            pass

    print("[6/8] 交叉检查 HAL、INIT 和历史实现候选")
    candidate_files = []
    for item in inventory:
        s = item["source"].lower()
        if any(k in s for k in (".so", "/bin/", "/lib", "vendor", "odm")):
            candidate_files.append(item["source"])
    stats["hal_declaration_count"] = sum(len(x) for x in hal_index.values())
    stats["init_service_count"] = len(rc_records)
    stats["hal_candidate_path_count"] = len(candidate_files)

    # Extract service-like names from HAL declarations and init names.
    init_norm = {norm(x) for x in service_names}
    for hname, entries in hal_index.items():
        short = hname.split(".")[-1]
        matches = [s for s in service_names
                   if short and (short in norm(s) or norm(s) in short)]
        if not matches:
            add_issue("INFO", "HAL_INIT_UNMATCHED",
                      f"未能按名称直接匹配 HAL 与 init service：{hname}",
                      entries[0]["source"],
                      "名称匹配只是线索；不能据此认定 HAL 缺失或不可启动。")

    print("[7/8] 生成证据清单、问题报告及整改线索")
    stats.update({
        "zip_members": len(inventory),
        "xml_valid": stats["xml_valid"],
        "xml_invalid": stats["xml_invalid"],
        "json_valid": stats["json_valid"],
        "json_invalid": stats["json_invalid"],
        "manifest_files": len(set(manifest_sources)),
        "matrix_files": len(set(matrix_sources)),
        "init_services": len(rc_records),
        "issue_count": len(issues)
    })

    report = {
        "generated_at": datetime.now().astimezone().isoformat(),
        "mode": "READ_ONLY",
        "input_zip": str(ZIP),
        "project_root": str(BASE),
        "safety": {
            "modified_rom_images": False,
            "mounted_images": False,
            "flashed_device": False,
            "deleted_source_files": False
        },
        "statistics": dict(stats),
        "vintf_manifest_sources": sorted(set(manifest_sources)),
        "compatibility_matrix_sources": sorted(set(matrix_sources)),
        "hal_declarations": dict(hal_index),
        "init_services": rc_records,
        "hal_candidate_paths": candidate_files[:5000],
        "issues": issues
    }
    REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    INVENTORY.write_text(json.dumps(inventory, ensure_ascii=False, indent=2), encoding="utf-8")

    counts = Counter(x["severity"] for x in issues)
    lines = [
        "第四阶段全面证据审计报告",
        "=" * 48,
        f"生成时间：{report['generated_at']}",
        f"输入 ZIP：{ZIP}",
        "模式：只读审计；未修改镜像、未挂载、未刷写",
        "",
        "统计："
    ]
    for k, v in sorted(stats.items()):
        lines.append(f"  {k}: {v}")
    lines += ["", "问题数量：" + json.dumps(dict(counts), ensure_ascii=False), "",
              "问题详情："]
    for i, x in enumerate(issues, 1):
        lines += [
            f"{i}. [{x['severity']}] [{x['category']}] {x['message']}",
            f"   来源：{x['source']}",
            f"   证据：{x['evidence']}"
        ]
    lines += [
        "", "审计边界：",
        "1. XML/JSON 语法有效不代表 VINTF 兼容性通过。",
        "2. HAL 声明不等于 HAL 二进制存在或服务可启动。",
        "3. init 名称匹配属于线索，不作为缺失结论。",
        "4. 当前报告只基于 ZIP 和已存在的项目资料，不重新扫描或挂载原始镜像。",
        "5. 对证据不足的项目标记为待核实，不进行猜测性修复。"
    ]
    TEXT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    LOG.write_text("\n".join(lines) + "\n", encoding="utf-8")

    print("[8/8] 审计完成")
    print("================================================")
    print("审计统计")
    print(json.dumps(dict(stats), ensure_ascii=False, indent=2))
    print("问题严重程度")
    print(json.dumps(dict(counts), ensure_ascii=False, indent=2))
    print("报告文件：")
    print(REPORT)
    print(TEXT)
    print(INVENTORY)
    print("================================================")
    print("报告摘要")
    print("\n".join(lines[:min(len(lines), 90)]))
    print("================================================")
    print("[完成] 全面只读审计结束")

try:
    main()
except Exception as e:
    err = traceback.format_exc()
    try:
        (OUT / "fatal_error.txt").write_text(err, encoding="utf-8")
    except Exception:
        pass
    print("[致命错误]", repr(e))
    print(err)
    sys.exit(2)
