#!/data/data/com.termux/files/usr/bin/python3
# OneUI Dumpling: report archive + Sparse/ext4 + Native/HAL audit
# Reuse existing Framework index. Never modify original ROM images.

import os, re, sys, json, time, csv, base64, hashlib, shutil
import struct, subprocess, traceback, zipfile, urllib.request
import urllib.error
from pathlib import Path

PROJECT = Path("/storage/emulated/0/Dumpling_OneUI_Project")
AUDIT = PROJECT / "_OneUI_Final_Compatibility"
ROOT = PROJECT / "_OneUI_Final_Native_HAL"
STAMP = time.strftime("%Y%m%d_%H%M%S")
OUT = ROOT / STAMP
LOCK = ROOT / ".task.lock"

REPO = "Jiuin9/Termux-Report-Archive"
BRANCH = "main"
TASK = STAMP + "_" + hashlib.sha256(
    (STAMP + str(os.getpid())).encode()
).hexdigest()[:10]

API = "https://api.github.com"

SENSITIVE = [
    re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", re.I),
    re.compile(rb"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    re.compile(
        rb"(?i)(?:api[_-]?key|access[_-]?token|refresh[_-]?token|"
        rb"password|passwd|client_secret)\s*[:=]\s*[\"']?[^\"'\s,}]{8,}"
    )
]

def log(s):
    print(s, flush=True)

def run(cmd, timeout=300):
    try:
        p = subprocess.run(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, errors="replace", timeout=timeout,
            stdin=subprocess.DEVNULL,
            env={**os.environ, "GIT_TERMINAL_PROMPT": "0"}
        )
        return p.returncode, p.stdout
    except Exception as e:
        return 127, str(e)

def sha_bytes(data):
    return hashlib.sha256(data).hexdigest()

def sha_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1024 * 1024), b""):
            h.update(b)
    return h.hexdigest()

def save_json(name, obj):
    (OUT / name).write_text(
        json.dumps(obj, ensure_ascii=False, indent=2),
        encoding="utf-8"
    )

def sensitive_ok(data):
    return not any(x.search(data) for x in SENSITIVE)

def get_token():
    for key in ("GITHUB_TOKEN", "GH_TOKEN"):
        if os.environ.get(key):
            return os.environ[key].strip()

    token_file = Path.home() / ".config/gpt-logbridge/github_token"
    if token_file.is_file():
        value = token_file.read_text(encoding="utf-8").strip()
        if value:
            return value

    if shutil.which("gh"):
        rc, value = run(["gh", "auth", "token"], 15)
        if rc == 0 and value.strip():
            return value.strip()

    raise RuntimeError("未找到 GitHub Token，停止上传；没有输出任何凭据。")

def api(token, method, url, body=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(
        url, data=data, method=method,
        headers={
            "Authorization": "Bearer " + token,
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "OneUI-Dumpling-Audit"
        }
    )
    try:
        with urllib.request.urlopen(req, timeout=90) as r:
            raw = r.read()
            return json.loads(raw.decode()) if raw else {}
    except urllib.error.HTTPError as e:
        detail = e.read(1200).decode("utf-8", "replace")
        raise RuntimeError("GitHub API HTTP " + str(e.code) + ": " + detail)

def upload(token, remote_path, data):
    url = API + "/repos/" + REPO + "/contents/" + remote_path
    body = {
        "message": "OneUI audit archive " + TASK,
        "content": base64.b64encode(data).decode("ascii"),
        "branch": BRANCH
    }
    result = api(token, "PUT", url, body)
    download_url = result.get("content", {}).get("download_url")

    if not download_url:
        raise RuntimeError("上传成功但没有返回回读地址：" + remote_path)

    req = urllib.request.Request(
        download_url,
        headers={
            "Authorization": "Bearer " + token,
            "User-Agent": "OneUI-Dumpling-Audit"
        }
    )
    with urllib.request.urlopen(req, timeout=120) as r:
        returned = r.read()

    expected = sha_bytes(data)
    actual = sha_bytes(returned)
    if actual != expected:
        raise RuntimeError("GitHub 回读 SHA256 不一致：" + remote_path)

    return {
        "name": remote_path.split("/")[-1],
        "path": remote_path,
        "size_bytes": len(data),
        "sha256": expected,
        "url": "https://github.com/" + REPO + "/blob/" + BRANCH + "/" + remote_path
    }

def latest_report():
    if not AUDIT.is_dir():
        raise RuntimeError("历史审计目录不存在：" + str(AUDIT))

    dirs = [
        p for p in AUDIT.iterdir()
        if p.is_dir() and (p / "FINAL_REPORT.json").is_file()
    ]
    if not dirs:
        raise RuntimeError("没有找到 FINAL_REPORT.json")

    return max(dirs, key=lambda p: p.stat().st_mtime)

def image_format(path):
    with path.open("rb") as f:
        h = f.read(4096)

    if h[:4] == b"\x3a\xff\x26\xed":
        if len(h) >= 28:
            v = struct.unpack_from("<IHHHHIIII", h, 0)
            return "sparse", v[5] * v[6]
        return "sparse", None

    if len(h) >= 1082 and h[1080:1082] == b"\x53\xef":
        return "ext4", path.stat().st_size

    if h.startswith(b"ANDROID!"):
        return "boot", path.stat().st_size

    if h.startswith(b"VNDRBOOT"):
        return "vendor_boot", path.stat().st_size

    if h.startswith(b"AVB0"):
        return "avb", path.stat().st_size

    return "unknown", path.stat().st_size

def elf_info(path, readelf):
    try:
        with path.open("rb") as f:
            h = f.read(64)

        if h[:4] != b"\x7fELF" or len(h) < 20:
            return None

        endian = "<" if h[5] == 1 else ">"
        machine_id = struct.unpack(endian + "H", h[18:20])[0]
        machine = {
            183: "AArch64", 40: "ARM",
            62: "x86_64", 3: "x86"
        }.get(machine_id, str(machine_id))

        needed = []
        soname = None

        if readelf:
            rc, out = run([readelf, "-d", str(path)], 30)
            if rc == 0:
                needed = re.findall(r"\(NEEDED\).*?\[(.*?)\]", out)
                m = re.search(r"\(SONAME\).*?\[(.*?)\]", out)
                soname = m.group(1) if m else None

        return {
            "path": str(path),
            "class": {1: "ELF32", 2: "ELF64"}.get(h[4], "unknown"),
            "machine": machine,
            "size": path.stat().st_size,
            "sha256": sha_file(path),
            "needed": needed,
            "soname": soname
        }
    except Exception:
        return None

def debugfs(debugfs_path, image, command, timeout=300):
    return run([
        debugfs_path, "-R", command, str(image)
    ], timeout)

def main():
    if not PROJECT.is_dir():
        raise RuntimeError("项目目录不存在：" + str(PROJECT))

    ROOT.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(LOCK), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.write(fd, str(os.getpid()).encode())
    os.close(fd)

    try:
        OUT.mkdir(parents=True, exist_ok=False)

        log("================================================")
        log("\033[1;92m                  执行\033[0m")
        log("================================================")
        log("[项目] " + str(PROJECT))
        log("[输出] " + str(OUT))

        # 1. Collect and archive the previous audit reports.
        log("[1/7] 收集历史审计报告")
        previous = latest_report()
        collected = []

        report_dir = OUT / "previous_audit"
        report_dir.mkdir()

        allowed = {".json", ".csv", ".md", ".txt", ".log"}
        for p in sorted(previous.iterdir()):
            if not p.is_file() or p.suffix.lower() not in allowed:
                continue

            data = p.read_bytes()
            if not sensitive_ok(data):
                raise RuntimeError(
                    "敏感信息检查未通过，拒绝上传：" + p.name
                )

            shutil.copy2(p, report_dir / p.name)
            collected.append({
                "name": p.name,
                "size": len(data),
                "sha256": sha_bytes(data)
            })

        if not collected:
            raise RuntimeError("没有收集到历史审计报告")

        log("[历史报告] " + previous.name)
        log("[收集文件] " + str(len(collected)))

        # 2. Check tools.
        log("[2/7] 检查镜像分析工具")
        tools = {
            n: shutil.which(n)
            for n in ("debugfs", "simg2img", "readelf", "llvm-readelf")
        }

        if (not tools["debugfs"] or not tools["simg2img"]) and shutil.which("pkg"):
            rc, out = run(
                ["pkg", "install", "-y", "e2fsprogs", "android-tools"], 900
            )
            tools["package_install"] = {
                "exit": rc, "output": out[-1500:]
            }
            tools["debugfs"] = tools["debugfs"] or shutil.which("debugfs")
            tools["simg2img"] = tools["simg2img"] or shutil.which("simg2img")

        readelf = tools["readelf"] or tools["llvm-readelf"]
        if not readelf and shutil.which("pkg"):
            rc, out = run(["pkg", "install", "-y", "binutils"], 900)
            tools["binutils_install"] = {
                "exit": rc, "output": out[-1000:]
            }
            readelf = shutil.which("readelf") or shutil.which("llvm-readelf")

        tools["readelf_selected"] = readelf

        # 3. Find and classify partition images.
        log("[3/7] 扫描分区镜像")
        candidates = []
        excluded = {
            "_OneUI_Final_Native_HAL",
            "_OneUI_Final_Compatibility"
        }

        for root, dirs, files in os.walk(PROJECT):
            dirs[:] = [
                d for d in dirs
                if d not in excluded
                and d not in (".git", "__pycache__")
            ]

            for name in files:
                if not name.lower().endswith((".img", ".ext4")):
                    continue

                p = Path(root) / name
                try:
                    fmt, expanded = image_format(p)
                    candidates.append({
                        "path": str(p),
                        "format": fmt,
                        "size": p.stat().st_size,
                        "expanded_size": expanded,
                        "sha256": sha_file(p)
                    })
                except Exception as e:
                    candidates.append({
                        "path": str(p), "format": "read_error",
                        "error": str(e)
                    })

        save_json("partition_images.json", candidates)
        log("[镜像] " + str(len(candidates)))

        # 4. Convert Android sparse images without touching originals.
        log("[4/7] Sparse 镜像转换")
        work = OUT / "work"
        work.mkdir()

        usable = []
        conversions = []
        free = shutil.disk_usage(OUT).free

        for i, item in enumerate(candidates):
            src = Path(item["path"])

            if item["format"] == "ext4":
                usable.append((src, item))
                continue

            if item["format"] != "sparse":
                continue

            required = item.get("expanded_size")
            if not tools["simg2img"]:
                conversions.append({
                    "image": str(src),
                    "status": "simg2img_unavailable"
                })
                continue

            if required and required > free:
                conversions.append({
                    "image": str(src),
                    "status": "insufficient_disk_space",
                    "required": required,
                    "free": free
                })
                continue

            target = work / ("converted_" + str(i) + ".img")
            rc, out = run(
                [tools["simg2img"], str(src), str(target)], 1800
            )

            fmt, _ = image_format(target) if target.is_file() else ("missing", None)

            if rc == 0 and fmt == "ext4":
                usable.append((target, item))
                conversions.append({
                    "image": str(src),
                    "status": "converted",
                    "output_size": target.stat().st_size,
                    "output_sha256": sha_file(target)
                })
            else:
                conversions.append({
                    "image": str(src),
                    "status": "conversion_failed",
                    "exit": rc,
                    "output": out[-1500:],
                    "detected_output": fmt
                })

        save_json("sparse_conversion.json", conversions)
        log("[可分析 ext4] " + str(len(usable)))

        # 5. Extract Native libraries and HAL configuration.
        log("[5/7] Native ELF / VINTF / init 分析")
        native = []
        configs = {}
        hal = []
        extraction = []

        targets = [
            "/lib", "/lib64",
            "/system/lib", "/system/lib64",
            "/vendor/lib", "/vendor/lib64",
            "/product/lib", "/product/lib64",
            "/system_ext/lib", "/system_ext/lib64",
            "/etc/vintf", "/vendor/etc/vintf",
            "/system/etc/vintf", "/product/etc/vintf",
            "/system_ext/etc/vintf",
            "/etc/init", "/vendor/etc/init",
            "/system/etc/init", "/product/etc/init",
            "/system_ext/etc/init"
        ]

        if tools["debugfs"]:
            for i, (image, original) in enumerate(usable):
                rec = {
                    "image": original["path"],
                    "extracts": []
                }

                imgdir = work / ("extract_" + str(i))
                imgdir.mkdir()

                for j, target in enumerate(targets):
                    dest = imgdir / ("d" + str(j))
                    dest.mkdir()

                    rc, out = debugfs(
                        tools["debugfs"], image,
                        "rdump " + target + " " + str(dest), 300
                    )

                    got = any(x.is_file() for x in dest.rglob("*"))
                    rec["extracts"].append({
                        "target": target,
                        "exit": rc,
                        "extracted": got,
                        "output": out[-350:]
                    })

                    if not got:
                        continue

                    for f in dest.rglob("*"):
                        if not f.is_file():
                            continue

                        low = f.name.lower()

                        if low.endswith((".so", ".elf")):
                            info = elf_info(f, readelf)
                            if info:
                                native.append(info)

                        if low.endswith((".xml", ".rc", ".manifest", ".matrix")):
                            if f.stat().st_size > 4 * 1024 * 1024:
                                continue
                            try:
                                content = f.read_text(
                                    encoding="utf-8", errors="replace"
                                )
                                configs[str(f)] = {
                                    "size": f.stat().st_size,
                                    "sha256": sha_file(f)
                                }

                                for ln, line in enumerate(content.splitlines(), 1):
                                    st = line.strip()
                                    if re.search(
                                        r"<hal\b|<name>|<interface>|"
                                        r"service\s+.*hal|interface\s+.*default|"
                                        r"vendor\..*",
                                        st, re.I
                                    ):
                                        hal.append({
                                            "file": str(f),
                                            "line": ln,
                                            "text": st[:400]
                                        })
                            except Exception:
                                pass

                extraction.append(rec)
        else:
            extraction.append({"status": "debugfs_unavailable"})

        # Scan project-local ELF files too; never repeat DEX analysis.
        known = {x["sha256"] for x in native}

        for root, dirs, files in os.walk(PROJECT):
            dirs[:] = [
                d for d in dirs
                if d not in excluded
                and d not in (".git", "__pycache__")
            ]

            for name in files:
                if not name.lower().endswith((".so", ".elf")):
                    continue
                p = Path(root) / name
                try:
                    info = elf_info(p, readelf)
                    if info and info["sha256"] not in known:
                        native.append(info)
                        known.add(info["sha256"])
                except Exception:
                    pass

        deps = [
            {
                "library": x["path"],
                "needed": n,
                "architecture": x["machine"]
            }
            for x in native for n in x.get("needed", [])
        ]

        save_json("native_elf.json", native)
        save_json("hal_vintf_init.json", {
            "config_files": configs,
            "hal_candidates": hal
        })
        save_json("ext4_extraction.json", extraction)

        with (OUT / "native_dependencies.csv").open(
            "w", newline="", encoding="utf-8"
        ) as f:
            w = csv.DictWriter(
                f, fieldnames=("library", "needed", "architecture")
            )
            w.writeheader()
            w.writerows(deps)

        # 6. Evidence-based report.
        log("[6/7] 生成兼容性分析报告")
        warnings = []

        if not candidates:
            warnings.append("没有发现分区镜像")
        if any(x["format"] == "sparse" for x in candidates) and not tools["simg2img"]:
            warnings.append("Sparse 镜像存在，但 simg2img 不可用")
        if not usable:
            warnings.append("没有可读取的 ext4 镜像")
        if not native:
            warnings.append("没有读取到 ELF，Native ABI 兼容性无法判定")
        if not configs:
            warnings.append("没有读取到 VINTF/init 配置，HAL 兼容性无法判定")

        result = {
            "project": str(PROJECT),
            "source_report": str(previous),
            "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "image_count": len(candidates),
            "usable_ext4_count": len(usable),
            "sparse_conversions": conversions,
            "native_elf_count": len(native),
            "native_dependency_count": len(deps),
            "hal_config_count": len(configs),
            "hal_candidate_count": len(hal),
            "tools": tools,
            "warnings": warnings,
            "limitations": [
                "DT_NEEDED 静态依赖仍需与目标 PE12 Vendor 库逐项比对。",
                "VINTF 声明不等于 HAL 服务能够启动。",
                "需要核对目标设备实际 HAL manifest、matrix 和 init 服务。",
                "本任务不刷写、不修改镜像，也不声称已完成真机启动验证。",
                "已有 Framework/DEX 索引直接复用，不重复转换。"
            ]
        }

        save_json("NATIVE_HAL_RESULT.json", result)

        lines = [
            "# OneUI Dumpling Native / HAL 分析",
            "",
            "- 历史报告：" + str(previous),
            "- 分区镜像：" + str(len(candidates)),
            "- 可读取 ext4：" + str(len(usable)),
            "- Native ELF：" + str(len(native)),
            "- DT_NEEDED：" + str(len(deps)),
            "- VINTF/init 配置：" + str(len(configs)),
            "- HAL 候选：" + str(len(hal)),
            "",
            "## 警告"
        ]
        lines += ["- " + x for x in warnings] or ["- 无扫描缺项"]
        lines += ["", "## 分析限制"]
        lines += ["- " + x for x in result["limitations"]]

        (OUT / "REPORT.md").write_text(
            "\n".join(lines), encoding="utf-8"
        )

        # 7. Sensitive scan, ZIP archive, upload and SHA256 readback.
        log("[7/7] 敏感信息检查、归档上传、SHA256 回读")

        bundle = OUT / "oneui_native_hal_reports.zip"
        include = []

        for p in OUT.rglob("*"):
            if not p.is_file() or p == bundle:
                continue
            if "work" in p.relative_to(OUT).parts:
                continue
            if p.suffix.lower() not in allowed:
                continue
            data = p.read_bytes()
            if not sensitive_ok(data):
                raise RuntimeError(
                    "敏感信息检查失败，拒绝上传：" + str(p.relative_to(OUT))
                )
            include.append(p)

        with zipfile.ZipFile(
            bundle, "w", zipfile.ZIP_DEFLATED, compresslevel=6
        ) as z:
            for p in include:
                z.write(p, str(p.relative_to(OUT)))

        data = bundle.read_bytes()
        if len(data) > 24 * 1024 * 1024:
            raise RuntimeError(
                "ZIP 超过 24 MiB 安全上传限制；已保留本地报告，未上传。"
            )

        token = get_token()
        remote = "archives/" + TASK

        zip_info = upload(
            token, remote + "/oneui_native_hal_reports.zip", data
        )

        manifest = {
            "schema_version": 1,
            "task_id": TASK,
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "repository": REPO,
            "branch": BRANCH,
            "source_report": previous.name,
            "files": [zip_info],
            "contents": [
                {
                    "name": str(p.relative_to(OUT)),
                    "size_bytes": p.stat().st_size,
                    "sha256": sha_file(p)
                }
                for p in include
            ],
            "warnings": warnings,
            "linkage": "task_id plus SHA256"
        }

        manifest_data = json.dumps(
            manifest, ensure_ascii=False, indent=2
        ).encode()

        if not sensitive_ok(manifest_data):
            raise RuntimeError("Manifest 敏感信息检查失败")

        manifest_info = upload(
            token, remote + "/manifest.json", manifest_data
        )

        log("[上传] ZIP SHA256 回读通过")
        log("[上传] Manifest SHA256 回读通过")
        log("[归档] " + manifest_info["url"])
        log("[本地报告] " + str(OUT))
        log("[Native] ELF=" + str(len(native)))
        log("[HAL] 配置=" + str(len(configs)) +
            "；候选=" + str(len(hal)))
        log("[警告] " + str(len(warnings)))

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
