#!/usr/bin/env python3
"""GPT LogBridge for Termux: local logging + private GitHub archive."""
import argparse
import base64
import getpass
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime
from pathlib import Path

APP = "GPT LogBridge"
OWNER = "Jiuin9"
REPO = "Termux-Report-Archive"
BRANCH = "main"
HOME = Path.home()
ROOT = HOME / ".local/share/gpt-logbridge"
LOGS = ROOT / "logs"
QUEUE = ROOT / "queue"
REPORTS = ROOT / "reports"
BACKUPS = ROOT / "backup"
CONFIG_DIR = HOME / ".config/gpt-logbridge"
CONFIG = CONFIG_DIR / "config.json"
TOKEN_FILE = CONFIG_DIR / "github_token"
MAX_LOG = 1_000_000
API = "https://api.github.com"
UA = "Termux-GPT-LogBridge/3.0"

PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.S)
RULES = [
    (re.compile(r"(?im)^((?:set-cookie|cookie|authorization)\s*:\s*).+$"), r"\1[已脱敏]"),
    (re.compile(r'''(?i)([\"']?(?:api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|password|passwd|client[_-]?secret|secret[_-]?key|private[_-]?key|bot[_-]?token|github[_-]?token)[\"']?\s*[:=]\s*)(?:\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s,;&}]+)'''), r"\1[已脱敏]"),
    (re.compile(r'''(?i)(--?(?:password|passwd|token|api[-_]?key|secret|cookie|authorization))(?:=|\s+)(?:\"[^\"]*\"|'[^']*'|\S+)'''), r"\1 [已脱敏]"),
    (re.compile(r"(?i)\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}"), "[认证凭据已脱敏]"),
    (re.compile(r"(?i)([?&](?:access_token|token|api_key|key|password|secret|signature|auth)=)[^&#\s]+"), r"\1[已脱敏]"),
    (re.compile(r"(?i)\b(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]{12,}\b"), "[GitHub凭据已脱敏]"),
    (re.compile(r"(?i)\b(?:sk-(?:proj-)?|glpat-|xox[baprs]-)[A-Za-z0-9_-]{12,}\b"), "[已脱敏凭据]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[已脱敏凭据]"),
    (re.compile(r"(?i)(https?://)[^/\s:@]+:[^@\s/]+@"), r"\1[凭据已脱敏]@"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b"), "[疑似JWT凭据已脱敏]"),
]


def secure_dir(path):
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(path, 0o700)


def atomic_write(path, data, mode=0o600):
    # Do not chmod arbitrary parents (notably $PREFIX/bin) when writing a file.
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp-" + uuid.uuid4().hex)
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        os.chmod(path, mode)
    finally:
        try:
            tmp.unlink()
        except OSError:
            pass


def atomic_json(path, obj):
    atomic_write(path, (json.dumps(obj, ensure_ascii=False, indent=2) + "\n").encode(), 0o600)


def redact(text):
    text = PRIVATE_KEY.sub("[私钥内容已脱敏]", text)
    for pattern, replacement in RULES:
        text = pattern.sub(replacement, text)
    return text


def safe_to_upload(text):
    if PRIVATE_KEY.search(text):
        return False
    checks = [
        r"(?i)\b(?:api[_-]?key|access[_-]?token|refresh[_-]?token|password|passwd|client[_-]?secret|private[_-]?key|github[_-]?token)\b\s*[:=]\s*(?!\[已脱敏\])\S+",
        r"(?i)\b(?:Bearer|Basic)\s+(?!\[认证凭据已脱敏\])\S+",
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----",
        r"(?i)\b(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]{12,}\b",
    ]
    return not any(re.search(p, text) for p in checks)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "拒绝 HTTP 重定向", headers, fp)


OPENER = urllib.request.build_opener(NoRedirect)


def api_request(method, path, token, payload=None, limit=2_000_000):
    url = API + path
    data = None if payload is None else json.dumps(payload, ensure_ascii=False).encode()
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": "Bearer " + token,
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": UA,
    }
    if data is not None:
        headers["Content-Type"] = "application/json; charset=utf-8"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with OPENER.open(req, timeout=30) as resp:
            body = resp.read(limit + 1)
            if len(body) > limit:
                raise RuntimeError("GitHub API 响应超过限制")
            return resp.status, body
    except urllib.error.HTTPError as exc:
        # Do not include response bodies or request headers: they may contain private data.
        raise RuntimeError("GitHub API 请求失败，HTTP {}".format(exc.code)) from None


def git_credential_token():
    """Read an existing credential through Git's configured credential helper."""
    git = shutil.which("git")
    if not git:
        return ""
    try:
        p = subprocess.run(
            [git, "credential", "fill"], input=b"protocol=https\nhost=github.com\n\n",
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=8, check=False,
        )
        if p.returncode != 0:
            return ""
        for line in p.stdout.decode("utf-8", "replace").splitlines():
            if line.startswith("password=") and line[9:].strip():
                return line[9:].strip()
    except Exception:
        pass
    return ""


def get_token(interactive=True):
    for name in ("GITHUB_TOKEN", "GH_TOKEN"):
        value = os.environ.get(name, "").strip()
        if value:
            return value, False
    if TOKEN_FILE.is_file():
        if TOKEN_FILE.stat().st_mode & 0o077:
            raise RuntimeError("GitHub Token 文件权限不安全；请修复为 600")
        value = TOKEN_FILE.read_text(encoding="utf-8").strip()
        if value:
            return value, False
    value = git_credential_token()
    if value:
        return value, False
    # gh is optional; use it only when already installed and authenticated.
    gh = shutil.which("gh")
    if gh:
        try:
            p = subprocess.run([gh, "auth", "token"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=8, check=False)
            value = p.stdout.decode().strip() if p.returncode == 0 else ""
            if value:
                return value, False
        except Exception:
            pass
    if not interactive:
        raise RuntimeError("未找到现有 GitHub 凭据")
    value = getpass.getpass("请输入现有 GitHub Token（隐藏输入；仅在本地加密权限文件保存）：").strip()
    if not value:
        raise RuntimeError("未提供 GitHub Token")
    atomic_write(TOKEN_FILE, (value + "\n").encode(), 0o600)
    return value, True


def repo_path(filename):
    return "logs/" + filename


def github_upload(token, filename, content, message):
    if len(content) > MAX_LOG:
        raise RuntimeError("脱敏日志超过 1 MB 限制")
    path = "/repos/{}/{}/contents/{}".format(OWNER, REPO, urllib.parse.quote(repo_path(filename), safe="/"))
    payload = {
        "message": message[:120],
        "content": base64.b64encode(content).decode("ascii"),
        "branch": BRANCH,
    }
    _, body = api_request("PUT", path, token, payload, limit=2_000_000)
    result = json.loads(body.decode("utf-8"))
    remote_sha = result.get("content", {}).get("sha", "")
    if not remote_sha:
        raise RuntimeError("GitHub 未返回文件提交 SHA")
    # Read back via Contents API and verify exact bytes.
    _, verify_body = api_request("GET", path + "?ref=" + urllib.parse.quote(BRANCH), token, None, limit=2_000_000)
    remote = json.loads(verify_body.decode("utf-8"))
    encoded = remote.get("content", "").replace("\n", "")
    decoded = base64.b64decode(encoded, validate=False)
    if hashlib.sha256(decoded).digest() != hashlib.sha256(content).digest():
        raise RuntimeError("GitHub 远程内容 SHA256 校验失败")
    return "https://github.com/{}/{}/blob/{}/{}".format(OWNER, REPO, BRANCH, urllib.parse.quote(repo_path(filename), safe="/")), hashlib.sha256(content).hexdigest(), remote_sha


def check_repo(token):
    _, body = api_request("GET", "/repos/{}/{}".format(OWNER, REPO), token, None, limit=262144)
    info = json.loads(body.decode("utf-8"))
    if info.get("full_name", "").lower() != (OWNER + "/" + REPO).lower():
        raise RuntimeError("GitHub 返回的仓库与预设仓库不匹配")
    if info.get("private") is not True:
        raise RuntimeError("目标仓库不是 Private，出于日志隐私保护已停止")
    return info


def load_config():
    if not CONFIG.is_file():
        raise RuntimeError("尚未安装；请先运行 gpt-logbridge install")
    if CONFIG.stat().st_mode & 0o077:
        raise RuntimeError("配置文件权限过宽")
    cfg = json.loads(CONFIG.read_text(encoding="utf-8"))
    if cfg.get("provider") != "github" or cfg.get("repo") != OWNER + "/" + REPO:
        raise RuntimeError("GitHub 配置与正式仓库不匹配")
    return cfg


def install():
    for d in (ROOT, LOGS, QUEUE, REPORTS, BACKUPS, CONFIG_DIR):
        secure_dir(d)
    token, newly_saved = get_token(interactive=True)
    info = check_repo(token)
    old = {}
    if CONFIG.exists():
        try:
            old = json.loads(CONFIG.read_text(encoding="utf-8"))
        except Exception:
            raise RuntimeError("旧配置无法解析；为防止数据丢失，停止修改")
    cfg = {
        "version": 3,
        "provider": "github",
        "repo": OWNER + "/" + REPO,
        "branch": BRANCH,
        "private": True,
        "installed_at": old.get("installed_at", datetime.now().astimezone().isoformat()),
    }
    atomic_json(CONFIG, cfg)
    # Install a compatibility wrapper while preserving the existing command.
    prefix = os.environ.get("PREFIX", "")
    if prefix:
        bin_dir = Path(prefix) / "bin"
        wrapper = bin_dir / "gpt-log"
        bridge = bin_dir / "gpt-logbridge"
        if wrapper.exists():
            backup = BACKUPS / ("gpt-log." + datetime.now().strftime("%Y%m%d_%H%M%S") + ".bak")
            if not backup.exists():
                shutil.copy2(wrapper, backup)
                os.chmod(backup, 0o600)
        wrapper_text = "#!/data/data/com.termux/files/usr/bin/sh\nexec gpt-logbridge run \"$@\"\n"
        atomic_write(wrapper, wrapper_text.encode(), 0o700)
        os.chmod(wrapper, 0o700)
        # bridge executable is the currently running script path, normally PREFIX/bin/gpt-logbridge.
        if not bridge.exists():
            source = Path(__file__).resolve()
            shutil.copy2(source, bridge)
            os.chmod(bridge, 0o700)
    print("[通过] GitHub 私有仓库连接成功：{}".format(info.get("full_name", OWNER + "/" + REPO)))
    print("[通过] GitHub 凭据已通过现有认证方式取得{}".format("并安全保存" if newly_saved else ""))
    print("[通过] 已启用 GitHub 单通道")
    print("[通过] 配置文件：" + str(CONFIG))
    print("[下一步] 执行：gpt-logbridge selfcheck")
    return 0


def selfcheck():
    checks = []
    checks.append(("Python 3.10+", sys.version_info >= (3, 10)))
    checks.append(("Termux PREFIX", bool(os.environ.get("PREFIX"))))
    for p, label in ((ROOT, "项目目录"), (LOGS, "日志目录"), (QUEUE, "队列目录"), (BACKUPS, "备份目录"), (CONFIG_DIR, "配置目录")):
        try:
            secure_dir(p)
            test = p / (".probe-" + uuid.uuid4().hex)
            test.write_text("ok", encoding="utf-8")
            test.unlink()
            checks.append((label + "可写", True))
        except Exception:
            checks.append((label + "可写", False))
    try:
        token, _ = get_token(interactive=False)
        info = check_repo(token)
        checks.append(("GitHub 凭据有效", True))
        checks.append(("目标仓库为私有仓库", info.get("private") is True))
    except Exception:
        checks.append(("GitHub 凭据及仓库访问", False))
    all_ok = True
    for label, passed in checks:
        print("[{}] {}".format("通过" if passed else "失败", label))
        all_ok = all_ok and passed
    print("[结果] " + ("自检通过（未上传测试日志）" if all_ok else "自检未通过"))
    return 0 if all_ok else 1


def queue_job(log_path, filename, sha, command, rc):
    job = {
        "id": uuid.uuid4().hex,
        "log_path": str(log_path),
        "filename": filename,
        "sha256": sha,
        "command": command[:500],
        "return_code": rc,
        "created_at": datetime.now().astimezone().isoformat(),
    }
    atomic_json(QUEUE / (job["id"] + ".json"), job)


def upload_log(log_path, command, rc, token):
    raw = log_path.read_bytes().decode("utf-8", "replace")
    cleaned = redact(raw)
    if not safe_to_upload(cleaned):
        raise RuntimeError("敏感信息复检未通过，禁止上传")
    data = cleaned.encode("utf-8")
    filename = log_path.stem + ".redacted.log"
    url, sha, commit_sha = github_upload(token, filename, data, "Archive Termux log " + filename)
    share = log_path.with_suffix(".share.txt")
    share_data = (
        "GitHub 私有仓库：{}/{}\n文件路径：{}\n日志链接：{}\n脱敏日志 SHA256：{}\nGitHub 文件 SHA：{}\n命令退出状态：{}\n".format(OWNER, REPO, repo_path(filename), url, sha, commit_sha, rc)
    ).encode("utf-8")
    atomic_write(share, share_data, 0o600)
    return url, sha


def retry_queue():
    token, _ = get_token(interactive=False)
    secure_dir(QUEUE)
    pending = 0
    done = 0
    for jobfile in sorted(QUEUE.glob("*.json")):
        try:
            job = json.loads(jobfile.read_text(encoding="utf-8"))
            log_path = Path(job["log_path"])
            if not log_path.is_file():
                raise RuntimeError("本地原始日志不存在")
            current = hashlib.sha256(redact(log_path.read_bytes().decode("utf-8", "replace")).encode("utf-8")).hexdigest()
            if current != job.get("sha256"):
                raise RuntimeError("待重试日志内容已变化")
            url, sha = upload_log(log_path, job.get("command", ""), int(job.get("return_code", 0)), token)
            jobfile.unlink()
            done += 1
            print("[成功] " + url)
        except Exception:
            pending += 1
    print("[队列] 成功：{}；待处理：{}".format(done, pending))
    return 0 if pending == 0 else 1


def run_command(command, no_upload=False):
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        print("用法：gpt-logbridge run -- 命令 参数")
        return 2
    token = None
    if not no_upload:
        load_config()
        token, _ = get_token(interactive=False)
    secure_dir(LOGS)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    log_path = LOGS / "task_{}_{}_{}.log".format(stamp, os.getpid(), uuid.uuid4().hex[:8])
    command_text = redact(" ".join(command))
    header = "GPT LOG BRIDGE\n时间：{}\n命令：{}\n输出：标准输出与错误输出合并记录\n{}\n".format(datetime.now().astimezone().isoformat(), command_text, "-" * 40)
    print("[日志] " + str(log_path), flush=True)
    rc = 127
    with log_path.open("xb") as log:
        os.chmod(log_path, 0o600)
        log.write(header.encode("utf-8"))
        proc = None
        try:
            proc = subprocess.Popen(command, stdin=None, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0, start_new_session=True)
            while True:
                chunk = proc.stdout.read(4096)
                if not chunk:
                    break
                log.write(chunk)
                log.flush()
                try:
                    sys.stdout.buffer.write(chunk)
                    sys.stdout.buffer.flush()
                except (BrokenPipeError, OSError):
                    pass
            rc = proc.wait()
        except KeyboardInterrupt:
            print("\n[中断] 正在终止命令进程组")
            if proc is not None:
                try:
                    os.killpg(proc.pid, signal.SIGTERM)
                    proc.wait(timeout=3)
                except Exception:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except Exception:
                        pass
            rc = 130
        except Exception as exc:
            err = "\n[执行错误] {}\n".format(type(exc).__name__)
            log.write(err.encode())
            print(err, end="")
            rc = 127
        log.write(("\n[命令退出状态] {}\n".format(rc)).encode())
        log.flush()
        os.fsync(log.fileno())
    os.chmod(log_path, 0o600)
    print("\n[日志] 本地原始日志已保留")
    print("[日志] 命令退出状态：{}".format(rc))
    if no_upload:
        print("[跳过] 按要求仅保留本地日志")
        return rc
    if log_path.stat().st_size > MAX_LOG:
        print("[保护] 原始日志超过 1 MB，禁止上传")
        return rc if rc else 5
    try:
        url, sha = upload_log(log_path, command_text, rc, token)
        print("[成功] GitHub 私有仓库上传及 SHA256 回读校验通过")
        print("分享链接：" + url)
        print("脱敏日志 SHA256：" + sha)
    except Exception as exc:
        try:
            raw = log_path.read_bytes().decode("utf-8", "replace")
            cleaned = redact(raw)
            sha = hashlib.sha256(cleaned.encode()).hexdigest()
            if safe_to_upload(cleaned):
                queue_job(log_path, log_path.stem + ".redacted.log", sha, command_text, rc)
                print("[待重试] GitHub 上传失败，已保存本地重试任务：{}".format(type(exc).__name__))
            else:
                print("[保护] 敏感信息复检未通过，未建立上传队列")
        except Exception:
            print("[失败] 上传及队列保存均失败")
        print("[保留] 原始日志：" + str(log_path))
    return rc


def main():
    parser = argparse.ArgumentParser(prog="gpt-logbridge")
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("install", help="配置现有 GitHub 私有仓库")
    sub.add_parser("selfcheck", help="检查本地环境及 GitHub 连接")
    sub.add_parser("retry", help="重试失败的 GitHub 上传")
    runp = sub.add_parser("run", help="记录并上传命令日志")
    runp.add_argument("--no-upload", action="store_true", help="仅记录本地日志")
    runp.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if args.action == "install":
        return install()
    if args.action == "selfcheck":
        return selfcheck()
    if args.action == "retry":
        return retry_queue()
    return run_command(args.command, args.no_upload)


if __name__ == "__main__":
    raise SystemExit(main())
