import os,json,hashlib,time,re
from pathlib import Path
from datetime import datetime

B=Path("/data/data/com.termux/files/usr/var/lib/proot-distro/containers/debian/rootfs/root/oneplus5t-files-mcp/_Cloud_Workspace/ONEUI_BUILD_STAGE_20261126")
D=B/".cleanup_phase4_20261129"
REPORT=D/"onepass_fast_cleanup.json"
MAX=64*1024*1024
TEXT_MAX=8*1024*1024
PROTECTED=("overlay","samsung_source","system.raw.img","readonly.raw.img",
"system.img","vendor.img","new.dat","pe12_base","h2os_vendor",
"original_apks","samsung_app_readonly")
TEMP_EXT={".tmp",".temp",".swp",".swo",".pyc",".pyo"}
TEXT_EXT={".sh",".bash",".py",".json",".xml",".mk",".bp",".prop",
".txt",".md",".list",".rc",".yaml",".yml",".toml",".conf",".cfg",
".ini",".log"}
deleted=[]; errors=[]; retained=[]; freed=0
files=[]; basename_index={}; hash_groups={}; refs=set()
skip_dirs={".git","node_modules"}

def safe(p):
    s=str(p).lower()
    return not any(x in s for x in PROTECTED)

def sha256(p):
    h=hashlib.sha256()
    with p.open("rb") as f:
        for c in iter(lambda:f.read(1024*1024),b""): h.update(c)
    return h.hexdigest()

def remove(p,reason,h,size):
    global freed
    try:
        if not p.exists() or p.is_symlink() or not p.is_file() or not safe(p): return
        p.unlink()
        deleted.append({"path":str(p.relative_to(B)),"size":size,
                        "sha256":h,"reason":reason})
        freed+=size
    except Exception as e:
        errors.append({"path":str(p),"error":repr(e)})

print("================================================")
print("\033[1;92m执行\033[0m：ROM工程快速全量清理")
print("================================================")
if not B.is_dir(): raise SystemExit("工程目录不存在")

print("[1/4] 单次遍历建立文件索引")
for root,dirs,names in os.walk(B,topdown=True,followlinks=False):
    rp=Path(root)
    dirs[:]=[d for d in dirs if d not in skip_dirs and not (rp/d).is_symlink()]
    for n in names:
        p=rp/n
        try:
            if p.is_symlink() or not p.is_file(): continue
            st=p.stat()
            if st.st_size>MAX: continue
            rel=p.relative_to(B)
            item={"path":p,"size":st.st_size,"mtime":st.st_mtime}
            files.append(item)
            basename_index.setdefault(n,[]).append(str(rel))
        except Exception as e:
            errors.append({"path":str(p),"error":repr(e)})

print("[索引] 小文件数量：",len(files))
print("[2/4] 清除明确的缓存和临时文件（不设日期限制）")
for x in files:
    p=x["path"]
    if not p.exists() or not safe(p): continue
    if p.suffix.lower() in TEMP_EXT or p.name.endswith("~") or p.name.startswith(".#"):
        try:
            h=sha256(p)
            remove(p,"Temporary/cache artifact; no age limit",h,x["size"])
        except Exception as e:
            errors.append({"path":str(p),"error":repr(e)})

print("[3/4] 单次哈希分组与引用核验")
for x in files:
    p=x["path"]
    if not p.exists() or not safe(p): continue
    rel=p.relative_to(B)
    if not rel.parts or rel.parts[0] not in ("reports","output"): continue
    if p.suffix.lower() in (".img",".br",".zip",".apk",".jar",".so",".dex",".odex",".oat",".pdf"):
        continue
    try:
        h=sha256(p)
        hash_groups.setdefault((x["size"],h),[]).append(p)
    except Exception as e:
        errors.append({"path":str(p),"error":repr(e)})

text_files=[]
for x in files:
    p=x["path"]
    if not p.exists() or x["size"]>TEXT_MAX or p.suffix.lower() not in TEXT_EXT:
        continue
    text_files.append(p)

for i,p in enumerate(text_files):
    try:
        with p.open("r",encoding="utf-8",errors="ignore") as f:
            for line in f:
                for token in re.findall(r'[\w./@+-]{8,}',line):
                    basename=token.rsplit("/",1)[-1]
                    if basename in basename_index:
                        refs.add(basename)
                        refs.add(token)
    except Exception as e:
        errors.append({"path":str(p),"error":repr(e)})
    if (i+1)%10000==0:
        print("[引用] 已扫描文本文件：",i+1,"/",len(text_files))

for (size,h),group in hash_groups.items():
    if len(group)<2: continue
    group.sort(key=lambda p:(len(p.parts),str(p)))
    for p in group[1:]:
        if not p.exists(): continue
        rel=str(p.relative_to(B))
        if p.name in refs or rel in refs:
            retained.append({"path":rel,"reason":"文件名/路径在工程文本中被引用"})
            continue
        remove(p,"Exact SHA256 duplicate; identical copy retained",h,size)

print("[4/4] 写入完整报告")
result={
 "timestamp":datetime.now().astimezone().isoformat(),
 "workspace":str(B),
 "scan_count":len(files),
 "text_files_scanned":len(text_files),
 "indexed_filenames":len(basename_index),
 "referenced_tokens":len(refs),
 "duplicate_groups":sum(1 for v in hash_groups.values() if len(v)>1),
 "deleted_count":len(deleted),
 "freed_bytes":freed,
 "freed_mib":round(freed/1048576,2),
 "deleted":deleted,
 "retained_referenced_duplicates":retained,
 "errors":errors,
 "core_images_modified":False,
 "overlay_modified":False,
 "policy":"No age limit for temporary/cache files. Exact duplicates only removed when an identical copy remains and no filename/path token reference was found. Unique/ambiguous assets retained."
}
D.mkdir(parents=True,exist_ok=True)
REPORT.write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding="utf-8")
print("================================================")
print("[完成] 文件索引：",len(files))
print("[完成] 文本文件扫描：",len(text_files))
print("[清理] 删除：",len(deleted))
print("[释放] %.2f MiB"%(freed/1048576))
print("[保留] 被引用重复副本：",len(retained))
print("[异常]",len(errors))
print("[报告]",REPORT)
print("[安全] 核心镜像与overlay未修改")
print("================================================")
