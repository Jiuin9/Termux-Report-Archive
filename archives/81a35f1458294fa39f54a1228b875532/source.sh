#!/data/data/com.termux/files/usr/bin/bash
set -Eeuo pipefail

GREEN='\033[1;92m'
RESET='\033[0m'
SRC="$HOME/usbmuxd_android_fd/source_fd"
STAMP="$(date +%Y%m%d_%H%M%S)"
BACKUP="$HOME/usbmuxd_android_fd/repair_backup_$STAMP"

echo "================================================"
printf "${GREEN}执行${RESET}\n"
echo "================================================"

fail() {
    echo "[失败] $*"
    exit 1
}

for x in python3 autoreconf libtoolize make clang pkg-config which; do
    command -v "$x" >/dev/null 2>&1 || fail "缺少依赖：$x"
done

[ -d "$SRC/src" ] || fail "源码目录不存在"
[ -f "$SRC/src/usb.c" ] || fail "usb.c 不存在"
[ -f "$SRC/src/usb.h" ] || fail "usb.h 不存在"
[ -f "$SRC/src/main.c" ] || fail "main.c 不存在"

mkdir -p "$BACKUP"
cp -p "$SRC/src/usb.c" "$SRC/src/usb.h" "$SRC/src/main.c" "$BACKUP/"
echo "[备份] $BACKUP"

echo "[检查] FD 补丁标记"
grep -q 'TERMUX_USB_FD_MODE' "$SRC/src/usb.c" ||
    fail "usb.c 未发现 FD 补丁标记"
grep -q 'usb_init_fd' "$SRC/src/usb.h" ||
    fail "usb.h 未发现 FD 初始化声明"
grep -q 'TERMUX_USB_FD' "$SRC/src/main.c" ||
    fail "main.c 未发现 FD 环境变量入口"

echo "[修复] usb.h 声明换行"
python3 - "$SRC/src/usb.h" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
bad = r'int usb_init(void);\nint usb_init_fd(int fd);'
good = 'int usb_init(void);\nint usb_init_fd(int fd);'
if bad in s:
    s = s.replace(bad, good, 1)
elif good not in s:
    raise SystemExit("usb.h 声明位置不符合预期，停止")
p.write_text(s)
PY

echo "[修复] FD 初始化失败回收路径"
python3 - "$SRC/src/usb.c" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()

old = '''    res = usb_device_add(dev, handle);
    if (res < 0) {
        usbmuxd_log(LL_FATAL, "Could not initialize device from authorized FD");
        libusb_close(handle);
        collection_free(&device_list);
        libusb_exit(usb_ctx);
        usb_ctx = NULL;
        close(fd);
        usb_wrapped_fd = -1;
        return -1;
    }
'''
new = '''    res = usb_device_add(dev, handle);
    if (res < 0) {
        usbmuxd_log(LL_FATAL, "Could not initialize device from authorized FD");

        /*
         * usb_device_add() stores the provided handle in usbdev before
         * submitting its first control transfer. On that failure path it
         * marks the device dead. Reap it here so usb_disconnect() owns the
         * single handle close and frees the device collections.
         */
        reap_dead_devices();

        libusb_exit(usb_ctx);
        usb_ctx = NULL;
        close(fd);
        usb_wrapped_fd = -1;
        return -1;
    }
'''
if old in s:
    s = s.replace(old, new, 1)
elif new not in s:
    raise SystemExit("FD 初始化失败代码块与预期不符，停止")
p.write_text(s)
PY

echo "[修复] 检查版本文件"
if [ ! -s "$SRC/.tarball-version" ]; then
    printf '%s\n' '1.1.1-fd' > "$SRC/.tarball-version"
fi
echo "[版本] $(cat "$SRC/.tarball-version")"

echo "[检查] 关键补丁结构"
grep -nF 'int usb_init(void);' "$SRC/src/usb.h"
grep -nF 'int usb_init_fd(int fd);' "$SRC/src/usb.h"
grep -nF 'reap_dead_devices();' "$SRC/src/usb.c" | tail -n 4
grep -nF 'libusb_wrap_sys_device' "$SRC/src/usb.c"

echo "[配置] 生成构建系统"
cd "$SRC"
autoreconf -fi

echo "[配置] 独立构建"
./configure \
    --prefix="$PREFIX" \
    --without-systemd \
    --without-udev

echo "[编译] usbmuxd"
make -j2

echo "================================================"
echo "[成功] 编译完成"
echo "[产物] $SRC/src/usbmuxd"
sha256sum "$SRC/src/usbmuxd"
echo "[说明] 尚未安装、启动或连接设备"
echo "================================================"
