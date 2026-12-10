# OnePlus 5T Debian：PhoneKB 登录前蓝牙启动审计与修订

审计日期：2026-12-10  
目标设备：OnePlus 5T / dumpling / ONEPLUS A5010  
键盘设备：OnePlus 9 Pro（Android 14）+ PhoneKB  
唯一目标：Debian 的 tty1 登录提示出现之前，蓝牙控制器、BlueZ、PhoneKB HID 连接和 Linux 键盘输入设备全部就绪。

> 本文件是部署方案修订，不代表已经在真实 5T 上完成驱动验证、配对或启动测试。未确认的设备参数不得伪造；原始 rootfs.img 和 Boot 分区不在本次 GitHub 修订中修改。

## 1. 审计发现与已修正问题

1. 旧方案只等待 `/sys/class/bluetooth/hci0`。这只能证明 HCI 控制器节点存在，不能证明 PhoneKB 已连接或 HID 键盘已注册。修订为分别等待 HCI 和已信任 PhoneKB 对应的键盘输入设备。
2. 旧方案在 readiness 服务内部等待 HCI，但又依赖 bluetooth.service。顺序不够清晰。修订为独立 `bluetooth-hci-ready.service`，并通过 bluetooth.service drop-in 建立 Requires/After 关系。
3. `rfkill unblock bluetooth` 不等于控制器上电。修订为 BlueZ 启动后执行 `bluetoothctl power on`，再检查控制器 Powered 状态。
4. 仅启用 bluetooth.service 不会自动完成首次配对。首次配对、信任和保存 bond 必须先完成；之后才测试自动重连。
5. 不再使用未经验证的 FIFO 配对代理或虚构的 Python D-Bus Agent。
6. 固件文件名统一为 `crbtfw21.tlv` 与 `nv21.bin`；此前出现的 `crnv21.bin` 是错误名称。
7. `UserspaceHID=true` 只有在内核 UHID 支持存在时才有意义；它不是蓝牙驱动或固件的替代品。

## 2. 依赖关系（修订后）

```text
Linux 6.1 kernel + device tree + Qualcomm BT firmware
                 |
                 v
         /sys/class/bluetooth/hci0
                 |
                 v
      bluetooth-hci-ready.service
                 |
                 v
          bluetooth.service
                 |
                 v
       bluetoothctl power on
                 |
                 v
  trusted PhoneKB reconnects to the 5T
                 |
                 v
 Linux input keyboard device is registered
                 |
                 v
    debian-bluetooth-ready.service
                 |
                 v
          getty@tty1.service
                 |
                 v
       Debian tty1 login prompt
```

关键点：`getty@tty1.service` 依赖的是 HID 键盘 readiness，不是单纯的 HCI readiness。

## 3. 先决条件（任何一项未证实，都不得部署登录门控）

### 3.1 内核与设备树

检查当前用于启动 Debian 的 6.1 内核配置，至少核实以下能力（内建或可用模块）：

- `CONFIG_BT`
- `CONFIG_BT_BREDR`
- `CONFIG_BT_HCIUART`
- `CONFIG_BT_HCIUART_QCA`
- `CONFIG_BT_HCIUART_SERDEV`（若该内核使用 serdev 连接）
- `CONFIG_BT_QCA`（若该内核配置使用此项）
- `CONFIG_SERIAL_DEV_BUS`（若 serdev 路径需要）
- `CONFIG_INPUT`
- `CONFIG_HID`
- `CONFIG_UHID`

还必须确认 dumpling 对应设备树中的蓝牙 UART/serdev 节点启用且绑定到正确驱动。不能仅凭安装 BlueZ 或复制固件就断言 WCN3990 可用。具体配置符号应以实际 6.1 内核的 `Kconfig`、`/proc/config.gz` 或 `/boot/config-$(uname -r)` 为准；若某符号在该内核版本不存在，应查对应 Kconfig，不要强行写入。

### 3.2 Qualcomm 固件

OnePlus dumpling 的 qcom-fw-setup 配置使用：

```bash
par bluetooth
fw image/cr{btfw21.tlv,nv21.bin} qca/
```

预期 Debian 目标：

```text
/lib/firmware/qca/crbtfw21.tlv
/lib/firmware/qca/nv21.bin
```

参考项目： https://github.com/JamiKettunen/qcom-fw-setup

提取前必须确认设备上的 bluetooth 分区可读、固件源文件真实存在、提取工具版本和输出校验值。不要在 TWRP 中用旧版 e2fsck 修改当前 ext4 rootfs；不要格式化或重建原始 rootfs.img。

### 3.3 Debian 软件

需要确认安装：

- bluez
- dbus
- rfkill
- systemd-udev（提供 udevadm 和键盘设备属性识别）

BlueZ 的 `bluetooth.service` 由软件包提供，不要直接覆盖发行版原始 unit；使用 drop-in。

## 4. 配置文件模板

以下模板只有在完成首次配对、确认 PhoneKB 的实际蓝牙 MAC 和 Linux 输入设备名称之后才能启用。

### 4.1 HCI 等待脚本

安装为 `/usr/local/libexec/wait-bt-hci.sh`，权限 0755：

```sh
#!/bin/sh
set -eu

rfkill unblock bluetooth || true

i=0
while [ "$i" -lt 60 ]; do
    if [ -d /sys/class/bluetooth/hci0 ]; then
        exit 0
    fi
    i=$((i + 1))
    sleep 1
done

echo "Bluetooth HCI controller hci0 did not appear within 60 seconds" >&2
exit 1
```

### 4.2 HID 就绪等待脚本

安装为 `/usr/local/libexec/wait-phonekb-hid.sh`，权限 0755：

```sh
#!/bin/sh
set -eu

CONF=/etc/default/phonekb-hid
[ -r "$CONF" ] || {
    echo "Missing $CONF; configure the paired PhoneKB MAC and input name first" >&2
    exit 2
}

. "$CONF"
: "${PHONEKB_MAC:?PHONEKB_MAC is required}"
: "${PHONEKB_INPUT_NAME:?PHONEKB_INPUT_NAME is required}"

bluetoothctl power on

deadline=$(( $(date +%s) + 120 ))
while [ "$(date +%s)" -lt "$deadline" ]; do
    controller=$(bluetoothctl show 2>/dev/null || true)
    info=$(bluetoothctl info "$PHONEKB_MAC" 2>/dev/null || true)

    if printf '%s\n' "$controller" | grep -q 'Powered: yes' &&
       printf '%s\n' "$info" | grep -q 'Connected: yes' &&
       printf '%s\n' "$info" | grep -q 'Trusted: yes'; then

        for namefile in /sys/class/input/event*/device/name; do
            [ -r "$namefile" ] || continue
            name=$(cat "$namefile")
            [ "$name" = "$PHONEKB_INPUT_NAME" ] || continue

            event=${namefile#/sys/class/input/}
            event=${event%%/*}
            dev="/dev/input/$event"
            [ -e "$dev" ] || continue

            if udevadm info --query=property --name="$dev" 2>/dev/null |
               grep -qx 'ID_INPUT_KEYBOARD=1'; then
                echo "PhoneKB trusted connection and keyboard input device are ready"
                exit 0
            fi
        done
    fi

    sleep 1
done

echo "PhoneKB HID keyboard was not ready within 120 seconds" >&2
exit 1
```

注意：此脚本要求准确配置设备 MAC 和输入设备名称，不猜测 PhoneKB 的 HID product name。必须先通过真实设备配对后读取 `bluetoothctl info MAC`、`/sys/class/input/event*/device/name` 和 `udevadm info` 的实际结果。若实际 udev 属性或设备名称不同，应按现场结果修订脚本，不能直接假定匹配成功。

**重要补充（本轮二次审计）：此脚本是“等待并验收”，不是“主动建立连接”。它不会调用 `bluetoothctl connect`，也不能唤醒或启动 9 Pro 上的 PhoneKB。PhoneKB 必须在 Android 端已启动并按其实现自动向已配对主机建立 HID 连接；若实测需要手动打开 App/点击连接，则当前无人值守启动目标尚未达成，不能启用 tty1 门控。BlueZ 的 `Device1.Connect()` 对 LE 设备还要求先收到有效 advertising report，因此不能在没有确认 PhoneKB 广播方式前盲目加入固定 connect 命令。

配置文件 `/etc/default/phonekb-hid` 示例（占位值必须替换）：

```sh
PHONEKB_MAC='AA:BB:CC:DD:EE:FF'
PHONEKB_INPUT_NAME='REPLACE_WITH_REAL_INPUT_DEVICE_NAME'
```

### 4.3 HCI readiness systemd unit

`/etc/systemd/system/bluetooth-hci-ready.service`：

```ini
[Unit]
Description=Wait for OnePlus 5T Bluetooth HCI controller
Requires=systemd-udevd.service systemd-udev-trigger.service
After=systemd-udevd.service systemd-udev-trigger.service
Before=bluetooth.service

[Service]
Type=oneshot
ExecStart=/usr/local/libexec/wait-bt-hci.sh
TimeoutStartSec=75
RemainAfterExit=yes
```

### 4.4 BlueZ service drop-in

`/etc/systemd/system/bluetooth.service.d/10-hci-ready.conf`：

```ini
[Unit]
Requires=bluetooth-hci-ready.service
After=bluetooth-hci-ready.service
```

### 4.5 PhoneKB readiness unit

`/etc/systemd/system/debian-bluetooth-ready.service`：

```ini
[Unit]
Description=Wait until trusted PhoneKB Bluetooth HID keyboard is usable
Requires=dbus.service bluetooth.service
After=dbus.service bluetooth.service
Before=getty@tty1.service

[Service]
Type=oneshot
ExecStart=/usr/local/libexec/wait-phonekb-hid.sh
TimeoutStartSec=150
RemainAfterExit=yes
```

### 4.6 tty1 登录门控

`/etc/systemd/system/getty@tty1.service.d/10-phonekb-required.conf`：

```ini
[Unit]
Requires=debian-bluetooth-ready.service
After=debian-bluetooth-ready.service
```

此门控意味着 PhoneKB 未连接或 HID 设备未出现时，tty1 登录提示不会启动。不要在未建立其他维护通道前启用；否则首次配对失败时，可能没有本地登录输入途径。

### 4.7 BlueZ HID 设置

可在 `/etc/bluetooth/input.conf` 中明确写：

```ini
[General]
UserspaceHID=true
```

该项不能弥补内核缺少 `CONFIG_UHID`。BlueZ 此设置默认值在所查版本中已为 true，显式设置主要是固定配置意图。

## 5. 首次配对与重连流程（必须先于 tty1 门控）

1. 在不启用 tty1 门控的维护启动中，确保 5T 的 HCI 和 BlueZ 正常工作。
2. 在 Debian 的可用维护终端运行 `bluetoothctl`。
3. 执行 `power on`、`agent on`、`default-agent`、`scan on`。
4. 确认 PhoneKB 广播设备的真实 MAC；执行 `pair <MAC>`，按实际配对提示完成流程。
5. 执行 `trust <MAC>`，再执行 `connect <MAC>` 和 `info <MAC>`。
6. 确认 `Connected: yes`、`Trusted: yes`，并在 `/sys/class/input/event*/device/name` 找到真实键盘设备名称。
7. 使用 `udevadm info --query=property --name=/dev/input/eventN` 确认该节点有 `ID_INPUT_KEYBOARD=1`。
8. 写入 `/etc/default/phonekb-hid`，手动运行 `wait-phonekb-hid.sh` 验证。
9. 完整关机再启动，确认 PhoneKB 端按预期自动启动/重新连接。若 PhoneKB 需要用户手动打开 App 或点连接，systemd 等待脚本不会替 Android 自动启动 App；需先解决手机端自动启动/重连条件。

不要把未经实际验证的 `NoInputNoOutput` Agent、固定 PIN 或虚构 D-Bus Python 代码写进部署脚本。PhoneKB 的配对交互必须以实际 App 与 BlueZ 提示为准。

## 6. 安装与启用顺序

以下顺序不能颠倒：

1. 只读核验内核配置、设备树、HCI 驱动绑定和固件分区。
2. 准备固件文件并校验哈希；确认目标 rootfs 可安全读写（原始镜像保留备份）。
3. 安装 bluez、dbus、rfkill、systemd-udev。
4. 不启用 tty1 门控，先启动 Debian 并通过维护终端完成首次配对、信任与输入设备识别。
5. 安装两个等待脚本、两个 systemd service unit 和两个 service drop-in（共四份 unit/drop-in 配置）。
6. 运行 shell 语法检查：`sh -n /usr/local/libexec/wait-bt-hci.sh` 与 `sh -n /usr/local/libexec/wait-phonekb-hid.sh`。
7. 运行 `systemd-analyze verify` 检查 unit 文件；执行 `systemctl daemon-reload`。
8. 手动运行 HCI 等待脚本、HID 等待脚本，均成功后再启用门控。
9. 确认 `bluetooth.service` 已启用并会在目标启动目标中被拉起；HCI readiness 由其 drop-in 的 `Requires/After` 自动拉起，不要把“enable 一个 oneshot unit”误当作依赖关系。启用 tty1 drop-in 前，再次确认维护通道可用。
10. 重启后检查 `systemctl status bluetooth-hci-ready bluetooth debian-bluetooth-ready getty@tty1` 与 `journalctl -b -u ...`。
11. 最终验收：登录提示出现前，PhoneKB 已连接且 HID 键盘输入设备存在；实际输入用户名和密码成功。

## 7. 故障保护与回滚

- 在首次配对和手动脚本验证成功前，绝不安装/启用 tty1 门控。
- 如果门控导致 tty1 不启动，通过已验证的维护通道进入系统，移除 `getty@tty1.service.d/10-phonekb-required.conf`，执行 `systemctl daemon-reload`。
- 不要通过反复刷写 Boot、格式化 rootfs 或旧版 e2fsck 来处理蓝牙问题。
- HCI 不出现时，回到内核/设备树/固件阶段；不要靠重启 bluetooth.service 掩盖驱动问题。
- HCI 出现但 HID 不出现时，检查 PhoneKB 配对/信任/连接、BlueZ input plugin、UHID、udev 属性，不要把 HCI 存在视为成功。

## 8. 参考项目

- qcom-fw-setup（dumpling 固件提取配置）：https://github.com/JamiKettunen/qcom-fw-setup
- OnePlus 5/5T Linux 硬件支持参考：https://github.com/JamiKettunen/linux-mainline-oneplus5
- PhoneKB Android Bluetooth HID：https://github.com/linxun314/phonekb
- BlueZ：https://github.com/bluez/bluez
- BlueZ input.conf：https://kernel.googlesource.com/pub/scm/bluetooth/bluez/+/refs/heads/master/profiles/input/input.conf
- Debian BlueZ bluetooth.service：https://sources.debian.org/src/bluez/5.88-1/src/bluetooth.service.in

## 9. 本次审计状态

| 项目 | 状态 |
|---|---|
| 旧方案 HCI 与 HID 混为一谈 | 已在文档/脚本设计中修正 |
| HCI 与 BlueZ 启动顺序 | 已拆分并建立 systemd 依赖；本轮补齐 udevd/udev-trigger 的显式 Requires/After |
| 蓝牙上电检查 | 已加入 `bluetoothctl power on` |
| 首次配对遗漏 | 已补充为门控启用前的必经步骤 |
| 错误固件名 crnv21.bin | 已纠正为 nv21.bin |
| HID 输入设备检查 | 已增加 MAC、Trusted、Connected、input name、udev keyboard 属性检查 |
| Shell/systemd 静态语法测试 | 尚未在目标 Debian rootfs 执行 |
| 内核/设备树/固件实机验证 | 待 5T 只读检查 |
| PhoneKB 首次配对及自动重连 | 待实机验证 |
| tty1 登录前键盘可用 | 待重启验收 |

本次 GitHub 提交只新增审计与修订说明，不会修改设备、原始 rootfs.img、Boot 分区或现有历史归档。
