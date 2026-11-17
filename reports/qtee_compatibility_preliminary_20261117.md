# Samsung SM-G9500 One UI：QTEE 依赖兼容性初步评估

日期：2026-11-17

## 1. 分析对象与证据来源

- 目标镜像：Samsung SM-G9500（dreamqltechn），Android 9，已解包目录：`/data/local/tmp/system_img_ro`。
- 执行设备：OnePlus 5T（ONEPLUS A5010 / dumpling），Android 12，arm64-v8a，Magisk Root。
- 依赖追踪报告：`qtee_dependency_trace_20261117_194649.txt`，SHA-256：`8ad60530ffce2ed09095160faac8736a794304caf9b047a76aad70f017f52028`。
- Root 补充盘点报告：`native_runtime_root_followup_20261117_223854.txt`，SHA-256：`72cc440ab03bfabd1d1d3806878533b99f1265c20a6d43dc2cb43cb459be917e`。

本评估只依据上述已归档报告中的静态扫描结果，不代表已在目标设备运行或加载这些库。

## 2. Samsung 镜像中的三个未解析依赖

| 缺失依赖 | Samsung 镜像中的引用者 |
|---|---|
| `libQTEEConnector_system.so` | `/system/lib64/libFidoCrypto_system.so`、`/system/lib64/libseccam.so` |
| `libqcbor.so` | `/system/lib64/libsmcinvokecred.so` |
| `vendor.qti.hardware.qteeconnector@1.0.so` | `/system/lib64/libFidoCrypto_system.so`、`/system/lib64/libseccam.so` |

此前镜像 ELF 扫描覆盖 844 个 ELF、528 个唯一动态依赖；这三个依赖均未在 Samsung 镜像中找到同名文件。

## 3. OnePlus 5T 上发现的候选库

### 3.1 QTEE HIDL 接口库

发现两个同名候选：

- `/vendor/lib64/vendor.qti.hardware.qteeconnector@1.0.so`：227,336 字节。
- `/product/lib64/vendor.qti.hardware.qteeconnector@1.0.so`：227,312 字节。

已检查的 Vendor 候选为 ELF64、AArch64、小端，SONAME 为 `vendor.qti.hardware.qteeconnector@1.0.so`，报告记录 299 个全局/弱导出符号。

**判断：** 文件名、SONAME 和 ELF 架构与 Samsung 未解析依赖相符，因此它是值得继续做符号级对照的候选；但目前没有读取 Samsung 消费者的未定义动态符号并与这两个候选逐项匹配，也没有完成版本符号、链接命名空间及 HIDL 服务兼容性核验，不能判定可直接使用。

### 3.2 QTEE Connector 客户端库

OnePlus 5T 存在：

- `/vendor/lib64/libQTEEConnector_vendor.so`：38,368 字节。
- ELF64、AArch64、小端；SONAME 为 `libQTEEConnector_vendor.so`。
- 报告记录 38 个全局/弱导出符号，包含 `QTEEConnectorClient`、`QTEEGPConnectorClient` 相关接口。
- 其 DT_NEEDED 包含 `vendor.qti.hardware.qteeconnector@1.0.so`。

Samsung 所需名称是 `libQTEEConnector_system.so`。两者 SONAME 不同，且分别标记为 system/vendor 变体。

**判断：** 该库可作为功能和符号研究对象，但不能因名称相似或导出类名相似，就视为 `libQTEEConnector_system.so` 的 ABI 等价替代品。改名、软链接或直接复制均不能解决 ABI 和链接命名空间问题。

### 3.3 GP QTEE 客户端库及 HAL 实现

另发现：

- `/vendor/lib64/libGPQTEEC_vendor.so`：28,208 字节，SONAME 同名，导出 10 个 TEEC_QTEE 相关符号；DT_NEEDED 包含 `libGPTEE_vendor.so`、`libQTEEConnector_vendor.so` 和 QTEE HIDL 接口库。
- `/vendor/lib64/hw/vendor.qti.hardware.qteeconnector@1.0-impl.so`：86,408 字节；DT_NEEDED 包含 QTEE HIDL 接口、`libQSEEComAPI.so`、`libGPreqcancel_svc.so` 等。

这些文件表明 OnePlus 当前系统具有一套 QTEE/HIDL 相关实现，但不证明它与 Samsung Android 9 系统侧消费者兼容。

### 3.4 QCBOR

- OnePlus 已扫描的 system、system_ext、product、vendor、Termux 库目录中未发现名为 `libqcbor.so` 的文件。
- Root 补查的 `/apex`、`/system/apex` 和 `/system/lib64/bootstrap` 相关文件名搜索也没有命中。
- 当前报告没有提供可替代 `libqcbor.so` 的候选库或其导出符号证据。

**判断：** `libqcbor.so` 仍是未解决项；不能据此推断 QCBOR 代码已经静态链接进其他库。

## 4. 兼容性判断

| 项目 | 当前证据 | 当前结论 |
|---|---|---|
| ELF 架构 | OnePlus 候选为 ELF64/AArch64；目标依赖来自 64 位镜像扫描 | 架构层面初步匹配，不等于 ABI 匹配 |
| QTEE HIDL 接口 | 同名、同 SONAME，候选导出 299 个符号 | 候选成立，符号兼容未验证 |
| QTEE system 客户端 | 仅发现 vendor SONAME 变体 | 不可视为直接替代 |
| QCBOR | 未发现同名库或已验证替代物 | 仍缺失 |
| Android linker namespace | 尚未逐项核对 system/vendor namespace 配置 | 未验证 |
| HIDL/VINTF 服务 | 尚未对照目标和候选设备 manifest、服务实例及版本 | 未验证 |
| QSEE/TEE 运行环境 | 尚未核对内核驱动、Secure OS、TA、ION/共享内存接口和权限 | 未验证 |

特别注意：Android Treble 的 system/vendor linker namespace 有隔离和可见性规则。一个库即使 ELF 架构、SONAME 和部分符号相符，也不代表 system 分区中的消费者可以加载 vendor 分区中的库。QTEE 运行还依赖设备侧安全执行环境、内核接口、可信应用（TA）和服务注册，不能仅靠补齐 .so 文件保证功能。

## 5. 当前结论

1. `vendor.qti.hardware.qteeconnector@1.0.so` 是目前最值得继续核验的候选，但尚未通过 ABI 兼容验证。
2. `libQTEEConnector_vendor.so` 与目标所需的 `libQTEEConnector_system.so` 不是已证明等价的文件，不能直接改名或替换。
3. `libqcbor.so` 仍无可用候选证据。
4. 目前没有依据批准复制、替换、软链接或安装任何候选库。

## 6. 下一阶段只读检查

下一阶段应只做以下工作：

1. 从 Samsung 的 `libFidoCrypto_system.so`、`libseccam.so`、`libsmcinvokecred.so` 提取完整 DT_NEEDED、未定义动态符号、符号版本和 Build ID。
2. 对照 OnePlus 的 product/vendor QTEE HIDL 库、`libQTEEConnector_vendor.so`、`libGPQTEEC_vendor.so` 的导出符号，列出逐项匹配和缺失项。
3. 检查两端 linker namespace 配置、VINTF manifest、HIDL 服务声明。
4. 对 `libqcbor.so` 的引用符号做定向追踪，查找是否存在真正导出这些符号的候选库。

本阶段不运行 oatdump、dex2oat 或 DEX/CDEX 转换；不安装其他 ROM 的库；不修改 Samsung 镜像或 OnePlus 系统分区；不进行刷机或写分区操作。
