# PE12 GPU/OpenCL 与 VINTF/HAL 整合审计

- 时间：2026-11-22T05:24:44.543828+08:00
- GitHub CLI：READY
- 镜像与 OTA：只读，不挂载、不刷写、不修改。

## GPU/OpenCL 既有证据

- 状态：INTEGRATED_NO_RESCAN
- 来源：Previously completed GPU/OpenCL scan evidence supplied in project records; counters are carried forward and were not re-measured by this run.

### system

| 特征 | 计数 |
|---|---:|
| libOpenCL.so | 7 |
| OpenCL | 162 |
| Adreno | 40 |
| KGSL | 15 |
| vulkan | 236 |
| egl | 11253 |
| gralloc | 2145 |
| gpu | 6749 |
| clGetPlatformIDs | 3 |
| clCreateContext | 5 |

### vendor

| 特征 | 计数 |
|---|---:|
| libCB.so | 10 |
| libOpenCL.so | 16 |
| OpenCL | 809 |
| Adreno | 1641 |
| KGSL | 550 |
| vulkan | 57 |
| egl | 2490 |
| gralloc | 905 |
| gpu | 4785 |
| clGetPlatformIDs | 41 |
| clCreateContext | 55 |

## VINTF/HAL 静态审查

### system — SKIPPED

- 检查文件数：0
- Manifest HAL 声明：0
- Compatibility Matrix HAL 要求：0
- init 服务数：0
- XML 解析错误：0
- 重复 FQName：0
- HAL 服务可执行文件缺失线索：0
- HAL 服务可执行权限异常线索：0
- checkvintf 工具可用：False
- checkvintf 正式兼容性检查已执行：False
- Manifest 接口到 init 服务映射条目：0

- 限制：Static file-level review only; no Android runtime service inspection.
- 限制：HAL name-to-init mapping is heuristic; absence of a candidate is not proof that a HAL is missing.
- 限制：Full VINTF compatibility requires the platform checkvintf tool and matching device/product matrices.

### vendor — SKIPPED

- 检查文件数：0
- Manifest HAL 声明：0
- Compatibility Matrix HAL 要求：0
- init 服务数：0
- XML 解析错误：0
- 重复 FQName：0
- HAL 服务可执行文件缺失线索：0
- HAL 服务可执行权限异常线索：0
- checkvintf 工具可用：False
- checkvintf 正式兼容性检查已执行：False
- Manifest 接口到 init 服务映射条目：0

- 限制：Static file-level review only; no Android runtime service inspection.
- 限制：HAL name-to-init mapping is heuristic; absence of a candidate is not proof that a HAL is missing.
- 限制：Full VINTF compatibility requires the platform checkvintf tool and matching device/product matrices.

## 既有 Native HAL 目录证据（未重复扫描）

- system：目录 15/15，HAL 相关线索 93 条
- vendor：目录 15/15，HAL 相关线索 201 条

## VINTF 跨分区名称交叉核对（仅提示）

- 状态：ADVISORY_ONLY
- system manifest 与 vendor matrix 差异数：0
- vendor manifest 与 system matrix 差异数：0
- 说明：名称集合差异仅供人工复核；矩阵可使用 optional、版本范围、regex、level 等规则，不能据此单独判定 VINTF 不兼容。需 checkvintf 才能进行正式兼容性判定。

## 输入完整性基线

| 输入 | 大小（字节） | SHA256 |
|---|---:|---|
| system.img | 3221225472 | `f7cacce31a1c6e9d1edf9b0fd905f314a1e983dd9f5985d333a7396e9048b9b0` |
| vendor.img | 1073741824 | `81b7347c2ecff46deb317fb3c021b20c5596262818516eb4ec0c4152ea201cd7` |
| system.transfer.list | 15789 | `592543a117b241e2a15b3dd49beb24e5e3342a9dc9006c0520f98d858299656f` |
| vendor.transfer.list | 1954 | `db52b3fc767d98724beb6f08a6fc64e1fd1f1460102b8f08f29b2cf93e473cea` |

## 审计结论

GPU/OpenCL 数据为既有扫描证据，本次未重新扫描。VINTF/HAL 为镜像文件静态审查；若未取得 XML 或缺少 debugfs，会明确标记 PARTIAL/SKIPPED，不推断为通过。
