# `DDS_three` 分类模型覆盖总账（`189 / 196`）

所有覆盖率严格区分 **规划（`scope="planned"`）** 与 **真实执行（`scope="executed"`）**，并始终同时报告 **非 Security 范围分母（`189`）** 与 **未缩减 `DDS_three` 全库总分母（`196`）**。

## 一、全库八大 L2 模块对账表

| 模块 ID | `DDS_three` L2 模块 | 历史 Bug 数 | L3 子族覆盖 | 总能力项 | 公开黑盒能力项 | 实测能力覆盖 | 实测加权覆盖 | 加权覆盖 Bug 数 | 状态 |
| --- | --- | :---: | --- | :---: | :---: | :---: | :---: | :---: | --- |
| `s5` | `S5_WIRE_CDR_PAYLOAD` | 45 | `S5.B1`–`S5.B5` | 27 | 27 | `92.59%` (`25/27`) | **`95.56%`** | `43.00` | 已完成（零编译内置类型） |
| `s8` | `S8_ENTITY_API_LIFECYCLE_STATUS` | 35 | `S8.B1`–`S8.B5` | 16 | 16 | `100.00%` (`16/16`) | **`100.00%`** | `35.00` | 已完成 |
| `s4` | `S4_TYPE_SCHEMA_XTYPES` | 32 | `S4.B1`–`S4.B5` | 16 | 15 | `93.75%` (`15/16`) | **`93.75%`** | `30.00` | 已完成 |
| `s6` | `S6_TRANSPORT_LOCATOR_REACHABILITY` | 23 | `S6.B1`–`S6.B5` | 17 | 15 | `88.24%` (`15/17`) | **`88.41%`** | `20.33` | 已完成 |
| `s3` | `S3_RTPS_DELIVERY_TEMPORAL` | 20 | `S3.B1`–`S3.B4` | 16 | 16 | `100.00%` (`16/16`) | **`100.00%`** | `20.00` | 已完成 |
| `s2` | `S2_QOS_POLICY_HISTORY_RESOURCE` | 19 | `S2.B3`–`S2.B4` | 16 | 15 | `93.75%` (`15/16`) | **`92.71%`** | `17.62` | 已完成 |
| `s1` | `S1_DISCOVERY_MATCHING_GRAPH` | 15 | `S1.B1`, `S1.B3`, `S1.B4` | 16 | 16 | `100.00%` (`16/16`) | **`100.00%`** | `15.00` | 已完成 |
| **合计（非 Security）** | **7 / 7 模块实现率 `100.0%`** | **189** | **29 个 L3 家族** | **124** | **120** | **`95.16%` (`118/124`)** | **`95.74%`** | **`180.95 / 189`** | **全部达标** |
| `s7` | `S7_SECURITY_POLICY_CRYPTO` | 7 | `S7.B1`–`S7.B3` | — | — | — | — | `0.00` | 设计文档明确排除 |
| **全库未缩减总计** | **8 大模块（实现占比 `96.43%`）** | **196** | — | — | — | — | **`92.32%`** | **`180.95 / 196`** | **总分母不缩减** |

## 二、未覆盖能力项与非目标范围透明清单

### 1. 显式排除模块（不缩分母）
- **`S7_SECURITY_POLICY_CRYPTO`（7 条历史 Bug）**：功能设计文档明确排除 DDS-Security 认证/治理/权限/加密测试，在 `src/r2f/core/taxonomy.py` 中以 `OUT_OF_SCOPE_MODULES = {"s7": 7}` 保留于 `196` 总分母中。

### 2. 诚实标注为 `blackbox_public=False` 的 4 项非黑盒能力
| 模块 | 能力 ID | 原因 |
| --- | --- | --- |
| `S2` | `S2.B3.offline_language_binding_qos_packaging_repr` | 独立 `Fast-DDS-python` SWIG 头文件拆分与 `cyclonedds-python` `__repr__` 打包问题，非 ROS 2 运行时黑盒面 |
| `S4` | `S4.B1.offline_idl_codegen_cli` | 离线编译期 IDL 代码生成 CLI 语法解析，非网络/服务黑盒面 |
| `S6` | `S6.B4.offline_optional_transport_rpath_build` | 编译期可选传输 CMake / RPATH 链接打包问题，非运行时黑盒面 |
| `S6` | `S6.B5.external_dds_router_tls_product` | 独立 eProsima `DDS-Router` 外围产品 TLS 配置，非核心 DDS 运行时 |

### 3. `S5` 零编译口径下的 2 项可选自定义 IDL 能力
- `S5.B3.wstring_encoding` 与 `S5.B4.keyed_topic_cdr`：依赖非内置的 `@key` / `wstring` 自定义 IDL（模板已备于 `config/s5_fuzz/idl_pkg/r2f_s5_msgs/msg/KeyedWString.idl`）。在默认零编译 Jazzy 内置消息黑盒模式下，`S5` 已达 `25/27` 能力（`92.59%`）与 **`95.56%`** 加权覆盖。
