# ROS2-DDS-Fuzz v2 (`r2f`)

面向 ROS 2（Jazzy）底层 DDS（`rmw_fastrtps_cpp` / eProsima Fast DDS `2.14.7`、`rmw_cyclonedds_cpp` / Eclipse Cyclone DDS `0.10.5`）的**纯外部/公开黑盒、模型驱动语义模糊测试框架**。

> **核心定位**：零源码插装、零重新编译被测 DDS 二进制；以 `DDS_three`（196 条真实历史 DDS 语义缺陷分类先验）和 OMG RTPS / DDS / XTypes / ROS 2 REP 规范为上游模型，在 `unshare -Urn[m]` 隔离回环网络与私有 `tmpfs /dev/shm` 沙箱中执行 **结构化场景编译 → 前置门控 → Depth-1 BFS 全能力覆盖 + Depth-2/3 组合演化 → 多源黑盒侧信道采集 → 客观 Oracle 与跨 RMW 差分 → 异域胶囊重放与只读审计** 全闭环。

## 全库覆盖与发现总览

截至当前版本，功能设计文档范围内的 **7 大非 Security 模块（`S1–S6, S8`）已 100% 闭环实现**（`S7_SECURITY_POLICY_CRYPTO` 共 7 条按设计范围明确排除，仍严格保留在未缩减 `196` 总分母中）：

| 模块 ID（`DDS_three` L2） | 历史 Bug 权重 | 实测能力覆盖 | 纯黑盒公开面覆盖 | 历史 Bug 加权覆盖 | 已确认独立真实缺陷 |
| --- | :---: | :---: | :---: | :---: | :---: |
| `S5_WIRE_CDR_PAYLOAD` | 45 | `92.59%` (`25/27`) | `92.59%` | **`95.56%`** | **13** |
| `S8_ENTITY_API_LIFECYCLE_STATUS` | 35 | `100.00%` (`16/16`) | `100.0%` | **`100.00%`** | **4** |
| `S4_TYPE_SCHEMA_XTYPES` | 32 | `93.75%` (`15/16`) | `100.0%` | **`93.75%`** | **5** |
| `S6_TRANSPORT_LOCATOR_REACHABILITY` | 23 | `88.24%` (`15/17`) | `100.0%` | **`88.41%`** | **5** |
| `S3_RTPS_DELIVERY_TEMPORAL` | 20 | `100.00%` (`16/16`) | `100.0%` | **`100.00%`** | **2** |
| `S2_QOS_POLICY_HISTORY_RESOURCE` | 19 | `93.75%` (`15/16`) | `100.0%` | **`92.71%`** | **3** |
| `S1_DISCOVERY_MATCHING_GRAPH` | 15 | `100.00%` (`16/16`) | `100.0%` | **`100.00%`** | **7** |
| **非 Security 7 模块合计（`7/7`）** | **189** | **`95.16%` (`118/124`)** | **`98.33%` (`118/120`)** | **`95.74%` (`180.95/189`)** | **39** |
| 非目标范围：`S7_SECURITY_POLICY_CRYPTO` | 7 | — | — | — | — |
| **未缩减 `DDS_three` 全库总分母** | **196** | — | — | **`92.32%` (`180.95/196`)** | **39** |

## 端到端 7 阶段流水线

```text
DDS_three 先验 & OMG/ROS2 规范
  → SemanticTarget / Scenario 编译
  → PreconditionReport 强门控（未满足 => inconclusive，0 候选信用）
  → Depth-1 BFS 全能力覆盖 + Depth-2/3 多算子组合演化
  → 多源黑盒侧信道（RTPS Wire / RCL 回调与事件 / ROS Graph / /proc RSS+FD+CPU / 私有 /dev/shm）
  → 客观模块 Oracle + 跨 RMW 差分 + UnifiedCandidateLedger（1 独立根因 = 1 正式候选）
  → ArtifactDiet + capsule.json + 异域 replay_s1.py --verify + pipeline_audit.json
```

## 快速上手

### 1. 环境准备与快速离线回归（`< 5s`）

```bash
python3 -m pip install -e '.[test]'
python3 -m pytest -m "s1_fast or s2 or s3 or s4 or s5 or s6 or s8" \
  tests/test_s1_discovery_wire.py tests/test_s2_qos_resource.py \
  tests/test_s3_rtps_delivery.py tests/test_s4_xtypes_schema.py \
  tests/test_s5_wire_cdr.py tests/test_s6_transport_locator.py \
  tests/test_s8_lifecycle_and_unified.py tests/test_pipeline_audit.py \
  tests/test_triage_and_ddmin.py tests/test_bfs_frontier_and_longfuzz.py -q
```

### 2. 一键全七模块联合执行（自动生成 7 阶段体检报告 `pipeline_audit.json/.md`）

- 离线规划预演（零实跑，验证全链路编排与 schema）：

```bash
python3 scripts/run_fuzz_campaign.py \
  --exploratory-profile config/unified_fuzz/profiles/r2f-unified-7mod-suite.json \
  --cycle-id plan_check \
  --output-root results/plan-check
```

- 真实隔离黑盒联合执行（7 大模块完整 Depth-1 BFS + Depth-2/3 分层前沿 BFS，支持 `--workers 1..4` 互斥域号桶跨模块并发、`--time-budget` 纯时长驱动与 `--resume-from` 断点续跑，并自动输出 `discovery_curve.json`）：

```bash
# 标准 7 模块联合体检（--workers 3 实测 2.86x 提速、0 副作用）
python3 scripts/run_fuzz_campaign.py \
  --exploratory-profile config/unified_fuzz/profiles/r2f-unified-7mod-suite.json \
  --cycle-id unified_7mod_run \
  --output-root results/unified-7mod-run \
  --domain-id 110 \
  --workers 3 \
  --execute

# 纯时长驱动饱和长跑（解除 max_inputs 硬上限，Depth-1 扫完后持续推进 Depth-2/3 BFS）
python3 scripts/run_fuzz_campaign.py \
  --exploratory-profile config/unified_fuzz/profiles/r2f-unified-7mod-suite.json \
  --cycle-id unified_long_2h \
  --output-root results/unified-long-2h \
  --time-budget 3600 \
  --workers 3 \
  --execute
```

### 3. 单模块专项长跑

各模块标准配置位于 `config/s{1..8}_fuzz/profiles/`：
- `S1`: `config/s1_fuzz/profiles/s1-discovery-wire-long.json`
- `S2`: `config/s2_fuzz/profiles/s2-qos-resource-long.json`
- `S3`: `config/s3_fuzz/profiles/s3-rtps-delivery-long.json`
- `S4`: `config/s4_fuzz/profiles/s4-xtypes-schema-long.json`
- `S5`: `config/s5_fuzz/profiles/s5-wire-cdr-long.json`（及纯高速演化 `s5-wire-cdr-turbo.json`）
- `S6`: `config/s6_fuzz/profiles/s6-transport-locator-long.json`
- `S8`: `config/s8_fuzz/profiles/s8-lifecycle-long.json`

### 4. 异域确定性胶囊重放与只读审计

```bash
python3 scripts/replay_s1.py <path/to/capsule.json> \
  --output-dir results/replay-check --domain 205
python3 scripts/replay_s1.py --verify results/replay-check/replay-report.json
```

### 5. 离线跨 RMW 根因聚合、稳定性复核与 `ddmin` 最小化规约

- 联合执行会自动产出 `global_root_cause_summary.json`（跨 RMW / 跨变体保守根因聚合，保留完整 `formal_candidates` 映射）。
- 对单胶囊或整批联合目录执行多域稳定性验证（含 `flaky` 保护）与 7 模块通用 Zeller `ddmin` 最小化：

```bash
# 单胶囊稳定性验证 + ddmin 最小化（产出 minimal_capsule.json 及终审 replay-report.json）
python3 scripts/triage_minimize.py --capsule <path/to/capsule.json> \
  --output-dir results/triage-single --base-domain 180 --stability-repeats 2

# 整批联合运行目录一键离线 Triage（不修改原目录内任何文件）
python3 scripts/triage_minimize.py --campaign-root results/unified-7mod-run \
  --output-dir results/triage-batch --base-domain 180 --stability-repeats 2 --only-depth2-ddmin
```

## 文档导航

- [系统架构与七阶段流水线](docs/architecture.md)：核心抽象、七大黑盒载体、侧信道与 `pipeline_audit` 审计设计。
- [Taxonomy 覆盖总账](docs/taxonomy-coverage.md)：`DDS_three` 196 条分类映射、双口径统计与排除项透明声明。
- [已确认独立真实缺陷总台账（39 项，含 0day 分级）](docs/vulnerability-ledger.md)：跨七模块、经异域 `--verify` 复核的 39 个真实缺陷清单（27 项高置信 0day / 6 项关联变体未修复 / 6 项已知未合入）与证据入口。
- [核心工程决策合同](docs/decisions.md)：纯黑盒攻击面边界、前置门控、去重与隔离卫生规范。
- [Agent 协作约束](AGENTS.md)：仓库操作纪律、Git 提交流程与运行安全要求。
