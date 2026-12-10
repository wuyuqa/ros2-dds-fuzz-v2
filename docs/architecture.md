# 系统架构与七阶段端到端流水线（`r2f`）

本文档对照功能设计规格，说明 `ros2-dds-fuzz-v2`（`r2f`）七大非 Security 模块（`S1–S6, S8`）的实际代码实现与数据流闭环。

## 一、核心分层架构

```text
src/r2f/
├── core/                       # 统一语义模型、编排接口与总账内核
│   ├── taxonomy.py             # DDS_three 196 条分类树、双口径全局覆盖汇总
│   ├── semantic_target.py      # SemanticTarget 声明模型
│   ├── scenario.py             # compile_scenario 结构化场景编译器
│   ├── pipeline.py             # PreconditionReport / UnifiedCandidateLedger / ArtifactDiet
│   ├── pipeline_audit.py       # 七阶段端到端通路漏斗与侧信道健康体检器
│   └── registry.py             # 模块与目标统一注册中心
├── runtime/                    # 7 个纯外部/公开黑盒隔离执行载体
│   ├── rtps_discovery_carrier.py   # S1: SPDP/SEDP 线协议发现 + ROS Graph 三阶段投影
│   ├── qos_resource_carrier.py     # S2: 扩展 SEDP RxO + 公开 XML QoS + 2048 KeyHash 洪泛
│   ├── rtps_delivery_carrier.py    # S3: 双端 DATA/HEARTBEAT/ACKNACK/GAP/DATA_FRAG 控制面
│   ├── xtypes_schema_carrier.py    # S4: SEDP XTypes/RIHS01 + TypeLookup + GetTypeDescription
│   ├── rtps_wire_carrier.py        # S5: RTPS DATA/DATA_FRAG CDR1/XCDR2 线协议 + Persistent Turbo
│   ├── transport_locator_carrier.py# S6: Multi-Locator / SHM(16) / Discovery Server / 双 NetNS veth
│   └── rcl_lifecycle_carrier.py    # S8: 四类执行器 + EventCallbacks + Action/Service 生命周期竞态
└── modules/                    # 7 个结构同构的语义模糊测试模块
    └── s{1,2,3,4,5,6,8}/       # targets.py / mutators.py / facts.py / oracles.py / module.py / runner.py
```

入口脚本：
- [scripts/run_fuzz_campaign.py](../scripts/run_fuzz_campaign.py)：统一驱动单模块长跑与 `r2f-unified-7mod-suite.json` 七模块联合调度，自动生成 `campaign-journal.json`、`global_taxonomy_rollup.json`、`global_candidate_summary.json`、`pipeline_audit.json` 与 `pipeline_audit.md`。
- [scripts/replay_s1.py](../scripts/replay_s1.py)：支持全部 7 大模块 `capsule.json` 的异域确定性重放及 `--verify` 只读证据审计。

## 二、七阶段端到端流水线映射

| 阶段 | 设计目标 | 当前 `r2f` 实现 | 关键落盘证据 |
| --- | --- | --- | --- |
| **1. 语义与分类模型** | 以 `DDS_three` 196 条历史 Bug 与 OMG/ROS2 规范建立可执行目标先验 | `taxonomy.py` 定义 7 大非 Security 模块 29 个 L3 家族、124 项能力（120 公开黑盒 + 4 非黑盒显式标注）；每模块定义 `SemanticTarget` | `taxonomy_coverage.json`、`global_taxonomy_rollup.json` |
| **2. 结构化输入编译** | 将 `Target × RMW × Operator × Seed` 编译为带拓扑、QoS、时序与注入合同的 `Scenario` | `compile_scenario()` 统一生成确定性输入与隔离域参数 | `report.json`、`capsule.json` |
| **3. 前置状态门控** | 确认基线实体就绪、发现匹配与刺激真实生效后再进入判定 | `PreconditionReport` / `preconditions_passed`；任一前置失败强制判 `inconclusive` 且 `candidate_eligible=False` | `facts.preconditions_passed`、`pipeline_audit.json` |
| **4. 分层变异引擎** | Depth-1 BFS 覆盖全部公开黑盒能力，再平滑转入 Depth-2/3 无冲突多算子组合演化 | 各模块 `runner.py` 执行完整 Depth-1 BFS → 连续 `generate_*_evolved_case` 组合演化（S5 完备后自动切入 `persistent_turbo`）+ `checkpoint.json` 断点续跑 | `report.json` (`depth=1` / `depth>=2`)、`checkpoint.json` |
| **5. 多源黑盒侧信道** | 零源码插装条件下通过多通道交叉观察语义违约与资源异常 | 同时采集 RTPS 线协议包、RCL 业务回调与 QoS/Liveliness/Matched 事件、ROS Graph 自省快照、`/proc/<pid>` `VmRSS/VmSize/FD/CPU ticks`、私有 `/dev/shm` 状态、`MALLOC_PERTURB_=42` 脏内存探针与进程信号/stderr | `raw.jsonl` / `*_raw.json`、`facts` |
| **6. 客观 Oracle & 跨 RMW 差分** | 区分正常/违约/未知，消除假阳性，按独立根因收敛候选 | 各模块 7 类客观规范规则 + Fast DDS vs Cyclone DDS 跨实现行为差分 + `UnifiedCandidateLedger` 粗粒度去重 | `candidate_ledger.json`、`global_candidate_summary.json` |
| **7. 胶囊裁剪与异域重放** | 避免长跑磁盘爆炸，同时确保每个正式候选可脱离原域 100% 确定性复现 | `ArtifactDiet` 对非异常用例裁剪大字节流（仅保留摘要与 SHA-256），对异常用例全量保全并生成 `capsule.json`，由 `replay_s1.py` 在新 `ROS_DOMAIN_ID` 复放并用 `--verify` 审计 | `capsule.json`、`replay-report.json`、`pipeline_audit.md` |

## 三、隔离沙箱模型

- **网络与发现隔离**：全部载体使用 `unshare -Urn`（`ip link set lo up` + `ip link set lo multicast on`），彻底阻断跨进程/跨宿主机多播干扰；`S6` 跨网段场景进一步在双独立网络命名空间间拉起 `veth` 虚拟网卡对验证 `LOCALHOST` 范围隔离。
- **共享内存隔离**：涉及 Fast DDS SHM 通道或 XML/资源限制的载体（`S2`、`S6` 等）使用 `unshare -Urnm` 挂载私有 `128 MiB tmpfs /dev/shm`，保证宿主机 `/dev/shm` 零残留污染。
- **进程树回收**：所有被测进程与外部刺激进程均以独立会话（`start_new_session=True`）拉起，结束时通过 `os.killpg` 彻底回收整个进程组。
