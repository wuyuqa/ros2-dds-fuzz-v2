# 核心工程决策合同（`r2f`）

本文件记录当前有效、贯穿全部七大模块（`S1–S6, S8`）的核心设计决策。

## D01：纯外部/公开黑盒攻击面与两阶段迁移法
- **合同**：工具正式代码仅通过未修改 ROS 2 / DDS 的公开外部输入（RTPS/UDP 线协议、公开 ROS 2 Topic/Service/Action/Graph/Event API、公开环境变量与 XML QoS Profile、隔离网络拓扑）施加刺激，零源码插装、零重编译 SUT。
- **两阶段迁移**：探索复杂边界（如共享内存 `S6.B2`）时允许先在隔离私有沙箱内做一次性边界探查；一旦确认真实缺陷，优先逆向构造纯外部公开触发器（如 `LOCATOR_KIND_SHM=16` 线协议触发 `S6-VULN-2`）并彻底清除临时探测脚本，保持主干轻量。

## D02：双口径不缩分母原则
- **合同**：`DDS_three` 的 `196` 条历史 Bug 为不可缩减全局总分母。按设计文档排除的 `S7_SECURITY_POLICY_CRYPTO`（7 条）与 4 项非运行时黑盒能力（`blackbox_public=False`）必须透明单列，严禁通过删除分母条目人为拉高覆盖率。

## D03：`PreconditionReport` 强门控
- **合同**：每例执行均须检查基线就绪、发现匹配与刺激生效等前置条件。任一前置未满足一律判定为 `inconclusive` 且强制 `candidate_eligible = False`；`pipeline_audit.py` 对 `inconclusive_candidate_leaks == 0` 实施硬校验。

## D04：1 独立根因 = 1 正式缺陷与严格去噪
- **合同**：
  - 同一根因在 Fast DDS / Cyclone DDS 共现或跨不同算子/执行器变体重复命中时，严格归并为 **1** 个独立缺陷；
  - 无 SROS2 鉴权时的规范内协议行为（如正常 `HEARTBEAT.firstSN` 推进、队列深度 `KEEP_LAST(10)` 正常淘汰）不得计入实现缺陷；
  - 跨 RMW 行为差异仅作为辅助诊断与高价值线索，必须结合 OMG DDS / RTPS / XTypes / ROS 2 REP 规范条文方能判定违约。

## D05：确定性胶囊、产物瘦身与异域只读审计
- **合同**：
  - 长跑默认启用 `ArtifactDiet`（非异常用例裁剪冗余字节负载仅留摘要与 `SHA-256`，异常用例全量保全）；
  - 每个正式候选必须附带可自包含重放的 `capsule.json`，并通过全新 `ROS_DOMAIN_ID` 下的 `scripts/replay_s1.py` + `--verify` 只读核验（`valid: true, fresh_domain: true`）。

## D06：隔离命名空间与宿主机零污染卫生
- **合同**：所有实跑均运行于 `unshare -Urn[m]` 与独立进程组；运行前后宿主机 `/dev/shm` 条目数必须保持零净增量，且无任何孤儿 ROS/DDS 进程残留。
