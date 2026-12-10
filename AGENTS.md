# Agent 协作约定（`ros2-dds-fuzz-v2` / `r2f`）

适用于本仓库及其 worktree。新上下文先读 [README.md](README.md)、[架构文档](docs/architecture.md) 与 [工程决策合同](docs/decisions.md)。

## 1. 定位与攻击面纪律

- **100% 纯外部/公开黑盒主干**：工具针对未修改、未插装的 ROS 2 Jazzy 官方发行版（`rmw_fastrtps_cpp` / Fast DDS、`rmw_cyclonedds_cpp` / Cyclone DDS）运行，入口限定为公开网络报文（UDP/RTPS/SPDP/SEDP/TypeLookup）、公开 ROS 2 API / 服务 / 环境变量 / XML QoS Profile 及隔离网络拓扑。
- **两阶段探索与迁移**：前期探索阶段如临时借助隔离私有资源/本地辅助探针定位边界，必须验证能否迁移为纯外部黑盒触发器，并在收口前彻底清除所有临时探索脚本（`scratch/` 清零），严禁让工具回退为过度防御或臃肿的插装测试堆砌。
- **只读基线保护**：`/home/wuyuqa/ros2-dds-fuzz`（若存在）与仓库根目录的用户原始参考文档、数据表（`.xlsx`）严格只读，未经明确授权不得修改或删除。

## 2. 证据、门控与分母诚信

- **规划不充执行**：`--execute` 关闭时的 `plan()` 预演或离线单元测试不产生真实执行覆盖或真实漏洞证据。
- **前置门控零容忍**：所有模块执行必须校验 `PreconditionReport`；前置条件未满足一律判 `inconclusive` 且 `candidate_eligible = False`，严禁将超时、启动失败、未命中注入或环境抖动充作 SUT 候选。
- **独立根因与异域复核**：跨 RMW 同源缺陷或同根因多变体按“1 个独立根因 = 1 个正式缺陷”保守归并；候选必须具备确定性 `capsule.json` 并通过全新 `ROS_DOMAIN_ID` 下的 `scripts/replay_s1.py` 与 `scripts/replay_s1.py --verify`（`valid: true, fresh_domain: true`）复核。
- **双口径不缩分母**：统计全库覆盖率时，始终并行保留未缩减的 `DDS_three` **`196`** 总分母与非 Security **`189`** 范围分母（显式标注 `S7_SECURITY_POLICY_CRYPTO` 7 条为非目标范围、4 项 `blackbox_public=False` 为非公开黑盒项）。

## 3. 隔离运行与宿主机卫生

- 所有真实 ROS 2 / DDS 用例必须在 `unshare -Urn`（涉及共享内存或跨命名空间拓扑时为 `unshare -Urnm` + 私有 `tmpfs /dev/shm`）隔离环境内执行，启动子进程组并在结束时完整回收整棵进程树。
- 每次真实运行前后须核验：无残留 ROS/DDS 后台进程、宿主机 `/dev/shm` 条目数零净增长、非异常用例由 `ArtifactDiet` 裁剪以防磁盘膨胀。

## 4. 写集、测试与 Git 提交规范

- 修改代码或文档前先检查 `git status`，不执行 `git reset`、`git clean` 或覆盖未授权文件；修改 `docs/**`、`README.md`、`AGENTS.md` 需当轮明确范围授权。
- 快速七模块离线回归单测（`pytest -m "s1_fast or s2 or s3 or s4 or s5 or s6 or s8"`）必须稳定保持绿色且 `< 6s`。
- 提交需当轮明确授权；仅显式 `git add <指定路径>`，严禁 `git add -A`，始终排除 `results/` 与个人数据文件。自动化提交使用单次 `git -c user.name='Codex Agent' -c user.email='codex-agent@localhost' commit`，不改写全局 git user 配置。
