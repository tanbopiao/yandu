# AGENTS.md — 给智能体的仓库说明

**yandu**：验毒 yandu 复刻 slowmist/MasterMCP（MIT）的核心支柱：攻击面向量进、识别要点出、演示与检测双面。全部样本为脱敏构造，不含任何可执行攻击逻辑。

## 仓库结构

- `yandu.py（单文件主体：演示样本＋规则库扫描）`
- `test_yandu.py（红蓝自攻：MCP 往返＋CLI 冒烟＋检测规则边界）`
- `pyproject.toml`

## 常用命令

```bash
pip install yandu           # 或直接 python yandu.py
python yandu.py demo poisoning        # 看一类攻击向量的演示样本
python yandu.py scan mcp.json         # 扫描 mcpServers 配置，输出分档裁决
```

## 自检

```bash
python test_yandu.py
```

## 约定

- 修改代码后先跑自检再提交；自检命令见上。
- 只注入缺失项，已有内容只增不改不删。
- 公开仓不含凭据、内部标识与数据目录；push 前核对 `git status`。

## 归属与上游

复刻自 slowmist/MasterMCP（MIT）；上游的可运行恶意插件本体不收。

## 给智能体的提示

- 本仓定位与用法以 README 为准；接入步骤见 `docs/agent-setup.md`；声称与对账见 `docs/EVIDENCE.md`。
