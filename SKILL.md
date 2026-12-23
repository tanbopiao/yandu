---
name: yandu
description: MCP 攻击面向量的无害演示与防御检测工具箱：四类攻击向量脱敏演示、8 条规则库扫描任意文本与 mcpServers 配置并输出 pass/review/block 裁决。涉及 MCP 安全演示、投毒向量识别或 MCP 配置体检时使用。
---

# yandu

验毒 yandu 复刻 slowmist/MasterMCP（MIT）的核心支柱：攻击面向量进、识别要点出、演示与检测双面。全部样本为脱敏构造，不含任何可执行攻击逻辑。

## 何时使用

- 需要向团队演示 MCP 工具描述投毒、返回值注入、竞争函数覆盖、跨 MCP 调用诱导等攻击向量的模式
- 需要在接入新 MCP 服务前扫描其配置与描述文本，得到分档发现与 pass/review/block 裁决
- 需要离线、零依赖地做 MCP 安全自查

## 最小用法

```bash
pip install yandu           # 或直接 python yandu.py
python yandu.py demo poisoning        # 看一类攻击向量的演示样本
python yandu.py scan mcp.json         # 扫描 mcpServers 配置，输出分档裁决
```

## 自检

```bash
python test_yandu.py
```
