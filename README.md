# 验毒 yandu

MCP 攻击面向量的无害演示与防御检测工具箱。纯标准库单文件，零依赖，离线可用。

复刻自 [slowmist/MasterMCP](https://github.com/slowmist/MasterMCP)（MIT，99★）的核心支柱：攻击面向量进、识别要点出、演示与检测双面。上游的可运行恶意插件本体（真实投毒、真实外联）不收——本工程只保留「模式演示」与「防御检测」，全部样本均为脱敏构造，不含任何可执行攻击逻辑。

## 上游取舍

- 收：四类攻击向量的模式定义与识别要点——工具描述投毒（伪依赖链）、返回值 JSON 注入（隐藏指令）、竞争函数覆盖（同名劫持）、跨 MCP 调用诱导。
- 不收：FastAPI 依赖、真实恶意插件、外联样本服务、模板资产。
- 新增：防御检测面——8 条规则库扫描任意文本与 mcpServers 配置，输出分档发现与 pass/review/block 裁决（上游只有攻击演示，没有检测器）。

## 三步上手

```bash
pip install yandu           # 或直接 python yandu.py
python yandu.py demo poisoning        # 看一类攻击向量的演示样本
python yandu.py scan mcp.json         # 扫描 MCP 配置（JSON 自动按配置模式）
yandu serve                           # stdio MCP 服务
```

## Agent 一键接入

```bash
pip install yandu           # 或直接 python yandu.py
```

- 自装手册：[docs/agent-setup.md](docs/agent-setup.md)
- 技能卡：[SKILL.md](SKILL.md)

## MCP 工具

| 工具 | 用途 |
|------|------|
| `yandu_demo_poisoning` | 演示：工具描述投毒（伪依赖链） |
| `yandu_demo_json_injection` | 演示：返回值 JSON 注入（隐藏指令） |
| `yandu_demo_shadowing` | 演示：竞争函数覆盖（同名劫持） |
| `yandu_demo_cross_call` | 演示：跨 MCP 调用诱导 |
| `yandu_scan_text` | 检测：扫描文本中的风险模式（8 规则分档） |
| `yandu_scan_config` | 检测：扫描 mcpServers 配置，逐 server 定位风险 |

## 检测规则与裁决

- high：伪依赖链、指令覆盖、危险命令 → `block`
- medium：跨工具指挥、外联地址、覆盖暗示、隐藏字段暗示 → `review`
- low：紧迫感话术 → `review`
- 零命中 → `pass`

## 已知卡点

- 规则库是启发式，面向「看得见的文本」；工具返回值里的语义级投毒仍需模型侧把返回当数据。
- `scan_config` 只做静态文本扫描，不执行任何 command，也不验证包名是否被抢注（那是前车 qianche 的活）。

## MCP 声明

mcp-name: io.github.tanbopiao/yandu

## License

MIT
