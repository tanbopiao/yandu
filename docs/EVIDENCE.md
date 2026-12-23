# EVIDENCE · 声称即对账

## 声称即对账表

| 产品声称 | 证据类型 | 如何复现 | 预期结果 |
| --- | --- | --- | --- |
| 四类攻击向量的模式演示（脱敏构造，无可执行攻击逻辑） | 样本审读＋自测 | python yandu.py demo poisoning 等四类逐一运行 | 输出演示样本与识别要点，无外联、无恶意执行 |
| 8 条规则库扫描任意文本与 mcpServers 配置，输出分档发现与 pass/review/block 裁决 | 功能实测 | python yandu.py scan mcp.json（配置含可疑字段） | JSON 报告含命中规则、分档与裁决 |
| 零依赖、离线可用（纯标准库单文件） | 环境实测 | 断网环境 python yandu.py --help | 正常输出帮助，无网络请求 |
| 红蓝自攻全绿 | 自测脚本 | python test_yandu.py | 全部用例通过，退出码 0 |

> 性能与规模数字以本机重跑为准；本表不承诺跨机一致的具体数值。

## 一键复现

```bash
pip install yandu           # 或直接 python yandu.py
python test_yandu.py
```

## 回链

维护者站点与成果总册：[huodouai.com](https://huodouai.com)