# NextTrace-txdev

基于官方 [NextTrace](https://github.com/nxtrace/NTrace-core) 的宁波三网回程测试工具，自动安装缺失依赖、默认对六个目标分别执行 ICMP 和 TCP 路由追踪（共十二组），提取骨干线路与经过位置。

## 一键运行（在 Linux VPS 的 root SSH 中）

```sh
curl -fsSL https://raw.githubusercontent.com/TuoxieGeGe/NextTrace-txdev/47b4573e87f032d1600535631d365328161b7c06/run.sh -o /tmp/nexttrace-txdev.sh && sh /tmp/nexttrace-txdev.sh
```

命令固定到当前已发布的双协议简洁展示版，避免 CDN 返回旧版本。

只测 IPv4 或 IPv6：`sh /tmp/nexttrace-txdev.sh --v4` / `--v6`。
只测单协议：`sh /tmp/nexttrace-txdev.sh --tcp` / `--icmp`，可与 `--v4` 或 `--v6` 组合。
需要展开每跳 IP、ASN 和位置：`sh /tmp/nexttrace-txdev.sh --detail`。

## 三网目标（名称沿用 Komari 面板）

| 运营商 | IPv4 TCP | IPv6 TCP |
| --- | --- | --- |
| 移动 | 111.1.166.71:443 | [2409:8c28:2808:48:40::13]:443 |
| 电信 | 115.231.176.109:443 | [240e:f7:a062:3:8000:0:b00:6]:443 |
| 联通 | 221.12.61.51:80 | [2408:8740:d4fc:338::1b]:443 |

IPv6 电信显示名为杭州电信（面板名称）；其实际地理归属以路由标注为准，不保证真实机房位置。IPv6 按实际 ASN 归类。ICMP 使用同样的六个 IP，不需要端口。

## 输出内容

默认按 IPv4/IPv6 分区，每个目标以清晰的独立区块显示：先显示连通性，再显示可信的骨干、精简线路与城市路径。两协议观测路径不同时分别显示。省略重复的 ASN 括号和位置文字，未知跳以 `…` 标记；完整信息用 `--detail` 查看。

- TCP 建连成功次数与平均耗时（3 次，非 ICMP 丢包率）。
- ICMP 与 TCP 的目标到达状态、可见跳数、骨干串、ASN 线路、经过位置分别输出。
- 综合判定优先采用有中间骨干证据的协议；若两种路径不同，分别保留，不拼接成虚假路径。TCP 仅一跳响应时提示可能有本地代答，不作实际回程判断。
- 支持识别 CMIN2/CMI/CMNET、CN2（含 59.43 IPv4 网段）、163、CTGNet、9929/CUII、169、CUG 等。
- 中间跳隐藏时保留 `*`；只有目标回应时输出“中间骨干证据不足”，不把目的 ASN 当成回程证据。不能仅凭 CN2 ASN 判断 GIA 或 GT 商业等级。
- IPv6 本地无路由则自动跳过；某组失败不影响其他目标。
- 一键运行不会修改服务、防火墙或代理配置。支持常见 apt/apk/dnf/yum Linux；需要 root 和容器网络探测权限。

测试脚本的解析、终止状态、目标映射、协议参数和综合判定可用 `sh run.sh --self-test` 验证，不进行真实网络探测。实际路由须以所在 VPS 的输出为准。
