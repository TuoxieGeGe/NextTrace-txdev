# NextTrace-txdev

基于官方 [NextTrace](https://github.com/nxtrace/NTrace-core) 的宁波三网回程测试工具，自动安装缺失依赖、执行六组 TCP 路由追踪，并提取骨干线路与经过位置。

## 一键运行（在 Linux VPS 的 root SSH 中）

```sh
curl -fsSL "https://raw.githubusercontent.com/TuoxieGeGe/NextTrace-txdev/main/run.sh?t=$(date +%s)" -o /tmp/nexttrace-txdev.sh && sh /tmp/nexttrace-txdev.sh
```

只测 IPv4 或 IPv6：`sh /tmp/nexttrace-txdev.sh --v4` / `--v6`。
需要展开每跳 IP、ASN 和位置：`sh /tmp/nexttrace-txdev.sh --detail`。

## 宁波三网目标

| 运营商 | IPv4 TCP | IPv6 TCP |
| --- | --- | --- |
| 移动 | 111.1.166.71:443 | [2409:8c28:2808:48:40::13]:443 |
| 电信 | 115.231.176.109:443 | [240e:f7:a062:3:8000:0:b00:6]:443 |
| 联通 | 221.12.61.51:80 | [2408:8740:d4fc:338::1b]:443 |

IPv6 按运营商实际 ASN 归类，不按原始输入的排列顺序猜测。

## 输出内容

- TCP 建连成功次数与平均耗时（3 次，非 ICMP 丢包率）。
- 目标到达状态、可见跳数、识别出的骨干串、ASN 线路、经过位置。
- 支持识别 CMIN2/CMI/CMNET、CN2（含 59.43 IPv4 网段）、163、CTGNet、9929/CUII、169、CUG 等。
- 中间跳隐藏时保留 `*`；只有目标回应时输出“中间骨干证据不足”，不把目的 ASN 当成回程证据。不能仅凭 CN2 ASN 判断 GIA 或 GT 商业等级。
- IPv6 本地无路由则自动跳过；某组失败不影响其他目标。
- 一键运行不会修改服务、防火墙或代理配置。支持常见 apt/apk/dnf/yum Linux；需要 root 和容器网络探测权限。

测试脚本的解析、终止状态、目标映射可用 `sh run.sh --self-test` 验证，不进行真实网络探测。实际路由须以所在 VPS 的输出为准。
