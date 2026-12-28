# loon-live-nodes

每小时自动抓取公开免费节点 → 用 mihomo 内核逐个真连测活 → 只保留**两轮都通**的节点，输出一份可以直接订阅的列表。

## 订阅地址（Loon 直接添加，base64 格式）

```
https://raw.githubusercontent.com/Dmuzyf/loon-live-nodes/main/sub.txt
```

raw.githubusercontent 直连不稳时，用反代同一条：

```
https://gh-proxy.com/raw.githubusercontent.com/Dmuzyf/loon-live-nodes/main/sub.txt
```

## 它做了什么

1. `build.py` 拉取 `SOURCES` 里的 7 个公开源，base64 整包/纯文本都能解
2. 解析 `ss / vmess / vless / trojan / hysteria2 / anytls`，转成 mihomo 配置
3. 启动 mihomo，用 `http://www.gstatic.com/generate_204` 逐个测延迟（4s 超时，32 并发）
4. 对首轮最快的 80 个做第二轮复测，只留两轮都通的（剔除抽风节点）
5. 按 endpoint 去重，最多保留 120 个，按延迟升序写入 `sub.txt`（base64）

所以拉到的一定是"刚被真连通过"的节点，而不是源站里那些过期 IP。

## 产物

| 文件 | 说明 |
|---|---|
| `sub.txt` | 订阅本体，base64，Loon / v2rayN / Shadowrocket 都能直接吃 |
| `alive.txt` | 明文，带延迟，方便肉眼核对 |
| `stats.json` | 本轮统计：各源抓到多少、解析多少、活了多少、最快的 20 个 |

## 注意

- 节点全部来自公开免费源，来源不可控，**不要用它登录网银、邮箱等敏感账号**
- GitHub Actions 的出口在海外机房，"从机房能通"不等于"从国内能通"，个别节点仍可能在国内被墙；拿到 Loon 里点一次延迟测试再做最终取舍最稳
- Actions 的 cron 是 UTC 时间，高峰期可能延迟 10~30 分钟
