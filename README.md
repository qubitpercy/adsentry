# AdSentry —— macOS 本地 DNS 广告过滤 + AI 漏网请求分析（最小原型）

参考 iOS 上 Jinx 的思路（系统级 DNS 过滤 + 规则管理 + 请求日志 + 本地 AI 分析），
在 macOS 上用 **纯 Python 标准库** 做了一个能直接跑的最小原型：**零第三方依赖**，
macOS 自带的 `python3`（3.9+）即可运行。

```
┌──────────────┐   DNS 查询    ┌────────────────┐  命中拦截规则   ┌─────────────────────┐
│ 浏览器 / App  │ ───────────▶ │  AdSentry DNS  │ ─────────────▶ │ 返回 0.0.0.0 / ::   │
└──────────────┘  127.0.0.1   │  本地代理:5300  │                └─────────────────────┘
                             │                │  未命中 → 转发上游 DNS（223.5.5.5 等）
                             └───────┬────────┘
                                     │ 每次查询写日志（SQLite）
                                     ▼
                 ┌─────────────────────────────────────────────┐
                 │  请求日志 query_log  ──▶  AI 扫描器           │
                 │  规则引擎（hosts / ||domain^ / @@ 例外 / *）  │
                 │      │                        │              │
                 │      ▼                        ▼              │
                 │  拦截/放行              AI 可疑候选（含中文理由）│
                 └───────────────────────────────┬─────────────┘
                                                 ▼
                            本地 Web 控制台（http://127.0.0.1:8787）
                       统计 / 小时分布 / 日志筛选 / 候选一键「加入拦截 or 忽略」
```

## 1. 快速开始（3 条命令）

```bash
cd adsentry
./adsentry.sh serve                 # 启动 DNS 过滤(127.0.0.1:5300) + 控制台(8787) + 每 10 分钟 AI 扫描
# 浏览器打开 http://127.0.0.1:8787

./adsentry.sh query pos.baidu.com   # → pos.baidu.com (A) → 已拦截 | A=0.0.0.0 | 规则 pos.baidu.com（内置规则）
./adsentry.sh query www.baidu.com   # → www.baidu.com (A) → 已放行 | A=153.3.x.x | 未命中任何规则
```

- 默认 DNS 端口用 **5300**（macOS 上 5353 常被 mDNS/其他进程占用）；接管系统 DNS 时用 53（见第 3 节）。
- 先试跑、看效果不需要改任何系统设置：`./adsentry.sh query <域名>` 就是打给本地 DNS 服务的真实查询。
- 数据都在 `adsentry/data/`：`rules/` 规则、`adsentry.db` 日志与候选、`model.json` AI 模型。
  可用环境变量 `ADSENTRY_HOME` 指到别的目录；删掉 `adsentry.db` 即重置日志。

## 1.5 过滤开关 & 统计口径（拦截数为什么不涨）

**开关（开启 / 关闭过滤，立即生效，不用重启）**

- 控制台右上角「过滤开启 / 过滤关闭」开关：POST `/api/filter` `{"enabled": true|false}`，写进 `adsentry.db` 的 `settings` 表。
- 命令行等价：`./adsentry.sh filter off` 关闭、`./adsentry.sh filter on` 开启、`./adsentry.sh filter` 看状态（`./adsentry.sh stats` 第一行也会显示）。
- DNS 服务**每条查询**都会读这个开关：关闭后不再匹配规则，所有域名原样转发上游（正常上网不受影响）；
  日志照样记录，来源列标记「过滤关闭」，**今日拦截数不会再增长**，拦截率随之下降；重新打开后下一条查询立刻恢复拦截。

**统计口径（都来自 `query_log`，DNS 服务每条查询写一行）**

| 指标 | 怎么算 |
|---|---|
| 今日查询 / 今日拦截 / 今日拦截率 | 本地时间今天 0 点起的 `query_log` 总行数 / `action='blocked'` 行数 / 两者比值 |
| 累计查询 / 累计拦截 | 全部历史行 |
| 24 小时柱状图 | 今天每个小时桶（`(ts - 今天0点) / 3600`）的 total 与 blocked |
| 今日拦截 Top | 今天 `action='blocked'` 按域名计数 Top5 |

**「拦截数一直不涨」先查这两件事**

1. **系统流量有没有真的走 AdSentry**：默认 `serve` 只监听 `127.0.0.1:5300`，而 macOS 系统 DNS 只能用 **53** 端口
   （`networksetup` 不能写端口）。要让 Safari/微信等系统 App 走过滤，必须：
   `sudo /usr/bin/python3 -m adsentry serve --port 53` + `sudo scripts/set_dns.sh`，然后退出重开微信/浏览器；
   用 `scutil --dns | grep nameserver` 确认网卡 DNS 已是 `127.0.0.1`。
2. **开关是不是被关了**：看控制台右上角或 `./adsentry.sh stats` 第一行。

自检统计链路是否正常：`./adsentry.sh query wxa.wxs.qq.com` → 应显示「已拦截」且控制台「今日拦截」+1
（实测：发 1 条被拦 + 1 条放行后，`/api/summary` 立即变为 `today_total: 2, today_blocked: 1`，小时桶落在当前小时）。

## 1.6 手动添加过滤网址（控制台）

控制台柱状图下方新增「手动添加过滤网址」输入框：粘贴完整网址或输入域名，点「添加拦截」或按回车即可。

- 支持写法：`https://ad.example.com/banner?x=1`、`ad.example.com`、`ad.manual.example.com/path`、`*.tracker.example.net`、`||ads.example.com^`
- 自动提取域名并做小写/IDN 规范化，**路径和参数会被忽略**（DNS 层只能按域名拦）；写入 `data/rules/user_block.txt` 后热加载，正在运行的 DNS 服务**立即生效**（规则对自身及子域生效）
- 面板右上角显示「当前用户拦截 N 条」；重复添加已拦截的域名不会重复写规则
- 如果域名已经在放行规则中（`user_allow.txt` / 导入的 `@@` 例外）会提示冲突：放行优先于拦截，需要先移除放行规则
- API：`POST /api/rules`，请求体 `{"url": "https://ad.example.com/banner"}`，返回 `{ok, domain, added, message}`
- CLI 同样支持网址：`./adsentry.sh block https://ad.example.com/banner`、`./adsentry.sh allow https://ok.example.com/path`

## 1.7 AI 自动拦截（高风险广告直接拦）

AI 扫描除了列候选，还支持**自动拦截**：分数达到阈值的可疑域名自动写入 `data/rules/user_block.txt` 并热加载，正在运行的 DNS 服务立即生效。

- **默认开启，阈值 `0.95`**：只有置信度非常高的域名（如 `analytics.tiktok.com`、`go.greentrafsa.com`、`doubleclick.net`）会被自动拦；0.55~0.95 之间的仍在控制台「AI 可疑候选」等待人工复核
- 控制台「AI 可疑候选」标题旁有「自动拦截」开关；扫描完成后 toast 会显示「已自动拦截 N 个」
- CLI：`./adsentry.sh autoblock on|off|status`，可加 `--threshold 0.9` 调阈值（0~1，越低越激进，误杀风险越高）
- API：`POST /api/auto-block` `{"enabled": true, "threshold": 0.95}`；`GET /api/status` 返回 `auto_block_enabled` / `auto_block_threshold`
- 自动拦截的候选在候选表里标记为 `blocked`；关闭开关后只提示、不写规则

> 注意：AI 只看域名本身，阈值调低可能误伤正常域名；建议先用默认 0.95，观察一段时间再调整。

## 1.8 移除元素模式（Chrome / Edge 扩展）

DNS 层只能按域名拦，网页里同域名下的广告元素（比如弹窗、浮层、推荐卡片）需要浏览器端隐藏。
`extension/` 是一个零依赖的 Manifest V3 扩展，配合 AdSentry 控制台使用：

**安装（只需一次）**

1. Chrome 打开 `chrome://extensions`（Edge 打开 `edge://extensions`），开启右上角「开发者模式」
2. 点「加载已解压的扩展程序」，选择项目里的 `adsentry/extension` 目录
3. 保持 AdSentry 服务运行（默认控制台 `http://127.0.0.1:8787`）

**使用**

- 在任意网页点击工具栏里的「AdSentry 元素移除」图标 → 点「进入元素移除模式」（或按快捷键 `Alt+Shift+X`，Mac 上为 `Option+Shift+X`）
- 鼠标移到要移除的元素上：元素会高亮并显示生成的 CSS 选择器；点击即隐藏并自动保存规则
- 页面底部提示「已移除元素并保存规则」，6 秒内可点「撤销」恢复
- 勾选弹窗里的「隐藏同类元素（按 class 匹配）」后，点选一次会隐藏页面上所有同类元素
- 规则按当前站点域名保存，对该域名及其子域生效；弹窗里可查看和删除当前站点的规则（标「待同步」的是 AdSentry 离线时暂存的本地规则）
- 控制台新增「页面元素移除规则」面板：可手动添加 `域名 + CSS 选择器`（如 `jable.tv` + `.ad-banner`，域名填 `*` 表示所有站点）、删除规则，并实时看到总条数

**同步与接口**

- 规则存在 `adsentry.db` 的 `cosmetic_rules` 表；扩展通过 `GET /api/cosmetic` 拉取、`POST /api/cosmetic` 新增、`POST /api/cosmetic/delete`（或 `DELETE /api/cosmetic?id=`）删除
- 页面加载时立即应用已缓存规则，扩展每分钟自动同步一次；控制台改动最多约 1 分钟同步到已打开的页面
- AdSentry 未启动时点选元素：元素在当前页面仍会先隐藏，规则暂存在扩展本地（`chrome.storage.local`），连上 AdSentry 后自动补交
- 选择器通过 `display: none !important` 隐藏元素（不直接删 DOM 节点，避免破坏页面脚本）；不生效的过期选择器会被安全忽略

> 浏览器扩展只隐藏页面元素，不影响 DNS 拦截；两者互不依赖，可以同时使用。

## 2. 它做了什么

| 模块 | 说明 |
|---|---|
| DNS 代理（`dnsserver.py`） | UDP 监听，解析问题区 → 检查过滤总开关 → 规则匹配 → 命中则返回 `0.0.0.0`(A)/`::`(AAAA)，否则原样转发上游并回传；上游全超时返回 SERVFAIL；开关关闭时跳过规则全部转发（日志 source 记「过滤关闭」） |
| 规则引擎（`rules.py`） | 支持 `\|\|domain^`、`@@\|\|domain^` 例外、裸域名、`*.` 通配、hosts 格式；allow 优先于 block；后缀匹配（拦 `a.com` 同时拦 `x.a.com`） |
| 请求日志（`storage.py`） | SQLite `query_log`：时间、域名、类型、动作、命中规则、规则来源、耗时；批量异步写入；`settings` 表存过滤开关与 AI 自动拦截开关/阈值；`cosmetic_rules` 表存页面元素移除规则 |
| AI 漏网分析（`ai/`） | 对「被放行」的日志域名打分（字符 n-gram + 广告关键词 + 结构统计 → 逻辑回归），≥ 阈值即成为候选，并附中文理由 |
| 本地控制台（`webui.py` + `web/index.html`） | 右上角「过滤开启 / 过滤关闭」开关、手动添加过滤网址输入框、页面元素移除规则面板、今日拦截/拦截率/累计/规则数/AI 待复核卡片、24 小时柱状图、可筛选日志、候选卡片（加入拦截 / 忽略 / 立即扫描 / 自动拦截开关与阈值） |
| 元素移除扩展（`extension/`，Chrome/Edge MV3） | 元素选取器：网页上一键进入移除模式，点击广告元素自动生成 CSS 选择器、隐藏元素并同步到 AdSentry；支持隐藏同类元素、撤销、离线暂存、按站点查看/删除规则 |
| 可选 LLM 复诊（`ai/llm.py`） | `analyze --llm` 时把候选发给任意 OpenAI 兼容接口（如本地 Ollama）做二次判断；默认关闭，纯本机分析不出机器 |

内置规则是原型级的小型精选列表（179 条，含 Google/程序化广告/移动 SDK/追踪分析/国内联盟等）。
另有 **微信专项规则 8 条**（`data/rules/wechat.txt`，来源标记「微信广告」），
专门针对朋友圈 / 公众号文章 / 小程序里的广告，详见下一节。
为了让「AI 漏网分析」开箱有东西可演示，**刻意没有收录**几个真实追踪域：
`app-measurement.com`、`analytics.tiktok.com`、`pixel.wp.com`、`stats.wp.com`、
`click.mailchimp.com`、`ads.pinterest.com`、`tr.snapchat.com`、`track.customer.io`。

## 2.5 重点：微信朋友圈 / 公众号广告

先给结论：**DNS 层能砍掉朋友圈 / 公众号广告的素材和上报（广告位还在但图片/视频空白），
但删不掉广告条目本身，更碰不到公众号文中广告的 JSON 接口**。微信专项内容在：

- `data/rules/wechat.txt` —— 微信广告专项规则（8 条，来源「微信广告」）
- `./adsentry.sh wechat` —— 自检命令：逐个核对「该拦的广告子域是否拦住、该放的内容域是否放行」

| 广告场景 | 实际怎么下发 | DNS 层（AdSentry 现在能做的） | 想彻底去掉 |
|---|---|---|---|
| 朋友圈信息流广告 | 腾讯广告（ADQ）服务端把广告作为一条朋友圈内容插入；素材/视频走 `*.wxs.qq.com`、`wxsnsdy.tc.qq.com`、`wxsnsdy.video.qq.com`、`vweixinthumb.tc.qq.com` 等 | 素材域名解析成 `0.0.0.0` → 广告位还在，但图片/视频空白、点击打不开；`e.qq.com` / `gdt.qq.com` 等点击与曝光上报也在内置规则里一并拦掉 | 需要改客户端或抓包重写，DNS 做不到 |
| 公众号文章里的文中 / 底部 / 互选广告 | 文章页面同域接口 `https://mp.weixin.qq.com/mp/getappmsgad` 返回 `advertisement_num` / `advertisement_info` JSON，页面再渲染成广告卡片 | **拦不到**（`mp.weixin.qq.com` 必须放行，否则文章都打不开）；只能让卡片里的素材/落地页失效 | HTTPS MITM 响应改写（把 JSON 置空，见本节末尾） |
| 小程序开屏 / 视频广告 | `wximg.wxs.qq.com`、`wxsmw.wxs.qq.com`、`wxa.wxs.qq.com`、`wxsmsdy.video.qq.com` | 已拦（`wxs.qq.com` 整域 + `wxsmsdy.video.qq.com`）→ 开屏可能空白 3~5 秒，视频广告不再播放 | DNS 已够用 |

### 已加进规则的微信广告域名（`wechat.txt`）

- `||wxs.qq.com^` —— 微信广告素材总域，一次覆盖 `wxa.wxs.qq.com`、`wximg.wxs.qq.com`、`wxsmw.wxs.qq.com`、`wxsnsdy.wxs.qq.com`、`wxsnsdythumb.wxs.qq.com`
- `||wxsnsad.tc.qq.com^`、`||wxsnsdy.tc.qq.com^`、`||wxsnsdy.video.qq.com^`、`||vweixinthumb.tc.qq.com^` —— 朋友圈 / 腾讯广告素材 CDN
- `||wxsmsdy.video.qq.com^` —— 小程序视频广告
- `||ad.weixin.qq.com^`、`||ad.wx.com^` —— 微信广告服务

**刻意不拦**（拦了会破坏正常功能）：`mp.weixin.qq.com`（公众号文章本体，广告接口也在这个域下）、
`channels.weixin.qq.com`（视频号入口）、`res.wx.qq.com` / `mmbiz.qpic.cn` / `mpvideo.qpic.cn`（文章静态资源、图片、视频）、
`dns.weixin.qq.com` / `aedns.weixin.qq.com`（微信 HTTPDNS，部分 hosts 列表会拦，风险未知，这里不拦）。
这 6 个内容域都在 `top_domains.txt` 里（新增 `mp.weixin.qq.com` / `channels.weixin.qq.com` / `res.wx.qq.com` / `mmbiz.qpic.cn` / `mpvideo.qpic.cn`；`weixin.qq.com` 原已有），AI 扫描时不会把它们误报成候选。

### 副作用与回退

- 主流规则集（Surge/Loon 的「微信专项优化」、SMAdHosts 等）普遍是整域 `DOMAIN-SUFFIX, wxs.qq.com, REJECT`；
  也有用户反馈整域屏蔽后公众号文章里的广告位会显示「无法处理的 url」。
- 发现个别公众号 / 小程序图片、视频加载异常时：`./adsentry.sh allow <域名>` 加白（放行优先），
  或把 `wechat.txt` 里的 `||wxs.qq.com^` 删掉，改成文件里已写好的逐条子域规则（`wxa` / `wximg` / `wxsmw` / `wxsnsdy` / `wxsnsdythumb`）。
- 本机微信 4.2.1（Mac 版 4.0+ 已带朋友圈、公众号）；微信不走浏览器，**只要系统 DNS 指向 AdSentry（第 3 节）规则就生效**，不需要碰微信本身。
- 社区反馈：2024 年前后微信改过接口、把广告和其他内容融合后，部分去广告脚本失效；`getappmsgad` 改写能否长期有效需要实测。

### 想连公众号文中广告一起去掉：下一步（HTTPS MITM 响应改写）

`mp.weixin.qq.com/mp/getappmsgad` 与文章同域且走 HTTPS，DNS 拦不到。主流做法是本地 HTTPS 代理 + 信任自签证书 + 响应体重写，
把广告接口的 JSON 响应换成空对象（`{}`），页面拿到 `advertisement_num = 0` 就不再渲染广告卡片。等价规则（Surge / Quantumult X 写法）示意：

```
^https:\/\/mp\.weixin\.qq\.com\/mp\/(getappmsgad|getappmsgext|masonryfeed|relatedarticle|relatedsearchword|cps_product_info)   → 返回 {}
```

代价：要在系统钥匙串里信任一张自签 CA 证书，且微信如果启用证书校验 / SSL Pinning 可能失效。
AdSentry 目前只做 DNS 层，这条路列为下一个升级方向（见第 8 节）。

## 3. 让整台 Mac 的流量走它（系统 DNS）

> 两条终端，先起服务，再改 DNS；恢复只需一条命令。

```bash
# 终端 A：监听 53 端口（特权端口，需要 sudo；用系统自带 python 避免 sudo 下 PATH 问题）
sudo /usr/bin/python3 -m adsentry serve --port 53

# 终端 B：把当前上网网卡（如 Wi-Fi）的 DNS 设为 127.0.0.1，并刷新 DNS 缓存
sudo scripts/set_dns.sh

# 恢复系统默认 DNS（停止 AdSentry 前一定先执行，否则断网）
sudo scripts/unset_dns.sh
```

注意事项：

- **停止服务前先 `unset_dns.sh`**。如果 AdSentry 没在监听 53，而系统 DNS 指向 127.0.0.1，解析会全部失败。
- 浏览器自带的 DoH 会绕过系统 DNS：Chrome 请关掉「设置 → 隐私和安全 → 安全 → 使用安全 DNS」，Firefox 关掉「DNS over HTTPS」；Safari 走系统 DNS 不用管。
- 只实现了 UDP 53，没有 TCP 53 / DoT / DoH 服务端；日常浏览器/系统解析够用。
- 用 `sudo` 起的进程和普通终端里的 CLI 共用同一个 `data/`（SQLite WAL 模式，多进程可同时读写）。

## 4. 命令一览

```bash
./adsentry.sh serve [--port 5300] [--host 127.0.0.1] [--upstream 223.5.5.5] \
                    [--ui 8787] [--scan-interval 600] [--threshold 0.55] [--hours 24]
./adsentry.sh ui [--port 8787]               # 只开控制台（不启 DNS）
./adsentry.sh query <域名> [--qtype A|AAAA|HTTPS] [--port 5300]
./adsentry.sh log [-n 30] [--action blocked|allowed|error] [--grep 关键字]
./adsentry.sh stats                          # 汇总：过滤开关、今日/累计、拦截率、规则数、候选数、Top 拦截
./adsentry.sh filter [on|off|status]         # 广告过滤总开关（写 settings 表，运行中的 DNS 服务立即生效）
./adsentry.sh autoblock [on|off|status] [--threshold 0.95]  # AI 自动拦截开关/阈值（高分候选自动写入 user_block.txt）
./adsentry.sh wechat                         # 微信朋友圈 / 公众号广告自检（广告域名是否拦住、内容域名是否放行）
./adsentry.sh train [--epochs 15]            # 用当前规则库重训 AI 模型
./adsentry.sh analyze [--hours 24] [--threshold 0.55] [--top 25] [--llm] [--apply] [--json]
./adsentry.sh candidates [--status pending|blocked|dismissed|all]
./adsentry.sh block <网址或域名>              # 提取域名并写入 user_block.txt
./adsentry.sh allow <网址或域名>              # 提取域名并写入 user_allow.txt（放行优先）
./adsentry.sh import <规则文件> [--name x]   # 导入 hosts / AdBlock 格式列表到 rules/imported/x.txt
```

等价写法：`python3 -m adsentry <command>`（`adsentry.sh` 只是切到项目根目录再调用它）。

常用组合：

```bash
# 导入更大的现成规则库（AdGuard DNS filter / anti-AD / StevenBlack hosts 均可，URL 路径规则会被自动跳过）
curl -L -o /tmp/adguard.txt https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt
./adsentry.sh import /tmp/adguard.txt

# 看报告 → 复核候选 → 只信任的才加拦截
./adsentry.sh analyze
./adsentry.sh block analytics.tiktok.com
./adsentry.sh allow 你的正常业务域名.com

# 让 LLM 复诊候选（OpenAI 兼容接口，如本地 Ollama；不配就忽略 --llm）
export ADSENTRY_LLM_BASE_URL=http://127.0.0.1:11434/v1
export ADSENTRY_LLM_API_KEY=ollama
export ADSENTRY_LLM_MODEL=qwen2.5:7b
./adsentry.sh analyze --llm
```

## 5. AI 是怎么工作的

目标：**从已放行的日志里找出漏网的广告/追踪域名**。默认给建议由你复核；分数 ≥ 0.95 的高置信候选会自动写入拦截规则（见 1.7，可在控制台/CLI 关闭）。

1. **训练数据**（`ai/analyzer.py: build_dataset`）
   - 正样本：规则库里所有拦截域名 + 少量子域增强（`ad.xxx.com`、`a1b2c3.xxx.com` …），约 300 条
   - 负样本：`rules/top_domains.txt` 常见正常站点 + 你点过「忽略」的域名，约 300 条
2. **特征**（`ai/features.py: extract`），每个域名约 100 个稀疏特征：
   - 字符 3/4-gram（带 `^`/`$` 边界）—— 抓“长得很像广告域名”的字符串模式
   - 广告/追踪关键词：`ads track analytic measure pixel click stats advertise …`（按 token 前缀匹配）
   - 结构统计：主域长度、数字占比、随机熵、子域层数、连字符数、顶级域、超长标签
3. **模型**（`ai/model.py`）：纯 Python 的稀疏逻辑回归（SGD + L2），权重存成可读 JSON；
   当前内置数据下验证集约 **91% 准确率 / 86% 精确率 / 98% 召回率**（300+300 小样本，只代表原型可用）。
4. **扫描**（`ai/analyzer.py: analyze_requests`）：取最近 N 小时 `action='allowed'` 的日志按主机名聚合 →
   跳过已知正常站点（以及 `www./img./static./api.` 这类正常站点通用子域）和已被规则覆盖的域名 →
   打分 ≥ 阈值（默认 0.55）→ 写入 `candidates` 表，并把权重最高的特征翻译成中文理由：
   - 例：`analytics.tiktok.com` 0.96 → 「命中广告/追踪特征词「analytic」；域名片段「ana」常见于已知广告域名」
   - 例：`app-measurement.com` 1.00 → 「命中广告/追踪特征词「measure」…」
5. **用户决策**：控制台点「加入拦截」→ 写 `user_block.txt` 并热加载，立刻生效；
   点「忽略」→ 写 `user_allow.txt`（白名单）并作为负样本参与下次训练。扫描时分数 ≥ 自动拦截阈值（默认 0.95）的候选会直接写入 `user_block.txt` 并标记 `blocked`，无需手动确认；`analyze --apply` 可批量自动拦截全部候选（慎用）。
6. **可解释性 + 局限**：DNS 日志没有页面上下文（不知道是谁发起的请求、有没有 referer），
   模型只能靠域名本身的命名和结构判断，所以一定会有误报，才设计成“候选 + 人工确认”。
   想更准，下一步是接页面级信息（浏览器扩展 / MITM 证书）或多模态元素识别。
7. **什么时候扫、怎么确认它真的在扫**：
   - `serve` 启动后**立即扫一次**（`_scan_loop` 首轮），之后每隔 `--scan-interval` 秒（默认 600）自动扫一次；
     控制台「立即扫描」按钮 = 手动扫一次。
   - 每次扫描都会在服务终端打一行 `[AI] HH:MM:SS 扫描最近 24h 日志：…`；
     控制台「AI 待复核」卡片下方显示 `上次自动扫描 HH:MM:SS（每 10 分钟自动扫描）`（手动触发会显示「上次手动扫描」），
     `/api/status` 里对应 `last_scan` / `last_scan_source` / `scan_interval` 三个字段。
   - 注意：自动扫描用 asyncio 的单调时钟计时，**Mac 合盖/休眠期间不走时**，醒来后补足剩余时间才触发下一次，
     所以两次 `[AI]` 日志的墙钟间隔可能大于 10 分钟（例如 11:18:30 首次扫描 → 11:22 合盖休眠 → 11:42:05 第二次扫描）。

## 6. 项目结构

```
adsentry/
├── adsentry.sh                 # 启动脚本（等价于 python3 -m adsentry）
├── adsentry/
│   ├── cli.py                  # 所有子命令
│   ├── config.py               # 路径与默认值（ADSENTRY_HOME 可覆盖）
│   ├── rules.py                # 规则解析/匹配/RuleStore 热重载
│   ├── dnsserver.py            # UDP DNS 代理（asyncio）+ 报文解析
│   ├── storage.py              # SQLite：query_log / candidates / settings（过滤开关、AI 自动拦截） / cosmetic_rules / summary
│   ├── webui.py                # 控制台 HTTP 服务与 API
│   ├── web/index.html          # 单文件控制台页面（无外部依赖）
│   ├── runtime.py              # 进程内共享状态
│   └── ai/
│       ├── features.py         # 域名特征提取 + 特征→中文理由
│       ├── model.py            # 逻辑回归训练/预测/存取
│       ├── analyzer.py         # 数据集构建、训练、日志扫描
│       └── llm.py              # 可选 LLM 复诊
├── data/                       # 运行数据（可删可重建）
│   ├── model.json              # 已训练好的模型
│   └── rules/
│       ├── builtin.txt         # 内置规则（179 条）
│       ├── wechat.txt          # 微信广告专项规则（8 条，朋友圈/公众号/小程序）
│       ├── top_domains.txt     # 常见正常站点（负样本/跳过名单，含微信内容域名）
│       ├── user_block.txt      # 用户拦截（block / 控制台手动添加 / 「加入拦截」写入）
│       ├── user_allow.txt      # 用户放行（allow / 控制台「忽略」写入）
│       └── imported/           # import 进来的规则列表
├── extension/                  # Chrome/Edge MV3 元素移除扩展（元素选取器 + 规则同步）
│   ├── manifest.json
│   ├── background.js           # 同步 /api/cosmetic，离线暂存与补交
│   ├── content.js              # 注入隐藏 CSS + 元素选取器
│   ├── popup.html / popup.js   # 工具栏弹窗：进入移除模式、同类元素开关、站点规则列表
├── scripts/
│   ├── set_dns.sh              # sudo：把当前网卡 DNS 指向 127.0.0.1
│   └── unset_dns.sh            # sudo：恢复系统默认 DNS
└── tests/test_core.py          # 35 个单测（规则/网址提取/微信专项/过滤开关/AI 自动拦截/手动加规则 API/元素移除规则 API/DNS 报文/真实 UDP 服务/特征/模型/存储/端到端 AI 扫描）
```

## 7. 测试

```bash
cd adsentry
python3 -m unittest discover -s tests -v     # 35 个用例，约 4s；使用临时目录，不碰 data/
```

## 8. 与 Jinx 的差距 / 下一步路线

| 方向 | 说明 |
|---|---|
| 原生 App 外壳 | 用 SwiftUI 菜单栏 App + 内嵌本进程，或走 `NEDNSProxyProvider` / Network Extension（需要向 Apple 申请 `networkextension` 权限，和 Jinx 一样是特批） |
| HTTPS URL 级过滤 | 需要本地证书 + MITM（对应 Jinx 的“深度拦截/证书”），本原型只在 DNS 层按域名过滤。这也是彻底去掉**公众号文中广告**（重写 `mp.weixin.qq.com/mp/getappmsgad` 响应）的前提 |
| 页面元素级 AI | 已有元素移除扩展（手动点选隐蔽广告元素）；下一步可在扩展里抓 DOM/截图，用多模态模型识别广告块并自动生成隐藏规则 |
| 规则源订阅 | 定时从 URL 拉取并更新 `imported/`，做去重与冲突检测 |
| 数据层增强 | 加入请求来源 App/进程、页面维度统计；日志按天归档清理；导出/导入个人规则 |
| 模型升级 | 更大语料（几十万条规则）、GBDT/小型神经网络、主动学习（把用户每次「拦截/忽略」当成标注反馈重训） |

## 9. 已知限制

- DNS 层只能按**域名**拦，拦不了同域名下的路径（如 `www.youtube.com/ads`、公众号文中广告接口 `mp.weixin.qq.com/mp/getappmsgad`）——网页元素可用 `extension/` 扩展手动点选隐藏，路径级接口仍需证书 MITM 或更深的扩展改造。
- 元素移除规则通过浏览器扩展生效，仅限 Chrome / Edge；页面脚本动态改写 DOM 导致选择器失效时可能不再命中，需要在控制台或弹窗里删除后重新点选。
- 微信朋友圈广告只能让素材空白、点击失效，**广告位和“广告”标记还在**；公众号文中/底部广告的条目 DNS 层完全碰不到。
- DNS 只做 UDP；未实现 TCP 53 / DoH / DoQ 服务端，未做 DNS 缓存（每次转发上游，原型够用）。
- 内置规则只有 179 条，正式使用请先 `import` 一份大规则库（如 AdGuard DNS filter）。
- 仅监听 `127.0.0.1`；`--host 0.0.0.0` 可给局域网用，但没有鉴权，不建议。
- 未做开机自启（需要的话可自行包一个 LaunchDaemon plist 指向 `serve --port 53`）。