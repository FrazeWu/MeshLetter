# MeshLetter · 织信

**不依赖中心服务器的开源分布式聊天软件。**

MeshLetter 使用 Go 网络核心和 Flutter 桌面客户端，支持本地加密账户、签名好友邀请、设备授权、消息与文件传输。直连不可用时，可显式配置可信中继和离线留言节点。

> 当前为实验性开发预览版，尚未完成独立安全审计，不适合敏感通信或生产部署。

## 已实现

- 统一注册、登录和关联已有账户；设备数量由签名授权注册表管理。
- 账户根签名密钥与设备密钥分离，新增设备需明确批准。
- TCP / QUIC 连接、可选中继、NAT 穿透与受限的发现服务。
- 加密离线消息、接收方签名回执、文件邀请、断点续传及校验导出。
- 会话置顶、备注、未读筛选、聊天搜索、文件中心及浅色/深色主题。

macOS（Apple Silicon）已通过原生窗口与真实本地通信测试。Linux、Windows 完整原生验收及移动端仍未完成。未内置公共节点，不保证任意网络下自动建立直连。

## 快速联网

桌面端点击「快速联网」，选择局域网或可信节点，确认后启动。局域网只监听启动时选出的私有 IPv4 网卡，广播设备 ID 与私有地址，仅连接已获签名授权的设备；无需公共节点。切换网卡后须重启网络。可信节点模式导入管理员通过可信渠道提供的 relays/mailboxes JSON，必须核验完整节点 ID，且节点事先允许本设备。导入的 JSON 本身不构成签名授权。可选择以后登录后自动联网；默认关闭，退出登录停止网络。

## 命令行版

```sh
cd go-core
go build -o meshletter .
./meshletter chat
```

输入 `/h` 或 `/help` 查看全部命令。普通注册使用
`/register alice Alice`，已有本地账户使用 `/login`，新设备使用
`/join ACCOUNT_ID USERNAME DEVICE_NAME` 并完成签名授权。
默认目录为 `~/.meshletter/profiles/default`，也可通过
`chat --dir PATH` 选择已有 Go 账户目录。终端和桌面版使用同一核心
与账户格式，不要同时启动同一设备的两个网络节点。

`meshletter account --help` 提供账户自动化命令。旧版独立账户、旧终端、旧邀请协议及迁移入口已移除；现有统一账户仍可正常使用。

详见 [Go 命令行指南](docs/TERMINAL_GO.md)。

## 软件更新

应用启动时及运行期间每 24 小时自动检测 GitHub 发布版本。发现新版本后在登录前即可显示顶部更新横幅，点击可查看发布说明；设置中可关闭自动检测或手动检查。检测不上传账号、联系人、密码或消息，不自动下载安装。预览版在 GitHub API 限流时可使用官方发布订阅源。

## 运行

安装 Go 1.27.4、Flutter（Dart 3.12.2）及 Xcode，然后按照 [英文 README](README.md) 构建。先获取依赖，再执行：

```sh
cd clients/go_flutter
./tool/build_macos.sh release
open build/macos/Build/Products/Release/p2pchat_go_client.app
```

新注册账户无需选择单设备或多设备模式。登录只打开本机加密账户。新设备首次关联仍需原签名设备批准。请妥善保存包含独立签名密钥库的加密账户目录。

详见 [Go 核心文档](go-core/README.md)、[客户端文档](clients/go_flutter/README.md)、[安全限制](SECURITY.md) 和 [发布验收清单](docs/RELEASE_READINESS.md)。

## 开源协议

项目自有源码采用 AGPL-3.0-only。第三方依赖保留各自许可。当前预览版本发布源码；编译安装包待完成第三方许可合规检查后发布。
