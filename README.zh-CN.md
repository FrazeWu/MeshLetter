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

项目自有源码采用 AGPL-3.0-only。第三方依赖保留各自许可。首次公开版本发布源码；编译安装包待完成第三方许可合规检查后发布。
