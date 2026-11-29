package main

import (
	"fmt"
	"strings"

	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
)

// Read-only desktop preflight. No socket binding, dialing, node admission,
// configuration persistence or trust mutations happen during validation.
// The runtime retains its own checks and rechecks trust on every dial.
type networkPreflight struct {
	Config   networkConfig
	Warnings []string
}

func (c *chatProfile) validateNetworkConfig(cfg networkConfig) (networkPreflight, error) {
	out := networkPreflight{Config: cfg, Warnings: []string{}}
	if c.authorityOnly() || c.pendingJoin() {
		return out, fmt.Errorf("离线根账户不能配置聊天网络")
	}
	cfg.Listen = strings.TrimSpace(cfg.Listen)
	if e := validateLAN(cfg); e != nil {
		return out, e
	}
	if cfg.LANDiscovery {
		cfg.Listen = lanListen
		out.Warnings = append(out.Warnings, "局域网模式只监听启动时选出的私有 IPv4 网卡；会在局域网广播本设备 ID 和地址，只连接已有签名授权的设备。切换网络后请重启节点。")
	}
	if cfg.AutoStart {
		out.Warnings = append(out.Warnings, "登录后自动启动已保存的网络配置；退出登录或停止节点仍会停止通信。")
	}
	if cfg.Listen == "" {
		cfg.Listen = "/ip4/127.0.0.1/tcp/0"
	}
	listen, e := ma.NewMultiaddr(cfg.Listen)
	if e != nil {
		return out, fmt.Errorf("监听地址格式无效")
	}
	p := listen.Protocols()
	valid := len(p) >= 2 && (p[0].Code == ma.P_IP4 || p[0].Code == ma.P_IP6) &&
		((len(p) == 2 && p[1].Code == ma.P_TCP) || (len(p) == 3 && p[1].Code == ma.P_UDP && p[2].Code == ma.P_QUIC_V1))
	if !valid {
		return out, fmt.Errorf("桌面端监听地址须使用 IPv4/IPv6 TCP 或 UDP/QUIC-v1")
	}
	if ip, e := listen.ValueForProtocol(p[0].Code); e == nil && ip != "127.0.0.1" && ip != "::1" {
		out.Warnings = append(out.Warnings, "监听地址不限于本机；其他网络设备可能连接本节点，聊天仍需通过身份授权。")
	}
	// Normalize absent lists to empty arrays for the UI.
	fields := []struct {
		name string
		list *[]string
		max  int
	}{
		{"好友连接", &cfg.Connect, 64}, {"留言节点", &cfg.Mailboxes, 8}, {"中继", &cfg.Relays, 4}, {"发现引导", &cfg.Bootstrap, 8}, {"发现网段", &cfg.DiscoverCIDRs, 16},
	}
	for _, f := range fields {
		if len(*f.list) > f.max {
			return out, fmt.Errorf("%s最多允许 %d 项", f.name, f.max)
		}
		values := []string{}
		seen := map[string]bool{}
		for i, raw := range *f.list {
			v := strings.TrimSpace(raw)
			if v == "" || len(v) > 1024 {
				return out, fmt.Errorf("%s第 %d 项为空或过长", f.name, i+1)
			}
			if seen[v] {
				return out, fmt.Errorf("%s第 %d 项重复", f.name, i+1)
			}
			seen[v] = true
			values = append(values, v)
		}
		*f.list = values
	}
	for _, f := range []struct {
		name   string
		values []string
	}{{"留言节点", cfg.Mailboxes}, {"中继", cfg.Relays}} {
		if _, e = mailboxRoutes(f.values); e != nil {
			return out, fmt.Errorf("%s地址无效：须为带完整 Peer ID 的 TCP/QUIC-v1 字面 IP 地址，节点不得重复", f.name)
		}
		for i, v := range f.values {
			a, _ := ma.NewMultiaddr(v)
			info, _ := peer.AddrInfoFromP2pAddr(a)
			if info.ID == c.store.owner {
				return out, fmt.Errorf("%s第 %d 项是本设备，不能作为独立服务节点", f.name, i+1)
			}
		}
	}
	untrusted := 0
	for i, v := range cfg.Connect {
		a, e := ma.NewMultiaddr(v)
		if e != nil {
			return out, fmt.Errorf("好友连接第 %d 项地址无效", i+1)
		}
		info, e := peer.AddrInfoFromP2pAddr(a)
		if e != nil || len(info.Addrs) == 0 || info.ID == c.store.owner {
			return out, fmt.Errorf("好友连接第 %d 项须包含远端地址及有效的非本机 Peer ID", i+1)
		}
		if !c.canConnect(info.ID) {
			untrusted++
		}
	}
	if untrusted > 0 {
		out.Warnings = append(out.Warnings, fmt.Sprintf("%d 条好友连接尚未获得有效授权；不会绕过身份检查建立聊天连接。", untrusted))
	}
	root, e := c.accountRoot()
	if e != nil {
		return out, e
	}
	if cfg.FileRelay && root == "" {
		return out, fmt.Errorf("文件接力仅支持多设备账户")
	}
	if cfg.AutoSync && (root == "" || len(cfg.Mailboxes) < 1 || len(cfg.Mailboxes) > 2) {
		return out, fmt.Errorf("自动同步要求多设备账户及 1–2 个可信留言节点")
	}
	if cfg.NAT {
		out.Warnings = append(out.Warnings, "NAT 自动映射可能向本地路由器申请端口映射；成功取决于路由器和网络环境。")
		if len(cfg.Relays) == 0 {
			out.Warnings = append(out.Warnings, "没有配置中继，DCUtR 打洞不会启用。")
		}
	}
	if cfg.AutoSync {
		out.Warnings = append(out.Warnings, "自动同步会向可信留言节点发布签名注册表、好友授权及投递卡；账户关系与路由元数据可见，正文仍加密。")
	}
	if cfg.FileRelay {
		out.Warnings = append(out.Warnings, "文件接力将缓存授权同账户设备的文件密文（每份最多 32 MiB、最多 16 份活跃文件），并允许后续转发。")
	}
	if len(cfg.Bootstrap) > 0 {
		scope, e := newDiscoveryScope(cfg.DiscoverCIDRs, nil)
		if e != nil {
			return out, fmt.Errorf("发现网段无效：%w", e)
		}
		if _, e = discoveryBootstrap(cfg.Bootstrap, scope); e != nil {
			return out, fmt.Errorf("发现引导地址无效或不在配置网段内：%w", e)
		}
		for _, v := range append(append([]string{}, cfg.Mailboxes...), cfg.Relays...) {
			a, _ := ma.NewMultiaddr(v)
			if !scope.allowedAddr(a) {
				out.Warnings = append(out.Warnings, "部分留言或中继节点不在发现网段内，连接过滤器会阻止它们。")
				break
			}
		}
		out.Warnings = append(out.Warnings, "启用发现时网段过滤作用于整个节点连接，不只用于 DHT。请确保必要的好友和服务地址都在允许范围内。")
	} else if len(cfg.DiscoverCIDRs) > 0 {
		return out, fmt.Errorf("发现网段必须与显式发现引导节点一起配置")
	}
	out.Config = cfg
	return out, nil
}
