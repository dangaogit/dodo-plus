---
status: accepted (M1); proposed (M2)
date: 2026-09-29
---

# 增加 TCP/TLS 传输，以会话重连完成 QUIC 回退

用户观察到故障时整个 QUIC 隧道变慢或断连，而同服务器 TCP/HTTPS 正常。建议将数据面从仅 QUIC 扩展为 QUIC 与 TCP/TLS 两种传输，先交付可强制选择的 TCP 通道，再增加运行中质量检测和自动回退；该观察支持增加备用传输，但不构成防火墙识别的根因结论。

TCP 通道采用 TLS 1.3 + HTTP/2 双向流式请求，由 `tokio-rustls` 与 `h2` 承担加密和多路复用。沿用既有 IP 帧、每 TCP Flow 一条逻辑流、主隧道和容量协商。首版每 Session 只使用一条底层连接，切换建立新 Session，已有 Flow 可以中断；不实现跨连接恢复或同账号的双活 Session。

M1 已实现手动双传输，`CONTEXT.md` 已同步。自动回退和备用探测仍属于 M2。运行契约见[传输协议](../transport-protocol.md)。

## 取舍

- **HTTP/2**：已有流控、流取消和并发限制，能够映射项目现有流模型；需要正确处理 DATA 背压、窗口归还和连接驱动。它仍受到 TCP 队头阻塞影响。
- **TLS + Yamux**：接口接近双向字节流，但当前所查实现要求连接接收窗口至少为每流 256 KiB 的总和。1024 流需要至少 256 MiB 的窗口额度，与项目常用的 16 MiB 连接窗口不匹配，因此本轮不选。窗口额度不等于预分配 RSS。[Yamux Config](https://docs.rs/yamux/0.14.0/yamux/struct.Config.html)
- **每 Flow 一条 TCP/TLS 连接**：隔离直观，但增加握手、客户端 FD 和端口占用，不作为高并发默认实现。
- **单条 TLS 字节流自研复用**：需要自行实现流控、取消和公平调度，维护成本高于采用 HTTP/2。
- **WSS、HTTP/3、不同线路中继**：WSS 是后续兼容性选项；HTTP/3 仍依赖 UDP；中继留给同目的地 TCP 也恶化的场景。

## 必须保留的边界

TransportPolicy 是 `quic / tls_tcp / auto` 的选择策略，不是 `off / rule / global` 的分流 Mode。Session 是完成认证的一次传输实例；Flow 是既有五元组业务流，不能在切换时被透明附着到新服务端 relay。

证书验证、认证和容量上限在两种传输上同等生效。备用探测不注册业务 Session，避免同账号 takeover 提前关闭现有连接。注册表清理必须核对 Session 实例标识，旧会话退出不能删除新会话。

HTTP/2 使用真实协议，首版直连 dodo-server；不声称其流量不可识别，也不承诺可以直接经过任意 CDN 或会复用上游连接的反向代理。Phase 1 F2 的重连保护取代原有自动切换期间恢复系统网络的行为，具体范围与退出条件见 [ADR 0007](0007-kill-switch.md)。

## 参考

- [RFC 9308 §2：QUIC 回退的必要性与安全要求](https://www.rfc-editor.org/rfc/rfc9308.html#section-2)
- [RFC 9312 §4.7：握手成功但后续高丢包](https://www.rfc-editor.org/rfc/rfc9312.html#section-4.7)
- [RFC 9113：HTTP/2](https://www.rfc-editor.org/rfc/rfc9113.html)
