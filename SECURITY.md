# 安全策略与部署加固指南

## 漏洞报告

如发现安全漏洞（例如 SSRF、认证绕过、头部伪造或路径遍历），请勿在公开 Issue 中直接贴出可利用细节。请通过 GitHub Security Advisories 私密提交报告，或发送邮件至 `eallion.s+github@gmail.com`。

## 生产部署必检清单

1. **及时修改初始登录凭据并启用登录防护**：
   - 控制台所有界面与配置接口默认均需登录后方可访问。
   - 若部署时未设置 `PROXY_ADMIN_PASSWORD`，系统会在首次启动时生成随机密码并打印到日志，请登录后立即修改密码。
   - 若控制台暴露在公网，强烈建议同时配置 Cloudflare Turnstile（`PROXY_TURNSTILE_SITE_KEY` + `PROXY_TURNSTILE_SECRET_KEY`）或启用 Cloudflare Access 零信任认证并验证 JWT（`PROXY_CF_ACCESS_ENABLED=true` + `TEAM_DOMAIN` + `AUD`）。
2. **保护内部监听端口**：
   - 切勿直接将 `62077` 端口暴露在公网 `0.0.0.0`。应始终通过 `127.0.0.1:62077` 或隔离的内部网络交由 Nginx、Caddy 或 `cloudflared` 接入。
3. **严格控制 `trusted_proxies`**：
   - `server.trusted_proxies` 仅应包含受控的前置反向代理（如 `127.0.0.0/8`、`::1/128` 与本机 Docker 网桥 `172.16.0.0/12`）。切勿将普通客户端网段加入 `trusted_proxies`，防止客户端伪造 `CF-Connecting-IP`、`X-Real-IP`、`X-Forwarded-For` 或可信头认证字段。
4. **面板域与代理域独立隔离**：
   - 确保 `panel.domain` 与所有代理服务域名分开，使零信任认证策略、人机验证与限流限速规则各自独立生效，互不混杂。
5. **高权限 DNS API Token 与证书存储隔离**：
   - 使用 DNS-01 签发证书时，应仅向独立的 TLS 网关容器或 ACME 工具提供最小范围授权（单域名 Zone `DNS:Edit`）的环境变量（如 `CLOUDFLARE_API_TOKEN`），不要将 DNS Token 放入代理主配置 `config.yaml` 中；同时确保持久化 `/data` 证书卷以免触发 CA 速率限制。
