#!/usr/bin/env bash
# 使用 acme.sh 通过 DNS-01 API 为仅内网解析（或跨多个独立主域名）的站点签发 SSL 证书
# 官方文档: https://github.com/acmesh-official/acme.sh/wiki/dnsapi
#
# 使用前提：
#   1. 已安装 acme.sh: curl https://get.acme.sh | sh -s email=admin@example.com
#   2. 域名托管在支持 API 的 DNS 服务商（本例以 Cloudflare dns_cf 为例），
#      即便域名没有公网 A 记录、仅在内网 Split DNS / /etc/hosts 解析也能正常验证签发。
#   3. 创建 Cloudflare API Token（权限需要 Zone:DNS:Edit）并提前导出：
#      export CF_Token="your_cloudflare_api_token"
#      可选限定单一 Zone 时也可导出：export CF_Zone_ID="your_zone_id"

set -euo pipefail

ACME_BIN="${HOME}/.acme.sh/acme.sh"
CERT_DIR="/etc/ssl/certs/hub-proxy-internal"

if [[ -z "${CF_Token:-}" ]]; then
  echo "请先导出环境变量 CF_Token（若限定 Zone 请同时导出 CF_Zone_ID）" >&2
  exit 1
fi

# 情况 A：多个独立域名同属一个 Cloudflare 账号（Token 拥有相关 Zone 的 DNS:Edit 权限）
# 直接以多个 -d 签发多域名 SAN 证书：
"${ACME_BIN}" --issue --dns dns_cf \
  -d dash.example.com \
  -d docker.example.org \
  -d github.internal-zone.net \
  -d ghcr.example.cc \
  -d hf.example.io

# 安装证书到 Nginx 目录，并在自动续期后重载 Nginx
mkdir -p "${CERT_DIR}"
"${ACME_BIN}" --install-cert -d dash.example.com \
  --fullchain-file "${CERT_DIR}/fullchain.cer" \
  --key-file       "${CERT_DIR}/privkey.key" \
  --reloadcmd      "systemctl reload nginx"

# 情况 B：若不同代理域名分布在不同 DNS 账号/服务商，可分别单独 --issue（例如分别指定 dns_cf / dns_ali / dns_dp），
# 并在 Nginx 中为对应域名拆分独立的 server { ... } 块指向各自证书路径。
