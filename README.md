# Hub Proxy

基于 Go 与 React（[`@cloudflare/kumo`](https://github.com/cloudflare/kumo) / Base UI）构建的自托管多域综合代理网关，面向自建镜像加速、Git 代码托管加速与 Hugging Face 模型下载加速设计。单一静态二进制文件内嵌前端控制台，所有服务配置均可在 Web 面板热更新并原子写回 YAML，兼顾强登录安全、灵活域名路由与接入流量精细控制。

---

## 目录

- [核心特性与支持服务](#核心特性与支持服务)
- [架构与流量隔离模型](#架构与流量隔离模型)
- [快速部署（Docker Compose，以 Nginx 为例）](#快速部署docker-compose以-nginx-为例)
- [二进制单机与 systemd 部署](#二进制单机与-systemd-部署)
- [控制台使用指南](#控制台使用指南)
- [客户端接入命令速查](#客户端接入命令速查)
- [Cloudflare Access 与 Turnstile 认证联动](#cloudflare-access-与-turnstile-认证联动)
- [四种常见接入场景与内网组网配置](#四种常见接入场景与内网组网配置)
- [反向代理配置指南（以 Nginx 为例）](#反向代理配置指南以-nginx-为例)
- [证书签发、多 DNS 服务商支持与持久化最佳实践](#证书签发多-dns-服务商支持与持久化最佳实践)
- [是否需要 GitHub Token？](#是否需要-github-token)
- [环境变量与配置文件说明](#环境变量与配置文件说明)
- [常见问题与排查](#常见问题与排查)
- [本地开发、测试与贡献指南](#本地开发测试与贡献指南)
- [License](#license)

---

## 核心特性与支持服务

### 1. 支持的代理服务

| 类别 | 内置服务 ID | 默认上游 | 说明 |
| --- | --- | --- | --- |
| **容器镜像 Registry** | `docker`、`ghcr`、`nvcr`、`k8s`、`quay`、`mcr`、`ecr`、`gcr`、`pkg-us`、`ollama`、`glcr`、`lscr`、`elastic`、`cgr` | 各官方 Registry（如 `registry-1.docker.io`、`ghcr.io`、`nvcr.io`、`registry.gitlab.com`） | OCI Registry v2 协议，支持自动补全默认命名空间、Bearer Token 自动交换与缓存、3xx CDN 重定向跨域剥离鉴权头与流式传输 |
| **Git 代码托管** | `github`、`gitlab`、`bitbucket`、`codeberg`、`gitea`、`forgejo`、`sourcehut`、`gnome`、`kde`、`debian`、`fedora`、`kernel`、`gnu`、`launchpad`、`sourceforge` | `https://github.com`、`https://gitlab.com`、`https://bitbucket.org`、`https://codeberg.org`、`https://gitea.com`、`https://code.forgejo.org`、`https://git.sr.ht`、`https://gitlab.gnome.org`、`https://invent.kde.org`、`https://salsa.debian.org`、`https://forge.fedoraproject.org`、`https://git.kernel.org`、`https://git.savannah.gnu.org`、`https://git.launchpad.net`、`https://git.code.sf.net` | **一域一平台**独立代理；支持 `git clone`/Smart HTTP、Git LFS Batch 重写、Release/Downloads 解析、Raw、Gist、API 分页 `Link` 重写及安装脚本内链改写；支持新增自建 Gitea/Forgejo/GitLab 实例 |
| **AI 模型仓库** | `huggingface` | `https://huggingface.co` | 支持 `HF_ENDPOINT`、`HEAD` 元数据头（`X-Repo-Commit`、`X-Linked-Etag`、`ETag`）透传与 Xet CAS JSON 元数据重写 |

> 默认全部 **30 个内置服务预设**均预填为 **`*.example.com` 示例域名且关闭（`enabled: false`）**；控制台内 `*.example.com` 占位行无法直接启用，只有当您将其替换为自己的实际域名并开启开关后才会对外路由。

### 2. 安全、认证与多因素保护

- **全面板强制登录**：所有页面与管理 API（`/api/overview`、`/api/config` 等）默认必须登录后才可访问；未登录状态只展示登录页，不泄露客户端 IP 或节点配置。
- **脱敏与可信源识别**：登录后状态卡片默认对当前客户端 IP 进行打码脱敏，点击才展示完整 IP；严格通过 `server.trusted_proxies` 校验 `CF-Connecting-IP` 与 `X-Real-IP`，防止普通客户端伪造请求头绕过限制。
- **RFC 6238 TOTP 两步验证（2FA）**：控制台内置绑定二维码生成与 Base32 密钥导出，登录二次校验具备单时间步长防重放保护。
- **WebAuthn Passkey 通行密钥**：支持在受信任安全上下文中绑定密码管理器、系统生物识别、钥匙串或硬件安全密钥，实现登录页一键无密码登录。
- **Cloudflare Turnstile 与 Zero Trust Access**：支持环境变量启用 Turnstile 登录人机验证，以及 Cloudflare Access RS256 JWKS JWT 验签免密登录。

### 3. 多维度流量与接入控制

- **全局统一接入限制 + 单域覆盖**：支持在「项目与安全设置」统一约束为 `any`（不限）、`public`（仅公网 IP）、`internal`（仅内网 IP）、`direct`（仅公网 A 记录直连）、`cf_dns`（仅 Cloudflare DNS 小黄云代理）、`cf_tunnel`（仅 Cloudflare Tunnel 隧道），并可在「域名绑定」针对单个域名覆盖（全局设置不影响已登录用户访问管理面板）。
- **并发与带宽限流**：同时限制全局/单 IP 最大并发连接数、全局/单 IP 下行下载速率（`KB/s`），以及按 IPv4 `/32`、IPv6 `/64` 的每秒 HTTP 请求速率（Token Bucket）。
- **黑白名单 ACL**：支持代理流量的 IP/CIDR 白名单与黑名单（默认不启用且列表为空），以及跨 Docker 仓库与 Git 项目的通配符仓库黑白名单（例如 `library/*`、`my-org/*`）。

---

## 架构与流量隔离模型

Hub Proxy 严格根据 HTTP 请求的 `Host` 请求头实施双面隔离（见 [router.go](internal/server/router.go)）：

```text
客户端 / CDN / 内网 VPN / cloudflared
          │
          ▼ (HTTPS 由 Nginx / Caddy / Cloudflare 终结)
   hub-proxy (:62077, HTTP)
          │
          ├── Host 命中 panel.domain / extra_domains
          │      └─> Web UI 静态资源 + /api/* 管理接口 + /healthz
          │          (绝不响应任何镜像拉取或 Git 代理请求)
          │
          ├── 请求路径为 GET /api/tls/check?domain=...
          │      └─> 仅允许回环 / Docker 内网 / trusted_proxies 直接调用
          │          用于按需 TLS 网关校验域名是否已绑定并启用
          │
          └── Host 命中 domains[] 中已启用条目
                 └─> IP ACL -> 接入模式校验 -> 速率/并发限流 -> 对应代理引擎
                     (绝不暴露控制台 UI 或 /api/* 管理接口)
```

- **域名完全独立**：面板域（如 `dash.example.com`）与各个代理域（如 `docker.example.org`、`gitlab.example.net`、`github.internal-zone.net`）无需共用同一个根域名。
- **零落盘流式代理**：容器大镜像层、大模型文件与 Release 压缩包全程流式透传，不占用本地缓存盘；跨域跟随对象存储（如 CDN / S3）3xx 重定向时自动剥离 `Authorization` 与 `Cookie`，防止客户端凭据泄露到第三方存储节点。

---

## 快速部署（Docker Compose，以 Nginx 为例）

### 步骤 1：准备配置目录与环境变量

```bash
git clone https://github.com/eallion/proxy.git
cd proxy/deploy
cp .env.example .env
```

编辑 `deploy/.env`（完整模板见 [deploy/.env.example](deploy/.env.example)）：

```dotenv
TZ=Asia/Shanghai

# 面板控制台独立域名（可与代理域名完全不同）
PROXY_PANEL_DOMAIN=dash.example.com

# 初始管理员（首次无账号时自动创建；PROXY_ADMIN_PASSWORD 留空则随机生成 16 位密码）
PROXY_ADMIN_USER=admin
PROXY_ADMIN_PASSWORD=replace-with-a-strong-password

# 可选：Cloudflare Turnstile 登录人机验证（需成对设置）
PROXY_TURNSTILE_SITE_KEY=
PROXY_TURNSTILE_SECRET_KEY=

# 可选：Cloudflare Access Zero Trust 登录联动
PROXY_CF_ACCESS_ENABLED=false
PROXY_CF_ACCESS_TEAM_DOMAIN=
PROXY_CF_ACCESS_AUD=
PROXY_ADMIN_CF_EMAIL=

# 可选：上游出站代理（http:// / https:// / socks5:// / socks5h://）
PROXY_UPSTREAM=
```

> 若留空 `PROXY_ADMIN_PASSWORD`，首次启动时程序会自动生成随机高强度密码并写回 `/data/config.yaml`，同时在标准日志输出：
> `[AUTH] created initial admin user="admin" password="..."`
> 可执行 `docker compose logs hub-proxy` 查看，登录后请及时在「账号管理」修改密码。

### 步骤 2：启动容器（两种 Nginx 编排模式二选一）

内部服务默认监听 `62077` 端口，官方镜像已提供 `linux/amd64` 与 `linux/arm64` 多架构支持。

#### 模式 A：Docker Compose 仅运行 `hub-proxy` + 宿主机 Nginx（推荐）

适合服务器上已有宿主机 Nginx、`Certbot` 或 `acme.sh` 的场景，Compose 仅将 `62077` 映射至宿主机回环 `127.0.0.1:62077`：

```bash
docker compose pull && docker compose up -d
```

随后按下方「[Nginx 具体配置](#1-nginx-具体配置主推示例)」配置反代到 `http://127.0.0.1:62077` 即可。

#### 模式 B：在同一个 Docker Compose 中同时编排 `hub-proxy` 与 `nginx` 容器

适合纯容器化整套部署：先将各域名证书存放于 `deploy/certs/<域名>/fullchain.cer` 与 `privkey.key`，核对 [deploy/nginx/compose.conf](deploy/nginx/compose.conf) 中的域名与证书路径后启动：

```bash
docker compose --profile nginx up -d
```

如需独立使用精简版 `compose.yaml`（不依赖 `--profile`），可直接使用如下编排清单：

```yaml
services:
  hub-proxy:
    image: ghcr.io/eallion/proxy:latest
    container_name: hub-proxy
    restart: unless-stopped
    volumes:
      - ./data:/data
    env_file:
      - .env
    environment:
      - PROXY_CONFIG=/data/config.yaml
      - PROXY_LISTEN=0.0.0.0:62077
    ports:
      - "127.0.0.1:62077:62077"
    healthcheck:
      test: ["CMD-SHELL", "wget -qO- http://127.0.0.1:62077/healthz >/dev/null || exit 1"]
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 10s
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true

  nginx:
    image: nginx:alpine
    container_name: hub-proxy-nginx
    restart: unless-stopped
    depends_on:
      hub-proxy:
        condition: service_healthy
    ports:
      - "80:80"
      - "443:443"
    volumes:
      - ./nginx/compose.conf:/etc/nginx/conf.d/default.conf:ro
      - ./certs:/etc/ssl/certs:ro
```

如需本地从源码构建 Docker 镜像，取消 [deploy/docker-compose.yml](deploy/docker-compose.yml) 中的 `build:` 注释后执行 `docker compose up -d --build`。

---

## 二进制单机与 systemd 部署

除 Docker 外，Hub Proxy 也可作为单一静态可执行文件直接运行（适合裸机 VPS 或轻量级部署）。

1. 从 GitHub Releases 下载对应架构归档包（或本机执行 `make build` 编译 `bin/hub-proxy`），安装至 `/usr/local/bin/hub-proxy`：

```bash
sudo install -m 0755 hub-proxy /usr/local/bin/hub-proxy
sudo mkdir -p /etc/hub-proxy
sudo cp config.example.yaml /etc/hub-proxy/config.yaml
sudo chmod 0600 /etc/hub-proxy/config.yaml
```

2. 查看支持的命令行参数（见 [main.go](cmd/proxy/main.go)）：
   - `-config`：YAML 配置文件路径（默认读取环境变量 `PROXY_CONFIG`，否则为当前目录 `config.yaml`）。
   - `-listen`：可选覆盖监听地址（如 `127.0.0.1:62077`）。

3. 创建 `/etc/systemd/system/hub-proxy.service`：

```ini
[Unit]
Description=Hub Proxy Gateway
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=www-data
Group=www-data
WorkingDirectory=/etc/hub-proxy
Environment=PROXY_PANEL_DOMAIN=dash.example.com
ExecStart=/usr/local/bin/hub-proxy -config /etc/hub-proxy/config.yaml -listen 127.0.0.1:62077
Restart=on-failure
RestartSec=3s
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
```

> 确保 `/etc/hub-proxy` 目录及 `config.yaml` 归属于运行用户（如 `sudo chown -R www-data:www-data /etc/hub-proxy`），以便控制台保存修改时能以原子替换写回配置文件。

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now hub-proxy
sudo journalctl -u hub-proxy -f
```

---

## 控制台使用指南

部署启动后，通过 HTTPS 访问您配置的面板域名（例如 `https://dash.example.com`）：

### 1. 镜像与概览页

- **顶部状态指标**：实时展示**面板接入通道**（当前浏览器访问控制台的入口判定）及客户端来源 IP（默认打码脱敏，点击切换显示完整 IP）、**已启用代理域名**（点击卡片直接跳转至「域名绑定」页）、累计代理请求、活跃连接数与安全拦截计数。
- **全宽容器与模型命令生成器**：支持在已启用的容器 Registry（`docker`、`k8s`、`ghcr`、`nvcr`、`ollama` 等）及 `huggingface` 间切换，按平台自动填充典型上游示例镜像（仅 `Docker Hub` 使用 `eallion/proxy:latest`），生成多组命令（如 `docker pull` + `docker tag` / `docker rmi`、`/etc/docker/daemon.json`；`k8s` 提供 `kubeadm` / `ctr -n=k8s.io` / `crictl`；`ollama` 提供 `ollama pull` / `ollama cp` / OCI `docker pull`；`huggingface` 生成 `HF_ENDPOINT`、`huggingface-cli`、`curl` / `wget` 下载命令）。

### 2. Git 加速页（一域一平台）

专用于非容器类的 Git 代码托管加速（全宽布局），覆盖预设的 15 个国际主流 Git 平台（GitHub、GitLab、Bitbucket、Codeberg、Gitea、Forgejo、SourceHut、GNOME GitLab、KDE Invent、Debian Salsa、Fedora Forge、Kernel.org、GNU Savannah、Launchpad、SourceForge），每个平台采用**一域一平台**独立域名隔离，并根据粘贴内容自动识别链接意图并输出最佳实践命令：

- **粘贴 `user/repo` / SSH（`git@host:user/repo.git`）/ HTTPS 仓库地址**：自动按平台规范生成 `git clone`、`git clone --depth=1` 浅克隆、`git config --global ...insteadOf` 全局替换规则、默认分支源码归档包（如 GitHub `/archive/HEAD.tar.gz`、GitLab `/-/archive/HEAD/...`、Bitbucket `/get/HEAD.tar.gz`、SourceHut `/archive/HEAD.tar.gz`、cgit `/snapshot/...`）与仓库 API 查询。
- **粘贴 Release / Downloads 页面地址**（如 GitHub / Codeberg / Gitea / Forgejo / Fedora Forge `.../releases`、GitLab / GNOME / KDE / Salsa `.../-/releases`、Bitbucket `.../downloads`）：后台通过 `GET /api/git/release` 自动解析版本列表、上传的二进制资产（含文件大小与下载量）及源码包，选中任一资产即可一键复制加速直链与断点续传 `curl` / `wget` 命令。
- **粘贴 Release / Downloads 单文件直链或归档包**：立即输出文件加速直链与断点续传 `curl -fL -C -` / `wget -c` 命令，并提供按钮展开解析同版本其余资产文件。
- **粘贴网页文件预览地址**：自动识别并转换为 Raw 下载直链（包括 GitHub `/blob/`、GitLab `/-/blob/`、Codeberg/Gitea/Forgejo `/src/branch|tag/`、Bitbucket `/src/` 转 `/raw/`、SourceHut `/tree/<ref>/item/` 转 `/blob/<ref>/`、cgit `/tree/` 转 `/plain/`）。
- **粘贴安装脚本（`.sh` / `.bash` / `.ps1` / `.psm1`）**：提供脚本下载检查命令及一键管道执行命令（服务端会自动将脚本内部嵌套的仓库与 Raw 地址改写为当前代理域；如需关闭脚本内链改写，在链接末尾添加 `?raw=1`）。
- **粘贴 Gist 或 API 地址**：分别生成 Gist 克隆 / Raw 获取 / Gist API 命令，以及携带 Bearer Token 提升 API 配额的请求示例（支持 `api.github.com`、GitLab `/api/v4/`、`api.bitbucket.org/2.0/`、Forgejo/Gitea `/api/v1/`）。
- 当启用了多个 Git 代理域（例如同时绑定 `github.example.net`、`gitlab.example.net`、`bitbucket.example.org`、`codeberg.example.cc`），粘贴其他平台 URL 时页面会自动切换到对应的已启用代理域。

### 3. 域名绑定页

- 查看全部预设（30 项）与自定义代理服务（通过 Iconify / Simple Icons 与 Phosphor Icons 本地离线打包图标展示服务品牌标识）；`glcr` 代表 GitLab 容器镜像服务（`registry.gitlab.com`），`gitlab` 代表 GitLab Git 代码服务（`gitlab.com`）。
- **DNS 解析归属可视化**：通过 `GET /api/domains/dns` 异步查询真实绑定域名的 `A/AAAA` 与 `CNAME` 记录，在域名与「置顶」标签旁显示归属图标（命中 Cloudflare 官方 CIDR 合并显示单个 Cloudflare 图标，可见 `*.cfargotunnel.com` CNAME 时单独标记 `Tunnel`；解析到 VPS 公网 IP 或 RFC1918/CGNAT/ULA 等内网与虚拟组网 IP 时逐个显示，并支持多 IP 并排提示），支持「刷新解析」。
- **类型筛选、列排序与置顶**：支持按代理类型筛选已添加真实域名的代理（自动过滤空域名及 `*.example.com` 占位项），点击表头（`服务 / 绑定域名`、`代理类型`、`上游目标`、`接入限制`、`启用`）可切换升序、降序或恢复默认顺序；点击每行右侧图钉按钮可将常用域名**置顶**（置顶条目在任意排序模式下均始终靠前）。
- **上游目标智能搜索与协议补全**：在新增或编辑弹窗的「上游目标 URL」输入关键字（如 `quay`、`ghcr`、`gitlab`、`hf`）即可在下拉列表筛选内置支持的 30 个上游目标并自动同步推荐类型与参数；同时支持自定义输入，若省略协议会提示补全 `https://` 或 `http://`。
- **导出域名绑定**：支持按当前排序与筛选条件导出，提供**仅导出域名**（`TXT` / `JSON` / `YAML`，适合批量配置 DNS 或 Nginx）与**导出全部信息**（`YAML` / `JSON`，含完整路由与改写参数）2 种模式。
- **安全约束**：未设置真实域名的示例行（`*.example.com` 或留空域名）开关保持锁定关闭状态，只有替换为您的实际代理域名后方可开启。
- **单域细粒度配置**：编辑弹窗中可单独覆盖该域名的接入限制（`跟随全局` / `不限通道` / `仅公网 IP` / `仅内网 IP` / `仅公网直连` / `仅 CF DNS` / `仅 CF Tunnel`），针对 Registry 设置默认命名空间或 Auth Realm，针对 Git 开启/关闭脚本改写与 Git LFS 改写，针对 Hugging Face 开启/关闭 Xet 改写。

### 4. 项目与安全设置页

顶部与底部均提供保存按钮，所有更改保存后即时热生效：

- **面板设置与统一接入限制（双独立卡片）**：配置控制台域名，以及全局默认接入方式（`security.access_mode`）。
- **Cloudflare Zero Trust 与 Turnstile**：热开关 Cloudflare Access 并配置 `Team Domain` 与 `AUD Tag`；展示 Turnstile 环境变量激活状态。
- **连接数、请求频次与下载速率控制**：独立控制全局/单 IP 最大并发连接数、HTTP 每秒速率与 Burst、全局限速与单 IP 限速（`KB/s`）以及免限流 CIDR。
- **代理流量 IP / CIDR 黑白名单**：默认未启用（`disabled`）且列表为空；启用后仅过滤代理域名请求来源 IP，不影响控制台访问。
- **仓库通配符黑白名单**：使用 `*` 通配符过滤镜像或 Git 仓库路径（如 `library/*`、`org/app`）。
- **内网网段定义与可信前置代理**：内网 CIDR 默认不预置任何网段，以常见私网/局域网/VPN/Mesh 勾选框 + 自定义补充框形式按需启用；可信前置代理 CIDR 用于决定哪些上游网关（如本机 Nginx、Docker 网桥、`cloudflared`）可传递客户端真实 IP 头。
- **设置导出与系统备份恢复**：支持导出面板**全部脱敏设置**（`YAML` / `JSON`，不含密码哈希与私钥）、下载**完整系统备份**（`YAML`，等价于 `config.yaml`，含管理员凭据、2FA/Passkey 与密钥），并支持从本地备份文件或粘贴内容一键校验恢复。

### 5. 账号管理页

- 修改当前账户用户名（即时刷新当前会话 Cookie，无需重新登录）与登录密码。
- **两步验证（2FA）**：点击「配置 2FA 二维码」即可扫描或导出密钥并输入 6 位验证码启用；停用需验证当前密码与实时动态码。
- **Passkey 通行密钥**：添加任意多个命名通行密钥（建议按设备或载体命名），支持列表管理与删除。
- **用户与邮箱绑定管理**：新增、编辑、删除管理员账号，或一键将当前请求的 Cloudflare Access 邮箱绑定到指定用户。

---

## 客户端接入命令速查

假设您已绑定以下独立代理域名：`docker.example.org`、`ghcr.example.cc`、`github.example.net`、`gitlab.example.net`、`codeberg.example.cc`、`hf.example.io`。

### 1. Docker / 容器镜像加速

```bash
# 直接指定代理域拉取（Docker Hub 自动补全 library 命名空间）
docker pull docker.example.org/library/nginx:latest
docker pull docker.example.org/eallion/proxy:latest

# 拉取 GHCR / NVCR 等第三方仓库
docker pull ghcr.example.cc/eallion/proxy:latest
```

配置 Docker 全局镜像源 `/etc/docker/daemon.json`（推荐用于日常替代 `docker.io`）：

```json
{
  "registry-mirrors": [
    "https://docker.example.org"
  ]
}
```

```bash
sudo systemctl daemon-reload && sudo systemctl restart docker
```

拉取私有镜像时先执行客户端登录，凭据会在请求时实时透传至上游并在重定向 CDN 时自动剥离：

```bash
docker login ghcr.example.cc
```

### 2. Git 与文件下载加速

```bash
# 1. Git 仓库克隆（一域一平台，各独立域名支持完整 URL 与对应平台简写）
git clone https://github.example.net/https://github.com/eallion/proxy.git
git clone https://github.example.net/eallion/proxy.git
git clone https://gitlab.example.net/gitlab-org/gitlab-runner.git
git clone https://bitbucket.example.org/atlassian/atlassian-mcp-server.git
git clone https://codeberg.example.cc/forgejo/forgejo.git
git clone https://srht.example.org/~sircmpwn/scdoc

# 2. Git 全局替换（推荐开发环境配置，自动覆盖子模块与 Go/Cargo 依赖）
git config --global url."https://github.example.net/https://github.com/".insteadOf "https://github.com/"

# 3. Release / Raw 大文件断点续传下载
curl -fL -C - -o "app.tar.gz" "https://github.example.net/https://github.com/owner/app/releases/download/v1.0.0/app.tar.gz"
wget -c -O "app.tar.gz" "https://github.example.net/https://github.com/owner/app/releases/download/v1.0.0/app.tar.gz"

# 4. 安装脚本加速（默认自动改写脚本内 Git 链接；末尾加 ?raw=1 则返回原始未改动脚本）
curl -fsSL "https://github.example.net/https://raw.githubusercontent.com/owner/repo/main/install.sh" | bash
```

### 3. Hugging Face 模型与数据集加速

```bash
export HF_ENDPOINT="https://hf.example.io"
export HF_HUB_DISABLE_XET=1
huggingface-cli download Qwen/Qwen2.5-7B-Instruct

# 或直接下载单文件
curl -fL -C - -o config.json "https://hf.example.io/Qwen/Qwen2.5-7B-Instruct/resolve/main/config.json"
```

---

## Cloudflare Access 与 Turnstile 认证联动

### A. Cloudflare Turnstile（登录页人机验证）

1. 在 Cloudflare Dashboard 进入 **Turnstile -> Add site**，将您的面板域名（如 `dash.example.com`）填入 Hostname list，获取 **Site Key** 与 **Secret Key**。
2. 写入 `deploy/.env` 并重启容器：
   ```dotenv
   PROXY_TURNSTILE_SITE_KEY=your_site_key
   PROXY_TURNSTILE_SECRET_KEY=your_secret_key
   ```
3. 必须同时配置 `SITE_KEY` 与 `SECRET_KEY` 才会激活；激活后未携带有效 `turnstile_token` 的密码登录请求将被拒绝。

### B. Cloudflare Zero Trust Access（SSO 免密登录联动）

#### 1. 隔离原则（重要）

- **仅对面板域名启用 Cloudflare Access**（例如 `dash.example.com`），**不要**把需要给 `docker pull`、`git clone`、`curl` 等 CLI 无交互工具直接调用的代理域名加入 Cloudflare Access 交互登录策略，否则非浏览器客户端会被重定向到 Cloudflare 登录页导致拉取失败。

#### 2. 在最新版 Cloudflare Zero Trust 控制台创建应用

1. 登录 [Cloudflare Zero Trust Dashboard](https://one.dash.cloudflare.com/)（或在 Cloudflare Dashboard 左侧进入 **Zero Trust**）。
2. 在左侧导航进入 **Access controls -> Applications**。
3. 点击 **Add an application**（或 **Create new application**），应用类型选择 **Self-hosted**。
4. 配置基础信息与域名：
   - **Basic information**：填写应用名称（如 `Hub Proxy Console`）与 **Session Duration**（如 `24 hours`）。
   - **Public hostnames**：点击 **Add public hostname**，在 **Domain** 下拉框选择已托管的根域名（如 `example.com`），在 **Subdomain** 填写子域名（如 `dash`，组合成 `dash.example.com`；无需限制子路径时 **Path** 留空）。
5. 配置 **Access policies**（Cloudflare Access 默认拒绝所有未命中规则的请求）：
   - 点击 **Select existing policies** 绑定已有的可复用策略，或点击 **Create new policy** 新建一条策略；
   - 将 **Action** 设为 `Allow`，在 **Include** 选择器中添加允许访问的邮箱、`Emails ending in`（例如 `@example.com`）或身份提供商（IdP）组，保存策略并完成应用创建。
6. 复制 **Application Audience (AUD) Tag**：
   - 回到 **Access controls -> Applications** 列表，进入刚才创建的应用 **Edit** 页面；
   - 展开 **Additional settings**，复制 **Application Audience (AUD) Tag**（64 位十六进制字符串）。
7. 查看 **Team domain**：
   - 在 Zero Trust 控制台左侧进入 **Settings -> Team name and domain**，确认完整的 **Team domain**（形如 `myteam.cloudflareaccess.com`）。

#### 3. 在 Hub Proxy 启用认证与验签

支持通过环境变量或在面板中配置，两者生效逻辑一致：

- **方式 A（推荐，写入 `deploy/.env` 并重启）**：
  ```dotenv
  PROXY_CF_ACCESS_ENABLED=true
  PROXY_CF_ACCESS_TEAM_DOMAIN=myteam.cloudflareaccess.com
  PROXY_CF_ACCESS_AUD=<你的64位AUD标识>
  # 可选：同时为初始管理员预设绑定邮箱
  PROXY_ADMIN_CF_EMAIL=user@example.com
  ```
- **方式 B（在面板热配置）**：使用账号密码登录控制台后，进入 **“项目与安全设置” -> “Cloudflare Zero Trust 与 Turnstile”**，开启 **“启用 Cloudflare Access 认证联动”** 并填入 `Team Domain` 与 `Audience (AUD) Tag`。

> **安全校验机制**：
> - 当配置了 `team_domain` 与 `aud` 时，后端会自动从 Cloudflare 官方端点 `https://<team_domain>/cdn-cgi/access/certs` 获取 JWKS 公钥，严格校验 `Cf-Access-Jwt-Assertion` 请求头（或 `CF_Authorization` Cookie）的 RS256 签名、`iss`、`aud` 与过期时间。
> - 若未配置 `team_domain`/`aud`，程序出于安全仅在请求直接来自 `server.trusted_proxies` 内的可信网关时才信任 `Cf-Access-Authenticated-User-Email` 请求头；生产环境**强烈建议始终填写 `team_domain` 与 `aud`** 开启完整端到端 JWT 验签。

#### 4. 绑定邮箱与登录体验

1. 通过 Cloudflare Access 域名访问 `https://dash.example.com` 并完成 Cloudflare 身份验证。
2. 首次用本地用户名密码进入控制台后，打开 **“账号管理”**：
   - 若请求已携带已验证的 Cloudflare Access 邮箱，页面顶部会自动出现 **“绑定到当前账号”** 一键按钮；
   - 也可在底部用户表格中编辑任意用户，手动填写或清空 `Cloudflare Access 绑定邮箱`。
3. 绑定完成后，后续访问控制台即可直接通过 Cloudflare Access 自动免密登录；若点击右上角 **“退出登录”**，系统会临时下发退出标记方便切换本地账号或 Passkey，点击 **“使用已绑定的 Cloudflare Access 登录”** 即可重新接入。

---

## 四种常见接入场景与内网组网配置

程序默认仅在内部端口 `62077` 提供 HTTP 服务（宿主机回环 `127.0.0.1:62077`），不直接占用 80/443。您可根据实际部署环境在同一实例上同时使用多种接入通道：

### 1. Cloudflare Tunnel（`cf_tunnel`）

- 配置文件参考：[deploy/cloudflared/config.yml](deploy/cloudflared/config.yml)
- 由 `cloudflared` 隧道从服务器内网出站直接连接 `http://127.0.0.1:62077`，无需在防火墙开放任何入站端口；在 Cloudflare DNS 中添加 `CNAME` 指向 `<TUNNEL_UUID>.cfargotunnel.com` 即可。
- 面板域名建议配合 Cloudflare Zero Trust Access 策略（见上文）。

### 2. Cloudflare DNS 小黄云代理（`cf_dns`）

- 在 Cloudflare DNS 中将独立域名（如 `docker.example.org`、`github.example.net`）以 A/AAAA 记录指向 VPS 公网 IP 并开启**橙云代理（Proxied）**。
- 服务器端以 Nginx（宿主机 [deploy/nginx/direct.conf](deploy/nginx/direct.conf) 或 Compose [deploy/nginx/compose.conf](deploy/nginx/compose.conf)）监听 443 并反代至 `62077`（务必保留 `proxy_set_header X-Real-IP $remote_addr;`；Caddy 可选模板见 [deploy/caddy/Caddyfile](deploy/caddy/Caddyfile)）。
- 后端会结合 `CF-Connecting-IP` 与中转的 Cloudflare 公网边缘 IP 自动识别为 `cf_dns` 模式（区别于 `cf_tunnel`）。
- **平台限制提示**：Cloudflare 免费代理存在单次请求体 100MB 限制，常规拉取（GET）与克隆可用，大体积上传推送请配合 A 记录直连或内网使用。

### 3. 公网 A 记录直连（`direct`）

- 配置文件参考：[deploy/nginx/direct.conf](deploy/nginx/direct.conf) / [deploy/nginx/compose.conf](deploy/nginx/compose.conf)（可选 Caddy：[deploy/caddy/Caddyfile](deploy/caddy/Caddyfile)）
- 域名直接 A/AAAA 解析到 VPS 公网 IP（如使用 Cloudflare DNS 时保持**灰云 DNS Only**），不经过 Cloudflare CDN 中转，由本机 Nginx 终结 TLS 后反代至 `127.0.0.1:62077`（或同 Compose 网络中的 `hub-proxy:62077`）。
- Nginx 请务必保留 `client_max_body_size 0;`、`proxy_request_buffering off;` 与 `proxy_buffering off;` 以确保大镜像层与模型流式直传不落盘。

### 4. 各种内网组网方式 + 仅内网域名的 DNS-01 SSL 证书申请（`internal`）

当代理域名（例如 `github.internal-zone.net` 或 `docker.corp-net.org`）**仅解析到内网 IP**、不开放公网 80/443，且仅通过各类私有网络（传统局域网、企业内网专线、WireGuard、IPsec、ZeroTier、Mesh 组网等）加速访问时：

1. **勾选内网网段并限定内网访问**
   - 面板域名可正常对公网登录访问，而在 **“项目与安全设置” -> “统一接入限制”** 中选择 **“仅内网 IP 访问（传统局域网 / VPN / 虚拟组网 / Mesh 组网）”**（或在 **“域名绑定”** 中单独设为 `internal`），并在 **“内网网段定义”** 中**勾选**您实际使用的内网 CIDR（默认不预置任何网段，按需勾选或填写自定义 CIDR）。
2. **内网 DNS / hosts 解析**
   - 通过内网 DNS、Split DNS 或客户端 `/etc/hosts` 将代理域名解析到服务器在内网中的私有 IP（例如 `100.64.0.10` 或 `10.0.0.1`）。
3. **通过 ACME DNS-01 API 申请受信任 HTTPS 证书**
   - 由于内网域名无公网 HTTP-01（80 端口）连通性，需使用 **ACME DNS-01 API** 验证域名所有权（即使没有任何公网 A 记录也能正常签发）。
   - **Nginx + `acme.sh`**：参考 [deploy/acme/issue-dns01.sh](deploy/acme/issue-dns01.sh) 与 [deploy/nginx/internal.conf](deploy/nginx/internal.conf)。支持 150+ DNS 服务商，签发后自动重载 Nginx，Nginx 的 `listen` 严格绑定到服务器内网网卡 IP。
   - **Caddy + DNS 模块**：参考 [deploy/caddy/Caddyfile.dns-internal](deploy/caddy/Caddyfile.dns-internal)。使用含对应 DNS 插件的 Caddy，客户端无需配置 Docker `insecure-registries`。

---

## 反向代理配置指南（以 Nginx 为例）

无论使用宿主机 Nginx 还是容器版 Nginx，部署前请先核对两项基础配置：

- **后端地址**：使用宿主机 Nginx 或二进制直接运行时，反代上游填 `http://127.0.0.1:62077`；使用 `docker compose --profile nginx` 同网络编排时，反代上游填 `http://hub-proxy:62077`（见 [deploy/nginx/compose.conf](deploy/nginx/compose.conf)）。
- **可信代理 CIDR**：确认 `config.yaml` 中 `server.trusted_proxies`（或在面板“项目与安全设置”->“可信前置代理 CIDR”）包含反代所在网段（默认已包含 `127.0.0.0/8`、`::1/128`、`172.16.0.0/12`），否则 `X-Real-IP` / `CF-Connecting-IP` 不会被采信。

| 部署场景 | Nginx 主推荐模板 | 可选 Caddy 模板 / Profile |
| --- | --- | --- |
| 公网 A 记录直连 / Cloudflare DNS 小黄云（宿主机反代） | [deploy/nginx/direct.conf](deploy/nginx/direct.conf) | [deploy/caddy/Caddyfile](deploy/caddy/Caddyfile) |
| Docker Compose 容器化同编排反代 | [deploy/nginx/compose.conf](deploy/nginx/compose.conf)（`--profile nginx`） | [deploy/caddy/Caddyfile.on-demand](deploy/caddy/Caddyfile.on-demand)（`--profile caddy`） |
| 仅内网解析域名 + 内网网卡监听 | [deploy/nginx/internal.conf](deploy/nginx/internal.conf) + [deploy/acme/issue-dns01.sh](deploy/acme/issue-dns01.sh) | [deploy/caddy/Caddyfile.dns-internal](deploy/caddy/Caddyfile.dns-internal) / `--profile caddy-dns` |

### 1. Nginx 具体配置（主推示例）

#### 方式 A：宿主机 Nginx 公网直连与 Cloudflare DNS 回源（[deploy/nginx/direct.conf](deploy/nginx/direct.conf)）

将以下配置写入 `/etc/nginx/sites-available/hub-proxy.conf`（按实际域名与证书路径调整；若使用 Docker Compose 容器版 Nginx，将 `proxy_pass` 改为 `http://hub-proxy:62077`，即 [deploy/nginx/compose.conf](deploy/nginx/compose.conf)）：

```nginx
server {
    listen 80;
    listen [::]:80;
    server_name dash.example.com docker.example.org github.example.net ghcr.example.cc;
    return 301 https://$host$request_uri;
}

# 面板控制台域名（建议与代理域名拆分 server 块与证书）
server {
    listen 443 ssl;
    listen [::]:443 ssl;
    http2 on;
    server_name dash.example.com;

    ssl_certificate     /etc/ssl/certs/dash.example.com/fullchain.cer;
    ssl_certificate_key /etc/ssl/certs/dash.example.com/privkey.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers on;

    location / {
        proxy_pass http://127.0.0.1:62077;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
    }
}

# 代理服务域名块
server {
    listen 443 ssl;
    listen [::]:443 ssl;
    http2 on;
    server_name docker.example.org github.example.net ghcr.example.cc;

    ssl_certificate     /etc/ssl/certs/proxy-services/fullchain.cer;
    ssl_certificate_key /etc/ssl/certs/proxy-services/privkey.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers on;

    # 关键参数：大镜像层与模型文件零缓冲流式传输
    client_max_body_size 0;
    proxy_request_buffering off;
    proxy_buffering off;
    proxy_read_timeout 600s;
    proxy_send_timeout 600s;

    location / {
        proxy_pass http://127.0.0.1:62077;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
    }
}
```

核心指令说明与启用命令：

- `client_max_body_size 0;`：取消 Nginx 默认 1MB 请求体上限，防止大文件上传/Git push 返回 `413`。
- `proxy_request_buffering off;` 与 `proxy_buffering off;`：禁用请求/响应磁盘缓冲，保证大镜像层、Git pack 与模型权重实时流式回传。
- `proxy_read_timeout 600s;` / `proxy_send_timeout 600s;`：对齐后端 `upstream.timeout`（默认 `600s`），防止慢速大文件传输中断。
- `proxy_set_header Host $host;` 与 `proxy_set_header X-Real-IP $remote_addr;`：确保后端准确匹配独立代理域名并识别 Cloudflare 回源 IP（区分 `cf_dns` 与 `cf_tunnel`）。

```bash
sudo ln -s /etc/nginx/sites-available/hub-proxy.conf /etc/nginx/sites-enabled/
sudo nginx -t && sudo systemctl reload nginx
```

#### 方式 B：纯内网接口 + `acme.sh` DNS-01 证书（[deploy/nginx/internal.conf](deploy/nginx/internal.conf)）

当代理域名仅解析到服务器私有网卡 IP（如 `100.64.0.10` 或 `10.0.0.1`）且不暴露公网 80/443 时，将 `listen` 严格绑定到内网 IP，并使用 `X-Forwarded-For $remote_addr;` 防止伪造转发头：

```nginx
server {
    listen 100.64.0.10:443 ssl;
    http2 on;
    server_name
        dash.example.com
        docker.example.org
        github.internal-zone.net
        ghcr.example.cc
        hf.example.io;

    ssl_certificate     /etc/ssl/certs/hub-proxy-internal/fullchain.cer;
    ssl_certificate_key /etc/ssl/certs/hub-proxy-internal/privkey.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers on;

    client_max_body_size 0;
    proxy_request_buffering off;
    proxy_buffering off;
    proxy_read_timeout 600s;
    proxy_send_timeout 600s;

    location / {
        proxy_pass http://127.0.0.1:62077;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto https;
    }
}
```

### 2. 可选方案：Caddy 反向代理

如果您更偏好内置 ACME 自动签发的网关，可直接参考仓库 `deploy/caddy/` 目录：

- **固定域名反代（[deploy/caddy/Caddyfile](deploy/caddy/Caddyfile)）**：配置 `reverse_proxy 127.0.0.1:62077 { flush_interval -1 }` 关闭响应缓冲，公网域名自动申请并续期 HTTPS 证书。
- **公网 On-Demand TLS 按需签发（[deploy/caddy/Caddyfile.on-demand](deploy/caddy/Caddyfile.on-demand)）**：通过 `ask http://hub-proxy:62077/api/tls/check` 动态校验面板已启用域名并签发证书，在 `deploy/` 执行 `docker compose --profile caddy up -d` 即可启用（宿主机单独运行需将 `hub-proxy:62077` 改为 `127.0.0.1:62077`，且 Cloudflare DNS 需保持“灰云 DNS Only”）。
- **纯内网域名 / 跨多主域 DNS-01 自动签发**：使用 [deploy/caddy/Dockerfile.dns](deploy/caddy/Dockerfile.dns) 与 [deploy/caddy/Caddyfile.dns-on-demand](deploy/caddy/Caddyfile.dns-on-demand)（或在宿主机使用 [deploy/caddy/Caddyfile.dns-internal](deploy/caddy/Caddyfile.dns-internal) 并按需取消 `bind` 注释），配合对应 DNS 环境变量后通过 `docker compose --profile caddy-dns up -d --build` 启动。

---

## 证书签发、多 DNS 服务商支持与持久化最佳实践

`hub-proxy` 自身保持轻量级与单一职责，只监听内部 HTTP 端口（`62077`），不把各云厂商 DNS SDK 和 80/443 证书管理器耦合进代理二进制中，而是配合前置网关与 ACME 客户端实现证书签发（同时提供只读校验接口 `GET /api/tls/check?domain=...` 供按需签发网关校验合法域名，未知/未启用域名返回 `403` 防滥用）。

### 1. 是否只支持 Cloudflare？多 DNS 服务商支持对照

**不是只支持 Cloudflare。** Cloudflare（`CLOUDFLARE_API_TOKEN` / `dns_cf`）只是仓库脚本与 Compose Profile 中给出的默认示例：

- 如果走 **公网 HTTP-01 直连**（如 `certbot --nginx`、标准 `acme.sh -w ...` 或标准 Caddy），或使用 **Cloudflare Tunnel**：完全不需要任何 DNS API Token。
- 如果走 **DNS-01 签发**（纯内网域名、泛域名证书或无公网 80 端口场景），所有主流 DNS 服务商均受支持：

#### Nginx + `acme.sh`（原生支持 150+ 服务商，无需重新编译）

参考 [acme.sh dnsapi 官方文档](https://github.com/acmesh-official/acme.sh/wiki/dnsapi) 与 [deploy/acme/issue-dns01.sh](deploy/acme/issue-dns01.sh)，不同域名可分别用不同的 `--dns` 插件签发，再安装到各自目录并在 Nginx 中拆分为不同 `server` 块：

| DNS 服务商 | `--dns` 参数 | 所需环境变量 |
| --- | --- | --- |
| Cloudflare | `dns_cf` | `CF_Token`（推荐受限权限 API Token） |
| 阿里云 DNS | `dns_ali` | `Ali_Key`、`Ali_Secret` |
| 腾讯云 DNS | `dns_tencent` | `Tencent_SecretId`、`Tencent_SecretKey` |
| DNSPod | `dns_dp` | `DP_Id`、`DP_Key` |
| AWS Route 53 | `dns_aws` | `AWS_ACCESS_KEY_ID`、`AWS_SECRET_ACCESS_KEY` |

```bash
# 示例 A：Cloudflare 签发多 SAN 证书并安装到 Nginx 目录
export CF_Token="your_cloudflare_api_token"
~/.acme.sh/acme.sh --issue --dns dns_cf \
  -d dash.example.com -d docker.example.org -d github.internal-zone.net
~/.acme.sh/acme.sh --install-cert -d dash.example.com \
  --fullchain-file /etc/ssl/certs/hub-proxy-internal/fullchain.cer \
  --key-file       /etc/ssl/certs/hub-proxy-internal/privkey.key \
  --reloadcmd      "systemctl reload nginx"

# 示例 B：阿里云 DNS 签发（不同主域位于阿里云时）
export Ali_Key="your_alibaba_api_key"
export Ali_Secret="your_alibaba_api_secret"
~/.acme.sh/acme.sh --issue --dns dns_ali -d codeberg.example.cc -d '*.example.cc'
```

> `acme.sh` 首次成功签发后会自动把密钥保存在 `~/.acme.sh/account.conf`，后续 `cron` 自动续期无需重复设置环境变量；若使用 Docker Compose 运行 `nginx` 容器，可将 `--reloadcmd` 设为 `docker compose -f /path/to/deploy/docker-compose.yml exec -T nginx nginx -s reload`。

#### 可选 Caddy DNS-01 模块对照

标准版 Caddy 不含第三方 DNS 插件，因此 [deploy/caddy/Dockerfile.dns](deploy/caddy/Dockerfile.dns) 通过 `xcaddy` 示例打入了 `cloudflare` 模块。若改用其他服务商，在 `Dockerfile.dns` 中替换或追加对应的 [github.com/caddy-dns](https://github.com/caddy-dns) 官方模块并在 Caddyfile 修改 `acme_dns`（或站点级 `tls { dns ... }`）即可：

- Cloudflare：`github.com/caddy-dns/cloudflare`
- 阿里云 DNS：`github.com/caddy-dns/alidns`
- 腾讯云 DNS：`github.com/caddy-dns/tencentcloud`
- DNSPod：`github.com/caddy-dns/dnspod`
- AWS Route 53：`github.com/caddy-dns/route53`
- DigitalOcean：`github.com/caddy-dns/digitalocean`

### 2. DNS API Token 应该放环境变量还是放面板配置？

**最佳实践：通过环境变量或本机 `acme.sh` 注入给 TLS 网关，不要写入代理面板配置。**

1. **最小权限与安全隔离**：DNS API Token（`Zone:DNS:Edit` 等）具备修改域名解析记录的高权限。不将其存入 `config.yaml` 可避免控制台凭据或配置备份泄露时导致域名解析被接管。
2. **职责与依赖收敛**：无需把数十家 DNS SDK 耦合进代理主程序，仅在采用 DNS-01 自动签发时向网关侧提供对应密钥。

### 3. 证书与配置持久化说明

在容器化或重建环境中，务必确保以下卷/目录持久化，**切勿使用临时目录**，否则容器重启后会清空已签证书并反复重签，迅速触发 Let's Encrypt 每周 50 次重复证书速率限制：

- **`./data:/data`（`hub-proxy` 必挂）**：持久化 `/data/config.yaml`（所有域名绑定、用户信息、会话密钥 `session_secret`、2FA/Passkey 凭据与安全策略）。
- **`~/.acme.sh` 与证书目录（Nginx 必挂/保留）**：宿主机模式保留 `acme.sh` 状态目录及 `/etc/ssl/certs/...`；Docker Compose Nginx 模式持久化挂载 `./certs:/etc/ssl/certs:ro`。
- **`caddy_data:/data` 与 `caddy_config:/config`（可选 Caddy Profile 必挂）**：[deploy/docker-compose.yml](deploy/docker-compose.yml) 已声明命名卷 `caddy_data` 与 `caddy_config`；其中 `/data` 保存 ACME 账户密钥与签好的 TLS 证书。

---

## 是否需要 GitHub Token？

**不需要强制配置服务端 GitHub Token**，公开内容开箱即用：

1. **公开仓库与公开 GHCR 镜像（免 Token）**
   - 克隆公开仓库（`git clone`）、下载公开 Release / Archive / Raw 文件，以及拉取公开的 `ghcr.io` 镜像，均无需提前配置 GitHub Token。
   - 拉取 `ghcr.io` 公开镜像时，代理会通过 `/v2/auth` 自动向 `https://ghcr.io/token` 交换匿名拉取令牌并缓存。
2. **REST API 速率限额与私有资源**
   - 根据 GitHub 官方限制，未认证状态下 `api.github.com` REST API 按代理服务器出口 IP 限制为 **60 次/小时**；携带 Personal Access Token（PAT）后上限为 **5,000 次/小时**。
   - 若需要访问私有仓库、私有 `ghcr.io` 镜像或提高 API 配额，**请由客户端在请求时自行传入凭据**（如 `docker login`、Git 凭据或 `Authorization` 请求头），代理会安全透传并在跨域 CDN 重定向时自动剥离。出于安全考量，不应在公开代理中配置拥有私有仓库权限的全局 Token。

---

## 环境变量与配置文件说明

完整配置文件结构见 [config.example.yaml](config.example.yaml)，环境变量模板见 [deploy/.env.example](deploy/.env.example)。环境变量优先级高于配置文件：

| 环境变量 | 说明 | 默认值 |
| --- | --- | --- |
| `PROXY_CONFIG` | YAML 配置文件路径 | `config.yaml`（Docker 中为 `/data/config.yaml`） |
| `PROXY_LISTEN` | HTTP 服务监听地址 | `127.0.0.1:62077`（Docker 中为 `0.0.0.0:62077`） |
| `PROXY_PANEL_DOMAIN` | 覆盖面板控制台独立域名 | `proxy.example.com` |
| `PROXY_ADMIN_USER` | 初始管理员用户名（配合 `PROXY_ADMIN_PASSWORD` 使用） | `admin` |
| `PROXY_ADMIN_PASSWORD` | 设置/重置指定管理员账号的登录密码 | 空（首次无账号时自动随机生成并打印日志） |
| `PROXY_ADMIN_CF_EMAIL` | 初始账号可选绑定的 Cloudflare Access 邮箱 | 空 |
| `PROXY_TURNSTILE_SITE_KEY` | Cloudflare Turnstile Site Key（需与 Secret Key 成对配置） | 空 |
| `PROXY_TURNSTILE_SECRET_KEY` | Cloudflare Turnstile Secret Key | 空 |
| `PROXY_CF_ACCESS_ENABLED` | 是否启用 Cloudflare Access 认证联动 | `false` |
| `PROXY_CF_ACCESS_TEAM_DOMAIN` | Cloudflare Access 团队域名（如 `myteam.cloudflareaccess.com`） | 空 |
| `PROXY_CF_ACCESS_AUD` | Cloudflare Access 应用 Audience Tag | 空 |
| `PROXY_UPSTREAM` | 上游出站代理（`http://`/`https://`/`socks5://`/`socks5h://`） | 空 |
| `PROXY_DOCKER_HUB_USER` | Docker Hub 账号（可选，提高拉取配额） | 空 |
| `PROXY_DOCKER_HUB_PASS` | Docker Hub Token 或密码 | 空 |
| `ACME_EMAIL` | 可选：Caddy Profile 申请 ACME 证书使用的邮箱 | `admin@example.com` |
| `CLOUDFLARE_API_TOKEN` | 可选：仅供 Caddy DNS Profile 示例使用的 Cloudflare Token（`hub-proxy` 不读取） | 空 |

安全加固注意事项与漏洞上报流程请参见 [SECURITY.md](SECURITY.md)。

---

## 常见问题与排查

1. **访问代理域名返回 `404 unknown or disabled proxy host`**
   - 核对前置 Nginx `proxy_set_header Host $host;` 是否正确透传真实域名。
   - 检查控制台 **「域名绑定」** 中该服务是否已将示例域名（`*.example.com`）替换为实际绑定域名并打开启用开关（示例域名与空域名行默认保持关闭）。
   - 确认请求域名没有与 `panel.domain`（控制台域名）重复，两类域名必须独立。

2. **代理请求返回 `403 Forbidden`，提示 `access mode ...` 或 IP 受限**
   - 检查该域名的接入限制（以及全局「统一接入限制」）：若设为 `internal`，必须在「项目与安全设置 -> 内网网段定义」勾选对应私网 CIDR。
   - 若经过本机 Nginx、Docker 网桥或 `cloudflared` 转发，检查 `server.trusted_proxies` 是否覆盖网关源 IP；若未覆盖，代理会忽略 `X-Real-IP` / `CF-Connecting-IP` 并按直连处理。
   - 若在面板启用了 `仅 CF DNS`，确认该域名在 Cloudflare DNS 已启用橙云代理，且 Nginx 保留 `proxy_set_header X-Real-IP $remote_addr;`。

3. **大镜像推送或模型下载报错 `413` / `504` / 中途断开**
   - 宿主机或容器 Nginx 必须保留 `client_max_body_size 0;`、`proxy_request_buffering off;`、`proxy_buffering off;`、`proxy_read_timeout 600s;` 与 `proxy_send_timeout 600s;`。
   - 若流量经过 Cloudflare DNS 小黄云代理且涉及超大单次上传，注意 Cloudflare 免费版单次请求体存在 100MB 限制，大包推送可切换为公网直连或内网接入。

4. **Passkey 通行密钥无法添加或登录**
   - 浏览器 WebAuthn 规范要求安全上下文：线上必须通过 `https://` 访问面板域名，本地开发需通过 `http://localhost`（如 `http://localhost:5173`）访问。
   - 若经过反代，确认浏览器地址栏的 `Origin` 与配置中的 `panel.domain`（或 `extra_domains`）一致，且 Nginx 透传了 `Host` 与 `X-Forwarded-Proto https`。

5. **「Git 加速」页解析 Release 资产失败或提示 403 Rate Limit**
   - GitHub 对未认证 REST API 按服务器出口 IP 限制每小时 60 次；触发限流时页面会给出提示，您仍可直接在输入框粘贴具体的 Release 文件下载直链，页面会立即生成对应的 `curl` / `wget` 命令；或在控制台设置中配置稳定的 `upstream.proxy`。

---

## 本地开发、测试与贡献指南

### 1. 开发环境准备

- **Go**：安装与 [go.mod](go.mod) 对齐的版本（`1.27+`）
- **Node.js 与 pnpm**：推荐 `Node.js 22+` 与 `pnpm`（可通过 `corepack enable` 启用）
- **可选工具**：Docker / Docker Compose（用于验证容器镜像构建）

### 2. 本地开发流程

使用两个终端分别启动后端 API 网关与前端 Vite 热更新服务（Vite 已在 [web/vite.config.ts](web/vite.config.ts) 中将 `/api` 与 `/healthz` 代理至 `http://127.0.0.1:62077`）：

```bash
# 终端 1：启动后端（默认监听 127.0.0.1:62077，使用本地 config.yaml）
cp config.example.yaml config.yaml
make dev-go

# 终端 2：安装前端依赖并启动 Vite Dev Server（访问 http://localhost:5173）
cd web
pnpm install
pnpm dev
```

> 浏览器 WebAuthn / Passkey 要求安全上下文：`http://localhost:5173` 与线上 `https://` 域名均可正常测试 Passkey 注册与登录。

### 3. 运行测试与完整构建

提交修改前，请在本机完整运行前后端检查（与 [.github/workflows/ci.yml](.github/workflows/ci.yml) 保持一致）：

```bash
# 1. 前端 TypeScript 类型检查与生产打包
pnpm --dir web install
pnpm --dir web build

# 2. Go 静态检查与全量并发竞态测试
go vet ./...
go test -race -v ./...

# 3. 打包带内嵌前端的单一二进制文件到 bin/hub-proxy
make build

# 4. （可选）验证 Docker 多阶段镜像构建
docker build -t hub-proxy:dev .
```

### 4. 提交贡献规范（Contributing）

1. **分支管理**：从 `main` 拉取独立开发分支（命名如 `feat/<topic>` 或 `fix/<topic>`），避免将不相关改动混在同一次提交中。
2. **代码与文档约定**：
   - 保持模块职责清晰，避免冗余兼容层或过度抽象；
   - 新增配置字段或安全逻辑时同步更新单元测试与 [config.example.yaml](config.example.yaml) / `README.md`；
   - 遵循脱敏规范：勿在代码、测试或文档中提交真实个人域名、私钥、Token 或私人邮箱。
3. **Pull Request 检查清单**：
   - 确认本地已通过 `pnpm --dir web build`（`tsc -b && vite build`）、`go vet ./...` 与 `go test -race -v ./...`；
   - 在 PR 描述中简要说明改动动机、涉及的安全或兼容性影响及验证步骤。

### 5. 自动发布流程

推送以 `v` 开头的 Git Tag（例如 `git tag v1.0.0 && git push origin v1.0.0`）会触发 [.github/workflows/release.yml](.github/workflows/release.yml)：自动执行前后端构建与测试，构建并推送 `linux/amd64` 与 `linux/arm64` 多平台容器镜像至 GHCR（及配置密钥后的 Docker Hub），同时附带各架构静态编译二进制归档包发布 GitHub Release。

## License

[MIT](LICENSE)
