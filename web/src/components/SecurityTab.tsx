import { useEffect, useRef, useState, type ChangeEvent, type FormEvent } from "react";
import { Badge, Banner, Button, Dialog, Input, Select, Surface, Switch } from "@cloudflare/kumo";
import { Check, Copy } from "@phosphor-icons/react";
import { ErrorBanner } from "./ErrorBanner";
import { api, type ACLMode, type GlobalAccessMode, type ProxyConfig } from "../lib/api";
import { copyPlainText, triggerTextDownload } from "../lib/download";

interface SecurityTabProps {
  config: ProxyConfig | null;
  turnstileActive: boolean;
  onSaved: () => Promise<void>;
}

const INTERNAL_CIDR_PRESETS: ReadonlyArray<{ cidr: string; label: string }> = [
  { cidr: "127.0.0.0/8", label: "127.0.0.0/8 (IPv4 本机回环)" },
  { cidr: "::1/128", label: "::1/128 (IPv6 本机回环)" },
  { cidr: "10.0.0.0/8", label: "10.0.0.0/8 (RFC 1918 私网 / 传统局域网 / 虚拟内网)" },
  { cidr: "172.16.0.0/12", label: "172.16.0.0/12 (RFC 1918 / Docker 默认网桥)" },
  { cidr: "192.168.0.0/16", label: "192.168.0.0/16 (RFC 1918 传统局域网)" },
  { cidr: "100.64.0.0/10", label: "100.64.0.0/10 (RFC 6598 CGNAT / Mesh 组网 / 虚拟组网)" },
  { cidr: "fc00::/7", label: "fc00::/7 (IPv6 ULA 私有网段)" },
];

const INTERNAL_PRESET_SET = new Set(INTERNAL_CIDR_PRESETS.map((p) => p.cidr));

function listToLines(items: string[] | undefined): string {
  return (items ?? []).join("\n");
}

function linesToList(raw: string): string[] {
  return raw
    .split(/\r?\n|,/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function formatKBpsHint(kbps: string): string {
  const n = Number(kbps);
  if (!Number.isFinite(n) || n <= 0) return "不限制";
  const mb = n / 1024;
  return `≈ ${mb.toFixed(mb >= 10 ? 1 : 2)} MB/s`;
}

const VALID_GLOBAL_ACCESS: ReadonlySet<string> = new Set([
  "any",
  "public",
  "internal",
  "direct",
  "cf_dns",
  "cf_tunnel",
]);

export function SecurityTab({ config, turnstileActive, onSaved }: SecurityTabProps) {
  // Panel & global ingress policy (split into two separate sections)
  const [panelDomain, setPanelDomain] = useState("");
  const [globalAccessMode, setGlobalAccessMode] = useState<GlobalAccessMode>("any");

  // Cloudflare Access global configuration
  const [cfEnabled, setCfEnabled] = useState(false);
  const [cfTeamDomain, setCfTeamDomain] = useState("");
  const [cfAUD, setCfAUD] = useState("");

  // HTTP request rate limit
  const [rateEnabled, setRateEnabled] = useState(true);
  const [rps, setRps] = useState("20");
  const [burst, setBurst] = useState("60");
  const [exemptCidrs, setExemptCidrs] = useState("");

  // Concurrent connection limit
  const [connEnabled, setConnEnabled] = useState(true);
  const [maxTotalConns, setMaxTotalConns] = useState("256");
  const [maxPerIPConns, setMaxPerIPConns] = useState("16");

  // Download bandwidth limit
  const [dlEnabled, setDlEnabled] = useState(false);
  const [globalKBps, setGlobalKBps] = useState("0");
  const [perIPKBps, setPerIPKBps] = useState("10240");

  // IP ACL (no active filter by default; lists empty by default)
  const [ipMode, setIpMode] = useState<ACLMode>("disabled");
  const [allowCidrs, setAllowCidrs] = useState("");
  const [blockCidrs, setBlockCidrs] = useState("");

  // Repo ACL
  const [repoMode, setRepoMode] = useState<ACLMode>("disabled");
  const [allowPatterns, setAllowPatterns] = useState("");
  const [blockPatterns, setBlockPatterns] = useState("");

  // Internal CIDRs (checkbox presets + optional custom CIDRs, empty by default)
  const [selectedPresetCidrs, setSelectedPresetCidrs] = useState<string[]>([]);
  const [customInternalCidrs, setCustomInternalCidrs] = useState("");

  // Trusted proxies & upstream
  const [trustedProxies, setTrustedProxies] = useState("");
  const [upstreamProxy, setUpstreamProxy] = useState("");
  const [tokenTTL, setTokenTTL] = useState("4m");
  const [dockerUser, setDockerUser] = useState("");
  const [dockerPass, setDockerPass] = useState("");

  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [statusMsg, setStatusMsg] = useState("");

  // Export, backup & restore state
  const [exportBusy, setExportBusy] = useState(false);
  const [previewOpen, setPreviewOpen] = useState(false);
  const [previewTitle, setPreviewTitle] = useState("");
  const [previewFilename, setPreviewFilename] = useState("");
  const [previewContent, setPreviewContent] = useState("");
  const [previewCopied, setPreviewCopied] = useState(false);

  const [restoreOpen, setRestoreOpen] = useState(false);
  const [restoreFilename, setRestoreFilename] = useState("");
  const [restoreContent, setRestoreContent] = useState("");
  const [restoreBusy, setRestoreBusy] = useState(false);
  const [restoreError, setRestoreError] = useState("");
  const restoreFileRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (!config) return;
    setPanelDomain(config.panel.domain);
    setGlobalAccessMode(config.security.access_mode || "any");

    setCfEnabled(config.panel.cf_access.enabled);
    setCfTeamDomain(config.panel.cf_access.team_domain ?? "");
    setCfAUD(config.panel.cf_access.aud ?? "");

    setRateEnabled(config.security.rate_limit.enabled);
    setRps(String(config.security.rate_limit.requests_per_second));
    setBurst(String(config.security.rate_limit.burst));
    setExemptCidrs(listToLines(config.security.rate_limit.exempt_cidrs));

    setConnEnabled(config.security.connection_limit.enabled);
    setMaxTotalConns(String(config.security.connection_limit.max_concurrent_total));
    setMaxPerIPConns(String(config.security.connection_limit.max_concurrent_per_ip));

    setDlEnabled(config.security.download_limit.enabled);
    setGlobalKBps(String(config.security.download_limit.global_rate_kbps));
    setPerIPKBps(String(config.security.download_limit.per_ip_rate_kbps));

    setIpMode(config.security.ip_acl.mode || "disabled");
    setAllowCidrs(listToLines(config.security.ip_acl.allow_cidrs));
    setBlockCidrs(listToLines(config.security.ip_acl.block_cidrs));

    setRepoMode(config.security.repo_acl.mode || "disabled");
    setAllowPatterns(listToLines(config.security.repo_acl.allow_patterns));
    setBlockPatterns(listToLines(config.security.repo_acl.block_patterns));

    const loadedInternal = config.server.internal_cidrs ?? [];
    setSelectedPresetCidrs(loadedInternal.filter((c) => INTERNAL_PRESET_SET.has(c)));
    setCustomInternalCidrs(listToLines(loadedInternal.filter((c) => !INTERNAL_PRESET_SET.has(c))));

    setTrustedProxies(listToLines(config.server.trusted_proxies));

    setUpstreamProxy(config.upstream.proxy ?? "");
    setTokenTTL(config.upstream.token_cache_ttl || "4m");
    setDockerUser(config.upstream.docker_hub.username ?? "");
    setDockerPass(config.upstream.docker_hub.password ?? "");
  }, [config]);

  if (!config) {
    return (
      <Surface className="rounded-lg border border-kumo-line bg-kumo-base p-6 text-sm text-kumo-subtle">
        正在加载项目与安全配置...
      </Surface>
    );
  }

  function togglePresetCidr(cidr: string, checked: boolean) {
    setSelectedPresetCidrs((prev) => {
      if (checked) {
        return prev.includes(cidr) ? prev : [...prev, cidr];
      }
      return prev.filter((c) => c !== cidr);
    });
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!config) return;
    const cleanPanelDomain = panelDomain.trim().toLowerCase();
    if (!cleanPanelDomain || /\s/.test(cleanPanelDomain)) {
      setError("面板控制台域名无效");
      return;
    }

    const parsedRps = Number(rps);
    const parsedBurst = Number(burst);
    const parsedMaxTotal = Number(maxTotalConns);
    const parsedMaxPerIP = Number(maxPerIPConns);
    const parsedGlobalKBps = Number(globalKBps);
    const parsedPerIPKBps = Number(perIPKBps);

    if (!Number.isFinite(parsedRps) || parsedRps <= 0) {
      setError("每秒请求速率必须大于 0");
      return;
    }
    if (!Number.isInteger(parsedBurst) || parsedBurst < 1) {
      setError("突发容量（Burst）必须为大于等于 1 的整数");
      return;
    }
    if (!Number.isInteger(parsedMaxTotal) || parsedMaxTotal < 0 || !Number.isInteger(parsedMaxPerIP) || parsedMaxPerIP < 0) {
      setError("并发连接数上限必须为大于等于 0 的整数");
      return;
    }
    if (!Number.isInteger(parsedGlobalKBps) || parsedGlobalKBps < 0 || !Number.isInteger(parsedPerIPKBps) || parsedPerIPKBps < 0) {
      setError("下载速率限制（KB/s）必须为大于等于 0 的整数");
      return;
    }

    const mergedInternalCidrs = Array.from(new Set([...selectedPresetCidrs, ...linesToList(customInternalCidrs)]));

    setSaving(true);
    setError("");
    setStatusMsg("");
    try {
      const next: ProxyConfig = {
        ...config,
        server: {
          ...config.server,
          trusted_proxies: linesToList(trustedProxies),
          internal_cidrs: mergedInternalCidrs,
        },
        panel: {
          ...config.panel,
          domain: cleanPanelDomain,
          cf_access: {
            enabled: cfEnabled,
            team_domain: cfTeamDomain.trim(),
            aud: cfAUD.trim(),
          },
        },
        upstream: {
          ...config.upstream,
          proxy: upstreamProxy.trim(),
          token_cache_ttl: tokenTTL.trim() || "4m",
          docker_hub: {
            username: dockerUser.trim(),
            password: dockerPass,
          },
        },
        security: {
          access_mode: globalAccessMode,
          rate_limit: {
            enabled: rateEnabled,
            requests_per_second: parsedRps,
            burst: parsedBurst,
            exempt_cidrs: linesToList(exemptCidrs),
          },
          connection_limit: {
            enabled: connEnabled,
            max_concurrent_total: parsedMaxTotal,
            max_concurrent_per_ip: parsedMaxPerIP,
          },
          download_limit: {
            enabled: dlEnabled,
            global_rate_kbps: parsedGlobalKBps,
            per_ip_rate_kbps: parsedPerIPKBps,
          },
          ip_acl: {
            mode: ipMode || "disabled",
            allow_cidrs: linesToList(allowCidrs),
            block_cidrs: linesToList(blockCidrs),
          },
          repo_acl: {
            mode: repoMode || "disabled",
            allow_patterns: linesToList(allowPatterns),
            block_patterns: linesToList(blockPatterns),
          },
        },
      };

      await api.putConfig({ config: next });
      setStatusMsg("项目配置与安全策略已保存并立即热生效");
      await onSaved();
    } catch (err) {
      setError(err instanceof Error ? err.message : "保存项目配置失败");
    } finally {
      setSaving(false);
    }
  }

  async function handleExportAction(
    scope: "settings" | "backup",
    format: "yaml" | "json",
    openPreviewAfter = false,
  ) {
    setExportBusy(true);
    setError("");
    try {
      const res = await api.exportConfig({ scope, format });
      if (openPreviewAfter) {
        setPreviewTitle(scope === "backup" ? "系统完整备份 (YAML)" : `面板全部设置 (${format.toUpperCase()})`);
        setPreviewFilename(res.filename);
        setPreviewContent(res.text);
        setPreviewCopied(false);
        setPreviewOpen(true);
      } else {
        const mime = format === "json" ? "application/json;charset=utf-8" : "application/yaml;charset=utf-8";
        triggerTextDownload(res.filename, res.text, mime);
        setStatusMsg(
          scope === "backup"
            ? `已导出完整系统备份 ${res.filename}（含账号与密钥，请妥善保管）`
            : `已导出面板全部设置 ${res.filename}`,
        );
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "导出配置失败");
    } finally {
      setExportBusy(false);
    }
  }

  function handleRestoreFilePicked(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    if (file.size > 2 * 1024 * 1024) {
      setRestoreError("备份文件过大（最大支持 2MB）");
      setRestoreOpen(true);
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      setRestoreFilename(file.name);
      setRestoreContent(typeof reader.result === "string" ? reader.result : "");
      setRestoreError("");
      setRestoreOpen(true);
    };
    reader.onerror = () => {
      setRestoreError("读取本地文件失败");
      setRestoreOpen(true);
    };
    reader.readAsText(file);
  }

  async function handleConfirmRestore() {
    if (!restoreContent.trim()) {
      setRestoreError("请先上传或粘贴有效的 YAML / JSON 配置备份内容");
      return;
    }
    setRestoreBusy(true);
    setRestoreError("");
    setError("");
    setStatusMsg("");
    try {
      const res = await api.restoreConfig(restoreContent);
      setRestoreOpen(false);
      setRestoreContent("");
      setRestoreFilename("");
      setStatusMsg(
        res.users_preserved
          ? `已从配置导入恢复 ${res.domains_count} 条域名及全部安全设置（原账号凭据与密钥已自动保留）`
          : `已从完整备份恢复系统配置（共 ${res.domains_count} 条域名绑定，已即时生效）`,
      );
      await onSaved();
    } catch (err) {
      setRestoreError(err instanceof Error ? err.message : "恢复备份失败");
    } finally {
      setRestoreBusy(false);
    }
  }

  return (
    <>
    <form onSubmit={handleSubmit} className="space-y-6">
      {/* Top Save Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold">项目与安全设置</h2>
          <p className="text-xs text-kumo-subtle">保存后立即热更新生效并写入配置文件。</p>
        </div>
        <Button type="submit" variant="primary" disabled={saving}>
          {saving ? "保存中..." : "保存项目与安全设置"}
        </Button>
      </div>

      {error && <ErrorBanner title="配置校验失败" message={error} onDismiss={() => setError("")} />}
      {statusMsg && (
        <div role="status" className="rounded-md border border-kumo-line bg-kumo-elevated px-3 py-2 text-xs">
          {statusMsg}
        </div>
      )}

      {/* 1 & 2. Panel Settings & Global Access Mode (two independent cards side by side) */}
      <div className="grid gap-6 md:grid-cols-2">
        <Surface className="rounded-lg border border-kumo-line bg-kumo-base p-5 flex flex-col justify-between gap-4">
          <div>
            <h3 className="text-base font-semibold">面板设置</h3>
            <p className="mt-1 text-xs text-kumo-subtle">控制台域名与代理流量隔离。</p>
          </div>
          <Input
            label="面板控制台域名"
            value={panelDomain}
            onChange={(e) => setPanelDomain(e.target.value)}
            placeholder="proxy.example.com"
            autoCorrect="off"
            autoCapitalize="none"
            spellCheck={false}
          />
        </Surface>

        <Surface className="rounded-lg border border-kumo-line bg-kumo-base p-5 flex flex-col justify-between gap-4">
          <div>
            <h3 className="text-base font-semibold">统一接入限制</h3>
            <p className="mt-1 text-xs text-kumo-subtle">全局默认策略，约束所有「跟随全局」代理域名。</p>
          </div>
          <Select
            label="全局代理接入限制"
            hideLabel={false}
            value={globalAccessMode}
            onValueChange={(v) => {
              if (typeof v === "string" && VALID_GLOBAL_ACCESS.has(v)) {
                setGlobalAccessMode(v as GlobalAccessMode);
              }
            }}
          >
            <Select.Option value="any">不限接入方式（公网 / 内网 / Cloudflare 均可）</Select.Option>
            <Select.Option value="public">仅公网 IP 访问（允许公网直连、CF DNS 与 CF Tunnel）</Select.Option>
            <Select.Option value="internal">仅内网 IP 访问（传统局域网 / VPN / 虚拟组网 / Mesh 组网）</Select.Option>
            <Select.Option value="direct">仅公网 A 记录直连（不经 Cloudflare 与内网）</Select.Option>
            <Select.Option value="cf_dns">仅 Cloudflare DNS 代理（小黄云回源）</Select.Option>
            <Select.Option value="cf_tunnel">仅 Cloudflare Tunnel 隧道</Select.Option>
          </Select>
        </Surface>
      </div>

      {/* 3. Cloudflare Access & Turnstile Project Settings */}
      <Surface className="rounded-lg border border-kumo-line bg-kumo-base p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-base font-semibold">Cloudflare Zero Trust 与 Turnstile</h3>
            <p className="text-xs text-kumo-subtle">
              Turnstile 环境变量：<code className="font-mono">PROXY_TURNSTILE_SITE_KEY</code> /{" "}
              <code className="font-mono">PROXY_TURNSTILE_SECRET_KEY</code>。
            </p>
          </div>
          <Badge variant={turnstileActive ? "primary" : "outline"}>
            Turnstile: {turnstileActive ? "已启用" : "未启用"}
          </Badge>
        </div>

        <Switch label="启用 Cloudflare Access 认证联动" checked={cfEnabled} onCheckedChange={setCfEnabled} />

        <div className="grid gap-4 sm:grid-cols-2">
          <Input
            label="Cloudflare Access Team Domain（建议填写以校验 JWT）"
            value={cfTeamDomain}
            onChange={(e) => setCfTeamDomain(e.target.value)}
            placeholder="myteam.cloudflareaccess.com"
            autoCorrect="off"
            autoCapitalize="none"
            spellCheck={false}
          />
          <Input
            label="Application Audience (AUD) Tag"
            value={cfAUD}
            onChange={(e) => setCfAUD(e.target.value)}
            placeholder="64 位 hex AUD 标识"
            autoCorrect="off"
            autoCapitalize="none"
            spellCheck={false}
          />
        </div>
      </Surface>

      {/* 4. Concurrent Connection Limits & HTTP Rate Limit */}
      <Surface className="rounded-lg border border-kumo-line bg-kumo-base p-5 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h3 className="text-base font-semibold">连接数限制与请求频次控制</h3>
            <p className="text-xs text-kumo-subtle">按 IPv4 /32 · IPv6 /64 统计请求速率。</p>
          </div>
          <div className="flex flex-wrap gap-6">
            <Switch label="启用连接数限制" checked={connEnabled} onCheckedChange={setConnEnabled} />
            <Switch label="启用请求频次限制" checked={rateEnabled} onCheckedChange={setRateEnabled} />
          </div>
        </div>

        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <Input
            label="总最大并发连接数 (0=不限)"
            value={maxTotalConns}
            onChange={(e) => setMaxTotalConns(e.target.value)}
            inputMode="numeric"
          />
          <Input
            label="单 IP 最大并发连接数 (0=不限)"
            value={maxPerIPConns}
            onChange={(e) => setMaxPerIPConns(e.target.value)}
            inputMode="numeric"
          />
          <Input
            label="平均速率 (Requests / sec)"
            value={rps}
            onChange={(e) => setRps(e.target.value)}
            inputMode="decimal"
          />
          <Input
            label="突发容量 (Burst)"
            value={burst}
            onChange={(e) => setBurst(e.target.value)}
            inputMode="numeric"
          />
        </div>

        <div>
          <label htmlFor="exempt-cidrs" className="block text-xs font-medium mb-1">
            免限制 CIDR（适用于连接数、下载速率与频次限流，每行一个 IP 或网段）
          </label>
          <textarea
            id="exempt-cidrs"
            rows={2}
            value={exemptCidrs}
            onChange={(e) => setExemptCidrs(e.target.value)}
            className="w-full rounded-md border border-kumo-line bg-kumo-elevated p-2.5 font-mono text-xs"
            placeholder="默认留空；如需对指定网段免限流可每行填写一个 CIDR"
            spellCheck={false}
          />
        </div>
      </Surface>

      {/* 5. Download Bandwidth Limits */}
      <Surface className="rounded-lg border border-kumo-line bg-kumo-base p-5 space-y-4">
        <div className="flex items-center justify-between gap-4">
          <div>
            <h3 className="text-base font-semibold">下载速率限制（带宽节流）</h3>
            <p className="text-xs text-kumo-subtle">单位 KB/s，0 为不限。</p>
          </div>
          <Switch label="启用下载限速" checked={dlEnabled} onCheckedChange={setDlEnabled} />
        </div>

        <div className="grid gap-4 sm:grid-cols-2">
          <div>
            <Input
              label="全局总下载速率 (KB/s，0 为不限)"
              value={globalKBps}
              onChange={(e) => setGlobalKBps(e.target.value)}
              inputMode="numeric"
            />
            <div className="mt-1 font-mono text-xs text-kumo-subtle">{formatKBpsHint(globalKBps)}</div>
          </div>
          <div>
            <Input
              label="单 IP 下载速率 (KB/s，0 为不限)"
              value={perIPKBps}
              onChange={(e) => setPerIPKBps(e.target.value)}
              inputMode="numeric"
            />
            <div className="mt-1 font-mono text-xs text-kumo-subtle">{formatKBpsHint(perIPKBps)}</div>
          </div>
        </div>
      </Surface>

      {/* 6. IP CIDR ACL */}
      <Surface className="rounded-lg border border-kumo-line bg-kumo-base p-5 space-y-4">
        <div>
          <h3 className="text-base font-semibold">代理流量 IP / CIDR 黑白名单</h3>
          <p className="text-xs text-kumo-subtle">仅过滤代理域名请求来源 IP，不影响控制台访问。</p>
        </div>
        <div className="max-w-md">
          <Select
            label="IP 访问控制模式"
            hideLabel={false}
            value={ipMode}
            onValueChange={(v) => {
              if (v === "disabled" || v === "allowlist" || v === "blocklist") setIpMode(v);
            }}
          >
            <Select.Option value="disabled">未设置（不启用 IP 过滤）</Select.Option>
            <Select.Option value="allowlist">白名单模式（仅放行命中 CIDR）</Select.Option>
            <Select.Option value="blocklist">黑名单模式（默认允许，拒绝命中项）</Select.Option>
          </Select>
        </div>

        <div className="grid gap-4 md:grid-cols-2">
          <div>
            <label htmlFor="allow-cidrs" className="block text-xs font-medium mb-1">
              Allowlist CIDRs（每行一个，支持 IPv4 / IPv6）
            </label>
            <textarea
              id="allow-cidrs"
              rows={4}
              value={allowCidrs}
              onChange={(e) => setAllowCidrs(e.target.value)}
              className="w-full rounded-md border border-kumo-line bg-kumo-elevated p-2.5 font-mono text-xs"
              placeholder="默认留空；启用白名单模式后每行填写一个允许的 CIDR"
              spellCheck={false}
            />
          </div>
          <div>
            <label htmlFor="block-cidrs" className="block text-xs font-medium mb-1">
              Blocklist CIDRs（每行一个）
            </label>
            <textarea
              id="block-cidrs"
              rows={4}
              value={blockCidrs}
              onChange={(e) => setBlockCidrs(e.target.value)}
              className="w-full rounded-md border border-kumo-line bg-kumo-elevated p-2.5 font-mono text-xs"
              placeholder="默认留空；启用黑名单模式后每行填写一个封禁的 CIDR"
              spellCheck={false}
            />
          </div>
        </div>
      </Surface>

      {/* 7. Repo ACL */}
      <Surface className="rounded-lg border border-kumo-line bg-kumo-base p-5 space-y-4">
        <h3 className="text-base font-semibold">仓库 / 命名空间通配符黑白名单</h3>
        <div className="max-w-md">
          <Select
            label="仓库过滤模式"
            hideLabel={false}
            value={repoMode}
            onValueChange={(v) => {
              if (v === "disabled" || v === "allowlist" || v === "blocklist") setRepoMode(v);
            }}
          >
            <Select.Option value="disabled">停用仓库过滤</Select.Option>
            <Select.Option value="allowlist">白名单模式（仅放行匹配仓库）</Select.Option>
            <Select.Option value="blocklist">黑名单模式（拦截匹配仓库）</Select.Option>
          </Select>
        </div>

        <div className="grid gap-4 md:grid-cols-2">
          <div>
            <label htmlFor="allow-patterns" className="block text-xs font-medium mb-1">
              允许仓库通配符（如 library/*, my-org/*, Qwen/*）
            </label>
            <textarea
              id="allow-patterns"
              rows={3}
              value={allowPatterns}
              onChange={(e) => setAllowPatterns(e.target.value)}
              className="w-full rounded-md border border-kumo-line bg-kumo-elevated p-2.5 font-mono text-xs"
              spellCheck={false}
            />
          </div>
          <div>
            <label htmlFor="block-patterns" className="block text-xs font-medium mb-1">
              禁止仓库通配符
            </label>
            <textarea
              id="block-patterns"
              rows={3}
              value={blockPatterns}
              onChange={(e) => setBlockPatterns(e.target.value)}
              className="w-full rounded-md border border-kumo-line bg-kumo-elevated p-2.5 font-mono text-xs"
              spellCheck={false}
            />
          </div>
        </div>
      </Surface>

      {/* 8. Internal CIDRs Checkboxes, Trusted Proxies & Upstream */}
      <Surface className="rounded-lg border border-kumo-line bg-kumo-base p-5 space-y-5">
        <div>
          <h3 className="text-base font-semibold">内网网段定义、可信代理与上游出站</h3>
          <p className="text-xs text-kumo-subtle">
            支持局域网、VPN、Mesh 虚拟组网等网段定义，默认不预置。
          </p>
        </div>

        <div className="grid gap-6 md:grid-cols-2">
          <div className="space-y-3">
            <div className="text-xs font-medium">内网网段 CIDR（传统局域网 / VPN / 虚拟组网 / Mesh 组网）</div>
            <div className="space-y-2 rounded-md border border-kumo-line bg-kumo-elevated/50 p-3">
              {INTERNAL_CIDR_PRESETS.map((preset) => (
                <label key={preset.cidr} className="flex items-center gap-2 text-xs cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={selectedPresetCidrs.includes(preset.cidr)}
                    onChange={(e) => togglePresetCidr(preset.cidr, e.target.checked)}
                    className="h-4 w-4 rounded border-kumo-line"
                  />
                  <span className="font-mono">{preset.label}</span>
                </label>
              ))}
            </div>
            <div>
              <label htmlFor="custom-internal-cidrs" className="block text-xs font-medium mb-1">
                自定义补充内网 CIDR（每行一个，默认留空）
              </label>
              <textarea
                id="custom-internal-cidrs"
                rows={2}
                value={customInternalCidrs}
                onChange={(e) => setCustomInternalCidrs(e.target.value)}
                className="w-full rounded-md border border-kumo-line bg-kumo-elevated p-2.5 font-mono text-xs"
                placeholder="默认留空；如需补充自定义私有网段可每行填写一个 CIDR"
                spellCheck={false}
              />
            </div>
          </div>

          <div className="flex flex-col">
            <label htmlFor="trusted-proxies" className="block text-xs font-medium mb-1">
              可信前置代理 CIDR（允许传递 CF-Connecting-IP / X-Real-IP）
            </label>
            <textarea
              id="trusted-proxies"
              rows={6}
              value={trustedProxies}
              onChange={(e) => setTrustedProxies(e.target.value)}
              className="flex-1 w-full rounded-md border border-kumo-line bg-kumo-elevated p-2.5 font-mono text-xs"
              placeholder="每行一个反代或回源节点 CIDR，默认留空"
              spellCheck={false}
            />
          </div>
        </div>

        <div className="grid gap-4 sm:grid-cols-2">
          <Input
            label="上游出站代理（可选 HTTP / SOCKS5）"
            value={upstreamProxy}
            onChange={(e) => setUpstreamProxy(e.target.value)}
            placeholder="例如 socks5://127.0.0.1:1080"
            autoCorrect="off"
            autoCapitalize="none"
            spellCheck={false}
          />
          <Input
            label="Registry Token 缓存有效期"
            value={tokenTTL}
            onChange={(e) => setTokenTTL(e.target.value)}
            placeholder="4m"
            autoCorrect="off"
            autoCapitalize="none"
            spellCheck={false}
          />
          <Input
            label="Docker Hub 账号（可选，提高拉取配额）"
            value={dockerUser}
            onChange={(e) => setDockerUser(e.target.value)}
            autoCorrect="off"
            autoCapitalize="none"
            spellCheck={false}
          />
          <Input
            label="Docker Hub Token / 密码（留空或 ******** 保持不变）"
            type="password"
            value={dockerPass}
            onChange={(e) => setDockerPass(e.target.value)}
            autoComplete="new-password"
          />
        </div>
      </Surface>

      {/* 9. Settings Export, Full System Backup & Restore */}
      <Surface className="rounded-lg border border-kumo-line bg-kumo-base p-5 space-y-4">
        <div>
          <h3 className="text-base font-semibold">设置导出与系统备份恢复</h3>
          <p className="text-xs text-kumo-subtle">基于已保存配置生成；表单改动需先保存。</p>
        </div>

        <div className="grid gap-4 md:grid-cols-2">
          <div className="rounded-md border border-kumo-line bg-kumo-elevated/50 p-4 flex flex-col justify-between gap-4">
            <div>
              <div className="flex items-center gap-2">
                <h4 className="text-sm font-semibold">导出面板所有设置（脱敏）</h4>
                <Badge variant="outline">不含密码与私钥</Badge>
              </div>
              <p className="mt-1 text-xs text-kumo-subtle">
                含全部参数与域名绑定；密码哈希、2FA/Passkey 私钥及外部 Token 已脱敏。
              </p>
            </div>
            <div className="flex flex-wrap gap-2">
              <Button
                type="button"
                variant="secondary"
                size="sm"
                disabled={exportBusy}
                onClick={() => void handleExportAction("settings", "yaml", false)}
              >
                导出设置 (.yaml)
              </Button>
              <Button
                type="button"
                variant="secondary"
                size="sm"
                disabled={exportBusy}
                onClick={() => void handleExportAction("settings", "json", false)}
              >
                导出设置 (.json)
              </Button>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                disabled={exportBusy}
                onClick={() => void handleExportAction("settings", "yaml", true)}
              >
                在线查看 / 复制
              </Button>
            </div>
          </div>

          <div className="rounded-md border border-kumo-line bg-kumo-elevated/50 p-4 flex flex-col justify-between gap-4">
            <div>
              <div className="flex items-center gap-2">
                <h4 className="text-sm font-semibold">系统完整备份与恢复</h4>
                <Badge variant="primary">等价 config.yaml</Badge>
              </div>
              <p className="mt-1 text-xs text-kumo-subtle">
                包含完整配置、管理员密码哈希、2FA 密钥、Passkey 凭据与密钥，请妥善保管。
              </p>
            </div>
            <div className="flex flex-wrap gap-2">
              <Button
                type="button"
                variant="secondary"
                size="sm"
                disabled={exportBusy}
                onClick={() => void handleExportAction("backup", "yaml", false)}
              >
                下载完整备份 (.yaml)
              </Button>
              <input
                ref={restoreFileRef}
                type="file"
                accept=".yaml,.yml,.json,text/yaml,application/json"
                className="hidden"
                onChange={handleRestoreFilePicked}
              />
              <Button
                type="button"
                variant="secondary"
                size="sm"
                disabled={restoreBusy}
                onClick={() => restoreFileRef.current?.click()}
              >
                选择备份文件恢复
              </Button>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                disabled={restoreBusy}
                onClick={() => {
                  setRestoreError("");
                  setRestoreOpen(true);
                }}
              >
                粘贴导入恢复
              </Button>
            </div>
          </div>
        </div>
      </Surface>

      {/* Bottom Save Bar */}
      <div className="flex justify-end">
        <Button type="submit" variant="primary" disabled={saving}>
          {saving ? "保存中..." : "保存项目与安全设置"}
        </Button>
      </div>
    </form>

    {/* Settings Preview Dialog */}
    <Dialog.Root open={previewOpen} onOpenChange={setPreviewOpen}>
      <Dialog className="p-6 max-w-2xl max-h-[90dvh] overflow-y-auto">
        <Dialog.Title>{previewTitle || "配置导出预览"}</Dialog.Title>
        <Dialog.Description>
          文件名：<code className="font-mono">{previewFilename}</code>（敏感密钥与密码哈希已脱敏）。
        </Dialog.Description>
        <pre className="mt-4 max-h-96 overflow-auto rounded-md border border-kumo-line bg-kumo-elevated p-3 font-mono text-xs leading-relaxed text-kumo-default">
          {previewContent}
        </pre>
        <div className="mt-4 flex flex-wrap justify-end gap-2">
          <Button type="button" variant="secondary" onClick={() => setPreviewOpen(false)}>
            关闭
          </Button>
          <Button
            type="button"
            variant="secondary"
            onClick={() => {
              void copyPlainText(previewContent).then((ok) => {
                if (ok) {
                  setPreviewCopied(true);
                  window.setTimeout(() => setPreviewCopied(false), 2000);
                }
              });
            }}
          >
            {previewCopied ? <Check size={14} aria-hidden="true" /> : <Copy size={14} aria-hidden="true" />}
            <span>{previewCopied ? "已复制" : "复制全部内容"}</span>
          </Button>
          <Button
            type="button"
            variant="primary"
            onClick={() => triggerTextDownload(previewFilename, previewContent, "application/yaml;charset=utf-8")}
          >
            下载文件
          </Button>
        </div>
      </Dialog>
    </Dialog.Root>

    {/* Restore Backup Dialog */}
    <Dialog.Root open={restoreOpen} onOpenChange={setRestoreOpen}>
      <Dialog className="p-6 max-w-2xl max-h-[90dvh] overflow-y-auto">
        <Dialog.Title>从备份恢复系统配置</Dialog.Title>
        <Dialog.Description>
          支持导入完整系统备份（YAML）或脱敏设置导出文件（YAML / JSON）。校验通过后将立即覆盖运行配置并原子写回磁盘。
        </Dialog.Description>

        <div className="mt-4 space-y-4">
          <Banner variant="default" title="恢复说明">
            若导入文件包含脱敏账号或 <code className="font-mono">********</code> 密钥占位符，系统会自动保留当前管理员账号、2FA/Passkey 与原有密钥，防止误锁控制台；完整备份则会全量还原账号与凭据。
          </Banner>

          {restoreError && (
            <ErrorBanner title="恢复校验失败" message={restoreError} onDismiss={() => setRestoreError("")} />
          )}

          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="text-kumo-subtle">
              {restoreFilename ? `已载入文件：${restoreFilename}` : "可粘贴 YAML / JSON 内容，或重新选择本地备份文件"}
            </span>
            <Button type="button" variant="secondary" size="sm" onClick={() => restoreFileRef.current?.click()}>
              选择本地文件...
            </Button>
          </div>

          <textarea
            rows={10}
            value={restoreContent}
            onChange={(e) => setRestoreContent(e.target.value)}
            placeholder="在此粘贴 config.yaml / hub-proxy-backup-*.yaml / hub-proxy-settings-*.json 内容..."
            className="w-full rounded-md border border-kumo-line bg-kumo-elevated p-3 font-mono text-xs"
            spellCheck={false}
          />

          <div className="flex flex-wrap justify-end gap-2">
            <Button type="button" variant="secondary" onClick={() => setRestoreOpen(false)}>
              取消
            </Button>
            <Button
              type="button"
              variant="primary"
              disabled={restoreBusy || !restoreContent.trim()}
              onClick={() => void handleConfirmRestore()}
            >
              {restoreBusy ? "恢复并校验中..." : "确认恢复并热生效"}
            </Button>
          </div>
        </div>
      </Dialog>
    </Dialog.Root>
    </>
  );
}
