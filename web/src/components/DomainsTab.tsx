import { useCallback, useEffect, useId, useMemo, useRef, useState, type FormEvent } from "react";
import { Badge, Button, Dialog, Input, Select, Surface, Switch, Table } from "@cloudflare/kumo";
import {
  ArrowsClockwise,
  Check,
  Copy,
  Globe,
  PencilSimple,
  Plus,
  PushPin,
  Trash,
} from "@phosphor-icons/react";
import { ErrorBanner } from "./ErrorBanner";
import { IconSelect, type IconSelectOption } from "./IconSelect";
import { DNSAttributionIcon, ProxyKindIcon, ServiceIcon } from "./ServiceIcon";
import { UpstreamCombobox } from "./UpstreamCombobox";
import { api, type AccessMode, type DomainBinding, type DomainDNSResult, type DomainKind } from "../lib/api";
import { copyPlainText, triggerTextDownload } from "../lib/download";
import { normalizeUpstreamUrlInput, type BuiltinUpstreamOption } from "../lib/upstreams";

interface DomainsTabProps {
  panelDomain: string;
  domains: DomainBinding[];
  onChanged: () => Promise<void>;
}

type SortField = "default" | "domain" | "kind" | "upstream" | "access_mode" | "enabled";
type SortDirection = "asc" | "desc";

const EMPTY_BINDING: DomainBinding = {
  id: "",
  domain: "",
  kind: "registry",
  upstream: "",
  auth_realm: "",
  auth_service: "",
  default_namespace: "",
  enabled: false,
  pinned: false,
  access_mode: "inherit",
  rewrite_scripts: false,
  rewrite_lfs: false,
  rewrite_xet: false,
  notes: "",
};

const ACCESS_MODE_BADGE: Record<AccessMode, { label: string; variant: "outline" | "primary" | "secondary" | "beta" }> = {
  inherit: { label: "跟随全局", variant: "outline" },
  any: { label: "不限通道", variant: "outline" },
  public: { label: "仅公网 IP", variant: "secondary" },
  internal: { label: "仅内网 IP", variant: "beta" },
  direct: { label: "仅公网直连", variant: "secondary" },
  cf_dns: { label: "仅 CF DNS", variant: "primary" },
  cf_tunnel: { label: "仅 CF Tunnel", variant: "primary" },
};

const VALID_ACCESS_MODES: ReadonlySet<string> = new Set([
  "inherit",
  "any",
  "public",
  "internal",
  "direct",
  "cf_dns",
  "cf_tunnel",
]);

const KIND_LABEL: Record<DomainKind, string> = {
  registry: "容器镜像",
  github: "Git 服务",
  huggingface: "Hugging Face",
};

function isExamplePlaceholderDomain(domain: string): boolean {
  const clean = domain.trim().toLowerCase().replace(/\.+$/, "");
  return clean === "example.com" || clean.endsWith(".example.com");
}

function isBindableDomain(domain: string): boolean {
  const clean = domain.trim();
  return clean !== "" && !isExamplePlaceholderDomain(clean);
}

function compareColumn(
  a: DomainBinding,
  b: DomainBinding,
  field: SortField,
  dir: SortDirection,
  indexMap: Map<string, number>,
): number {
  const sign = dir === "asc" ? 1 : -1;
  const fallback = (indexMap.get(a.id) ?? 0) - (indexMap.get(b.id) ?? 0);

  let cmp = 0;
  switch (field) {
    case "domain": {
      const aHas = isBindableDomain(a.domain) ? 0 : 1;
      const bHas = isBindableDomain(b.domain) ? 0 : 1;
      if (aHas !== bHas) {
        cmp = aHas - bHas;
      } else {
        cmp = (a.domain || a.id).toLowerCase().localeCompare((b.domain || b.id).toLowerCase());
      }
      break;
    }
    case "kind":
      cmp = a.kind.localeCompare(b.kind);
      break;
    case "upstream":
      cmp = (a.upstream || "https://github.com").toLowerCase().localeCompare((b.upstream || "https://github.com").toLowerCase());
      break;
    case "access_mode":
      cmp = (a.access_mode || "inherit").localeCompare(b.access_mode || "inherit");
      break;
    case "enabled": {
      const ea = a.enabled && isBindableDomain(a.domain) ? 1 : 0;
      const eb = b.enabled && isBindableDomain(b.domain) ? 1 : 0;
      cmp = ea - eb;
      break;
    }
    case "default":
    default:
      return fallback;
  }

  return cmp !== 0 ? cmp * sign : fallback;
}

export function DomainsTab({ panelDomain, domains, onChanged }: DomainsTabProps) {
  const captionId = useId();
  const [error, setError] = useState("");
  const [statusMsg, setStatusMsg] = useState("");

  // Column header sorting state (pinned entries always remain on top)
  const [sortField, setSortField] = useState<SortField>("default");
  const [sortDir, setSortDir] = useState<SortDirection>("asc");

  // Modal state for add/edit
  const [editorOpen, setEditorOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [form, setForm] = useState<DomainBinding>(EMPTY_BINDING);
  const [domainError, setDomainError] = useState("");
  const [upstreamError, setUpstreamError] = useState("");
  const [saving, setSaving] = useState(false);

  // Delete confirmation dialog state
  const [deleteTarget, setDeleteTarget] = useState<DomainBinding | null>(null);
  const [deleting, setDeleting] = useState(false);

  // Domain export dialog state
  const [exportOpen, setExportOpen] = useState(false);
  const [exportMode, setExportMode] = useState<"domains" | "full">("domains");
  const [exportFormat, setExportFormat] = useState<"txt" | "json" | "yaml">("txt");
  const [exportIncludeExamples, setExportIncludeExamples] = useState(false);
  const [exportOnlyEnabled, setExportOnlyEnabled] = useState(false);
  const [exportLoading, setExportLoading] = useState(false);
  const [exportPreview, setExportPreview] = useState("");
  const [exportFilename, setExportFilename] = useState("hub-proxy-domains.txt");
  const [exportError, setExportError] = useState("");
  const [exportCopied, setExportCopied] = useState(false);
  const exportSeqRef = useRef(0);

  // Domain DNS resolution & attribution state
  const [dnsResults, setDnsResults] = useState<Record<string, DomainDNSResult>>({});
  const [dnsLoading, setDnsLoading] = useState(false);
  const dnsSeqRef = useRef(0);

  // Proxy kind filter ("all" shows all entries; a specific kind shows only bound real domains of that kind)
  const [kindFilter, setKindFilter] = useState<"all" | DomainKind>("all");

  const sortedDomains = useMemo(() => {
    const indexMap = new Map<string, number>();
    domains.forEach((d, idx) => indexMap.set(d.id, idx));
    return [...domains].sort((a, b) => {
      const pinDiff = Number(Boolean(b.pinned)) - Number(Boolean(a.pinned));
      if (pinDiff !== 0) return pinDiff;
      return compareColumn(a, b, sortField, sortDir, indexMap);
    });
  }, [domains, sortField, sortDir]);

  const boundCountsByKind = useMemo(() => {
    const counts: Record<DomainKind, number> = { registry: 0, github: 0, huggingface: 0 };
    for (const d of domains) {
      if (isBindableDomain(d.domain) && d.kind in counts) {
        counts[d.kind]++;
      }
    }
    return counts;
  }, [domains]);

  const visibleDomains = useMemo(() => {
    if (kindFilter === "all") return sortedDomains;
    return sortedDomains.filter((d) => d.kind === kindFilter && isBindableDomain(d.domain));
  }, [sortedDomains, kindFilter]);

  const proxyKindOptions: IconSelectOption<DomainKind>[] = useMemo(
    () => [
      {
        value: "registry",
        label: "容器镜像 Registry",
        icon: <ProxyKindIcon kind="registry" size={14} />,
      },
      {
        value: "github",
        label: "Git 代码仓库",
        icon: <ProxyKindIcon kind="github" size={14} />,
      },
      {
        value: "huggingface",
        label: "Hugging Face Hub",
        icon: <ProxyKindIcon kind="huggingface" size={14} />,
      },
    ],
    [],
  );

  function handleHeaderSort(field: Exclude<SortField, "default">) {
    if (sortField !== field) {
      setSortField(field);
      setSortDir(field === "enabled" ? "desc" : "asc");
      return;
    }
    if (field === "enabled") {
      if (sortDir === "desc") {
        setSortDir("asc");
      } else {
        setSortField("default");
        setSortDir("asc");
      }
      return;
    }
    if (sortDir === "asc") {
      setSortDir("desc");
    } else {
      setSortField("default");
      setSortDir("asc");
    }
  }

  function sortIndicator(field: Exclude<SortField, "default">): string {
    if (sortField !== field) return "↕";
    return sortDir === "asc" ? "↑" : "↓";
  }

  function openAdd() {
    setEditingId(null);
    setForm({ ...EMPTY_BINDING });
    setDomainError("");
    setUpstreamError("");
    setError("");
    setEditorOpen(true);
  }

  function openEdit(item: DomainBinding, errHint = "") {
    const bindable = isBindableDomain(item.domain);
    setEditingId(item.id);
    setForm({
      ...item,
      enabled: bindable ? Boolean(item.enabled) : false,
      pinned: Boolean(item.pinned),
      access_mode: item.access_mode || "inherit",
    });
    setDomainError(errHint);
    setUpstreamError("");
    setError("");
    setEditorOpen(true);
  }

  function validateDomainField(value: string, enabled: boolean): string {
    const trimmed = value.trim().toLowerCase().replace(/\.+$/, "");
    if (!trimmed) {
      return enabled ? "没有绑定域名时不能开启，请填写完整域名" : "";
    }
    if (!trimmed.includes(".") || /\s/.test(trimmed)) return "域名格式无效，例如 github.example.org";
    if (isExamplePlaceholderDomain(trimmed) && enabled) {
      return "示例占位域名 (*.example.com) 不能直接启用，请先替换为您的实际域名";
    }
    if (trimmed === panelDomain.toLowerCase()) return "代理域名不能与面板域名相同";
    return "";
  }

  function validateUpstreamField(kind: DomainKind, value: string): string {
    const { normalized, error: normErr } = normalizeUpstreamUrlInput(value);
    if (normErr) return normErr;
    if (kind === "registry" && !normalized) {
      return "容器镜像代理必须填写上游地址，例如 https://quay.io";
    }
    return "";
  }

  async function handleSaveDomain(e: FormEvent) {
    e.preventDefault();
    const trimmedDomain = form.domain.trim().toLowerCase().replace(/\.+$/, "");
    const effectiveEnabled = isBindableDomain(trimmedDomain) ? Boolean(form.enabled) : false;
    const { normalized: normalizedUpstream, error: upstreamNormErr } = normalizeUpstreamUrlInput(form.upstream ?? "");
    const dErr = validateDomainField(form.domain, form.enabled);
    const uErr = upstreamNormErr || validateUpstreamField(form.kind, normalizedUpstream);
    setDomainError(dErr);
    setUpstreamError(uErr);
    if (dErr || uErr) return;

    setSaving(true);
    setError("");
    setStatusMsg("");
    try {
      const payload: DomainBinding = {
        ...form,
        id: form.id.trim() || (trimmedDomain ? trimmedDomain.replace(/[^a-z0-9]+/g, "-") : ""),
        domain: trimmedDomain,
        enabled: effectiveEnabled,
        pinned: Boolean(form.pinned),
        upstream: normalizedUpstream || undefined,
        auth_realm: form.auth_realm?.trim() || undefined,
        auth_service: form.auth_service?.trim() || undefined,
        default_namespace: form.default_namespace?.trim() || undefined,
        notes: form.notes?.trim() || undefined,
      };
      if (editingId) {
        await api.updateDomain(editingId, payload);
        setStatusMsg(payload.domain ? `已更新域名绑定 ${payload.domain}` : `已更新服务 ${payload.id}`);
      } else {
        await api.addDomain(payload);
        setStatusMsg(payload.domain ? `已新增域名绑定 ${payload.domain}` : `已新增服务配置 ${payload.id}`);
      }
      setEditorOpen(false);
      await onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : "保存失败");
    } finally {
      setSaving(false);
    }
  }

  async function handleToggleEnabled(item: DomainBinding, checked: boolean) {
    if (!isBindableDomain(item.domain)) {
      return;
    }
    setError("");
    try {
      await api.updateDomain(item.id, { ...item, enabled: checked });
      setStatusMsg(`${item.domain} 已${checked ? "启用" : "停用"}`);
      await onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : "状态切换失败");
    }
  }

  async function handleTogglePinned(item: DomainBinding) {
    setError("");
    setStatusMsg("");
    const nextPinned = !Boolean(item.pinned);
    try {
      await api.updateDomain(item.id, { ...item, pinned: nextPinned });
      setStatusMsg(`${item.domain || item.id} ${nextPinned ? "已置顶" : "已取消置顶"}`);
      await onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : "置顶状态切换失败");
    }
  }

  async function confirmDelete() {
    if (!deleteTarget) return;
    setDeleting(true);
    setError("");
    try {
      await api.deleteDomain(deleteTarget.id);
      setStatusMsg(`已删除服务绑定 ${deleteTarget.domain || deleteTarget.id}`);
      setDeleteTarget(null);
      await onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : "删除失败");
    } finally {
      setDeleting(false);
    }
  }

  function handleSelectBuiltinUpstream(option: BuiltinUpstreamOption) {
    setUpstreamError("");
    setForm((prev) => ({
      ...prev,
      kind: option.kind,
      upstream: option.upstream,
      auth_realm: !editingId ? (option.auth_realm ?? "") : (prev.auth_realm || option.auth_realm || ""),
      auth_service: !editingId ? (option.auth_service ?? "") : (prev.auth_service || option.auth_service || ""),
      default_namespace: !editingId
        ? (option.default_namespace ?? "")
        : (prev.default_namespace || option.default_namespace || ""),
      rewrite_scripts: !editingId ? Boolean(option.rewrite_scripts) : prev.rewrite_scripts,
      rewrite_lfs: !editingId ? Boolean(option.rewrite_lfs) : prev.rewrite_lfs,
      rewrite_xet: !editingId ? Boolean(option.rewrite_xet) : prev.rewrite_xet,
    }));
  }

  const bindableDomainCount = useMemo(
    () => sortedDomains.filter((d) => isBindableDomain(d.domain)).length,
    [sortedDomains],
  );

  const exportMatchedCount = useMemo(() => {
    return sortedDomains.filter((d) => {
      if (d.domain.trim() === "") return false;
      if (!exportIncludeExamples && isExamplePlaceholderDomain(d.domain)) return false;
      if (exportOnlyEnabled && !d.enabled) return false;
      return true;
    }).length;
  }, [sortedDomains, exportIncludeExamples, exportOnlyEnabled]);

  const sortedOrderIds = useMemo(() => sortedDomains.map((d) => d.id), [sortedDomains]);
  const dnsKey = useMemo(() => domains.map((d) => `${d.id}:${d.domain}`).join("|"), [domains]);

  const loadDomainsDNS = useCallback(
    async (refresh = false) => {
      if (bindableDomainCount === 0) {
        setDnsResults({});
        return;
      }
      const seq = ++dnsSeqRef.current;
      setDnsLoading(true);
      try {
        const res = await api.domainsDNS(refresh);
        if (seq !== dnsSeqRef.current) return;
        setDnsResults(res.results ?? {});
      } catch {
        // Non-fatal: keep domain table fully usable if DNS lookup fails transiently.
      } finally {
        if (seq === dnsSeqRef.current) {
          setDnsLoading(false);
        }
      }
    },
    [bindableDomainCount],
  );

  useEffect(() => {
    void loadDomainsDNS(false);
  }, [dnsKey, loadDomainsDNS]);

  function openExportModal() {
    setExportIncludeExamples(bindableDomainCount === 0);
    setExportOnlyEnabled(false);
    setExportError("");
    setExportCopied(false);
    setExportOpen(true);
  }

  useEffect(() => {
    if (!exportOpen) return;
    const seq = ++exportSeqRef.current;
    setExportLoading(true);
    setExportError("");
    void api
      .exportDomains({
        mode: exportMode,
        format: exportFormat,
        include_examples: exportIncludeExamples,
        only_enabled: exportOnlyEnabled,
        order: sortedOrderIds,
      })
      .then((res) => {
        if (seq !== exportSeqRef.current) return;
        setExportPreview(res.text);
        setExportFilename(res.filename);
      })
      .catch((err) => {
        if (seq !== exportSeqRef.current) return;
        setExportError(err instanceof Error ? err.message : "生成导出内容失败");
        setExportPreview("");
      })
      .finally(() => {
        if (seq === exportSeqRef.current) {
          setExportLoading(false);
        }
      });
  }, [exportOpen, exportMode, exportFormat, exportIncludeExamples, exportOnlyEnabled, sortedOrderIds]);

  async function handleCopyExport() {
    if (!exportPreview.trim()) return;
    const ok = await copyPlainText(exportPreview);
    if (ok) {
      setExportCopied(true);
      window.setTimeout(() => setExportCopied(false), 2000);
    }
  }

  function handleDownloadExport() {
    if (!exportPreview.trim()) return;
    const mime =
      exportFormat === "json"
        ? "application/json;charset=utf-8"
        : exportFormat === "yaml"
          ? "application/yaml;charset=utf-8"
          : "text/plain;charset=utf-8";
    triggerTextDownload(exportFilename, exportPreview, mime);
  }

  function renderSortableHead(label: string, field: Exclude<SortField, "default">) {
    const active = sortField === field;
    return (
      <Table.Head>
        <button
          type="button"
          onClick={() => handleHeaderSort(field)}
          className="inline-flex items-center gap-1 font-medium whitespace-nowrap hover:text-kumo-default cursor-pointer select-none"
        >
          <span>{label}</span>
          <span aria-hidden="true" className={active ? "text-[11px] opacity-100" : "text-[11px] opacity-45"}>
            {sortIndicator(field)}
          </span>
        </button>
      </Table.Head>
    );
  }

  return (
    <div className="space-y-6">
      {error && <ErrorBanner title="操作失败" message={error} onDismiss={() => setError("")} />}
      {statusMsg && (
        <div role="status" className="rounded-md border border-kumo-line bg-kumo-elevated px-3 py-2 text-xs text-kumo-default">
          {statusMsg}
        </div>
      )}

      {/* Bound Domains Table */}
      <Surface className="rounded-lg border border-kumo-line bg-kumo-base">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-kumo-line px-4 py-3">
          <div>
            <h2 id={captionId} className="text-base font-semibold">
              代理域名绑定列表
            </h2>
            <p className="text-xs text-kumo-subtle">
              <code className="font-mono">*.example.com</code> 默认关闭；点击表头排序，按类型筛选时仅显示已绑定域名的代理。
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {bindableDomainCount > 0 && (
              <Button
                type="button"
                variant="secondary"
                size="sm"
                disabled={dnsLoading}
                onClick={() => void loadDomainsDNS(true)}
                title="重新解析已绑定域名的 DNS 记录"
              >
                <ArrowsClockwise size={14} className={dnsLoading ? "animate-spin" : undefined} aria-hidden="true" />
                <span>{dnsLoading ? "解析中..." : "刷新解析"}</span>
              </Button>
            )}
            <Button type="button" variant="secondary" size="sm" onClick={openExportModal}>
              <span>导出配置</span>
            </Button>
            <Button type="button" variant="primary" size="sm" onClick={openAdd}>
              <Plus size={15} aria-hidden="true" />
              <span>新增域名绑定</span>
            </Button>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-kumo-line px-4 py-2.5">
          <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="按代理类型筛选">
            <Button
              type="button"
              variant={kindFilter === "all" ? "primary" : "secondary"}
              size="sm"
              onClick={() => setKindFilter("all")}
            >
              <span>全部 ({domains.length})</span>
            </Button>
            <Button
              type="button"
              variant={kindFilter === "registry" ? "primary" : "secondary"}
              size="sm"
              onClick={() => setKindFilter("registry")}
            >
              <ProxyKindIcon kind="registry" size={13} />
              <span>容器镜像 ({boundCountsByKind.registry})</span>
            </Button>
            <Button
              type="button"
              variant={kindFilter === "github" ? "primary" : "secondary"}
              size="sm"
              onClick={() => setKindFilter("github")}
            >
              <ProxyKindIcon kind="github" size={13} />
              <span>Git 服务 ({boundCountsByKind.github})</span>
            </Button>
            <Button
              type="button"
              variant={kindFilter === "huggingface" ? "primary" : "secondary"}
              size="sm"
              onClick={() => setKindFilter("huggingface")}
            >
              <ProxyKindIcon kind="huggingface" size={13} />
              <span>Hugging Face ({boundCountsByKind.huggingface})</span>
            </Button>
          </div>

          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-kumo-subtle">
            <span className="inline-flex items-center gap-1" title="Cloudflare Edge CIDR（CF Proxy / Tunnel 共用段）">
              <span className="icon-[simple-icons--cloudflare] h-3.5 w-3.5 text-[#F38020]" aria-hidden="true" />
              <span>Cloudflare</span>
            </span>
            <span className="inline-flex items-center gap-1">
              <span className="inline-flex items-center gap-0.5 rounded border border-[#F38020]/35 bg-[#F38020]/10 px-1 text-[10px] font-medium text-[#F38020]">
                <span className="icon-[simple-icons--cloudflare] h-3 w-3" aria-hidden="true" />
                <span>Tunnel</span>
              </span>
              <span>CF Tunnel</span>
            </span>
            <span className="inline-flex items-center gap-1">
              <Globe size={13} className="text-sky-600 dark:text-sky-400" aria-hidden="true" />
              <span>公网 IP</span>
            </span>
            <span className="inline-flex items-center gap-1">
              <span className="icon-[simple-icons--tailscale] h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
              <span>内网 / 虚拟组网</span>
            </span>
          </div>
        </div>

        <div tabIndex={0} role="region" aria-labelledby={captionId} className="kumo-table-region">
          {visibleDomains.length === 0 ? (
            <div className="p-6 text-center text-xs text-kumo-subtle">
              该类型下暂无已添加真实域名的代理（<code className="font-mono">*.example.com</code> 示例行已隐藏）。{" "}
              <button
                type="button"
                onClick={() => setKindFilter("all")}
                className="font-medium text-kumo-default underline cursor-pointer"
              >
                显示全部
              </button>
            </div>
          ) : (
            <Table layout="auto" className="responsive-kumo-table w-full text-sm">
              <Table.Header>
                <Table.Row>
                  {renderSortableHead("服务 / 绑定域名", "domain")}
                  {renderSortableHead("代理类型", "kind")}
                  {renderSortableHead("上游目标", "upstream")}
                  {renderSortableHead("接入限制", "access_mode")}
                  {renderSortableHead("启用", "enabled")}
                  <Table.Head className="whitespace-nowrap">操作</Table.Head>
                </Table.Row>
              </Table.Header>
              <Table.Body>
                {visibleDomains.map((item) => {
                const accessMeta = ACCESS_MODE_BADGE[item.access_mode] ?? ACCESS_MODE_BADGE.inherit;
                const hasDomain = item.domain.trim() !== "";
                const isPlaceholder = hasDomain && isExamplePlaceholderDomain(item.domain);
                const bindable = hasDomain && !isPlaceholder;
                const isEnabled = bindable && Boolean(item.enabled);
                const dnsInfo = dnsResults[item.id];

                return (
                  <Table.Row key={item.id}>
                    <Table.Cell data-label="服务 / 绑定域名" className="font-mono text-xs font-medium">
                      <div className="flex items-center gap-1.5 whitespace-nowrap">
                        <ServiceIcon id={item.id} upstream={item.upstream} kind={item.kind} size={15} />
                        {hasDomain ? (
                          <span className={isPlaceholder ? "truncate text-kumo-subtle" : "truncate"}>{item.domain}</span>
                        ) : (
                          <span className="text-kumo-subtle truncate">未绑定域名 ({item.id})</span>
                        )}
                        {isPlaceholder && (
                          <Badge variant="outline" className="shrink-0">
                            示例
                          </Badge>
                        )}
                        {item.pinned && (
                          <Badge variant="primary" className="shrink-0">
                            置顶
                          </Badge>
                        )}
                        {bindable && dnsInfo && dnsInfo.badges.length > 0 && (
                          <span className="inline-flex items-center gap-1 shrink-0">
                            {dnsInfo.badges.slice(0, 6).map((b, bIdx) => (
                              <DNSAttributionIcon key={`${item.id}-${b.category}-${bIdx}`} badge={b} />
                            ))}
                            {dnsInfo.badges.length > 6 && (
                              <Badge variant="outline" className="shrink-0 text-[10px]">
                                +{dnsInfo.badges.length - 6}
                              </Badge>
                            )}
                          </span>
                        )}
                        {bindable && dnsInfo && (dnsInfo.status === "nxdomain" || dnsInfo.status === "error") && (
                          <span title={dnsInfo.error || "DNS 未解析"} className="inline-flex shrink-0">
                            <Badge variant="outline" className="text-kumo-subtle font-sans">
                              未解析
                            </Badge>
                          </span>
                        )}
                      </div>
                      {item.notes && <div className="mt-0.5 font-sans text-xs text-kumo-subtle">{item.notes}</div>}
                    </Table.Cell>
                    <Table.Cell data-label="代理类型" className="whitespace-nowrap">
                      <Badge variant="outline" className="inline-flex items-center gap-1.5">
                        <ProxyKindIcon kind={item.kind} size={13} />
                        <span>{KIND_LABEL[item.kind] ?? item.kind}</span>
                      </Badge>
                    </Table.Cell>
                    <Table.Cell data-label="上游目标" className="font-mono text-xs text-kumo-subtle whitespace-nowrap">
                      {item.upstream || "https://github.com"}
                    </Table.Cell>
                    <Table.Cell data-label="接入限制" className="whitespace-nowrap">
                      <Badge variant={accessMeta.variant}>{accessMeta.label}</Badge>
                    </Table.Cell>
                    <Table.Cell data-label="启用" className="whitespace-nowrap">
                      <Switch
                        aria-label={item.domain || item.id}
                        checked={isEnabled}
                        disabled={!bindable}
                        onCheckedChange={(checked) => void handleToggleEnabled(item, checked)}
                        size="sm"
                      />
                    </Table.Cell>
                    <Table.Cell data-label="操作" className="whitespace-nowrap">
                      <div className="flex items-center gap-1.5">
                        <Button
                          type="button"
                          variant={item.pinned ? "primary" : "secondary"}
                          size="sm"
                          aria-label={item.pinned ? `取消置顶 ${item.domain || item.id}` : `置顶 ${item.domain || item.id}`}
                          title={item.pinned ? "取消置顶" : "置顶显示"}
                          onClick={() => void handleTogglePinned(item)}
                        >
                          <PushPin size={14} weight={item.pinned ? "fill" : "regular"} aria-hidden="true" />
                        </Button>
                        <Button
                          type="button"
                          variant="secondary"
                          size="sm"
                          aria-label={`编辑 ${item.domain || item.id}`}
                          title="编辑"
                          onClick={() => openEdit(item)}
                        >
                          <PencilSimple size={14} aria-hidden="true" />
                        </Button>
                        <Button
                          type="button"
                          variant="secondary"
                          size="sm"
                          aria-label={`删除 ${item.domain || item.id}`}
                          title="删除"
                          onClick={() => setDeleteTarget(item)}
                        >
                          <Trash size={14} aria-hidden="true" />
                        </Button>
                      </div>
                    </Table.Cell>
                  </Table.Row>
                );
              })}
            </Table.Body>
          </Table>
          )}
        </div>
      </Surface>

      {/* Add / Edit Domain Dialog */}
      <Dialog.Root open={editorOpen} onOpenChange={setEditorOpen}>
        <Dialog className="p-6 max-w-lg max-h-[90dvh] overflow-y-auto">
          <Dialog.Title>{editingId ? `编辑服务 (${editingId})` : "新增域名绑定"}</Dialog.Title>
          <Dialog.Description>绑定独立域名后可开启代理（不支持直接启用 *.example.com）。</Dialog.Description>

          <form onSubmit={handleSaveDomain} className="mt-4 space-y-4">
            <Input
              label="绑定域名"
              value={form.domain}
              onChange={(e) => {
                const nextDomain = e.target.value;
                setForm({
                  ...form,
                  domain: nextDomain,
                  enabled: isBindableDomain(nextDomain) ? form.enabled : false,
                });
                if (domainError) setDomainError("");
              }}
              onBlur={() => setDomainError(validateDomainField(form.domain, form.enabled))}
              error={domainError || undefined}
              placeholder="请替换为实际域名，例如 github.example.org"
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
            />

            <div className="flex flex-wrap gap-6">
              <Switch
                label="启用此域名代理"
                checked={isBindableDomain(form.domain) && form.enabled}
                disabled={!isBindableDomain(form.domain)}
                onCheckedChange={(checked) => {
                  if (checked && !isBindableDomain(form.domain)) {
                    setDomainError("示例占位域名 (*.example.com) 或空域名不能开启，请先填写您的实际域名");
                    return;
                  }
                  setForm({ ...form, enabled: checked });
                }}
              />
              <Switch
                label="置顶显示（始终排在最前）"
                checked={Boolean(form.pinned)}
                onCheckedChange={(checked) => setForm({ ...form, pinned: checked })}
              />
            </div>

            <div className="grid gap-4 sm:grid-cols-2">
              <IconSelect
                label="代理类型"
                value={form.kind}
                options={proxyKindOptions}
                onValueChange={(v) => setForm({ ...form, kind: v })}
              />

              <Select
                label="允许接入通道"
                hideLabel={false}
                value={form.access_mode || "inherit"}
                onValueChange={(v) => {
                  if (typeof v === "string" && VALID_ACCESS_MODES.has(v)) {
                    setForm({ ...form, access_mode: v as AccessMode });
                  }
                }}
              >
                <Select.Option value="inherit">跟随全局接入限制</Select.Option>
                <Select.Option value="any">不限通道（公网 / 内网 / CF）</Select.Option>
                <Select.Option value="public">仅公网 IP 访问</Select.Option>
                <Select.Option value="internal">仅内网 IP 访问（局域网 / VPN / Mesh 等内网）</Select.Option>
                <Select.Option value="direct">仅公网 A 记录直连</Select.Option>
                <Select.Option value="cf_dns">仅 Cloudflare DNS 代理</Select.Option>
                <Select.Option value="cf_tunnel">仅 Cloudflare Tunnel</Select.Option>
              </Select>
            </div>

            <UpstreamCombobox
              label="上游目标 URL"
              value={form.upstream ?? ""}
              kind={form.kind}
              error={upstreamError || undefined}
              placeholder={
                form.kind === "github"
                  ? "搜索或输入 github / gitlab / bitbucket / 自定义域名"
                  : form.kind === "huggingface"
                    ? "https://huggingface.co"
                    : "搜索或输入 docker / quay / ghcr / 自定义地址"
              }
              onChangeValue={(nextUrl) => {
                setForm((prev) => ({ ...prev, upstream: nextUrl }));
                if (upstreamError) setUpstreamError("");
              }}
              onSelectBuiltin={handleSelectBuiltinUpstream}
              onBlurNormalize={() => {
                const raw = form.upstream ?? "";
                const { normalized, error: normErr } = normalizeUpstreamUrlInput(raw);
                if (!normErr && normalized !== raw.trim()) {
                  setForm((prev) => ({ ...prev, upstream: normalized }));
                }
                setUpstreamError(normErr || validateUpstreamField(form.kind, normalized));
              }}
            />

            {form.kind === "registry" && (
              <div className="grid gap-4 sm:grid-cols-2">
                <Input
                  label="默认命名空间（可选）"
                  value={form.default_namespace ?? ""}
                  onChange={(e) => setForm({ ...form, default_namespace: e.target.value })}
                  placeholder="如 Docker Hub 填 library"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                />
                <Input
                  label="Auth Realm（可选，自动发现）"
                  value={form.auth_realm ?? ""}
                  onChange={(e) => setForm({ ...form, auth_realm: e.target.value })}
                  placeholder="https://ghcr.io/token"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                />
              </div>
            )}

            {form.kind === "github" && (
              <div className="flex flex-wrap gap-6">
                <Switch
                  label="改写 .sh / .ps1 安装脚本内嵌 GitHub 链接"
                  checked={Boolean(form.rewrite_scripts)}
                  onCheckedChange={(checked) => setForm({ ...form, rewrite_scripts: checked })}
                />
                <Switch
                  label="改写 Git LFS Batch 下载链接"
                  checked={Boolean(form.rewrite_lfs)}
                  onCheckedChange={(checked) => setForm({ ...form, rewrite_lfs: checked })}
                />
              </div>
            )}

            {form.kind === "huggingface" && (
              <Switch
                label="改写 Xet CAS / 元数据 JSON 链接"
                checked={Boolean(form.rewrite_xet)}
                onCheckedChange={(checked) => setForm({ ...form, rewrite_xet: checked })}
              />
            )}

            <Input
              label="备注说明（可选）"
              value={form.notes ?? ""}
              onChange={(e) => setForm({ ...form, notes: e.target.value })}
              placeholder="如：仅内网加速"
            />

            <div className="flex justify-end gap-2 pt-2">
              <Button type="button" variant="secondary" onClick={() => setEditorOpen(false)}>
                取消
              </Button>
              <Button type="submit" variant="primary" disabled={saving}>
                {saving ? "保存中..." : "保存绑定"}
              </Button>
            </div>
          </form>
        </Dialog>
      </Dialog.Root>

      {/* Delete Confirmation Dialog */}
      <Dialog.Root open={deleteTarget !== null} onOpenChange={(open) => !open && setDeleteTarget(null)}>
        <Dialog className="p-6 max-w-md">
          <Dialog.Title>确认删除域名绑定</Dialog.Title>
          <Dialog.Description>
            删除 <code className="font-mono">{deleteTarget?.domain || deleteTarget?.id}</code> 后，该记录及其路由规则将被移除。
          </Dialog.Description>
          <div className="mt-5 flex justify-end gap-2">
            <Button type="button" variant="secondary" autoFocus onClick={() => setDeleteTarget(null)}>
              取消
            </Button>
            <Button type="button" variant="destructive" disabled={deleting} onClick={confirmDelete}>
              {deleting ? "删除中..." : "确认删除"}
            </Button>
          </div>
        </Dialog>
      </Dialog.Root>

      {/* Export Domains Dialog */}
      <Dialog.Root open={exportOpen} onOpenChange={setExportOpen}>
        <Dialog className="p-6 max-w-2xl max-h-[90dvh] overflow-y-auto">
          <Dialog.Title>导出域名绑定配置</Dialog.Title>
          <Dialog.Description>
            支持仅导出域名清单（适用于 DNS / Nginx / CDN 批量导入）或导出完整代理配置（含上游目标、权限、重写参数）。
          </Dialog.Description>

          <div className="mt-4 space-y-4">
            <div className="grid gap-3 sm:grid-cols-2">
              <button
                type="button"
                onClick={() => setExportMode("domains")}
                className={`rounded-lg border p-3 text-left transition-colors cursor-pointer ${
                  exportMode === "domains"
                    ? "border-[var(--color-kumo-brand,#f6821f)] bg-kumo-elevated"
                    : "border-kumo-line bg-kumo-base hover:bg-kumo-elevated/60"
                }`}
              >
                <div className="text-sm font-semibold">方式一：仅导出域名</div>
                <p className="mt-1 text-xs text-kumo-subtle">每行一个纯域名（或 JSON/YAML 数组），方便配置解析与反代。</p>
              </button>

              <button
                type="button"
                onClick={() => {
                  setExportMode("full");
                  if (exportFormat === "txt") {
                    setExportFormat("yaml");
                  }
                }}
                className={`rounded-lg border p-3 text-left transition-colors cursor-pointer ${
                  exportMode === "full"
                    ? "border-[var(--color-kumo-brand,#f6821f)] bg-kumo-elevated"
                    : "border-kumo-line bg-kumo-base hover:bg-kumo-elevated/60"
                }`}
              >
                <div className="text-sm font-semibold">方式二：导出全部信息</div>
                <p className="mt-1 text-xs text-kumo-subtle">保留 ID、类型、上游 URL、接入限制、命名空间与重写开关等完整字段。</p>
              </button>
            </div>

            <div className="grid gap-4 sm:grid-cols-2 items-end">
              <Select
                label="导出文件格式"
                hideLabel={false}
                value={exportFormat}
                onValueChange={(val) => {
                  if (val === "txt" || val === "json" || val === "yaml") {
                    setExportFormat(val);
                  }
                }}
              >
                {exportMode === "domains" && <Select.Option value="txt">纯文本 TXT（每行一个域名）</Select.Option>}
                <Select.Option value="yaml">YAML（与 config.yaml 结构一致）</Select.Option>
                <Select.Option value="json">JSON 格式</Select.Option>
              </Select>

              <div className="flex flex-col gap-2 pb-0.5">
                <Switch
                  label="包含示例域名 (*.example.com)"
                  checked={exportIncludeExamples}
                  onCheckedChange={setExportIncludeExamples}
                />
                <Switch
                  label="仅导出已启用项"
                  checked={exportOnlyEnabled}
                  onCheckedChange={setExportOnlyEnabled}
                />
              </div>
            </div>

            {exportError && <ErrorBanner title="导出失败" message={exportError} onDismiss={() => setExportError("")} />}

            <div className="space-y-1.5">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-kumo-subtle">
                <span>
                  导出预览（共 <strong className="font-mono text-kumo-default">{exportMatchedCount}</strong> 条，按当前列表顺序）
                </span>
                <span className="font-mono">{exportFilename}</span>
              </div>

              {exportMatchedCount === 0 ? (
                <div className="rounded-md border border-kumo-line bg-kumo-elevated p-4 text-xs text-kumo-subtle">
                  当前筛选条件下无可导出条目。{!exportIncludeExamples && "如尚未绑定实际域名，可打开「包含示例域名 (*.example.com)」查看或导出模板。"}
                </div>
              ) : (
                <pre className="max-h-64 overflow-auto rounded-md border border-kumo-line bg-kumo-elevated p-3 font-mono text-xs leading-relaxed text-kumo-default">
                  {exportLoading ? "正在生成导出内容..." : exportPreview}
                </pre>
              )}
            </div>

            <div className="flex flex-wrap justify-end gap-2 pt-2">
              <Button type="button" variant="secondary" onClick={() => setExportOpen(false)}>
                关闭
              </Button>
              <Button
                type="button"
                variant="secondary"
                disabled={exportLoading || !exportPreview.trim()}
                onClick={() => void handleCopyExport()}
              >
                {exportCopied ? <Check size={14} aria-hidden="true" /> : <Copy size={14} aria-hidden="true" />}
                <span>{exportCopied ? "已复制" : "复制内容"}</span>
              </Button>
              <Button
                type="button"
                variant="primary"
                disabled={exportLoading || !exportPreview.trim()}
                onClick={handleDownloadExport}
              >
                下载 {exportFormat.toUpperCase()} 文件
              </Button>
            </div>
          </div>
        </Dialog>
      </Dialog.Root>
    </div>
  );
}
