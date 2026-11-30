import { useEffect, useMemo, useState } from "react";
import { Badge, Button, Input, Surface } from "@cloudflare/kumo";
import { CopyableCode } from "./CopyableCode";
import { IconSelect, type IconSelectOption } from "./IconSelect";
import { ServiceIcon } from "./ServiceIcon";
import type { DomainBinding, OverviewResponse } from "../lib/api";
import {
  buildHuggingFaceCommands,
  buildRegistryCommands,
  defaultExampleImage,
} from "../lib/registryCommands";
import { getPlatformDisplayName } from "../lib/upstreams";

interface OverviewTabProps {
  overview: OverviewResponse;
  onOpenDomains?: () => void;
}

const CHANNEL_LABEL: Record<string, string> = {
  any: "不限接入方式",
  public: "仅公网 IP",
  internal: "内网组网",
  direct: "公网 A 记录直连",
  cf_dns: "Cloudflare DNS",
  cf_tunnel: "Cloudflare Tunnel",
};

// Command generator order for Registry / Hugging Face mirrors:
// 1. docker  2. ghcr  3. nvcr  4. remaining registries by popularity  5. huggingface last
function mirrorPriority(d: DomainBinding): number {
  const up = (d.upstream ?? "").toLowerCase();
  const id = d.id.toLowerCase();

  if (id === "docker" || up.includes("docker.io")) return 0;
  if (id === "ghcr" || up.includes("ghcr.io")) return 1;
  if (id === "nvcr" || up.includes("nvcr.io")) return 2;
  if (d.kind === "huggingface" || id === "huggingface" || up.includes("huggingface.co")) return 999;

  if (id === "k8s" || up.includes("registry.k8s.io")) return 3;
  if (id === "quay" || up.includes("quay.io")) return 4;
  if (id === "mcr" || up.includes("mcr.microsoft.com")) return 5;
  if (id === "ecr" || up.includes("public.ecr.aws")) return 6;
  if (id === "gcr" || up.includes("gcr.io")) return 7;
  if (id === "pkg-us" || up.includes("pkg.dev")) return 8;
  if (id === "ollama" || up.includes("ollama.ai")) return 9;
  if (id === "glcr" || up.includes("registry.gitlab.com")) return 10;
  if (id === "lscr" || up.includes("lscr.io")) return 11;
  if (id === "elastic" || up.includes("elastic.co")) return 12;
  if (id === "cgr" || up.includes("cgr.dev")) return 13;

  return 100;
}

function maskClientIP(ip: string): string {
  const trimmed = ip.trim();
  if (!trimmed) return "未知";
  if (trimmed.includes(":")) {
    const parts = trimmed.split(":").filter((_, i) => i < 2);
    return `${parts.join(":") || "*"}:*:*`;
  }
  const octets = trimmed.split(".");
  if (octets.length === 4) {
    return `${octets[0]}.${octets[1]}.*.*`;
  }
  return "***.***.***";
}

export function OverviewTab({ overview, onOpenDomains }: OverviewTabProps) {
  const allEnabledDomains = useMemo(() => {
    return overview.domains.filter((d) => d.enabled && d.domain.trim() !== "");
  }, [overview.domains]);

  const mirrorDomains = useMemo(() => {
    return allEnabledDomains
      .filter((d) => d.kind !== "github")
      .sort((a, b) => mirrorPriority(a) - mirrorPriority(b));
  }, [allEnabledDomains]);

  const [selectedMirrorId, setSelectedMirrorId] = useState<string>(() => mirrorDomains[0]?.id ?? "");
  const [imageInputs, setImageInputs] = useState<Record<string, string>>({});
  const [hfModel, setHfModel] = useState("Qwen/Qwen2.5-7B-Instruct");
  const [revealIP, setRevealIP] = useState(false);

  useEffect(() => {
    setRevealIP(false);
  }, [overview.client_ip]);

  const selectedMirror: DomainBinding | undefined = useMemo(() => {
    return mirrorDomains.find((d) => d.id === selectedMirrorId) ?? mirrorDomains[0];
  }, [mirrorDomains, selectedMirrorId]);

  const mirrorOptions: IconSelectOption[] = useMemo(() => {
    return mirrorDomains.map((d) => ({
      value: d.id,
      label: getPlatformDisplayName(d),
      sublabel: d.domain,
      icon: <ServiceIcon id={d.id} upstream={d.upstream} kind={d.kind} size={15} />,
    }));
  }, [mirrorDomains]);

  const currentImageInput = selectedMirror
    ? (imageInputs[selectedMirror.id] ?? defaultExampleImage(selectedMirror))
    : "eallion/proxy:latest";

  const generatedCommands = useMemo(() => {
    if (!selectedMirror) return [];
    if (selectedMirror.kind === "registry") {
      return buildRegistryCommands(selectedMirror, currentImageInput);
    }
    return buildHuggingFaceCommands(selectedMirror.domain, hfModel);
  }, [selectedMirror, currentImageInput, hfModel]);

  return (
    <div className="space-y-6">
      {/* Status Summary Grid */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Surface className="rounded-lg border border-kumo-line bg-kumo-base p-4">
          <div className="text-xs text-kumo-subtle">面板接入通道</div>
          <div className="mt-2 flex items-center gap-2">
            <Badge variant="primary">{CHANNEL_LABEL[overview.ingress_channel] ?? overview.ingress_channel}</Badge>
          </div>
          <div className="mt-2 flex flex-wrap items-center gap-2 font-mono text-xs text-kumo-subtle">
            <span>客户端 IP:</span>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={() => setRevealIP((prev) => !prev)}
              aria-pressed={revealIP}
              title={revealIP ? "点击隐藏完整客户端 IP" : "点击显示完整客户端 IP"}
              className="h-auto px-1.5 py-0.5 font-mono text-xs"
            >
              {revealIP ? overview.client_ip || "未知" : maskClientIP(overview.client_ip)}
            </Button>
          </div>
        </Surface>

        <Surface className="rounded-lg border border-kumo-line bg-kumo-base transition-colors hover:border-[var(--color-kumo-brand,#f6821f)]/60">
          <button
            type="button"
            onClick={onOpenDomains}
            aria-label={`查看或管理已启用代理域名，当前已启用 ${allEnabledDomains.length} / ${overview.domains.length}`}
            className="w-full h-full rounded-lg p-4 text-left cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--color-kumo-brand,#f6821f)]"
          >
            <div className="flex items-center justify-between gap-2 text-xs text-kumo-subtle">
              <span>已启用代理域名</span>
              <span className="text-[11px] font-medium text-kumo-default">管理 →</span>
            </div>
            <div className="mt-1 font-mono text-2xl font-semibold tabular-nums">
              {allEnabledDomains.length}{" "}
              <span className="text-sm font-normal text-kumo-subtle">/ {overview.domains.length}</span>
            </div>
            <div className="mt-1 text-xs text-kumo-subtle">
              全局接入: {CHANNEL_LABEL[overview.global_access_mode] ?? overview.global_access_mode}
            </div>
          </button>
        </Surface>

        <Surface className="rounded-lg border border-kumo-line bg-kumo-base p-4">
          <div className="text-xs text-kumo-subtle">累计代理请求</div>
          <div className="mt-1 font-mono text-2xl font-semibold tabular-nums">{overview.stats.proxy_requests}</div>
          <div className="mt-1 text-xs text-kumo-subtle">
            活跃连接: <span className="font-mono tabular-nums">{overview.stats.active_connections}</span> · 上游错误:{" "}
            <span className="font-mono tabular-nums">{overview.stats.upstream_error}</span>
          </div>
        </Surface>

        <Surface className="rounded-lg border border-kumo-line bg-kumo-base p-4">
          <div className="text-xs text-kumo-subtle">安全拦截与限流</div>
          <div className="mt-1 font-mono text-2xl font-semibold tabular-nums">
            {overview.stats.blocked_acl + overview.stats.rate_limited}
          </div>
          <div className="mt-1 text-xs text-kumo-subtle">
            ACL 拦截 {overview.stats.blocked_acl} · 限流/并发 {overview.stats.rate_limited}
          </div>
        </Surface>
      </div>

      {/* Full-Width Docker / OCI Registries & Hugging Face Command Generator */}
      <Surface className="rounded-lg border border-kumo-line bg-kumo-base p-5 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="text-base font-semibold">容器镜像与 Hugging Face 加速</h2>
          {selectedMirror && (
            <Badge variant="outline" className="shrink-0 font-mono text-xs gap-1.5">
              <ServiceIcon
                id={selectedMirror.id}
                upstream={selectedMirror.upstream}
                kind={selectedMirror.kind}
                size={13}
              />
              <span>{selectedMirror.domain}</span>
            </Badge>
          )}
        </div>

        {mirrorDomains.length === 0 || !selectedMirror ? (
          <div className="rounded-md border border-kumo-line bg-kumo-elevated p-4 text-xs text-kumo-subtle">
            未启用容器镜像或 Hugging Face 域名，请先在「域名绑定」启用对应服务。
          </div>
        ) : (
          <>
            <div className="grid gap-4 md:grid-cols-2">
              <IconSelect
                label="选择镜像 / 模型代理域名"
                value={selectedMirror.id}
                options={mirrorOptions}
                onValueChange={(val) => {
                  if (val) setSelectedMirrorId(val);
                }}
              />

              {selectedMirror.kind === "registry" ? (
                <Input
                  label="镜像路径与标签"
                  value={currentImageInput}
                  onChange={(e) => {
                    const val = e.target.value;
                    setImageInputs((prev) => ({ ...prev, [selectedMirror.id]: val }));
                  }}
                  placeholder={defaultExampleImage(selectedMirror)}
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                />
              ) : (
                <Input
                  label="Repo ID"
                  value={hfModel}
                  onChange={(e) => setHfModel(e.target.value)}
                  placeholder="Qwen/Qwen2.5-7B-Instruct"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                />
              )}
            </div>

            <div className="space-y-4">
              {generatedCommands.map((cmd) => (
                <CopyableCode
                  key={`${selectedMirror.id}-${cmd.label}`}
                  label={cmd.label}
                  code={cmd.code}
                  multiline={cmd.multiline}
                />
              ))}
            </div>
          </>
        )}
      </Surface>
    </div>
  );
}
