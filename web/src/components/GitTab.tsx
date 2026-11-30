import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Badge, Banner, Button, Input, Select, Surface } from "@cloudflare/kumo";
import { ArrowsClockwise } from "@phosphor-icons/react";
import { CopyableCode } from "./CopyableCode";
import { ErrorBanner } from "./ErrorBanner";
import { IconSelect, type IconSelectOption } from "./IconSelect";
import { ServiceIcon } from "./ServiceIcon";
import { api, type DomainBinding, type GitReleaseAsset, type GitReleaseInspectResult, type OverviewResponse } from "../lib/api";
import {
  buildGitForgeOrigin,
  extractTargetHostForMatching,
  parseGitInputAndBuildCommands,
} from "../lib/gitUrl";
import { getPlatformDisplayName } from "../lib/upstreams";

interface GitTabProps {
  overview: OverviewResponse;
}

const GIT_PRIORITY: Record<string, number> = {
  github: 0,
  gitlab: 1,
  bitbucket: 2,
  codeberg: 3,
  gitea: 4,
  forgejo: 5,
  sourcehut: 6,
  gnome: 7,
  kde: 8,
  debian: 9,
  fedora: 10,
  kernel: 11,
  gnu: 12,
  launchpad: 13,
  sourceforge: 14,
};

function gitDomainPriority(d: DomainBinding): number {
  const id = d.id.toLowerCase();
  if (id in GIT_PRIORITY) return GIT_PRIORITY[id];
  const up = (d.upstream ?? "").toLowerCase();
  if (up.includes("github.com")) return 0;
  if (up.includes("gitlab.com")) return 1;
  if (up.includes("bitbucket.org")) return 2;
  if (up.includes("codeberg.org")) return 3;
  if (up.includes("gitea.com")) return 4;
  if (up.includes("code.forgejo.org")) return 5;
  if (up.includes("git.sr.ht")) return 6;
  return 20;
}

function formatBytes(bytes?: number): string {
  if (!bytes || bytes <= 0) return "-";
  if (bytes < 1024) return `${bytes} B`;
  const kb = bytes / 1024;
  if (kb < 1024) return `${kb.toFixed(1)} KB`;
  const mb = kb / 1024;
  if (mb < 1024) return `${mb.toFixed(mb >= 100 ? 0 : 1)} MB`;
  return `${(mb / 1024).toFixed(2)} GB`;
}

export function GitTab({ overview }: GitTabProps) {
  const gitDomains = useMemo(() => {
    return overview.domains
      .filter((d) => d.enabled && d.domain.trim() !== "" && d.kind === "github")
      .sort((a, b) => gitDomainPriority(a) - gitDomainPriority(b));
  }, [overview.domains]);

  const [selectedId, setSelectedId] = useState<string>(() => gitDomains[0]?.id ?? "");
  const [rawInput, setRawInput] = useState("eallion/proxy");
  const [assetFilter, setAssetFilter] = useState("");
  const [selectedAssetUrl, setSelectedAssetUrl] = useState("");

  // Release inspection state
  const [releaseLoading, setReleaseLoading] = useState(false);
  const [releaseError, setReleaseError] = useState("");
  const [releaseData, setReleaseData] = useState<GitReleaseInspectResult | null>(null);
  const [manualInspectUrl, setManualInspectUrl] = useState("");

  const requestSeqRef = useRef(0);

  const selectedDomain = useMemo(() => {
    return gitDomains.find((d) => d.id === selectedId) ?? gitDomains[0];
  }, [gitDomains, selectedId]);

  const gitPlatformOptions: IconSelectOption[] = useMemo(() => {
    return gitDomains.map((d) => ({
      value: d.id,
      label: getPlatformDisplayName(d),
      sublabel: d.domain,
      icon: <ServiceIcon id={d.id} upstream={d.upstream} kind={d.kind} size={15} />,
    }));
  }, [gitDomains]);

  const knownProxyDomains = useMemo(() => gitDomains.map((d) => d.domain), [gitDomains]);
  const knownUpstreamHosts = useMemo(() => {
    const out: string[] = [];
    for (const d of gitDomains) {
      if (!d.upstream) continue;
      try {
        out.push(new URL(d.upstream).hostname.toLowerCase());
      } catch {
        // ignore invalid URL
      }
    }
    return out;
  }, [gitDomains]);

  // Auto-switch selected proxy domain when user pastes an explicit host matching another enabled Git binding
  const pastedTargetHost = useMemo(
    () => extractTargetHostForMatching(rawInput, knownProxyDomains),
    [rawInput, knownProxyDomains],
  );

  useEffect(() => {
    if (!pastedTargetHost || gitDomains.length <= 1) return;
    const expectedOrigin = buildGitForgeOrigin(pastedTargetHost);
    const matching = gitDomains.find((d) => {
      const upOrigin = (d.upstream || "https://github.com").replace(/\/+$/, "").toLowerCase();
      return upOrigin === expectedOrigin || upOrigin === `https://${pastedTargetHost}`;
    });
    if (matching && matching.id !== selectedDomain?.id) {
      setSelectedId(matching.id);
    }
  }, [pastedTargetHost, gitDomains, selectedDomain?.id]);

  const parsed = useMemo(() => {
    if (!selectedDomain) return null;
    return parseGitInputAndBuildCommands({
      rawInput,
      proxyDomain: selectedDomain.domain,
      upstream: selectedDomain.upstream,
      knownProxyDomains,
      knownUpstreamHosts,
    });
  }, [rawInput, selectedDomain, knownProxyDomains, knownUpstreamHosts]);

  const hostMismatchNotice = useMemo(() => {
    if (!selectedDomain || !pastedTargetHost) return "";
    const selectedOrigin = (selectedDomain.upstream || "https://github.com").replace(/\/+$/, "").toLowerCase();
    const expectedOrigin = buildGitForgeOrigin(pastedTargetHost);
    if (selectedOrigin === expectedOrigin || selectedOrigin === `https://${pastedTargetHost}`) {
      return "";
    }
    return `检测到您输入的链接属于 ${pastedTargetHost}，但当前选中的代理域 ${selectedDomain.domain} 上游为 ${selectedOrigin}。请切换为对应平台代理域，或在「域名绑定」中启用该平台的独立域名。`;
  }, [selectedDomain, pastedTargetHost]);

  const fetchReleaseDetails = useCallback(
    async (targetUrl: string, tagOverride?: string) => {
      if (!selectedDomain || !targetUrl) return;
      const seq = ++requestSeqRef.current;
      setReleaseLoading(true);
      setReleaseError("");
      try {
        const res = await api.inspectGitRelease({
          url: targetUrl,
          upstream: selectedDomain.upstream,
          tag: tagOverride,
        });
        if (seq !== requestSeqRef.current) return;
        setReleaseData(res);
        setAssetFilter("");
        const firstUrl = res.assets[0]?.download_url || res.source_archives[0]?.download_url || "";
        setSelectedAssetUrl(firstUrl);
      } catch (err) {
        if (seq !== requestSeqRef.current) return;
        setReleaseData(null);
        setSelectedAssetUrl("");
        setReleaseError(err instanceof Error ? err.message : "解析 Release 失败");
      } finally {
        if (seq === requestSeqRef.current) {
          setReleaseLoading(false);
        }
      }
    },
    [selectedDomain],
  );

  // Automatically inspect Release contents when pasted URL is a Release page
  useEffect(() => {
    setManualInspectUrl("");
    if (!parsed || parsed.kind !== "release_page" || hostMismatchNotice) {
      requestSeqRef.current++;
      setReleaseLoading(false);
      setReleaseError("");
      setReleaseData(null);
      setSelectedAssetUrl("");
      return;
    }

    const timer = window.setTimeout(() => {
      void fetchReleaseDetails(parsed.releasePageUrl || parsed.canonicalUrl, parsed.releaseTag);
    }, 350);

    return () => window.clearTimeout(timer);
  }, [parsed?.kind, parsed?.releasePageUrl, parsed?.canonicalUrl, parsed?.releaseTag, hostMismatchNotice, fetchReleaseDetails]);

  const allReleaseAssets: GitReleaseAsset[] = useMemo(() => {
    if (!releaseData) return [];
    const list = [...releaseData.assets, ...releaseData.source_archives];
    const q = assetFilter.trim().toLowerCase();
    if (!q) return list;
    return list.filter((a) => a.name.toLowerCase().includes(q));
  }, [releaseData, assetFilter]);

  const activeAsset: GitReleaseAsset | undefined = useMemo(() => {
    if (!releaseData) return undefined;
    const all = [...releaseData.assets, ...releaseData.source_archives];
    return all.find((a) => a.download_url === selectedAssetUrl) ?? all[0];
  }, [releaseData, selectedAssetUrl]);

  const quickExamples = useMemo(() => {
    const up = (selectedDomain?.upstream || "https://github.com").toLowerCase();
    if (up.includes("gitlab.gnome.org")) {
      return [
        { label: "仓库简写", value: "GNOME/gtk" },
        { label: "Release 解析", value: "https://gitlab.gnome.org/GNOME/gtk/-/releases" },
        { label: "Blob / Raw 文件", value: "https://gitlab.gnome.org/GNOME/gtk/-/blob/main/README.md" },
      ];
    }
    if (up.includes("invent.kde.org")) {
      return [
        { label: "仓库简写", value: "plasma/plasma-desktop" },
        { label: "Release 解析", value: "https://invent.kde.org/plasma/plasma-desktop/-/releases" },
        { label: "Blob / Raw 文件", value: "https://invent.kde.org/plasma/plasma-desktop/-/blob/master/README.md" },
      ];
    }
    if (up.includes("salsa.debian.org")) {
      return [
        { label: "仓库简写", value: "debian/curl" },
        { label: "Release 解析", value: "https://salsa.debian.org/debian/curl/-/releases" },
        { label: "Blob / Raw 文件", value: "https://salsa.debian.org/debian/curl/-/blob/debian/latest/debian/control" },
      ];
    }
    if (up.includes("gitlab.com")) {
      return [
        { label: "仓库简写", value: "gitlab-org/gitlab-runner" },
        { label: "Release 解析", value: "https://gitlab.com/gitlab-org/gitlab-runner/-/releases" },
        { label: "Blob / Raw 文件", value: "https://gitlab.com/gitlab-org/gitlab-runner/-/blob/main/README.md" },
        { label: "GitLab API", value: "https://gitlab.com/api/v4/projects/gitlab-org%2Fgitlab-runner" },
      ];
    }
    if (up.includes("bitbucket.org")) {
      return [
        { label: "仓库简写", value: "atlassian/atlassian-mcp-server" },
        { label: "Downloads 解析", value: "https://bitbucket.org/atlassian/atlassian-mcp-server/downloads" },
        { label: "源码文件 (src -> raw)", value: "https://bitbucket.org/atlassian/atlassian-mcp-server/src/main/README.md" },
        { label: "Bitbucket API", value: "https://api.bitbucket.org/2.0/repositories/atlassian/atlassian-mcp-server" },
      ];
    }
    if (up.includes("codeberg.org")) {
      return [
        { label: "仓库简写", value: "forgejo/forgejo" },
        { label: "Release 解析", value: "https://codeberg.org/forgejo/forgejo/releases" },
        { label: "源码文件", value: "https://codeberg.org/forgejo/forgejo/src/branch/forgejo/README.md" },
        { label: "Codeberg API", value: "https://codeberg.org/api/v1/repos/forgejo/forgejo" },
      ];
    }
    if (up.includes("gitea.com")) {
      return [
        { label: "仓库简写", value: "gitea/tea" },
        { label: "Release 解析", value: "https://gitea.com/gitea/tea/releases" },
        { label: "源码文件", value: "https://gitea.com/gitea/tea/src/branch/main/README.md" },
      ];
    }
    if (up.includes("code.forgejo.org")) {
      return [
        { label: "仓库简写", value: "forgejo/forgejo" },
        { label: "Release 解析", value: "https://code.forgejo.org/forgejo/forgejo/releases" },
        { label: "源码文件", value: "https://code.forgejo.org/forgejo/forgejo/src/branch/forgejo/README.md" },
      ];
    }
    if (up.includes("forge.fedoraproject.org")) {
      return [
        { label: "仓库简写", value: "infra/ansible" },
        { label: "Release 解析", value: "https://forge.fedoraproject.org/infra/ansible/releases" },
        { label: "源码文件", value: "https://forge.fedoraproject.org/infra/ansible/src/branch/main/README.md" },
      ];
    }
    if (up.includes("git.sr.ht")) {
      return [
        { label: "仓库克隆", value: "https://git.sr.ht/~sircmpwn/scdoc" },
        { label: "源码文件 (tree -> blob)", value: "https://git.sr.ht/~sircmpwn/scdoc/tree/master/item/README.md" },
        { label: "源码压缩包", value: "https://git.sr.ht/~sircmpwn/scdoc/archive/1.11.3.tar.gz" },
      ];
    }
    if (up.includes("git.kernel.org")) {
      return [
        { label: "仓库克隆", value: "https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git" },
        { label: "源码文件 (plain)", value: "https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/README" },
        { label: "快照压缩包", value: "https://git.kernel.org/pub/scm/utils/util-linux/util-linux.git/snapshot/util-linux-2.40.tar.gz" },
      ];
    }
    if (up.includes("git.savannah.gnu.org")) {
      return [
        { label: "仓库克隆", value: "https://git.savannah.gnu.org/git/bash.git" },
        { label: "源码文件 (plain)", value: "https://git.savannah.gnu.org/cgit/bash.git/tree/README" },
      ];
    }
    if (up.includes("git.launchpad.net")) {
      return [
        { label: "仓库克隆", value: "https://git.launchpad.net/~ubuntu-server/+git/cloud-init" },
      ];
    }
    if (up.includes("git.code.sf.net")) {
      return [
        { label: "仓库克隆", value: "https://git.code.sf.net/p/tmux/code" },
      ];
    }
    return [
      { label: "仓库简写", value: "eallion/proxy" },
      { label: "Release 页面解析", value: "https://github.com/cli/cli/releases" },
      { label: "Release 单文件", value: "https://github.com/owner/app/releases/download/v1.0.0/app-linux-amd64.tar.gz" },
      { label: "Blob / 脚本 (.sh)", value: "https://github.com/owner/repo/blob/main/install.sh" },
      { label: "Gist", value: "https://gist.github.com/octocat/6cad326836d38bd3a7ae" },
      { label: "GitHub API", value: "https://api.github.com/repos/eallion/proxy" },
    ];
  }, [selectedDomain?.upstream]);

  const showReleaseInspector =
    !hostMismatchNotice &&
    parsed !== null &&
    (parsed.kind === "release_page" || (parsed.kind === "release_file" && manualInspectUrl !== ""));

  const selectedAssetProxyUrl =
    selectedDomain && activeAsset ? `https://${selectedDomain.domain}/${activeAsset.download_url}` : "";
  const selectedAssetFilename = activeAsset
    ? activeAsset.download_url.split("/").filter(Boolean).pop() || activeAsset.name
    : "";

  return (
    <div className="space-y-6">
      {/* Main Full-Width Git Smart Input Card */}
      <Surface className="rounded-lg border border-kumo-line bg-kumo-base p-5 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="text-base font-semibold">Git 与源码加速</h2>
          {selectedDomain && (
            <Badge variant="outline" className="shrink-0 font-mono text-xs gap-1.5">
              <ServiceIcon
                id={selectedDomain.id}
                upstream={selectedDomain.upstream}
                kind={selectedDomain.kind}
                size={13}
              />
              <span>{selectedDomain.domain}</span>
            </Badge>
          )}
        </div>

        {gitDomains.length === 0 || !selectedDomain || !parsed ? (
          <div className="rounded-md border border-kumo-line bg-kumo-elevated p-4 text-xs text-kumo-subtle">
            未启用 Git 代理域名，请先在「域名绑定」启用对应平台。
          </div>
        ) : (
          <>
            <div className="space-y-4">
              {gitDomains.length > 1 && (
                <div className="max-w-md">
                  <IconSelect
                    label="选择当前使用的 Git 代理域名"
                    value={selectedDomain.id}
                    options={gitPlatformOptions}
                    onValueChange={(val) => {
                      if (val) setSelectedId(val);
                    }}
                  />
                </div>
              )}

              <Input
                label="目标地址或仓库路径"
                value={rawInput}
                onChange={(e) => setRawInput(e.target.value)}
                placeholder="eallion/proxy 或 https://github.com/owner/repo/releases"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
              />

              <div className="flex flex-wrap items-center gap-2 text-xs">
                <span className="text-kumo-subtle">示例填入：</span>
                {quickExamples.map((ex) => (
                  <Button
                    key={ex.label}
                    type="button"
                    variant="secondary"
                    size="sm"
                    onClick={() => setRawInput(ex.value)}
                  >
                    {ex.label}
                  </Button>
                ))}
              </div>
            </div>

            {hostMismatchNotice && (
              <Banner variant="default" title="目标平台与当前代理域不一致">
                {hostMismatchNotice}
              </Banner>
            )}

            {/* Parsed Intent Summary & Tailored Full-Width Commands */}
            <div className="border-t border-kumo-line pt-4 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge variant="primary">{parsed.badge}</Badge>
                  <span className="text-xs text-kumo-subtle">{parsed.description}</span>
                </div>
                {parsed.kind === "release_file" && parsed.releasePageUrl && manualInspectUrl === "" && (
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    onClick={() => {
                      const pageUrl = parsed.releasePageUrl!;
                      setManualInspectUrl(pageUrl);
                      void fetchReleaseDetails(pageUrl, parsed.releaseTag);
                    }}
                  >
                    解析同版本全部 Release 文件
                  </Button>
                )}
              </div>

              {parsed.commands.length > 0 && (
                <div className="space-y-4">
                  {parsed.commands.map((cmd) => (
                    <CopyableCode
                      key={`${cmd.label}-${cmd.code}`}
                      label={cmd.label}
                      code={cmd.code}
                      multiline={cmd.multiline}
                    />
                  ))}
                </div>
              )}
            </div>
          </>
        )}
      </Surface>

      {/* Full-Width Release Asset Inspector */}
      {selectedDomain && showReleaseInspector && (
        <Surface className="rounded-lg border border-kumo-line bg-kumo-base p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-base font-semibold">Release 资产解析结果</h3>
              <p className="text-xs text-kumo-subtle">
                {releaseData
                  ? `${releaseData.repo} · 版本 ${releaseData.tag_name || "-"}（共 ${releaseData.assets.length} 个资产文件 + ${releaseData.source_archives.length} 个源码包）`
                  : "正在从上游 API 获取当前 Release 包含的文件列表..."}
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {releaseData && releaseData.releases.length > 1 && (
                <div className="w-48">
                  <Select
                    label="切换 Release 版本"
                    hideLabel
                    value={releaseData.tag_name}
                    onValueChange={(nextTag) => {
                      if (typeof nextTag === "string" && nextTag && parsed) {
                        const target = manualInspectUrl || parsed.releasePageUrl || parsed.canonicalUrl;
                        void fetchReleaseDetails(target, nextTag);
                      }
                    }}
                  >
                    {releaseData.releases.map((rel) => (
                      <Select.Option key={rel.tag_name} value={rel.tag_name}>
                        {rel.tag_name}
                        {rel.prerelease ? " (pre)" : ""}
                      </Select.Option>
                    ))}
                  </Select>
                </div>
              )}
              <Button
                type="button"
                variant="secondary"
                size="sm"
                disabled={releaseLoading}
                onClick={() => {
                  const target = manualInspectUrl || parsed?.releasePageUrl || parsed?.canonicalUrl || "";
                  if (target) void fetchReleaseDetails(target, parsed?.releaseTag);
                }}
              >
                <ArrowsClockwise size={14} aria-hidden="true" />
                <span>{releaseLoading ? "解析中..." : "刷新资产列表"}</span>
              </Button>
            </div>
          </div>

          {releaseError && (
            <ErrorBanner title="Release 解析失败" message={releaseError} onDismiss={() => setReleaseError("")} />
          )}

          {releaseData && (
            <div className="space-y-4">
              {releaseData.assets.length + releaseData.source_archives.length > 6 && (
                <div className="max-w-sm">
                  <Input
                    label="过滤资产文件名（例如 amd64 / arm64 / linux / tar.gz）"
                    value={assetFilter}
                    onChange={(e) => setAssetFilter(e.target.value)}
                    placeholder="输入关键字快速筛选文件..."
                    autoCorrect="off"
                    autoCapitalize="none"
                    spellCheck={false}
                  />
                </div>
              )}

              {allReleaseAssets.length === 0 ? (
                <div className="rounded-md border border-kumo-line bg-kumo-elevated p-4 text-xs text-kumo-subtle">
                  未找到匹配的资产文件。
                </div>
              ) : (
                <div className="grid gap-4 lg:grid-cols-12">
                  {/* Left: Asset Picker List */}
                  <div className="lg:col-span-5 divide-y divide-kumo-line rounded-md border border-kumo-line max-h-80 overflow-auto">
                    {allReleaseAssets.map((asset) => {
                      const isSelected = activeAsset?.download_url === asset.download_url;
                      return (
                        <button
                          key={asset.download_url}
                          type="button"
                          onClick={() => setSelectedAssetUrl(asset.download_url)}
                          className={`w-full text-left px-3 py-2.5 text-xs transition-colors flex items-center justify-between gap-2 cursor-pointer ${
                            isSelected
                              ? "bg-kumo-elevated font-medium text-kumo-default"
                              : "hover:bg-kumo-elevated/60 text-kumo-subtle"
                          }`}
                        >
                          <span className="font-mono truncate">{asset.name}</span>
                          <span className="shrink-0 font-mono text-[11px] tabular-nums">
                            {asset.size ? formatBytes(asset.size) : "Archive"}
                          </span>
                        </button>
                      );
                    })}
                  </div>

                  {/* Right: Selected Asset Commands */}
                  <div className="lg:col-span-7 space-y-4">
                    {activeAsset && selectedAssetProxyUrl && (
                      <>
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="font-mono text-xs font-medium truncate">{activeAsset.name}</div>
                          <div className="flex items-center gap-2 text-xs text-kumo-subtle">
                            {activeAsset.size ? <span>大小 {formatBytes(activeAsset.size)}</span> : null}
                            {typeof activeAsset.download_count === "number" && activeAsset.download_count > 0 ? (
                              <span>· 下载 {activeAsset.download_count} 次</span>
                            ) : null}
                          </div>
                        </div>
                        <CopyableCode label="Release 资产加速直链" code={selectedAssetProxyUrl} />
                        <CopyableCode
                          label="curl 下载命令（支持断点续传）"
                          code={`curl -fL -C - -o "${selectedAssetFilename}" "${selectedAssetProxyUrl}"`}
                        />
                        <CopyableCode
                          label="wget 下载命令（支持断点续传）"
                          code={`wget -c -O "${selectedAssetFilename}" "${selectedAssetProxyUrl}"`}
                        />
                      </>
                    )}
                  </div>
                </div>
              )}
            </div>
          )}
        </Surface>
      )}
    </div>
  );
}
