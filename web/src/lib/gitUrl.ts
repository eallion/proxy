export type GitInputKind =
  | "repo"
  | "release_page"
  | "release_file"
  | "blob_file"
  | "raw_file"
  | "script_file"
  | "gist"
  | "api"
  | "file";

export interface ParsedGitCommand {
  label: string;
  code: string;
  multiline?: boolean;
}

export interface ParsedGitInput {
  kind: GitInputKind;
  badge: string;
  description: string;
  canonicalUrl: string;
  upstreamOrigin: string;
  upstreamHost: string;
  repoSlug: string;
  filename: string;
  releaseTag?: string;
  releasePageUrl?: string;
  transformedFromBlob?: boolean;
  commands: ParsedGitCommand[];
}

const SCRIPT_EXT_RE = /\.(sh|bash|ps1|psm1)$/i;
const ARCHIVE_OR_BIN_EXT_RE =
  /\.(zip|tar\.gz|tgz|tar\.xz|txz|tar\.bz2|tar\.zst|zst|7z|rar|deb|rpm|apk|dmg|pkg|exe|msi|appimage|whl|bin|iso|jar|war)$/i;

const KNOWN_FORGE_HOSTS = new Set([
  "github.com",
  "www.github.com",
  "raw.githubusercontent.com",
  "gist.github.com",
  "gist.githubusercontent.com",
  "api.github.com",
  "codeload.github.com",
  "objects.githubusercontent.com",
  "release-assets.githubusercontent.com",
  "github-releases.githubusercontent.com",
  "gitlab.com",
  "www.gitlab.com",
  "gitlab.gnome.org",
  "invent.kde.org",
  "salsa.debian.org",
  "bitbucket.org",
  "www.bitbucket.org",
  "api.bitbucket.org",
  "codeberg.org",
  "www.codeberg.org",
  "gitea.com",
  "www.gitea.com",
  "code.forgejo.org",
  "forge.fedoraproject.org",
  "git.sr.ht",
  "git.kernel.org",
  "git.savannah.gnu.org",
  "git.launchpad.net",
  "git.code.sf.net",
]);

function isGitLabHost(host: string): boolean {
  return (
    host === "gitlab.com" ||
    host === "www.gitlab.com" ||
    host === "gitlab.gnome.org" ||
    host === "invent.kde.org" ||
    host === "salsa.debian.org" ||
    host.startsWith("gitlab.")
  );
}

function isBitbucketHost(host: string): boolean {
  return host === "bitbucket.org" || host === "www.bitbucket.org" || host === "api.bitbucket.org";
}

function isForgejoHost(host: string): boolean {
  return (
    host === "codeberg.org" ||
    host === "www.codeberg.org" ||
    host === "gitea.com" ||
    host === "www.gitea.com" ||
    host === "code.forgejo.org" ||
    host === "forge.fedoraproject.org"
  );
}

function isCGitHost(host: string): boolean {
  return host === "git.kernel.org" || host === "git.savannah.gnu.org";
}

function normalizeUpstreamOrigin(raw?: string): string {
  const s = (raw ?? "").trim().replace(/\/+$/, "");
  if (!s) return "https://github.com";
  if (/^https?:\/\//i.test(s)) return s;
  return `https://${s}`;
}

function unwrapProxyPrefix(rawInput: string, knownProxyDomains: string[]): string {
  let val = rawInput.trim();
  for (const pd of knownProxyDomains) {
    const cleanPd = pd.trim().toLowerCase();
    if (!cleanPd) continue;
    const httpPrefix = `http://${cleanPd}/`;
    const httpsPrefix = `https://${cleanPd}/`;
    if (val.toLowerCase().startsWith(httpsPrefix)) {
      val = val.slice(httpsPrefix.length);
      break;
    }
    if (val.toLowerCase().startsWith(httpPrefix)) {
      val = val.slice(httpPrefix.length);
      break;
    }
  }
  return val.replace(/^https?:\/(?!\/)/i, (m) => m + "/");
}

function normalizeSSHOrSchemeless(
  rawInput: string,
  defaultOrigin: string,
  knownUpstreamHosts: ReadonlySet<string>,
): string {
  let s = rawInput.trim();
  if (!s) return `${defaultOrigin}/eallion/proxy.git`;

  // Convert git@host:owner/repo.git -> https://host/owner/repo.git
  const sshScp = s.match(/^git@([^:/\s]+):(.+)$/i);
  if (sshScp) {
    return `https://${sshScp[1].toLowerCase()}/${sshScp[2].replace(/^\/+/, "")}`;
  }
  const sshUrl = s.match(/^ssh:\/\/(?:git@)?([^/\s]+)\/(.+)$/i);
  if (sshUrl) {
    return `https://${sshUrl[1].toLowerCase()}/${sshUrl[2].replace(/^\/+/, "")}`;
  }

  if (/^https?:\/\//i.test(s)) {
    return s;
  }

  s = s.replace(/^\/+/, "");
  const firstSeg = s.split("/")[0]?.toLowerCase() ?? "";
  if (KNOWN_FORGE_HOSTS.has(firstSeg) || knownUpstreamHosts.has(firstSeg)) {
    return `https://${s}`;
  }
  return `${defaultOrigin}/${s}`;
}

function filenameFromPath(pathname: string, fallback = "download"): string {
  const last = pathname.split("/").filter(Boolean).pop() ?? "";
  return last || fallback;
}

function quoteShellUrl(url: string): string {
  return url.includes(" ") ? `"${url}"` : url;
}

export function extractTargetHostForMatching(
  rawInput: string,
  knownProxyDomains: string[] = [],
): string | null {
  const unwrapped = unwrapProxyPrefix(rawInput, knownProxyDomains);
  const sshScp = unwrapped.match(/^git@([^:/\s]+):/i);
  if (sshScp) return sshScp[1].toLowerCase();
  const sshUrl = unwrapped.match(/^ssh:\/\/(?:git@)?([^/\s]+)\//i);
  if (sshUrl) return sshUrl[1].toLowerCase();

  if (/^https?:\/\//i.test(unwrapped)) {
    try {
      return new URL(unwrapped).hostname.toLowerCase();
    } catch {
      return null;
    }
  }
  const firstSeg = unwrapped.replace(/^\/+/, "").split("/")[0]?.toLowerCase() ?? "";
  if (KNOWN_FORGE_HOSTS.has(firstSeg)) {
    return firstSeg;
  }
  return null;
}

export function buildGitForgeOrigin(host: string): string {
  const h = host.toLowerCase();
  if (
    h === "github.com" ||
    h === "www.github.com" ||
    h === "raw.githubusercontent.com" ||
    h === "gist.github.com" ||
    h === "gist.githubusercontent.com" ||
    h === "api.github.com" ||
    h === "codeload.github.com" ||
    h.endsWith(".githubusercontent.com")
  ) {
    return "https://github.com";
  }
  if (h === "gitlab.com" || h === "www.gitlab.com") {
    return "https://gitlab.com";
  }
  if (h === "bitbucket.org" || h === "www.bitbucket.org" || h === "api.bitbucket.org") {
    return "https://bitbucket.org";
  }
  if (h === "codeberg.org" || h === "www.codeberg.org") {
    return "https://codeberg.org";
  }
  if (h === "gitea.com" || h === "www.gitea.com") {
    return "https://gitea.com";
  }
  return `https://${h}`;
}

export function parseGitInputAndBuildCommands(params: {
  rawInput: string;
  proxyDomain: string;
  upstream?: string;
  knownProxyDomains?: string[];
  knownUpstreamHosts?: string[];
}): ParsedGitInput {
  const proxyDomain = params.proxyDomain.trim();
  const defaultOrigin = normalizeUpstreamOrigin(params.upstream);
  const knownProxies = params.knownProxyDomains ?? [proxyDomain];
  const upstreamSet = new Set((params.knownUpstreamHosts ?? []).map((h) => h.toLowerCase()));
  try {
    upstreamSet.add(new URL(defaultOrigin).hostname.toLowerCase());
  } catch {
    // ignore malformed upstream
  }

  const unwrapped = unwrapProxyPrefix(params.rawInput, knownProxies);
  const fullUrlStr = normalizeSSHOrSchemeless(unwrapped, defaultOrigin, upstreamSet);

  let u: URL;
  try {
    u = new URL(fullUrlStr);
  } catch {
    u = new URL(`${defaultOrigin}/eallion/proxy.git`);
  }

  const host = u.hostname.toLowerCase();
  const path = u.pathname;
  const parts = path.split("/").filter(Boolean);
  const proxyPrefix = `https://${proxyDomain}/`;

  // Detect repo slug cleanly
  const cleanTrimmedPath = path.replace(/^\/+|\/+$/g, "");
  let repoSlug = "";
  if (isGitLabHost(host)) {
    const dashIdx = cleanTrimmedPath.indexOf("/-/");
    if (dashIdx !== -1) {
      repoSlug = cleanTrimmedPath.slice(0, dashIdx).replace(/\.git$/i, "");
    } else if (parts.length >= 2 && parts[0] !== "api") {
      repoSlug = cleanTrimmedPath.replace(/\.git$/i, "");
    }
  } else if (host === "api.github.com") {
    if (parts[0] === "repos" && parts.length >= 3) {
      repoSlug = `${parts[1]}/${parts[2]}`;
    }
  } else if (host === "api.bitbucket.org") {
    if (parts[0] === "2.0" && parts[1] === "repositories" && parts.length >= 4) {
      repoSlug = `${parts[2]}/${parts[3]}`;
    }
  } else if (host === "git.savannah.gnu.org") {
    if ((parts[0] === "git" || parts[0] === "cgit") && parts.length >= 2) {
      const rest = parts.slice(1).join("/");
      const gitSlash = rest.indexOf(".git/");
      repoSlug = (gitSlash !== -1 ? rest.slice(0, gitSlash) : parts[1]).replace(/\.git$/i, "");
    } else if (parts.length >= 1) {
      repoSlug = parts[0].replace(/\.git$/i, "");
    }
  } else if (host === "git.code.sf.net") {
    if (parts[0] === "p" && parts.length >= 3) {
      repoSlug = `${parts[1]}/${parts[2].replace(/\.git$/i, "")}`;
    } else if (parts.length >= 2) {
      repoSlug = `${parts[0]}/${parts[1].replace(/\.git$/i, "")}`;
    }
  } else if (host === "git.kernel.org") {
    const noPrefix = cleanTrimmedPath.replace(/^pub\/scm\//, "");
    const gitSlash = noPrefix.indexOf(".git/");
    repoSlug = (gitSlash !== -1 ? noPrefix.slice(0, gitSlash) : noPrefix).replace(/\.git$/i, "");
  } else if (host === "git.launchpad.net") {
    if (parts.length >= 3 && (parts[1] === "+git" || parts[1] === "+source")) {
      repoSlug = `${parts[0]}/${parts[1]}/${parts[2].replace(/\.git$/i, "")}`;
    } else if (parts.length >= 1) {
      repoSlug = parts[0].replace(/\.git$/i, "");
    }
  } else if (parts.length >= 2 && host !== "gist.github.com" && host !== "gist.githubusercontent.com") {
    repoSlug = `${parts[0]}/${parts[1].replace(/\.git$/i, "")}`;
  }

  // 1. API endpoint URLs
  if (
    host === "api.github.com" ||
    host === "api.bitbucket.org" ||
    path.startsWith("/api/v4/") ||
    path.startsWith("/api/v1/") ||
    path.startsWith("/2.0/")
  ) {
    // Bitbucket direct download API endpoint behaves like a file download
    if (host === "api.bitbucket.org" && parts[0] === "2.0" && parts[1] === "repositories" && parts[4] === "downloads" && parts.length >= 6) {
      const fname = filenameFromPath(path, "download");
      const proxied = `${proxyPrefix}${u.toString()}`;
      return {
        kind: "release_file",
        badge: "Bitbucket 下载文件",
        description: "已识别为 Bitbucket Downloads 直链，支持 curl / wget 断点续传下载。",
        canonicalUrl: u.toString(),
        upstreamOrigin: buildGitForgeOrigin(host),
        upstreamHost: host,
        repoSlug,
        filename: fname,
        releasePageUrl: repoSlug ? `https://bitbucket.org/${repoSlug}/downloads` : undefined,
        commands: [
          { label: "文件加速直链", code: proxied },
          { label: "curl 下载命令（支持断点续传）", code: `curl -fL -C - -o "${fname}" "${proxied}"` },
          { label: "wget 下载命令（支持断点续传）", code: `wget -c -O "${fname}" "${proxied}"` },
        ],
      };
    }
    const proxied = `${proxyPrefix}${u.toString()}`;
    return {
      kind: "api",
      badge: "API 接口请求",
      description: "支持 JSON API 查询、分页 Link 头改写及请求头令牌安全透传。",
      canonicalUrl: u.toString(),
      upstreamOrigin: buildGitForgeOrigin(host),
      upstreamHost: host,
      repoSlug,
      filename: "response.json",
      commands: [
        { label: "API 加速地址", code: proxied },
        { label: "curl 查询 JSON", code: `curl -fsSL -H "Accept: application/json" "${proxied}"` },
        {
          label: "curl 携带 Token（提升 API 速率或访问私有资源）",
          code: `curl -fsSL -H "Authorization: Bearer <YOUR_TOKEN>" "${proxied}"`,
        },
        { label: "wget 请求", code: `wget -qO- "${proxied}"` },
      ],
    };
  }

  // 2. Gist URLs
  if (host === "gist.github.com" || host === "gist.githubusercontent.com") {
    const isRawGist = host === "gist.githubusercontent.com" || parts[parts.length - 1] === "raw";
    if (isRawGist) {
      const proxied = `${proxyPrefix}${u.toString()}`;
      const fname = filenameFromPath(path, "gist.txt");
      const isScript = SCRIPT_EXT_RE.test(fname);
      const cmds: ParsedGitCommand[] = [
        { label: "Gist Raw 加速地址", code: proxied },
        { label: "curl 下载", code: `curl -fL -o "${fname}" "${proxied}"` },
        { label: "wget 下载", code: `wget -O "${fname}" "${proxied}"` },
      ];
      if (isScript) {
        cmds.push({ label: "脚本加速执行（已改写内嵌 GitHub 链接）", code: `curl -fsSL "${proxied}" | bash` });
      }
      return {
        kind: isScript ? "script_file" : "gist",
        badge: isScript ? "Gist 脚本文件" : "Gist Raw 文件",
        description: isScript
          ? "检测到安装脚本，代理会自动改写内嵌链接；加 ?raw=1 可保留原始内容。"
          : "已识别为 Gist 原始文件直链，生成下载命令。",
        canonicalUrl: u.toString(),
        upstreamOrigin: "https://gist.github.com",
        upstreamHost: host,
        repoSlug: parts[0] ?? "",
        filename: fname,
        commands: cmds,
      };
    }

    const cleanSlug = parts.slice(0, 2).join("/").replace(/\.git$/i, "");
    const gistID = (parts.length >= 2 ? parts[1] : parts[0] ?? "").replace(/\.git$/i, "");
    const cloneUrl = `https://gist.github.com/${cleanSlug || gistID}.git`;
    const rawAllUrl = `https://gist.githubusercontent.com/${cleanSlug || gistID}/raw`;
    return {
      kind: "gist",
      badge: "GitHub Gist 代码片段",
      description: "支持克隆整个 Gist 仓库、直接拉取 Raw 内容或查询 Gist API 文件列表。",
      canonicalUrl: u.toString(),
      upstreamOrigin: "https://gist.github.com",
      upstreamHost: host,
      repoSlug: cleanSlug || gistID,
      filename: `${gistID || "gist"}.txt`,
      commands: [
        { label: "Git Clone Gist", code: `git clone ${proxyPrefix}${cloneUrl}` },
        { label: "curl 获取 Raw 内容", code: `curl -fL -o "${gistID || "gist"}.txt" "${proxyPrefix}${rawAllUrl}"` },
        { label: "wget 下载 Raw 内容", code: `wget -O "${gistID || "gist"}.txt" "${proxyPrefix}${rawAllUrl}"` },
        ...(gistID
          ? [{ label: "Gist API 文件列表", code: `curl -fsSL "${proxyPrefix}https://api.github.com/gists/${gistID}"` }]
          : []),
      ],
    };
  }

  // 3. Direct Release Asset File (/releases/download/..., GitLab /-/releases/.../downloads/..., Bitbucket /downloads/<file>)
  const isGitHubReleaseAsset =
    (host === "github.com" || host === "www.github.com" || isForgejoHost(host) || upstreamSet.has(host)) &&
    parts.length >= 6 &&
    parts[2] === "releases" &&
    parts[3] === "download";
  const isGitHubReleaseCDN =
    host === "objects.githubusercontent.com" ||
    host === "release-assets.githubusercontent.com" ||
    host === "github-releases.githubusercontent.com";
  const glReleaseDownloadIdx = path.indexOf("/-/releases/");
  const isGitLabReleaseAsset =
    isGitLabHost(host) &&
    glReleaseDownloadIdx !== -1 &&
    path.includes("/downloads/");
  const isBitbucketDownloadAsset =
    isBitbucketHost(host) && parts.length >= 4 && parts[2] === "downloads";

  if (isGitHubReleaseAsset || isGitHubReleaseCDN || isGitLabReleaseAsset || isBitbucketDownloadAsset) {
    const fname = filenameFromPath(path, "release-asset");
    const proxied = `${proxyPrefix}${u.toString()}`;
    let tag: string | undefined;
    let releasePage: string | undefined;
    if (isGitHubReleaseAsset && repoSlug) {
      tag = parts[4];
      releasePage = `https://${host}/${repoSlug}/releases/tag/${tag}`;
    } else if (isGitLabReleaseAsset && repoSlug) {
      const after = path.slice(glReleaseDownloadIdx + "/-/releases/".length);
      tag = after.split("/")[0];
      releasePage = `https://${host}/${repoSlug}/-/releases/${tag}`;
    } else if (isBitbucketDownloadAsset && repoSlug) {
      releasePage = `https://bitbucket.org/${repoSlug}/downloads`;
    }
    return {
      kind: "release_file",
      badge: "Release 资产文件",
      description: "已识别为 Release 发行包直链，可直接通过 curl 或 wget 断点续传下载。",
      canonicalUrl: u.toString(),
      upstreamOrigin: buildGitForgeOrigin(host),
      upstreamHost: host,
      repoSlug,
      filename: fname,
      releaseTag: tag,
      releasePageUrl: releasePage,
      commands: [
        { label: "文件加速直链", code: proxied },
        { label: "curl 下载命令（支持断点续传）", code: `curl -fL -C - -o "${fname}" "${proxied}"` },
        { label: "wget 下载命令（支持断点续传）", code: `wget -c -O "${fname}" "${proxied}"` },
      ],
    };
  }

  // 4. Release / Downloads page URL (containing release/ or releases or Bitbucket downloads)
  const isReleasePage =
    (parts.length >= 3 && (parts[2] === "releases" || parts[2] === "release") && !isCGitHost(host)) ||
    (isGitLabHost(host) && path.includes("/-/releases")) ||
    (isBitbucketHost(host) && parts.length === 3 && parts[2] === "downloads");

  if (isReleasePage) {
    let tag: string | undefined;
    if (parts.length >= 5 && (parts[3] === "tag" || parts[3] === "expanded_assets")) {
      tag = parts.slice(4).join("/");
    } else if (glReleaseDownloadIdx !== -1) {
      const after = path.slice(glReleaseDownloadIdx + "/-/releases/".length).replace(/^\/+/, "");
      if (after && !after.startsWith("permalink/")) {
        tag = after;
      }
    }
    const cleanReleaseUrl = isBitbucketHost(host)
      ? `https://bitbucket.org/${repoSlug}/downloads`
      : tag
        ? isGitLabHost(host)
          ? `https://${host}/${repoSlug}/-/releases/${tag}`
          : `https://${host}/${repoSlug}/releases/tag/${tag}`
        : isGitLabHost(host)
          ? `https://${host}/${repoSlug}/-/releases`
          : `https://${host}/${repoSlug}/releases`;

    const cmds: ParsedGitCommand[] = [];
    if (tag && repoSlug) {
      const archiveUrl = isGitLabHost(host)
        ? `https://${host}/${repoSlug}/-/archive/${tag}/${repoSlug.split("/").pop()}-${tag}.tar.gz`
        : isBitbucketHost(host)
          ? `https://bitbucket.org/${repoSlug}/get/${tag}.tar.gz`
          : host === "github.com" || host === "www.github.com"
            ? `https://github.com/${repoSlug}/archive/refs/tags/${tag}.tar.gz`
            : `https://${host}/${repoSlug}/archive/${tag}.tar.gz`;
      const arcName = `${repoSlug.split("/").pop() || "repo"}-${tag}.tar.gz`;
      cmds.push(
        { label: `curl 下载版本源码包 (${tag})`, code: `curl -fL -o "${arcName}" "${proxyPrefix}${archiveUrl}"` },
        { label: `wget 下载版本源码包 (${tag})`, code: `wget -O "${arcName}" "${proxyPrefix}${archiveUrl}"` },
      );
    } else if (repoSlug && (host === "github.com" || host === "www.github.com")) {
      const apiUrl = `https://api.github.com/repos/${repoSlug}/releases/latest`;
      cmds.push({
        label: "查询 Latest Release 元数据 API",
        code: `curl -fsSL "${proxyPrefix}${apiUrl}"`,
      });
    } else if (repoSlug && isBitbucketHost(host)) {
      const apiUrl = `https://api.bitbucket.org/2.0/repositories/${repoSlug}/downloads`;
      cmds.push({
        label: "查询 Bitbucket Downloads 文件列表 API",
        code: `curl -fsSL "${proxyPrefix}${apiUrl}"`,
      });
    }

    return {
      kind: "release_page",
      badge: tag ? `Release 版本 (${tag})` : isBitbucketHost(host) ? "Downloads 发布页" : "Release 发布页面",
      description: "正在或可解析该 Release 包含的可下载资产文件，点击下方资产可直接复制对应 curl / wget 命令。",
      canonicalUrl: cleanReleaseUrl,
      upstreamOrigin: buildGitForgeOrigin(host),
      upstreamHost: host,
      repoSlug,
      filename: tag ? `${tag}.tar.gz` : "release.tar.gz",
      releaseTag: tag,
      releasePageUrl: cleanReleaseUrl,
      commands: cmds,
    };
  }

  // 5. Blob webpage link -> convert automatically to Raw URL
  let rawConvertedUrl: string | null = null;
  if ((host === "github.com" || host === "www.github.com") && parts.length >= 5 && parts[2] === "blob") {
    const refAndPath = parts.slice(3).join("/");
    rawConvertedUrl = `https://raw.githubusercontent.com/${parts[0]}/${parts[1]}/${refAndPath}`;
  } else if (isGitLabHost(host) && path.includes("/-/blob/")) {
    rawConvertedUrl = `https://${host}${path.replace("/-/blob/", "/-/raw/")}${u.search}`;
  } else if (isBitbucketHost(host) && parts.length >= 5 && parts[2] === "src") {
    rawConvertedUrl = `https://bitbucket.org/${parts[0]}/${parts[1]}/raw/${parts.slice(3).join("/")}`;
  } else if (host === "git.sr.ht" && parts.length >= 6 && parts[2] === "tree" && parts[4] === "item") {
    rawConvertedUrl = `https://git.sr.ht/${parts[0]}/${parts[1]}/blob/${parts[3]}/${parts.slice(5).join("/")}`;
  } else if (isCGitHost(host) && path.includes("/tree/")) {
    rawConvertedUrl = `https://${host}${path.replace("/tree/", "/plain/")}${u.search}`;
  } else if (parts.length >= 5 && parts[2] === "src" && (parts[3] === "branch" || parts[3] === "tag")) {
    rawConvertedUrl = `https://${host}/${parts[0]}/${parts[1]}/raw/${parts.slice(3).join("/")}`;
  }

  const isRawHost =
    host === "raw.githubusercontent.com" ||
    path.includes("/-/raw/") ||
    (host === "git.sr.ht" && parts.length >= 5 && parts[2] === "blob") ||
    (isCGitHost(host) && path.includes("/plain/")) ||
    (isBitbucketHost(host) && parts.length >= 5 && parts[2] === "raw") ||
    (parts.length >= 4 && (parts[2] === "raw" || parts[2] === "blame") && !isCGitHost(host));

  if (rawConvertedUrl || isRawHost) {
    const targetRaw = rawConvertedUrl ?? u.toString();
    const proxied = `${proxyPrefix}${targetRaw}`;
    const fname = filenameFromPath(new URL(targetRaw).pathname, "file");
    const isScript = SCRIPT_EXT_RE.test(fname);
    const cmds: ParsedGitCommand[] = [
      { label: rawConvertedUrl ? "文件加速直链（已自动将 Blob 页转为 Raw）" : "文件加速直链", code: proxied },
      { label: "curl 下载到本地", code: `curl -fL -o "${fname}" "${proxied}"` },
      { label: "wget 下载到本地", code: `wget -O "${fname}" "${proxied}"` },
    ];
    if (isScript) {
      if (/\.ps1$|\.psm1$/i.test(fname)) {
        cmds.push({
          label: "PowerShell 加速执行（自动改写脚本内链接）",
          code: `irm "${proxied}" | iex`,
        });
      } else {
        cmds.push({
          label: "Shell 一键执行（自动改写脚本内 Git 链接，加 ?raw=1 可关闭）",
          code: `curl -fsSL "${proxied}" | bash`,
        });
      }
    }
    return {
      kind: isScript ? "script_file" : rawConvertedUrl ? "blob_file" : "raw_file",
      badge: isScript ? "安装脚本 (.sh / .ps1)" : rawConvertedUrl ? "源码文件 (Blob -> Raw)" : "Raw 原始文件",
      description: rawConvertedUrl
        ? "检测到网页 Blob 预览地址，已自动转换为可下载的 Raw 原始文件直链。"
        : isScript
          ? "检测到安装脚本：代理会自动改写脚本内部的仓库/Raw 链接；如需原始未改写内容请拼接 ?raw=1。"
          : "已生成直接加速下载地址与 curl / wget 下载命令。",
      canonicalUrl: targetRaw,
      upstreamOrigin: buildGitForgeOrigin(host),
      upstreamHost: host,
      repoSlug,
      filename: fname,
      transformedFromBlob: Boolean(rawConvertedUrl),
      commands: cmds,
    };
  }

  // 6. Archive / Codeload / Direct binary downloads
  const isArchiveOrBinary =
    host === "codeload.github.com" ||
    path.includes("/archive/") ||
    path.includes("/-/archive/") ||
    path.includes("/snapshot/") ||
    (isBitbucketHost(host) && path.includes("/get/")) ||
    ARCHIVE_OR_BIN_EXT_RE.test(path);

  if (isArchiveOrBinary) {
    const fname = filenameFromPath(path, `${repoSlug.split("/").pop() || "archive"}.tar.gz`);
    const proxied = `${proxyPrefix}${u.toString()}`;
    return {
      kind: "file",
      badge: "归档包 / 文件直链",
      description: "已识别为源码压缩包或直接文件地址，支持流式传输与断点续传。",
      canonicalUrl: u.toString(),
      upstreamOrigin: buildGitForgeOrigin(host),
      upstreamHost: host,
      repoSlug,
      filename: fname,
      commands: [
        { label: "文件加速直链", code: proxied },
        { label: "curl 下载命令（支持断点续传）", code: `curl -fL -C - -o "${fname}" "${proxied}"` },
        { label: "wget 下载命令（支持断点续传）", code: `wget -c -O "${fname}" "${proxied}"` },
      ],
    };
  }

  // 7. Default: Repository / Clone workflow (user/repo, https://host/user/repo, .git)
  const origin = buildGitForgeOrigin(host);
  const cleanRepoPath = repoSlug || cleanTrimmedPath.replace(/\.git$/i, "");
  const shortName = cleanRepoPath.split("/").pop() || "repo";

  let cloneTarget = `${origin}/${cleanRepoPath}.git`;
  let archiveUrl = `${origin}/${cleanRepoPath}/archive/HEAD.tar.gz`;

  if (isGitLabHost(host)) {
    archiveUrl = `${origin}/${cleanRepoPath}/-/archive/HEAD/${shortName}-HEAD.tar.gz`;
  } else if (isBitbucketHost(host)) {
    archiveUrl = `${origin}/${cleanRepoPath}/get/HEAD.tar.gz`;
  } else if (host === "git.sr.ht") {
    cloneTarget = `${origin}/${cleanRepoPath}`;
    archiveUrl = `${origin}/${cleanRepoPath}/archive/HEAD.tar.gz`;
  } else if (host === "git.kernel.org") {
    const repoPath = cleanTrimmedPath.startsWith("pub/scm/")
      ? cleanTrimmedPath.replace(/\.git(?:\/.*)?$/i, "") + ".git"
      : `${cleanRepoPath}.git`;
    cloneTarget = `${origin}/${repoPath}`;
    archiveUrl = `${origin}/${repoPath}/snapshot/${shortName}-HEAD.tar.gz?h=master`;
  } else if (host === "git.savannah.gnu.org") {
    const repoName = cleanRepoPath.replace(/^git\//, "");
    cloneTarget = `${origin}/git/${repoName}.git`;
    archiveUrl = `${origin}/cgit/${repoName}.git/snapshot/${repoName}-HEAD.tar.gz`;
  } else if (host === "git.launchpad.net") {
    cloneTarget = `${origin}/${cleanRepoPath}`;
    archiveUrl = "";
  } else if (host === "git.code.sf.net") {
    const sfPath = cleanTrimmedPath.startsWith("p/")
      ? cleanTrimmedPath.split("/").slice(0, 3).join("/").replace(/\.git$/i, "")
      : `p/${cleanRepoPath}`;
    cloneTarget = `${origin}/${sfPath}`;
    archiveUrl = "";
  }

  const cmds: ParsedGitCommand[] = [
    { label: "Git Clone", code: `git clone ${proxyPrefix}${cloneTarget}` },
    { label: "Git 浅克隆（仅拉取最新提交，速度最快）", code: `git clone --depth=1 ${proxyPrefix}${cloneTarget}` },
    {
      label: "Git 全局加速规则（同时加速 submodule / go / cargo）",
      code: `git config --global url."${proxyPrefix}${origin}/".insteadOf "${origin}/"`,
    },
  ];
  if (archiveUrl) {
    cmds.push(
      {
        label: "curl 下载默认分支源码包",
        code: `curl -fL -o "${shortName}-HEAD.tar.gz" "${proxyPrefix}${archiveUrl}"`,
      },
      {
        label: "wget 下载默认分支源码包",
        code: `wget -O "${shortName}-HEAD.tar.gz" "${proxyPrefix}${archiveUrl}"`,
      },
    );
  }
  if (origin === "https://github.com" && cleanRepoPath.includes("/")) {
    cmds.push({
      label: "GitHub 仓库信息 API",
      code: `curl -fsSL "${proxyPrefix}https://api.github.com/repos/${cleanRepoPath}"`,
    });
  } else if (origin === "https://bitbucket.org" && cleanRepoPath.includes("/")) {
    cmds.push({
      label: "Bitbucket 仓库信息 API",
      code: `curl -fsSL "${proxyPrefix}https://api.bitbucket.org/2.0/repositories/${cleanRepoPath}"`,
    });
  }

  return {
    kind: "repo",
    badge: "Git 仓库加速",
    description: `已识别为 Git 仓库 (${quoteShellUrl(cleanRepoPath)})，提供完整克隆、浅克隆、全局规则与源码包下载命令。`,
    canonicalUrl: cloneTarget,
    upstreamOrigin: origin,
    upstreamHost: host,
    repoSlug: cleanRepoPath,
    filename: `${shortName}-HEAD.tar.gz`,
    commands: cmds,
  };
}
