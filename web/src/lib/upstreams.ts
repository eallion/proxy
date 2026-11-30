import type { DomainKind } from "./api";

export interface BuiltinUpstreamOption {
  id: string;
  label: string;
  kind: DomainKind;
  upstream: string;
  host: string;
  keywords: string[];
  auth_realm?: string;
  auth_service?: string;
  default_namespace?: string;
  rewrite_scripts?: boolean;
  rewrite_lfs?: boolean;
  rewrite_xet?: boolean;
}

export const BUILTIN_UPSTREAMS: ReadonlyArray<BuiltinUpstreamOption> = [
  // OCI / Container Registries
  {
    id: "docker",
    label: "Docker Hub",
    kind: "registry",
    upstream: "https://registry-1.docker.io",
    host: "registry-1.docker.io",
    keywords: ["docker", "docker.io", "hub.docker.com", "registry-1.docker.io", "library"],
    auth_realm: "https://auth.docker.io/token",
    auth_service: "registry.docker.io",
    default_namespace: "library",
  },
  {
    id: "ghcr",
    label: "GitHub Container Registry (GHCR)",
    kind: "registry",
    upstream: "https://ghcr.io",
    host: "ghcr.io",
    keywords: ["ghcr", "ghcr.io", "github"],
    auth_realm: "https://ghcr.io/token",
    auth_service: "ghcr.io",
  },
  {
    id: "nvcr",
    label: "NVIDIA NGC Registry",
    kind: "registry",
    upstream: "https://nvcr.io",
    host: "nvcr.io",
    keywords: ["nvcr", "nvcr.io", "nvidia", "ngc"],
  },
  {
    id: "k8s",
    label: "Kubernetes Registry",
    kind: "registry",
    upstream: "https://registry.k8s.io",
    host: "registry.k8s.io",
    keywords: ["k8s", "registry.k8s.io", "kubernetes"],
  },
  {
    id: "quay",
    label: "Red Hat Quay.io",
    kind: "registry",
    upstream: "https://quay.io",
    host: "quay.io",
    keywords: ["quay", "quay.io", "redhat", "coreos"],
  },
  {
    id: "mcr",
    label: "Microsoft Artifact Registry",
    kind: "registry",
    upstream: "https://mcr.microsoft.com",
    host: "mcr.microsoft.com",
    keywords: ["mcr", "mcr.microsoft.com", "microsoft"],
  },
  {
    id: "ecr",
    label: "Amazon ECR Public",
    kind: "registry",
    upstream: "https://public.ecr.aws",
    host: "public.ecr.aws",
    keywords: ["ecr", "public.ecr.aws", "aws", "amazon"],
  },
  {
    id: "gcr",
    label: "Google Container Registry",
    kind: "registry",
    upstream: "https://gcr.io",
    host: "gcr.io",
    keywords: ["gcr", "gcr.io", "google"],
  },
  {
    id: "pkg-us",
    label: "Google Artifact Registry (US)",
    kind: "registry",
    upstream: "https://us-docker.pkg.dev",
    host: "us-docker.pkg.dev",
    keywords: ["pkg", "pkg-us", "pkg.dev", "us-docker.pkg.dev", "google"],
  },
  {
    id: "ollama",
    label: "Ollama Model Registry",
    kind: "registry",
    upstream: "https://registry.ollama.ai",
    host: "registry.ollama.ai",
    keywords: ["ollama", "registry.ollama.ai", "llm"],
    default_namespace: "library",
  },
  {
    id: "glcr",
    label: "GitLab Container Registry",
    kind: "registry",
    upstream: "https://registry.gitlab.com",
    host: "registry.gitlab.com",
    keywords: ["glcr", "registry.gitlab.com", "gitlab"],
  },
  {
    id: "lscr",
    label: "LinuxServer.io Registry",
    kind: "registry",
    upstream: "https://lscr.io",
    host: "lscr.io",
    keywords: ["lscr", "lscr.io", "linuxserver"],
  },
  {
    id: "elastic",
    label: "Elastic Docker Registry",
    kind: "registry",
    upstream: "https://docker.elastic.co",
    host: "docker.elastic.co",
    keywords: ["elastic", "docker.elastic.co"],
  },
  {
    id: "cgr",
    label: "Chainguard Registry",
    kind: "registry",
    upstream: "https://cgr.dev",
    host: "cgr.dev",
    keywords: ["cgr", "cgr.dev", "chainguard"],
  },

  // Git Hosting Platforms
  {
    id: "github",
    label: "GitHub",
    kind: "github",
    upstream: "https://github.com",
    host: "github.com",
    keywords: ["github", "github.com", "gh"],
    rewrite_scripts: true,
    rewrite_lfs: true,
  },
  {
    id: "gitlab",
    label: "GitLab",
    kind: "github",
    upstream: "https://gitlab.com",
    host: "gitlab.com",
    keywords: ["gitlab", "gitlab.com"],
    rewrite_scripts: true,
    rewrite_lfs: true,
  },
  {
    id: "bitbucket",
    label: "Bitbucket Cloud",
    kind: "github",
    upstream: "https://bitbucket.org",
    host: "bitbucket.org",
    keywords: ["bitbucket", "bitbucket.org", "atlassian"],
    rewrite_scripts: true,
    rewrite_lfs: true,
  },
  {
    id: "codeberg",
    label: "Codeberg",
    kind: "github",
    upstream: "https://codeberg.org",
    host: "codeberg.org",
    keywords: ["codeberg", "codeberg.org", "forgejo"],
    rewrite_scripts: true,
    rewrite_lfs: true,
  },
  {
    id: "gitea",
    label: "Gitea.com",
    kind: "github",
    upstream: "https://gitea.com",
    host: "gitea.com",
    keywords: ["gitea", "gitea.com"],
    rewrite_scripts: true,
    rewrite_lfs: true,
  },
  {
    id: "forgejo",
    label: "Forgejo 官方实例",
    kind: "github",
    upstream: "https://code.forgejo.org",
    host: "code.forgejo.org",
    keywords: ["forgejo", "code.forgejo.org"],
    rewrite_scripts: true,
    rewrite_lfs: true,
  },
  {
    id: "sourcehut",
    label: "SourceHut Git",
    kind: "github",
    upstream: "https://git.sr.ht",
    host: "git.sr.ht",
    keywords: ["sourcehut", "srht", "git.sr.ht", "sr.ht"],
    rewrite_scripts: true,
    rewrite_lfs: true,
  },
  {
    id: "gnome",
    label: "GNOME GitLab",
    kind: "github",
    upstream: "https://gitlab.gnome.org",
    host: "gitlab.gnome.org",
    keywords: ["gnome", "gitlab.gnome.org"],
    rewrite_scripts: true,
    rewrite_lfs: true,
  },
  {
    id: "kde",
    label: "KDE Invent",
    kind: "github",
    upstream: "https://invent.kde.org",
    host: "invent.kde.org",
    keywords: ["kde", "invent.kde.org"],
    rewrite_scripts: true,
    rewrite_lfs: true,
  },
  {
    id: "debian",
    label: "Debian Salsa GitLab",
    kind: "github",
    upstream: "https://salsa.debian.org",
    host: "salsa.debian.org",
    keywords: ["debian", "salsa", "salsa.debian.org"],
    rewrite_scripts: true,
    rewrite_lfs: true,
  },
  {
    id: "fedora",
    label: "Fedora Forge",
    kind: "github",
    upstream: "https://forge.fedoraproject.org",
    host: "forge.fedoraproject.org",
    keywords: ["fedora", "forge.fedoraproject.org"],
    rewrite_scripts: true,
    rewrite_lfs: true,
  },
  {
    id: "kernel",
    label: "Linux Kernel Git",
    kind: "github",
    upstream: "https://git.kernel.org",
    host: "git.kernel.org",
    keywords: ["kernel", "git.kernel.org", "linux"],
  },
  {
    id: "gnu",
    label: "GNU Savannah Git",
    kind: "github",
    upstream: "https://git.savannah.gnu.org",
    host: "git.savannah.gnu.org",
    keywords: ["gnu", "savannah", "git.savannah.gnu.org"],
  },
  {
    id: "launchpad",
    label: "Canonical Launchpad Git",
    kind: "github",
    upstream: "https://git.launchpad.net",
    host: "git.launchpad.net",
    keywords: ["launchpad", "git.launchpad.net", "ubuntu"],
  },
  {
    id: "sourceforge",
    label: "SourceForge Git",
    kind: "github",
    upstream: "https://git.code.sf.net",
    host: "git.code.sf.net",
    keywords: ["sourceforge", "sf", "git.code.sf.net"],
  },

  // AI Model Hubs
  {
    id: "huggingface",
    label: "Hugging Face Hub",
    kind: "huggingface",
    upstream: "https://huggingface.co",
    host: "huggingface.co",
    keywords: ["hf", "huggingface", "huggingface.co", "model", "ai"],
    rewrite_xet: true,
  },
];

export const KIND_BADGE_LABEL: Record<DomainKind, string> = {
  registry: "容器镜像",
  github: "Git 服务",
  huggingface: "Hugging Face",
};

const PLATFORM_SHORT_NAMES: Record<string, string> = {
  docker: "Docker Hub",
  ghcr: "GHCR",
  nvcr: "NVIDIA NGC",
  k8s: "Kubernetes",
  quay: "Quay.io",
  mcr: "Microsoft MCR",
  ecr: "Amazon ECR",
  gcr: "Google GCR",
  "pkg-us": "Artifact Registry",
  ollama: "Ollama",
  glcr: "GitLab Registry",
  lscr: "LinuxServer",
  elastic: "Elastic",
  cgr: "Chainguard",
  github: "GitHub",
  gitlab: "GitLab",
  bitbucket: "Bitbucket",
  codeberg: "Codeberg",
  gitea: "Gitea",
  forgejo: "Forgejo",
  sourcehut: "SourceHut",
  gnome: "GNOME GitLab",
  kde: "KDE Invent",
  debian: "Debian Salsa",
  fedora: "Fedora Forge",
  kernel: "Kernel.org",
  gnu: "GNU Savannah",
  launchpad: "Launchpad",
  sourceforge: "SourceForge",
  huggingface: "Hugging Face",
};

/**
 * Returns the canonical short platform name for a domain binding (e.g. "GitLab", "Codeberg", "Kubernetes"),
 * matching by upstream host first so custom IDs like "gitlab-eallion-com" still display cleanly as "GitLab".
 */
export function getPlatformDisplayName(binding: { id: string; upstream?: string; kind: DomainKind }): string {
  const rawUp = (binding.upstream ?? "").trim().toLowerCase();
  if (rawUp) {
    try {
      const host = new URL(rawUp.startsWith("http") ? rawUp : `https://${rawUp}`).hostname.toLowerCase();
      const matchedByHost = BUILTIN_UPSTREAMS.find(
        (b) => b.host.toLowerCase() === host && (binding.kind !== "registry" || b.kind === "registry"),
      ) ?? BUILTIN_UPSTREAMS.find((b) => b.host.toLowerCase() === host);
      if (matchedByHost) {
        return PLATFORM_SHORT_NAMES[matchedByHost.id] ?? matchedByHost.label;
      }
      return host;
    } catch {
      // fall through
    }
  }
  const cleanId = binding.id.trim().toLowerCase();
  if (cleanId in PLATFORM_SHORT_NAMES) {
    return PLATFORM_SHORT_NAMES[cleanId];
  }
  if (binding.kind === "github") return "GitHub";
  if (binding.kind === "huggingface") return "Hugging Face";
  return binding.id;
}

/**
 * Search and rank built-in upstreams by query, preferring items matching the current kind when unfiltered.
 */
export function filterBuiltinUpstreams(query: string, preferredKind: DomainKind): BuiltinUpstreamOption[] {
  const q = query.trim().toLowerCase();
  const baseSorted = [...BUILTIN_UPSTREAMS].sort((a, b) => {
    const ak = a.kind === preferredKind ? 0 : 1;
    const bk = b.kind === preferredKind ? 0 : 1;
    return ak - bk;
  });

  if (!q) {
    return baseSorted;
  }

  const stripped = q.replace(/^https?:\/\//, "").replace(/\/+$/, "");
  const scored: Array<{ item: BuiltinUpstreamOption; score: number }> = [];

  for (const item of baseSorted) {
    const id = item.id.toLowerCase();
    const host = item.host.toLowerCase();
    const label = item.label.toLowerCase();
    const upstream = item.upstream.toLowerCase();

    let score = 0;
    if (host === stripped || upstream === q || id === stripped) {
      score = 100;
    } else if (host.startsWith(stripped) || id.startsWith(stripped)) {
      score = 80;
    } else if (item.keywords.some((kw) => kw === stripped || kw.startsWith(stripped))) {
      score = 70;
    } else if (
      host.includes(stripped) ||
      label.includes(q) ||
      upstream.includes(q) ||
      item.keywords.some((kw) => kw.includes(stripped))
    ) {
      score = 50;
    }

    if (score > 0) {
      if (item.kind === preferredKind) score += 5;
      scored.push({ item, score });
    }
  }

  scored.sort((a, b) => b.score - a.score);
  return scored.map((s) => s.item);
}

/**
 * Normalizes a custom or selected upstream URL, automatically completing https:// when scheme is omitted.
 */
export function normalizeUpstreamUrlInput(raw: string): { normalized: string; error: string } {
  const trimmed = raw.trim().replace(/\/+$/, "");
  if (!trimmed) {
    return { normalized: "", error: "" };
  }
  if (/\s/.test(trimmed)) {
    return { normalized: trimmed, error: "上游目标 URL 不能包含空格" };
  }

  // Reject unsupported explicit schemes before auto-prepending https://
  const schemeMatch = trimmed.match(/^([a-z][a-z0-9+.-]*):\/\//i);
  if (schemeMatch && schemeMatch[1].toLowerCase() !== "http" && schemeMatch[1].toLowerCase() !== "https") {
    return { normalized: trimmed, error: `不支持的协议 ${schemeMatch[1]}://，仅支持 https:// 或 http://` };
  }

  let candidate = trimmed;
  if (!schemeMatch) {
    const lowerHost = trimmed.toLowerCase();
    const known = BUILTIN_UPSTREAMS.find(
      (b) => b.host === lowerHost || b.id === lowerHost || b.keywords.includes(lowerHost),
    );
    candidate = known ? known.upstream : `https://${trimmed}`;
  }

  try {
    const parsed = new URL(candidate);
    if (!parsed.hostname || (!parsed.hostname.includes(".") && parsed.hostname !== "localhost")) {
      return { normalized: trimmed, error: "请输入有效域名或地址，例如 https://quay.io" };
    }
    return { normalized: candidate.replace(/\/+$/, ""), error: "" };
  } catch {
    return { normalized: trimmed, error: "上游目标 URL 格式无效，例如 https://quay.io" };
  }
}

export interface CustomProtocolSuggestion {
  protocol: "https" | "http";
  url: string;
  description: string;
}

/**
 * Generates https:// and http:// completion candidates for a user-typed host or URL.
 */
export function buildCustomProtocolSuggestions(
  raw: string,
  allowBareSingleLabel = false,
): CustomProtocolSuggestion[] {
  const trimmed = raw.trim().replace(/\/+$/, "");
  if (!trimmed || /\s/.test(trimmed)) return [];

  const schemeMatch = trimmed.match(/^([a-z][a-z0-9+.-]*):\/\/(.*)$/i);
  if (schemeMatch && schemeMatch[1].toLowerCase() !== "http" && schemeMatch[1].toLowerCase() !== "https") {
    return [];
  }

  const hostPart = (schemeMatch ? schemeMatch[2] : trimmed).replace(/^\/+/, "");
  if (!hostPart) return [];

  const looksLikeHost =
    hostPart.includes(".") || hostPart.includes(":") || hostPart.toLowerCase() === "localhost";
  if (!looksLikeHost && !allowBareSingleLabel && !schemeMatch) {
    return [];
  }

  const httpsUrl = `https://${hostPart}`;
  const httpUrl = `http://${hostPart}`;

  // Avoid duplicating options if an exact built-in upstream already exists with the same https URL.
  const hasExactBuiltin = BUILTIN_UPSTREAMS.some((b) => b.upstream.toLowerCase() === httpsUrl.toLowerCase());
  const out: CustomProtocolSuggestion[] = [];
  if (!hasExactBuiltin) {
    out.push({
      protocol: "https",
      url: httpsUrl,
      description: "补全为 HTTPS 自定义上游（推荐）",
    });
  }
  out.push({
    protocol: "http",
    url: httpUrl,
    description: "补全为 HTTP 自定义上游（适用于内网非 TLS 服务）",
  });
  return out;
}
