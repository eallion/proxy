import { Cloud, Globe, HardDrives, Package } from "@phosphor-icons/react";
import type { DNSBadge, DomainKind } from "../lib/api";

type BrandKey =
  | "docker"
  | "github"
  | "nvidia"
  | "kubernetes"
  | "redhat"
  | "googlecloud"
  | "ollama"
  | "gitlab"
  | "linuxserver"
  | "elastic"
  | "chainguard"
  | "bitbucket"
  | "codeberg"
  | "gitea"
  | "forgejo"
  | "sourcehut"
  | "gnome"
  | "kdeplasma"
  | "debian"
  | "fedora"
  | "linux"
  | "gnu"
  | "launchpad"
  | "sourceforge"
  | "huggingface"
  | "fallback_mcr"
  | "fallback_ecr"
  | "fallback_registry"
  | "fallback_git";

// Full static class string literals required by Tailwind CSS v4 scanner for @iconify/tailwind4.
const ICONIFY_SERVICE_META: Record<
  Exclude<BrandKey, "fallback_mcr" | "fallback_ecr" | "fallback_registry" | "fallback_git">,
  { className: string; title: string }
> = {
  docker: { className: "icon-[simple-icons--docker] text-[#2496ED]", title: "Docker" },
  github: { className: "icon-[simple-icons--github] text-kumo-default", title: "GitHub" },
  nvidia: { className: "icon-[simple-icons--nvidia] text-[#76B900]", title: "NVIDIA NGC" },
  kubernetes: { className: "icon-[simple-icons--kubernetes] text-[#326CE5]", title: "Kubernetes" },
  redhat: { className: "icon-[simple-icons--redhat] text-[#EE0000]", title: "Red Hat Quay" },
  googlecloud: { className: "icon-[simple-icons--googlecloud] text-[#4285F4]", title: "Google Cloud" },
  ollama: { className: "icon-[simple-icons--ollama] text-kumo-default", title: "Ollama" },
  gitlab: { className: "icon-[simple-icons--gitlab] text-[#FC6D26]", title: "GitLab" },
  linuxserver: { className: "icon-[simple-icons--linuxserver] text-[#D72638]", title: "LinuxServer.io" },
  elastic: { className: "icon-[simple-icons--elastic] text-[#005571] dark:text-[#24A8D8]", title: "Elastic" },
  chainguard: { className: "icon-[simple-icons--chainguard] text-[#3443F4]", title: "Chainguard" },
  bitbucket: { className: "icon-[simple-icons--bitbucket] text-[#0052CC]", title: "Bitbucket" },
  codeberg: { className: "icon-[simple-icons--codeberg] text-[#2185D0]", title: "Codeberg" },
  gitea: { className: "icon-[simple-icons--gitea] text-[#609926]", title: "Gitea" },
  forgejo: { className: "icon-[simple-icons--forgejo] text-[#FB923C]", title: "Forgejo" },
  sourcehut: { className: "icon-[simple-icons--sourcehut] text-kumo-default", title: "SourceHut" },
  gnome: { className: "icon-[simple-icons--gnome] text-[#4A86CF]", title: "GNOME GitLab" },
  kdeplasma: { className: "icon-[simple-icons--kdeplasma] text-[#1D99F3]", title: "KDE Invent" },
  debian: { className: "icon-[simple-icons--debian] text-[#A81D33]", title: "Debian Salsa" },
  fedora: { className: "icon-[simple-icons--fedora] text-[#51A2DA]", title: "Fedora Forge" },
  linux: { className: "icon-[simple-icons--linux] text-kumo-default", title: "Linux Kernel" },
  gnu: { className: "icon-[simple-icons--gnu] text-kumo-default", title: "GNU Savannah" },
  launchpad: { className: "icon-[simple-icons--launchpad] text-[#F18F01]", title: "Launchpad" },
  sourceforge: { className: "icon-[simple-icons--sourceforge] text-[#FF6600]", title: "SourceForge" },
  huggingface: { className: "icon-[simple-icons--huggingface] text-[#FFD21E]", title: "Hugging Face" },
};

function resolveBrandKey(id?: string, upstream?: string, kind?: DomainKind): BrandKey {
  const cleanId = (id ?? "").trim().toLowerCase();
  const up = (upstream ?? "").trim().toLowerCase();

  if (up.includes("gitlab.gnome.org") || cleanId === "gnome") return "gnome";
  if (up.includes("invent.kde.org") || cleanId === "kde") return "kdeplasma";
  if (up.includes("salsa.debian.org") || cleanId === "debian") return "debian";
  if (up.includes("forge.fedoraproject.org") || cleanId === "fedora") return "fedora";
  if (up.includes("git.kernel.org") || cleanId === "kernel") return "linux";
  if (up.includes("git.savannah.gnu.org") || cleanId === "gnu") return "gnu";
  if (up.includes("git.launchpad.net") || cleanId === "launchpad") return "launchpad";
  if (up.includes("git.code.sf.net") || cleanId === "sourceforge") return "sourceforge";
  if (up.includes("git.sr.ht") || cleanId === "sourcehut") return "sourcehut";
  if (up.includes("code.forgejo.org") || cleanId === "forgejo") return "forgejo";
  if (up.includes("codeberg.org") || cleanId === "codeberg") return "codeberg";
  if (up.includes("gitea.com") || cleanId === "gitea") return "gitea";
  if (up.includes("bitbucket.org") || cleanId === "bitbucket") return "bitbucket";
  if (up.includes("gitlab") || cleanId === "gitlab" || cleanId === "glcr") return "gitlab";
  if (up.includes("github.com") || up.includes("ghcr.io") || cleanId === "github" || cleanId === "ghcr") {
    return "github";
  }
  if (up.includes("docker.io") || cleanId === "docker") return "docker";
  if (up.includes("nvcr.io") || cleanId === "nvcr") return "nvidia";
  if (up.includes("registry.k8s.io") || cleanId === "k8s") return "kubernetes";
  if (up.includes("quay.io") || cleanId === "quay") return "redhat";
  if (up.includes("mcr.microsoft.com") || cleanId === "mcr") return "fallback_mcr";
  if (up.includes("public.ecr.aws") || cleanId === "ecr") return "fallback_ecr";
  if (up.includes("gcr.io") || up.includes("pkg.dev") || cleanId === "gcr" || cleanId === "pkg-us") {
    return "googlecloud";
  }
  if (up.includes("ollama.ai") || cleanId === "ollama") return "ollama";
  if (up.includes("lscr.io") || cleanId === "lscr") return "linuxserver";
  if (up.includes("elastic.co") || cleanId === "elastic") return "elastic";
  if (up.includes("cgr.dev") || cleanId === "cgr") return "chainguard";
  if (up.includes("huggingface.co") || kind === "huggingface" || cleanId === "huggingface") return "huggingface";

  if (kind === "github") return "fallback_git";
  return "fallback_registry";
}

interface ServiceIconProps {
  id?: string;
  upstream?: string;
  kind?: DomainKind;
  size?: number;
}

export function ServiceIcon({ id, upstream, kind, size = 15 }: ServiceIconProps) {
  const key = resolveBrandKey(id, upstream, kind);
  const style = { width: `${size}px`, height: `${size}px` };

  if (key === "fallback_mcr") {
    return <Package size={size} className="shrink-0 text-[#00A4EF]" aria-hidden="true" />;
  }
  if (key === "fallback_ecr") {
    return <Cloud size={size} className="shrink-0 text-[#FF9900]" aria-hidden="true" />;
  }
  if (key === "fallback_git") {
    return <HardDrives size={size} className="shrink-0 text-kumo-subtle" aria-hidden="true" />;
  }
  if (key === "fallback_registry") {
    return <Package size={size} className="shrink-0 text-kumo-subtle" aria-hidden="true" />;
  }

  const meta = ICONIFY_SERVICE_META[key];
  return (
    <span
      style={style}
      title={meta.title}
      aria-hidden="true"
      className={`${meta.className} inline-block shrink-0 align-middle`}
    />
  );
}

export function ProxyKindIcon({ kind, size = 13 }: { kind: DomainKind; size?: number }) {
  const style = { width: `${size}px`, height: `${size}px` };
  if (kind === "registry") {
    return (
      <span
        style={style}
        title="容器镜像 Registry"
        aria-hidden="true"
        className="icon-[simple-icons--docker] text-[#2496ED] inline-block shrink-0 align-middle"
      />
    );
  }
  if (kind === "github") {
    return (
      <span
        style={style}
        title="Git 代码托管"
        aria-hidden="true"
        className="icon-[simple-icons--git] text-[#F05032] inline-block shrink-0 align-middle"
      />
    );
  }
  return (
    <span
      style={style}
      title="Hugging Face"
      aria-hidden="true"
      className="icon-[simple-icons--huggingface] text-[#FFD21E] inline-block shrink-0 align-middle"
    />
  );
}

export function DNSAttributionIcon({ badge }: { badge: DNSBadge }) {
  const ipText = badge.ips.join(", ");
  const tooltip = ipText ? `${badge.label}: ${ipText}` : badge.label;

  if (badge.category === "cf_tunnel") {
    return (
      <span
        title={tooltip}
        aria-label={tooltip}
        className="inline-flex items-center gap-0.5 rounded border border-[#F38020]/35 bg-[#F38020]/10 px-1 py-0.5 text-[10px] font-sans font-medium text-[#F38020]"
      >
        <span className="icon-[simple-icons--cloudflare] h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        <span>Tunnel</span>
      </span>
    );
  }

  if (badge.category === "cf_edge") {
    return (
      <span
        title={tooltip}
        aria-label={tooltip}
        className="inline-flex items-center justify-center rounded border border-[#F38020]/30 bg-[#F38020]/10 p-0.5"
      >
        <span className="icon-[simple-icons--cloudflare] h-3.5 w-3.5 shrink-0 text-[#F38020]" aria-hidden="true" />
      </span>
    );
  }

  if (badge.category === "internal") {
    return (
      <span
        title={tooltip}
        aria-label={tooltip}
        className="inline-flex items-center justify-center rounded border border-emerald-500/35 bg-emerald-500/10 p-0.5 text-emerald-600 dark:text-emerald-400"
      >
        <span className="icon-[simple-icons--tailscale] h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      </span>
    );
  }

  return (
    <span
      title={tooltip}
      aria-label={tooltip}
      className="inline-flex items-center justify-center rounded border border-sky-500/35 bg-sky-500/10 p-0.5 text-sky-600 dark:text-sky-400"
    >
      <Globe size={13} aria-hidden="true" />
    </span>
  );
}
