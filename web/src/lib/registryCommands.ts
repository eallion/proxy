import type { DomainBinding } from "./api";

export interface RegistryCommandItem {
  label: string;
  code: string;
  multiline?: boolean;
}

const CANONICAL_EXAMPLE_IMAGES: Record<string, string> = {
  docker: "eallion/proxy:latest",
  ghcr: "open-webui/open-webui:main",
  nvcr: "nvidia/pytorch:23.10-py3",
  k8s: "pause:3.10",
  quay: "prometheus/prometheus:latest",
  mcr: "dotnet/sdk:8.0",
  ecr: "amazonlinux/amazonlinux:latest",
  gcr: "distroless/static:nonroot",
  "pkg-us": "cloudrun/container/hello:latest",
  ollama: "library/llama3.2:latest",
  glcr: "gitlab-org/gitlab-runner:alpine",
  lscr: "linuxserver/plex:latest",
  elastic: "elasticsearch/elasticsearch:8.17.0",
  cgr: "chainguard/python:latest",
};

function detectRegistryKey(d: DomainBinding | undefined): string {
  if (!d) return "docker";
  const id = d.id.toLowerCase();
  if (id in CANONICAL_EXAMPLE_IMAGES) return id;

  const up = (d.upstream ?? "").toLowerCase();
  if (up.includes("docker.io")) return "docker";
  if (up.includes("ghcr.io")) return "ghcr";
  if (up.includes("nvcr.io")) return "nvcr";
  if (up.includes("registry.k8s.io")) return "k8s";
  if (up.includes("quay.io")) return "quay";
  if (up.includes("mcr.microsoft.com")) return "mcr";
  if (up.includes("public.ecr.aws")) return "ecr";
  if (up.includes("gcr.io")) return "gcr";
  if (up.includes("pkg.dev")) return "pkg-us";
  if (up.includes("ollama.ai")) return "ollama";
  if (up.includes("registry.gitlab.com")) return "glcr";
  if (up.includes("lscr.io")) return "lscr";
  if (up.includes("docker.elastic.co")) return "elastic";
  if (up.includes("cgr.dev")) return "cgr";
  return "custom";
}

function extractUpstreamHost(d: DomainBinding): string {
  const raw = (d.upstream ?? "").trim();
  if (!raw) return "registry-1.docker.io";
  try {
    return new URL(raw).host.toLowerCase();
  } catch {
    return raw.replace(/^https?:\/\//i, "").split("/")[0]?.toLowerCase() || "registry-1.docker.io";
  }
}

export function defaultExampleImage(d: DomainBinding | undefined): string {
  const key = detectRegistryKey(d);
  return CANONICAL_EXAMPLE_IMAGES[key] ?? "library/nginx:latest";
}

export function normalizeRegistryPullPath(rawInput: string, domain: DomainBinding): string {
  let ref = rawInput.trim().replace(/^https?:\/\//, "").replace(/^\/+/, "");
  if (!ref) {
    ref = defaultExampleImage(domain);
  }
  const upstreamHost = extractUpstreamHost(domain);
  const prefixes = [upstreamHost, "docker.io", "registry-1.docker.io", domain.domain.toLowerCase()].filter(Boolean);
  for (const hostPrefix of prefixes) {
    if (ref.toLowerCase().startsWith(hostPrefix + "/")) {
      ref = ref.slice(hostPrefix.length + 1);
      break;
    }
  }
  return ref || defaultExampleImage(domain);
}

export function buildRegistryCommands(domain: DomainBinding, rawInput: string): RegistryCommandItem[] {
  const key = detectRegistryKey(domain);
  const cleanPath = normalizeRegistryPullPath(rawInput, domain);
  const proxyDomain = domain.domain;
  const upstreamHost = extractUpstreamHost(domain);
  const proxiedRef = `${proxyDomain}/${cleanPath}`;

  if (key === "k8s") {
    const officialRef = `registry.k8s.io/${cleanPath}`;
    return [
      {
        label: "kubeadm 指定镜像仓库（推荐）",
        code: `kubeadm config images pull --image-repository=${proxyDomain}\n# 初始化集群：\nkubeadm init --image-repository=${proxyDomain}`,
        multiline: true,
      },
      {
        label: "containerd (ctr) 拉取并 retag 到 k8s.io 命名空间",
        code: `sudo ctr -n=k8s.io images pull ${proxiedRef} && sudo ctr -n=k8s.io images tag ${proxiedRef} ${officialRef}`,
      },
      {
        label: "crictl 直接拉取",
        code: `sudo crictl pull ${proxiedRef}`,
      },
      {
        label: "docker pull + retag 还原并清理代理标签",
        code: `docker pull ${proxiedRef} && docker tag ${proxiedRef} ${officialRef} && docker rmi ${proxiedRef}`,
      },
    ];
  }

  if (key === "ollama") {
    const fullOllamaPath = cleanPath.includes("/") ? cleanPath : `library/${cleanPath}`;
    const ollamaProxied = `${proxyDomain}/${fullOllamaPath}`;
    const shortName = fullOllamaPath.startsWith("library/") ? fullOllamaPath.slice("library/".length) : fullOllamaPath;
    return [
      {
        label: "ollama pull 拉取模型",
        code: `ollama pull ${ollamaProxied}`,
      },
      {
        label: "ollama 拉取并重命名还原本地模型名",
        code: `ollama pull ${ollamaProxied} && ollama cp ${ollamaProxied} ${shortName} && ollama rm ${ollamaProxied}`,
      },
      {
        label: "OCI 原始 Manifest 拉取（Docker）",
        code: `docker pull ${proxiedRef}`,
      },
    ];
  }

  if (key === "docker") {
    const dockerTagTarget = cleanPath.startsWith("library/") ? cleanPath.slice("library/".length) : cleanPath;
    const ctrFullTarget = cleanPath.includes("/") ? cleanPath : `library/${cleanPath}`;
    const mirrorConfig = JSON.stringify({ "registry-mirrors": [`https://${proxyDomain}`] }, null, 2);
    return [
      {
        label: "docker pull",
        code: `docker pull ${proxiedRef}`,
      },
      {
        label: "docker pull + retag 还原并清理代理标签",
        code: `docker pull ${proxiedRef} && docker tag ${proxiedRef} ${dockerTagTarget} && docker rmi ${proxiedRef}`,
      },
      {
        label: "containerd (ctr) 拉取并 retag",
        code: `sudo ctr images pull ${proxiedRef} && sudo ctr images tag ${proxiedRef} docker.io/${ctrFullTarget}`,
      },
      {
        label: "/etc/docker/daemon.json 全局加速配置",
        code: mirrorConfig,
        multiline: true,
      },
    ];
  }

  const officialRef = `${upstreamHost}/${cleanPath}`;
  const cmds: RegistryCommandItem[] = [
    {
      label: "docker pull",
      code: `docker pull ${proxiedRef}`,
    },
    {
      label: `docker pull + retag 还原为 ${upstreamHost} 并清理`,
      code: `docker pull ${proxiedRef} && docker tag ${proxiedRef} ${officialRef} && docker rmi ${proxiedRef}`,
    },
    {
      label: "containerd (ctr) 拉取并 retag",
      code: `sudo ctr images pull ${proxiedRef} && sudo ctr images tag ${proxiedRef} ${officialRef}`,
    },
  ];

  if (key === "nvcr") {
    cmds.push({
      label: "NVIDIA NGC 认证登录（拉取受限镜像）",
      code: `docker login ${proxyDomain} -u '$oauthtoken'`,
    });
  } else if (key === "lscr" || key === "ghcr" || key === "glcr") {
    cmds.push({
      label: "Docker Compose 镜像引用",
      code: `image: ${proxiedRef}`,
    });
  } else if (key === "custom") {
    cmds.push({
      label: "Podman 拉取",
      code: `podman pull ${proxiedRef}`,
    });
  }

  return cmds;
}

export function buildHuggingFaceCommands(proxyDomain: string, rawModelInput: string): RegistryCommandItem[] {
  const cleanHf = rawModelInput.trim().replace(/^\/+/, "") || "Qwen/Qwen2.5-7B-Instruct";
  return [
    {
      label: "huggingface-cli 下载",
      code: `export HF_ENDPOINT="https://${proxyDomain}"\nexport HF_HUB_DISABLE_XET=1\nhuggingface-cli download ${cleanHf}`,
      multiline: true,
    },
    {
      label: "curl 断点续传单文件",
      code: `curl -fL -C - -o config.json "https://${proxyDomain}/${cleanHf}/resolve/main/config.json"`,
    },
    {
      label: "wget 断点续传单文件",
      code: `wget -c -O config.json "https://${proxyDomain}/${cleanHf}/resolve/main/config.json"`,
    },
  ];
}
