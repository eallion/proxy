import type {
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
} from "@simplewebauthn/browser";

export type DomainKind = "registry" | "github" | "huggingface";
export type GlobalAccessMode = "any" | "public" | "internal" | "direct" | "cf_dns" | "cf_tunnel";
export type AccessMode = "inherit" | GlobalAccessMode;
export type ACLMode = "disabled" | "allowlist" | "blocklist";

export interface DomainBinding {
  id: string;
  domain: string;
  kind: DomainKind;
  upstream?: string;
  auth_realm?: string;
  auth_service?: string;
  default_namespace?: string;
  enabled: boolean;
  pinned?: boolean;
  access_mode: AccessMode;
  rewrite_scripts?: boolean;
  rewrite_lfs?: boolean;
  rewrite_xet?: boolean;
  notes?: string;
}

export interface PasskeyRecord {
  id: string;
  name: string;
  created_at: string;
}

export interface PanelUser {
  username: string;
  cf_access_email?: string;
  totp_enabled?: boolean;
  passkeys?: PasskeyRecord[];
}

export interface AuthStatusResponse {
  authenticated: boolean;
  panel_domain: string;
  username?: string;
  cf_access_email?: string;
  auth_via?: string;
  detected_cf_email?: string;
  turnstile_enabled: boolean;
  turnstile_site_key?: string;
  cf_access_enabled: boolean;
  cf_access_ready?: boolean;
  cf_access_unbound?: boolean;
  passkey_available?: boolean;
}

export interface StatsSnapshot {
  total_requests: number;
  proxy_requests: number;
  blocked_acl: number;
  rate_limited: number;
  upstream_error: number;
  active_connections: number;
}

export interface OverviewResponse {
  panel_domain: string;
  client_ip: string;
  ingress_channel: GlobalAccessMode;
  authenticated: boolean;
  username: string;
  cf_access_email?: string;
  auth_via: string;
  detected_cf_email?: string;
  totp_enabled?: boolean;
  passkeys?: PasskeyRecord[];
  stats: StatsSnapshot;
  domains: DomainBinding[];
  global_access_mode: GlobalAccessMode;
  rate_limit: boolean;
  connection_limit: boolean;
  download_limit: boolean;
  ip_acl_mode: ACLMode;
  repo_acl_mode: ACLMode;
  config_persisted: boolean;
}

export interface ProxyConfig {
  server: {
    listen: string;
    read_timeout: string;
    idle_timeout: string;
    trusted_proxies: string[];
    internal_cidrs: string[];
  };
  panel: {
    domain: string;
    extra_domains: string[];
    users: PanelUser[];
    turnstile: {
      site_key?: string;
      secret_key?: string;
    };
    cf_access: {
      enabled: boolean;
      team_domain?: string;
      aud?: string;
    };
  };
  upstream: {
    proxy: string;
    timeout: string;
    token_cache_ttl: string;
    docker_hub: {
      username: string;
      password: string;
    };
  };
  domains: DomainBinding[];
  security: {
    access_mode: GlobalAccessMode;
    rate_limit: {
      enabled: boolean;
      requests_per_second: number;
      burst: number;
      exempt_cidrs: string[];
    };
    connection_limit: {
      enabled: boolean;
      max_concurrent_total: number;
      max_concurrent_per_ip: number;
    };
    download_limit: {
      enabled: boolean;
      global_rate_kbps: number;
      per_ip_rate_kbps: number;
    };
    ip_acl: {
      mode: ACLMode;
      allow_cidrs: string[];
      block_cidrs: string[];
    };
    repo_acl: {
      mode: ACLMode;
      allow_patterns: string[];
      block_patterns: string[];
    };
  };
}

export interface ConfigResponse {
  config: ProxyConfig;
  has_docker_hub_pwd: boolean;
  has_turnstile_secret: boolean;
  turnstile_active: boolean;
  config_path: string;
}

export interface GitReleaseAsset {
  name: string;
  size?: number;
  download_count?: number;
  download_url: string;
  content_type?: string;
}

export interface GitReleaseSummary {
  tag_name: string;
  name?: string;
  published_at?: string;
  prerelease?: boolean;
}

export interface GitReleaseInspectResult {
  platform: string;
  repo: string;
  tag_name: string;
  name?: string;
  published_at?: string;
  html_url?: string;
  releases: GitReleaseSummary[];
  assets: GitReleaseAsset[];
  source_archives: GitReleaseAsset[];
}

export type DNSBadgeCategory = "cf_tunnel" | "cf_edge" | "internal" | "public";

export interface DNSBadge {
  category: DNSBadgeCategory;
  label: string;
  ips: string[];
}

export interface DomainDNSResult {
  domain: string;
  cname?: string;
  status: "ok" | "nxdomain" | "error" | "placeholder";
  error?: string;
  ips?: string[];
  badges: DNSBadge[];
}

export interface DomainsDNSResponse {
  checked_at: string;
  results: Record<string, DomainDNSResult>;
}

async function apiRequest<T>(path: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers);
  if (init?.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  const resp = await fetch(path, {
    ...init,
    credentials: "same-origin",
    headers,
  });

  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    const msg = typeof data?.error === "string" ? data.error : `HTTP ${resp.status}`;
    const err = new Error(msg) as Error & { status?: number };
    err.status = resp.status;
    throw err;
  }
  return data as T;
}

async function apiTextDownload(path: string, fallbackFilename: string): Promise<{ text: string; filename: string }> {
  const resp = await fetch(path, {
    credentials: "same-origin",
  });
  if (!resp.ok) {
    const data = await resp.json().catch(() => ({}));
    const msg = typeof data?.error === "string" ? data.error : `HTTP ${resp.status}`;
    const err = new Error(msg) as Error & { status?: number };
    err.status = resp.status;
    throw err;
  }
  const text = await resp.text();
  const cd = resp.headers.get("Content-Disposition") ?? "";
  const match = cd.match(/filename="?([^";]+)"?/i);
  return {
    text,
    filename: match?.[1] || fallbackFilename,
  };
}

export const api = {
  authStatus: () => apiRequest<AuthStatusResponse>("/api/auth/status"),
  login: (payload: { username: string; password: string; totp_code?: string; turnstile_token?: string }) =>
    apiRequest<{
      authenticated: boolean;
      requires_2fa?: boolean;
      mfa_token?: string;
      username?: string;
      cf_access_email?: string;
    }>("/api/auth/login", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  login2FA: (payload: { mfa_token: string; code: string }) =>
    apiRequest<{ authenticated: boolean; username: string; cf_access_email?: string }>("/api/auth/login/2fa", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  cfLogin: () =>
    apiRequest<{ authenticated: boolean; username: string; cf_access_email?: string }>("/api/auth/cf-login", {
      method: "POST",
    }),
  logout: () =>
    apiRequest<{ ok: boolean }>("/api/auth/logout", {
      method: "POST",
    }),
  setup2FA: () =>
    apiRequest<{ secret: string; otpauth_uri: string; setup_token: string }>("/api/auth/2fa/setup", {
      method: "POST",
    }),
  enable2FA: (payload: { setup_token: string; code: string }) =>
    apiRequest<{ totp_enabled: boolean }>("/api/auth/2fa/enable", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  disable2FA: (payload: { current_password: string; code: string }) =>
    apiRequest<{ totp_enabled: boolean }>("/api/auth/2fa/disable", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  beginPasskeyReg: () =>
    apiRequest<{ challenge_id: string; publicKey: PublicKeyCredentialCreationOptionsJSON }>(
      "/api/users/me/passkeys/begin",
      { method: "POST" },
    ),
  finishPasskeyReg: (challengeId: string, name: string, attestationResponse: unknown) =>
    apiRequest<{ passkey: PasskeyRecord; passkeys: PasskeyRecord[] }>(
      `/api/users/me/passkeys/finish?challenge_id=${encodeURIComponent(challengeId)}&name=${encodeURIComponent(name)}`,
      {
        method: "POST",
        body: JSON.stringify(attestationResponse),
      },
    ),
  deletePasskey: (id: string) =>
    apiRequest<{ passkeys: PasskeyRecord[] }>(`/api/users/me/passkeys/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),
  beginPasskeyLogin: () =>
    apiRequest<{ challenge_id: string; publicKey: PublicKeyCredentialRequestOptionsJSON }>("/api/auth/passkey/begin", {
      method: "POST",
    }),
  finishPasskeyLogin: (challengeId: string, assertionResponse: unknown) =>
    apiRequest<{ authenticated: boolean; username: string; cf_access_email?: string }>(
      `/api/auth/passkey/finish?challenge_id=${encodeURIComponent(challengeId)}`,
      {
        method: "POST",
        body: JSON.stringify(assertionResponse),
      },
    ),
  overview: () => apiRequest<OverviewResponse>("/api/overview"),
  getConfig: () => apiRequest<ConfigResponse>("/api/config"),
  putConfig: (payload: { config: ProxyConfig; clear_docker_hub_pwd?: boolean }) =>
    apiRequest<{ config: ProxyConfig }>("/api/config", {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  updatePanel: (payload: { domain?: string; cf_access?: ProxyConfig["panel"]["cf_access"] }) =>
    apiRequest<{ panel: ProxyConfig["panel"] }>("/api/panel", {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  addDomain: (binding: DomainBinding) =>
    apiRequest<{ domains: DomainBinding[] }>("/api/domains", {
      method: "POST",
      body: JSON.stringify(binding),
    }),
  updateDomain: (id: string, binding: DomainBinding) =>
    apiRequest<{ domains: DomainBinding[] }>(`/api/domains/${encodeURIComponent(id)}`, {
      method: "PUT",
      body: JSON.stringify(binding),
    }),
  deleteDomain: (id: string) =>
    apiRequest<{ domains: DomainBinding[] }>(`/api/domains/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),
  exportDomains: (params: {
    mode: "domains" | "full";
    format: "txt" | "json" | "yaml";
    include_examples: boolean;
    only_enabled: boolean;
    order?: string[];
  }) => {
    const q = new URLSearchParams({
      mode: params.mode,
      format: params.format,
      include_examples: params.include_examples ? "true" : "false",
      only_enabled: params.only_enabled ? "true" : "false",
    });
    if (params.order && params.order.length > 0) {
      q.set("order", params.order.join(","));
    }
    return apiTextDownload(`/api/domains/export?${q.toString()}`, `hub-proxy-domains.${params.format}`);
  },
  exportConfig: (params: { scope: "settings" | "backup"; format: "yaml" | "json" }) => {
    const q = new URLSearchParams({
      scope: params.scope,
      format: params.format,
    });
    return apiTextDownload(`/api/config/export?${q.toString()}`, `hub-proxy-${params.scope}.${params.format}`);
  },
  domainsDNS: (refresh = false) =>
    apiRequest<DomainsDNSResponse>(`/api/domains/dns${refresh ? "?refresh=1" : ""}`),
  restoreConfig: (content: string) =>
    apiRequest<{ config: ProxyConfig; users_preserved: boolean; domains_count: number }>("/api/config/restore", {
      method: "POST",
      body: JSON.stringify({ content }),
    }),
  inspectGitRelease: (payload: { url: string; upstream?: string; tag?: string }) => {
    const params = new URLSearchParams({ url: payload.url });
    if (payload.upstream) params.set("upstream", payload.upstream);
    if (payload.tag) params.set("tag", payload.tag);
    return apiRequest<GitReleaseInspectResult>(`/api/git/release?${params.toString()}`);
  },
  updateSecurity: (payload: {
    security: ProxyConfig["security"];
    trusted_proxies?: string[];
    internal_cidrs?: string[];
  }) =>
    apiRequest<{ security: ProxyConfig["security"] }>("/api/security", {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  changePassword: (current_password: string, new_password: string) =>
    apiRequest<{ ok: boolean }>("/api/auth/password", {
      method: "POST",
      body: JSON.stringify({ current_password, new_password }),
    }),
  addUser: (payload: { username: string; password: string; cf_access_email?: string }) =>
    apiRequest<{ users: PanelUser[] }>("/api/users", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateUser: (
    username: string,
    payload: {
      new_username?: string;
      new_password?: string;
      cf_access_email?: string;
      clear_cf_access_email?: boolean;
    },
  ) =>
    apiRequest<{ users: PanelUser[] }>(`/api/users/${encodeURIComponent(username)}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  deleteUser: (username: string) =>
    apiRequest<{ users: PanelUser[] }>(`/api/users/${encodeURIComponent(username)}`, {
      method: "DELETE",
    }),
};
