import { useEffect, useRef, useState, type FormEvent } from "react";
import { Badge, Banner, Button, Input, Surface } from "@cloudflare/kumo";
import { Key, LockKey, ShieldCheck } from "@phosphor-icons/react";
import { startAuthentication } from "@simplewebauthn/browser";
import { ErrorBanner } from "./ErrorBanner";
import { ThemeToggle } from "./ThemeToggle";
import { api, type AuthStatusResponse } from "../lib/api";

declare global {
  interface Window {
    turnstile?: {
      render: (
        container: HTMLElement,
        options: {
          sitekey: string;
          callback?: (token: string) => void;
          "expired-callback"?: () => void;
          "error-callback"?: () => void;
        },
      ) => string;
      reset: (widgetId?: string) => void;
      remove: (widgetId?: string) => void;
    };
  }
}

interface LoginViewProps {
  authStatus: AuthStatusResponse;
  onAuthenticated: () => Promise<void>;
}

const TURNSTILE_SCRIPT_ID = "cf-turnstile-api-script";

export function LoginView({ authStatus, onAuthenticated }: LoginViewProps) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [turnstileToken, setTurnstileToken] = useState("");
  const [turnstileError, setTurnstileError] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  // 2FA TOTP challenge step state
  const [mfaToken, setMfaToken] = useState("");
  const [mfaUsername, setMfaUsername] = useState("");
  const [totpCode, setTotpCode] = useState("");

  const widgetContainerRef = useRef<HTMLDivElement | null>(null);
  const widgetIdRef = useRef<string | null>(null);

  const needTurnstile = Boolean(authStatus.turnstile_enabled && authStatus.turnstile_site_key);
  const webAuthnSupported = typeof window !== "undefined" && Boolean(window.PublicKeyCredential);
  const canPasskey = Boolean(authStatus.passkey_available && webAuthnSupported);
  const canCFAccess = Boolean(authStatus.cf_access_enabled && authStatus.cf_access_ready && !authStatus.cf_access_unbound);

  useEffect(() => {
    const siteKey = authStatus.turnstile_site_key;
    if (!needTurnstile || !siteKey || mfaToken) return;

    let cancelled = false;

    const mountWidget = () => {
      if (cancelled || !widgetContainerRef.current || !window.turnstile) return;
      if (widgetIdRef.current !== null) {
        window.turnstile.remove(widgetIdRef.current);
        widgetIdRef.current = null;
      }
      widgetIdRef.current = window.turnstile.render(widgetContainerRef.current, {
        sitekey: siteKey,
        callback: (tok: string) => {
          setTurnstileToken(tok);
          setTurnstileError("");
        },
        "expired-callback": () => {
          setTurnstileToken("");
        },
        "error-callback": () => {
          setTurnstileToken("");
          setTurnstileError("Turnstile 验证加载异常，请刷新重试");
        },
      });
    };

    if (window.turnstile) {
      mountWidget();
    } else {
      let script = document.getElementById(TURNSTILE_SCRIPT_ID) as HTMLScriptElement | null;
      if (!script) {
        script = document.createElement("script");
        script.id = TURNSTILE_SCRIPT_ID;
        script.src = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";
        script.async = true;
        script.defer = true;
        document.head.appendChild(script);
      }
      script.addEventListener("load", mountWidget);
      return () => {
        cancelled = true;
        script?.removeEventListener("load", mountWidget);
        if (widgetIdRef.current !== null && window.turnstile) {
          window.turnstile.remove(widgetIdRef.current);
          widgetIdRef.current = null;
        }
      };
    }

    return () => {
      cancelled = true;
      if (widgetIdRef.current !== null && window.turnstile) {
        window.turnstile.remove(widgetIdRef.current);
        widgetIdRef.current = null;
      }
    };
  }, [needTurnstile, authStatus.turnstile_site_key, mfaToken]);

  function resetTurnstile() {
    setTurnstileToken("");
    if (widgetIdRef.current !== null && window.turnstile) {
      window.turnstile.reset(widgetIdRef.current);
    }
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    const u = username.trim();
    if (!u || !password) {
      setError("请输入用户名与密码");
      return;
    }
    if (needTurnstile && !turnstileToken) {
      setError("请先完成 Cloudflare Turnstile 人机验证");
      return;
    }

    setSubmitting(true);
    setError("");
    try {
      const res = await api.login({
        username: u,
        password,
        turnstile_token: needTurnstile ? turnstileToken : undefined,
      });
      setPassword("");
      if (res.requires_2fa && res.mfa_token) {
        setMfaToken(res.mfa_token);
        setMfaUsername(res.username || u);
        setTotpCode("");
        return;
      }
      await onAuthenticated();
    } catch (err) {
      resetTurnstile();
      setError(err instanceof Error ? err.message : "登录失败");
    } finally {
      setSubmitting(false);
    }
  }

  async function handle2FASubmit(e: FormEvent) {
    e.preventDefault();
    const code = totpCode.trim();
    if (!code) {
      setError("请输入 6 位动态验证码");
      return;
    }

    setSubmitting(true);
    setError("");
    try {
      await api.login2FA({
        mfa_token: mfaToken,
        code,
      });
      setMfaToken("");
      setTotpCode("");
      await onAuthenticated();
    } catch (err) {
      setError(err instanceof Error ? err.message : "两步验证失败");
    } finally {
      setSubmitting(false);
    }
  }

  async function handlePasskeyLogin() {
    setSubmitting(true);
    setError("");
    try {
      const begin = await api.beginPasskeyLogin();
      const asstResp = await startAuthentication({ optionsJSON: begin.publicKey });
      await api.finishPasskeyLogin(begin.challenge_id, asstResp);
      await onAuthenticated();
    } catch (err) {
      if (err instanceof Error && (err.name === "NotAllowedError" || err.name === "AbortError")) {
        setError("已取消 Passkey 验证或没有匹配的通行密钥");
      } else {
        setError(err instanceof Error ? err.message : "Passkey 登录失败");
      }
    } finally {
      setSubmitting(false);
    }
  }

  async function handleCFLogin() {
    setSubmitting(true);
    setError("");
    try {
      await api.cfLogin();
      await onAuthenticated();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Cloudflare Access 登录失败");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="min-h-dvh flex flex-col">
      <header className="border-b border-kumo-line bg-kumo-base">
        <div className="mx-auto flex max-w-6xl items-center justify-between gap-3 px-4 py-3 sm:px-6">
          <div className="flex items-center gap-3">
            <h1 className="text-base font-semibold tracking-tight">Hub Proxy</h1>
            <Badge variant="outline" className="font-mono text-xs">
              {authStatus.panel_domain}
            </Badge>
          </div>
          <ThemeToggle />
        </div>
      </header>

      <main id="main-content" className="mx-auto flex w-full max-w-md flex-1 items-center px-4 py-10">
        <Surface className="w-full rounded-lg border border-kumo-line bg-kumo-base p-6 space-y-5">
          <div>
            <div className="flex items-center gap-2">
              <LockKey size={18} aria-hidden="true" />
              <h2 className="text-base font-semibold">{mfaToken ? "两步验证 (2FA)" : "控制台登录"}</h2>
            </div>
            {mfaToken && (
              <p className="mt-1 text-xs text-kumo-subtle">
                正在验证账号 {mfaUsername}，请输入 6 位 TOTP 动态码。
              </p>
            )}
          </div>

          {error && <ErrorBanner title="登录失败" message={error} onDismiss={() => setError("")} />}
          {turnstileError && <ErrorBanner title="验证组件异常" message={turnstileError} />}

          {!mfaToken && authStatus.cf_access_enabled && authStatus.cf_access_unbound && (
            <Banner variant="default" title="Cloudflare Access 账号未绑定">
              当前请求已通过 Cloudflare Access 校验，但该邮箱尚未绑定面板账号。请使用下方用户名密码登录后在“账号管理”页完成绑定。
            </Banner>
          )}

          {mfaToken ? (
            <form onSubmit={handle2FASubmit} className="space-y-4">
              <Input
                label="6 位两步验证码"
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value)}
                placeholder="000000"
                inputMode="numeric"
                maxLength={6}
                autoComplete="one-time-code"
                autoFocus
                required
              />
              <Button type="submit" variant="primary" disabled={submitting} className="w-full justify-center">
                {submitting ? "校验中..." : "验证并登录"}
              </Button>
              <Button
                type="button"
                variant="secondary"
                disabled={submitting}
                className="w-full justify-center"
                onClick={() => {
                  setMfaToken("");
                  setTotpCode("");
                  setError("");
                }}
              >
                返回账号密码登录
              </Button>
            </form>
          ) : (
            <form onSubmit={handleSubmit} className="space-y-4">
              <Input
                label="用户名"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="admin"
                autoComplete="username"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                autoFocus
                required
              />
              <Input
                label="密码"
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                autoComplete="current-password"
                required
              />

              {needTurnstile && (
                <div className="pt-1">
                  <div ref={widgetContainerRef} />
                </div>
              )}

              <Button type="submit" variant="primary" disabled={submitting} className="w-full justify-center">
                {submitting ? "验证中..." : "登录控制台"}
              </Button>
            </form>
          )}

          {!mfaToken && (canPasskey || canCFAccess) && (
            <div className="border-t border-kumo-line pt-4 space-y-2.5">
              {canPasskey && (
                <Button
                  type="button"
                  variant="secondary"
                  disabled={submitting}
                  onClick={() => void handlePasskeyLogin()}
                  className="w-full justify-center"
                >
                  <Key size={15} aria-hidden="true" />
                  <span>使用 Passkey 通行密钥登录</span>
                </Button>
              )}
              {canCFAccess && (
                <Button
                  type="button"
                  variant="secondary"
                  disabled={submitting}
                  onClick={handleCFLogin}
                  className="w-full justify-center"
                >
                  <ShieldCheck size={15} aria-hidden="true" />
                  <span>使用已绑定的 Cloudflare Access 登录</span>
                </Button>
              )}
            </div>
          )}
        </Surface>
      </main>
    </div>
  );
}
