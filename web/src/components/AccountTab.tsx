import { useEffect, useState, type FormEvent } from "react";
import { Badge, Button, Dialog, Input, Surface, Table } from "@cloudflare/kumo";
import { Key, PencilSimple, Plus, QrCode, ShieldCheck, Trash } from "@phosphor-icons/react";
import { startRegistration } from "@simplewebauthn/browser";
import { QRCodeSVG } from "qrcode.react";
import { CopyableCode } from "./CopyableCode";
import { ErrorBanner } from "./ErrorBanner";
import { api, type OverviewResponse, type PanelUser, type PasskeyRecord, type ProxyConfig } from "../lib/api";

interface AccountTabProps {
  overview: OverviewResponse;
  config: ProxyConfig | null;
  onChanged: () => Promise<void>;
}

function formatDateTime(iso: string): string {
  const ts = Date.parse(iso);
  if (!Number.isFinite(ts)) return iso || "-";
  return new Date(ts).toLocaleString();
}

export function AccountTab({ overview, config, onChanged }: AccountTabProps) {
  const [error, setError] = useState("");
  const [statusMsg, setStatusMsg] = useState("");

  // Current user profile (username)
  const [selfUsername, setSelfUsername] = useState(overview.username);
  const [savingSelfName, setSavingSelfName] = useState(false);

  // Current user password change
  const [currentPwd, setCurrentPwd] = useState("");
  const [newPwd, setNewPwd] = useState("");
  const [savingPwd, setSavingPwd] = useState(false);

  // 2FA TOTP state
  const [totpSetup, setTotpSetup] = useState<{ secret: string; otpauth_uri: string; setup_token: string } | null>(null);
  const [totpVerifyCode, setTotpVerifyCode] = useState("");
  const [busyTotp, setBusyTotp] = useState(false);
  const [disable2FAOpen, setDisable2FAOpen] = useState(false);
  const [disablePwd, setDisablePwd] = useState("");
  const [disableCode, setDisableCode] = useState("");

  // Passkey state
  const [passkeyName, setPasskeyName] = useState("");
  const [addingPasskey, setAddingPasskey] = useState(false);
  const [deletePasskeyTarget, setDeletePasskeyTarget] = useState<PasskeyRecord | null>(null);
  const [deletingPasskey, setDeletingPasskey] = useState(false);

  // User modal state
  const [addOpen, setAddOpen] = useState(false);
  const [newUserName, setNewUserName] = useState("");
  const [newUserPass, setNewUserPass] = useState("");
  const [newUserCFEmail, setNewUserCFEmail] = useState("");
  const [savingUser, setSavingUser] = useState(false);

  const [editTarget, setEditTarget] = useState<PanelUser | null>(null);
  const [editUsername, setEditUsername] = useState("");
  const [editPass, setEditPass] = useState("");
  const [editCFEmail, setEditCFEmail] = useState("");

  useEffect(() => {
    setSelfUsername(overview.username);
  }, [overview.username]);

  if (!config) {
    return (
      <Surface className="rounded-lg border border-kumo-line bg-kumo-base p-6 text-sm text-kumo-subtle">
        正在加载账号信息...
      </Surface>
    );
  }

  const passkeys = overview.passkeys ?? [];
  const webAuthnSupported = typeof window !== "undefined" && Boolean(window.PublicKeyCredential);

  async function handleRenameSelf(e: FormEvent) {
    e.preventDefault();
    const trimmed = selfUsername.trim().toLowerCase();
    if (!trimmed || /\s/.test(trimmed)) {
      setError("用户名不能为空且不能包含空格");
      return;
    }
    if (trimmed === overview.username) return;

    setSavingSelfName(true);
    setError("");
    setStatusMsg("");
    try {
      await api.updateUser(overview.username, { new_username: trimmed });
      setStatusMsg(`当前用户名已修改为 ${trimmed}`);
      await onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : "修改用户名失败");
    } finally {
      setSavingSelfName(false);
    }
  }

  async function handleChangePassword(e: FormEvent) {
    e.preventDefault();
    if (newPwd.length < 6) {
      setError("新密码长度至少为 6 位");
      return;
    }
    setSavingPwd(true);
    setError("");
    setStatusMsg("");
    try {
      await api.changePassword(currentPwd, newPwd);
      setCurrentPwd("");
      setNewPwd("");
      setStatusMsg("当前账户密码已更新");
      await onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : "修改密码失败");
    } finally {
      setSavingPwd(false);
    }
  }

  async function handleStart2FA() {
    setBusyTotp(true);
    setError("");
    setStatusMsg("");
    try {
      const setup = await api.setup2FA();
      setTotpSetup(setup);
      setTotpVerifyCode("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "生成 2FA 密钥失败");
    } finally {
      setBusyTotp(false);
    }
  }

  async function handleEnable2FA(e: FormEvent) {
    e.preventDefault();
    if (!totpSetup) return;
    if (!totpVerifyCode.trim()) {
      setError("请输入验证器 App 生成的 6 位动态验证码");
      return;
    }
    setBusyTotp(true);
    setError("");
    setStatusMsg("");
    try {
      await api.enable2FA({
        setup_token: totpSetup.setup_token,
        code: totpVerifyCode.trim(),
      });
      setTotpSetup(null);
      setTotpVerifyCode("");
      setStatusMsg("两步验证（TOTP 2FA）已开启");
      await onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : "开启 2FA 失败");
    } finally {
      setBusyTotp(false);
    }
  }

  async function handleDisable2FA(e: FormEvent) {
    e.preventDefault();
    if (!disableCode.trim()) {
      setError("请输入当前 6 位两步验证码");
      return;
    }
    setBusyTotp(true);
    setError("");
    setStatusMsg("");
    try {
      await api.disable2FA({
        current_password: disablePwd,
        code: disableCode.trim(),
      });
      setDisable2FAOpen(false);
      setDisablePwd("");
      setDisableCode("");
      setStatusMsg("已停用两步验证（2FA）");
      await onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : "停用 2FA 失败");
    } finally {
      setBusyTotp(false);
    }
  }

  async function handleRegisterPasskey(e: FormEvent) {
    e.preventDefault();
    if (!webAuthnSupported) {
      setError("当前浏览器或非 HTTPS 环境不支持 WebAuthn / Passkey");
      return;
    }
    setAddingPasskey(true);
    setError("");
    setStatusMsg("");
    try {
      const begin = await api.beginPasskeyReg();
      const attResp = await startRegistration({ optionsJSON: begin.publicKey });
      const label = passkeyName.trim() || `Passkey #${passkeys.length + 1}`;
      await api.finishPasskeyReg(begin.challenge_id, label, attResp);
      setPasskeyName("");
      setStatusMsg(`已添加 Passkey「${label}」`);
      await onChanged();
    } catch (err) {
      if (err instanceof Error && (err.name === "NotAllowedError" || err.name === "AbortError")) {
        setError("已取消 Passkey 注册或认证超时，请确认浏览器已允许通行密钥扩展或系统认证弹窗");
      } else {
        setError(err instanceof Error ? err.message : "添加 Passkey 失败");
      }
    } finally {
      setAddingPasskey(false);
    }
  }

  async function confirmDeletePasskey() {
    if (!deletePasskeyTarget) return;
    setDeletingPasskey(true);
    setError("");
    setStatusMsg("");
    try {
      await api.deletePasskey(deletePasskeyTarget.id);
      setStatusMsg(`已删除 Passkey「${deletePasskeyTarget.name}」`);
      setDeletePasskeyTarget(null);
      await onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : "删除 Passkey 失败");
    } finally {
      setDeletingPasskey(false);
    }
  }

  async function handleBindDetectedCF() {
    if (!overview.detected_cf_email) return;
    setError("");
    setStatusMsg("");
    try {
      await api.updateUser(overview.username, { cf_access_email: overview.detected_cf_email });
      setStatusMsg(`已将 Cloudflare Access 邮箱 ${overview.detected_cf_email} 绑定到账户 ${overview.username}`);
      await onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : "绑定 Cloudflare Access 失败");
    }
  }

  async function handleAddUser(e: FormEvent) {
    e.preventDefault();
    setSavingUser(true);
    setError("");
    setStatusMsg("");
    try {
      await api.addUser({
        username: newUserName.trim(),
        password: newUserPass,
        cf_access_email: newUserCFEmail.trim() || undefined,
      });
      setNewUserName("");
      setNewUserPass("");
      setNewUserCFEmail("");
      setAddOpen(false);
      setStatusMsg("已新增面板用户");
      await onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : "创建用户失败");
    } finally {
      setSavingUser(false);
    }
  }

  async function handleEditUser(e: FormEvent) {
    e.preventDefault();
    if (!editTarget) return;
    const trimmedName = editUsername.trim().toLowerCase();
    if (!trimmedName || /\s/.test(trimmedName)) {
      setError("用户名不能为空且不能包含空格");
      return;
    }
    setSavingUser(true);
    setError("");
    setStatusMsg("");
    try {
      const trimmedEmail = editCFEmail.trim();
      await api.updateUser(editTarget.username, {
        new_username: trimmedName !== editTarget.username ? trimmedName : undefined,
        new_password: editPass || undefined,
        cf_access_email: trimmedEmail || undefined,
        clear_cf_access_email: trimmedEmail === "",
      });
      setEditTarget(null);
      setEditPass("");
      setStatusMsg(`已更新用户 ${trimmedName}`);
      await onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : "更新用户失败");
    } finally {
      setSavingUser(false);
    }
  }

  async function handleDeleteUser(username: string) {
    setError("");
    setStatusMsg("");
    try {
      await api.deleteUser(username);
      setStatusMsg(`已删除用户 ${username}`);
      await onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : "删除用户失败");
    }
  }

  return (
    <div className="space-y-6">
      {error && <ErrorBanner title="账户操作失败" message={error} onDismiss={() => setError("")} />}
      {statusMsg && (
        <div role="status" className="rounded-md border border-kumo-line bg-kumo-elevated px-3 py-2 text-xs">
          {statusMsg}
        </div>
      )}

      {overview.detected_cf_email && overview.detected_cf_email !== overview.cf_access_email && (
        <Surface className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-kumo-line bg-kumo-base p-4">
          <div className="text-xs">
            检测到当前请求的 Cloudflare Access 邮箱：{" "}
            <code className="font-mono font-semibold">{overview.detected_cf_email}</code>
          </div>
          <Button type="button" variant="primary" size="sm" onClick={handleBindDetectedCF}>
            <ShieldCheck size={14} aria-hidden="true" />
            <span>绑定到当前账号 ({overview.username})</span>
          </Button>
        </Surface>
      )}

      <div className="grid gap-6 lg:grid-cols-2">
        {/* Rename Current User */}
        <Surface className="rounded-lg border border-kumo-line bg-kumo-base p-5 flex flex-col gap-4">
          <h2 className="text-base font-semibold">修改当前用户名</h2>
          <form onSubmit={handleRenameSelf} className="flex flex-1 flex-col justify-between gap-4">
            <Input
              label="当前账户用户名"
              value={selfUsername}
              onChange={(e) => setSelfUsername(e.target.value)}
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              required
            />
            <div>
              <Button
                type="submit"
                variant="secondary"
                disabled={savingSelfName || selfUsername.trim().toLowerCase() === overview.username}
              >
                {savingSelfName ? "修改中..." : "保存新用户名"}
              </Button>
            </div>
          </form>
        </Surface>

        {/* Change Current Password */}
        <Surface className="rounded-lg border border-kumo-line bg-kumo-base p-5 flex flex-col gap-4">
          <h2 className="text-base font-semibold">修改当前账户密码 ({overview.username})</h2>
          <form onSubmit={handleChangePassword} className="flex flex-1 flex-col justify-between gap-4">
            <div className="space-y-4">
              {overview.auth_via !== "cf_access" && (
                <Input
                  label="当前密码"
                  type="password"
                  value={currentPwd}
                  onChange={(e) => setCurrentPwd(e.target.value)}
                  autoComplete="current-password"
                  required
                />
              )}
              <Input
                label="新密码（至少 6 位）"
                type="password"
                value={newPwd}
                onChange={(e) => setNewPwd(e.target.value)}
                autoComplete="new-password"
                required
              />
            </div>
            <div>
              <Button type="submit" variant="secondary" disabled={savingPwd}>
                {savingPwd ? "更新中..." : "更新密码"}
              </Button>
            </div>
          </form>
        </Surface>
      </div>

      {/* 2FA (TOTP) & Passkey (WebAuthn) */}
      <div className="grid gap-6 lg:grid-cols-2">
        {/* TOTP 2FA */}
        <Surface className="rounded-lg border border-kumo-line bg-kumo-base p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <QrCode size={18} aria-hidden="true" />
              <h2 className="text-base font-semibold">两步验证 (TOTP 2FA)</h2>
            </div>
            <Badge variant={overview.totp_enabled ? "primary" : "outline"}>
              {overview.totp_enabled ? "已开启" : "未开启"}
            </Badge>
          </div>


          {overview.totp_enabled ? (
            <div className="space-y-3 pt-1">
              <div className="rounded-md border border-kumo-line bg-kumo-elevated px-3 py-2.5 text-xs text-kumo-subtle">
                当前账户 <span className="font-mono font-medium text-kumo-default">{overview.username}</span> 已受到 TOTP 两步验证保护。
              </div>
              <Button
                type="button"
                variant="destructive"
                size="sm"
                onClick={() => {
                  setDisablePwd("");
                  setDisableCode("");
                  setDisable2FAOpen(true);
                }}
              >
                停用两步验证
              </Button>
            </div>
          ) : !totpSetup ? (
            <Button type="button" variant="primary" disabled={busyTotp} onClick={() => void handleStart2FA()}>
              <QrCode size={15} aria-hidden="true" />
              <span>{busyTotp ? "正在生成密钥..." : "配置 2FA 二维码"}</span>
            </Button>
          ) : (
            <form onSubmit={handleEnable2FA} className="space-y-4 pt-1">
              <div className="flex flex-col sm:flex-row gap-4 items-start">
                <div className="rounded-lg border border-kumo-line bg-white p-2.5 shrink-0">
                  <QRCodeSVG value={totpSetup.otpauth_uri} size={148} marginSize={2} />
                </div>
                <div className="flex-1 min-w-0 space-y-3 w-full">
                  <CopyableCode label="手动配置密钥 (Base32)" code={totpSetup.secret} />
                  <Input
                    label="输入 6 位动态验证码以完成绑定"
                    value={totpVerifyCode}
                    onChange={(e) => setTotpVerifyCode(e.target.value)}
                    placeholder="000000"
                    inputMode="numeric"
                    maxLength={6}
                    autoComplete="one-time-code"
                    required
                  />
                </div>
              </div>
              <div className="flex flex-wrap gap-2">
                <Button type="submit" variant="primary" disabled={busyTotp}>
                  {busyTotp ? "验证中..." : "验证并开启 2FA"}
                </Button>
                <Button
                  type="button"
                  variant="secondary"
                  onClick={() => {
                    setTotpSetup(null);
                    setTotpVerifyCode("");
                  }}
                >
                  取消
                </Button>
              </div>
            </form>
          )}
        </Surface>

        {/* Passkey (WebAuthn) */}
        <Surface className="rounded-lg border border-kumo-line bg-kumo-base p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Key size={18} aria-hidden="true" />
              <h2 className="text-base font-semibold">Passkey 通行密钥</h2>
            </div>
            <Badge variant={passkeys.length > 0 ? "primary" : "outline"}>
              已绑定 {passkeys.length} 个
            </Badge>
          </div>


          {!webAuthnSupported && (
            <div className="rounded-md border border-kumo-line bg-kumo-elevated px-3 py-2 text-xs text-kumo-subtle">
              当前环境暂不支持 WebAuthn（需通过 HTTPS 域名或 localhost 访问）。
            </div>
          )}

          <form onSubmit={handleRegisterPasskey} className="space-y-3">
            <Input
              label="通行密钥备注名"
              value={passkeyName}
              onChange={(e) => setPasskeyName(e.target.value)}
              placeholder="例如 工作电脑 / 手机设备 / 安全密钥"
            />
            <div>
              <Button type="submit" variant="primary" disabled={addingPasskey || !webAuthnSupported}>
                <Key size={15} aria-hidden="true" />
                <span>{addingPasskey ? "请在浏览器确认..." : "添加 Passkey"}</span>
              </Button>
            </div>
          </form>

          {passkeys.length > 0 && (
            <div className="divide-y divide-kumo-line rounded-md border border-kumo-line">
              {passkeys.map((pk) => (
                <div key={pk.id} className="flex items-center justify-between gap-3 px-3 py-2 text-xs">
                  <div className="min-w-0">
                    <div className="font-medium truncate">{pk.name}</div>
                    <div className="font-mono text-[11px] text-kumo-subtle">
                      添加于 {formatDateTime(pk.created_at)}
                    </div>
                  </div>
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    aria-label={`删除 Passkey ${pk.name}`}
                    onClick={() => setDeletePasskeyTarget(pk)}
                  >
                    <Trash size={14} aria-hidden="true" />
                  </Button>
                </div>
              ))}
            </div>
          )}
        </Surface>
      </div>

      {/* Users Management Table */}
      <Surface className="rounded-lg border border-kumo-line bg-kumo-base">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-kumo-line px-4 py-3">
          <h2 className="text-base font-semibold">面板用户与 Cloudflare Access 邮箱绑定</h2>
          <Button type="button" variant="primary" size="sm" onClick={() => setAddOpen(true)}>
            <Plus size={14} aria-hidden="true" />
            <span>新增用户</span>
          </Button>
        </div>

        <div className="kumo-table-region">
          <Table layout="auto" className="responsive-kumo-table w-full text-sm">
            <Table.Header>
              <Table.Row>
                <Table.Head>用户名</Table.Head>
                <Table.Head>安全验证</Table.Head>
                <Table.Head>CF Access 邮箱</Table.Head>
                <Table.Head>操作</Table.Head>
              </Table.Row>
            </Table.Header>
            <Table.Body>
              {config.panel.users.map((u) => (
                <Table.Row key={u.username}>
                  <Table.Cell data-label="用户名" className="font-mono text-xs font-medium">
                    <div className="flex items-center gap-1.5 whitespace-nowrap">
                      <span>{u.username}</span>
                      {u.username === overview.username && (
                        <Badge variant="outline" className="shrink-0">
                          当前
                        </Badge>
                      )}
                    </div>
                  </Table.Cell>
                  <Table.Cell data-label="安全验证">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Badge variant={u.totp_enabled ? "primary" : "outline"}>
                        {u.totp_enabled ? "2FA 已开" : "2FA 未开"}
                      </Badge>
                      {(u.passkeys?.length ?? 0) > 0 && (
                        <Badge variant="outline">Passkey ×{u.passkeys?.length}</Badge>
                      )}
                    </div>
                  </Table.Cell>
                  <Table.Cell data-label="CF Access 邮箱" className="font-mono text-xs text-kumo-subtle">
                    {u.cf_access_email || "未绑定"}
                  </Table.Cell>
                  <Table.Cell data-label="操作">
                    <div className="flex items-center gap-1.5">
                      <Button
                        type="button"
                        variant="secondary"
                        size="sm"
                        aria-label={`编辑用户 ${u.username}`}
                        onClick={() => {
                          setEditTarget(u);
                          setEditUsername(u.username);
                          setEditPass("");
                          setEditCFEmail(u.cf_access_email ?? "");
                        }}
                      >
                        <PencilSimple size={14} aria-hidden="true" />
                      </Button>
                      {u.username !== overview.username && (
                        <Button
                          type="button"
                          variant="secondary"
                          size="sm"
                          aria-label={`删除用户 ${u.username}`}
                          onClick={() => void handleDeleteUser(u.username)}
                        >
                          <Trash size={14} aria-hidden="true" />
                        </Button>
                      )}
                    </div>
                  </Table.Cell>
                </Table.Row>
              ))}
            </Table.Body>
          </Table>
        </div>
      </Surface>

      {/* Disable 2FA Dialog */}
      <Dialog.Root open={disable2FAOpen} onOpenChange={setDisable2FAOpen}>
        <Dialog className="p-6 max-w-md">
          <Dialog.Title>确认停用两步验证 (2FA)</Dialog.Title>
          <Dialog.Description>请输入当前密码及验证器生成的 6 位动态码以确认停用两步验证。</Dialog.Description>
          <form onSubmit={handleDisable2FA} className="mt-4 space-y-4">
            {overview.auth_via !== "cf_access" && (
              <Input
                label="当前密码"
                type="password"
                value={disablePwd}
                onChange={(e) => setDisablePwd(e.target.value)}
                autoComplete="current-password"
                required
              />
            )}
            <Input
              label="当前 6 位两步验证码"
              value={disableCode}
              onChange={(e) => setDisableCode(e.target.value)}
              placeholder="000000"
              inputMode="numeric"
              maxLength={6}
              autoComplete="one-time-code"
              required
            />
            <div className="flex justify-end gap-2">
              <Button type="button" variant="secondary" onClick={() => setDisable2FAOpen(false)}>
                取消
              </Button>
              <Button type="submit" variant="destructive" disabled={busyTotp}>
                {busyTotp ? "处理中..." : "确认停用"}
              </Button>
            </div>
          </form>
        </Dialog>
      </Dialog.Root>

      {/* Delete Passkey Dialog */}
      <Dialog.Root open={deletePasskeyTarget !== null} onOpenChange={(open) => !open && setDeletePasskeyTarget(null)}>
        <Dialog className="p-6 max-w-md">
          <Dialog.Title>确认删除 Passkey</Dialog.Title>
          <Dialog.Description>
            移除通行密钥「{deletePasskeyTarget?.name}」后，将无法再使用该密钥免密登录。
          </Dialog.Description>
          <div className="mt-5 flex justify-end gap-2">
            <Button type="button" variant="secondary" autoFocus onClick={() => setDeletePasskeyTarget(null)}>
              取消
            </Button>
            <Button type="button" variant="destructive" disabled={deletingPasskey} onClick={confirmDeletePasskey}>
              {deletingPasskey ? "删除中..." : "确认删除"}
            </Button>
          </div>
        </Dialog>
      </Dialog.Root>

      {/* Add User Dialog */}
      <Dialog.Root open={addOpen} onOpenChange={setAddOpen}>
        <Dialog className="p-6 max-w-md">
          <Dialog.Title>新增面板用户</Dialog.Title>
          <Dialog.Description>创建管理员账号并可选绑定 Cloudflare Access 邮箱。</Dialog.Description>
          <form onSubmit={handleAddUser} className="mt-4 space-y-4">
            <Input
              label="用户名"
              value={newUserName}
              onChange={(e) => setNewUserName(e.target.value)}
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              required
            />
            <Input
              label="初始密码（至少 6 位）"
              type="password"
              value={newUserPass}
              onChange={(e) => setNewUserPass(e.target.value)}
              autoComplete="new-password"
              required
            />
            <Input
              label="绑定 Cloudflare Access 邮箱（可选）"
              value={newUserCFEmail}
              onChange={(e) => setNewUserCFEmail(e.target.value)}
              placeholder="user@example.com"
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
            />
            <div className="flex justify-end gap-2">
              <Button type="button" variant="secondary" onClick={() => setAddOpen(false)}>
                取消
              </Button>
              <Button type="submit" variant="primary" disabled={savingUser}>
                {savingUser ? "创建中..." : "创建用户"}
              </Button>
            </div>
          </form>
        </Dialog>
      </Dialog.Root>

      {/* Edit User Dialog */}
      <Dialog.Root open={editTarget !== null} onOpenChange={(open) => !open && setEditTarget(null)}>
        <Dialog className="p-6 max-w-md">
          <Dialog.Title>编辑用户 ({editTarget?.username})</Dialog.Title>
          <Dialog.Description>支持修改用户名、更新 Cloudflare Access 邮箱绑定或重置密码（密码留空不改）。</Dialog.Description>
          <form onSubmit={handleEditUser} className="mt-4 space-y-4">
            <Input
              label="用户名"
              value={editUsername}
              onChange={(e) => setEditUsername(e.target.value)}
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              required
            />
            <Input
              label="Cloudflare Access 绑定邮箱（留空则解绑）"
              value={editCFEmail}
              onChange={(e) => setEditCFEmail(e.target.value)}
              placeholder="user@example.com"
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
            />
            <Input
              label="重置密码（可选，留空保持不变）"
              type="password"
              value={editPass}
              onChange={(e) => setEditPass(e.target.value)}
              autoComplete="new-password"
            />
            <div className="flex justify-end gap-2">
              <Button type="button" variant="secondary" onClick={() => setEditTarget(null)}>
                取消
              </Button>
              <Button type="submit" variant="primary" disabled={savingUser}>
                {savingUser ? "保存中..." : "保存"}
              </Button>
            </div>
          </form>
        </Dialog>
      </Dialog.Root>
    </div>
  );
}
