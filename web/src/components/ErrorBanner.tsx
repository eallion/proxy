import { Banner, Button } from "@cloudflare/kumo";
import { X } from "@phosphor-icons/react";

interface ErrorBannerProps {
  title: string;
  message: string;
  onDismiss?: () => void;
}

export function ErrorBanner({ title, message, onDismiss }: ErrorBannerProps) {
  return (
    <div className="flex items-start gap-2">
      <div className="min-w-0 flex-1">
        <Banner variant="error" title={title}>
          {message}
        </Banner>
      </div>
      {onDismiss && (
        <Button type="button" variant="ghost" size="sm" aria-label={`关闭${title}`} onClick={onDismiss} className="mt-1">
          <X size={14} aria-hidden="true" />
        </Button>
      )}
    </div>
  );
}
