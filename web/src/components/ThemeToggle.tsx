import { useEffect, useState } from "react";
import { Button } from "@cloudflare/kumo";
import { Moon, Sun } from "@phosphor-icons/react";

type Scheme = "light" | "dark";

function getSystemScheme(): Scheme {
  if (typeof window === "undefined" || !window.matchMedia) {
    return "light";
  }
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

function getStoredScheme(): Scheme | null {
  try {
    const v = localStorage.getItem("color-scheme");
    return v === "light" || v === "dark" ? v : null;
  } catch {
    return null;
  }
}

function applyScheme(stored: Scheme | null) {
  const resolved = stored ?? getSystemScheme();
  const meta = document.querySelector('meta[name="color-scheme"]');
  if (meta) {
    meta.setAttribute("content", stored ?? "light dark");
  }
  document.documentElement.setAttribute("data-mode", resolved);
}

export function ThemeToggle() {
  const [stored, setStored] = useState<Scheme | null>(() => getStoredScheme());
  const [systemScheme, setSystemScheme] = useState<Scheme>(() => getSystemScheme());

  const rendered: Scheme = stored ?? systemScheme;

  useEffect(() => {
    applyScheme(stored);
  }, [stored, systemScheme]);

  useEffect(() => {
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const onMediaChange = () => setSystemScheme(mq.matches ? "dark" : "light");
    mq.addEventListener("change", onMediaChange);

    const onStorage = (e: StorageEvent) => {
      if (e.key === "color-scheme") {
        setStored(getStoredScheme());
      }
    };
    window.addEventListener("storage", onStorage);

    return () => {
      mq.removeEventListener("change", onMediaChange);
      window.removeEventListener("storage", onStorage);
    };
  }, []);

  function toggle() {
    const currentSystem = getSystemScheme();
    const target: Scheme = rendered === "dark" ? "light" : "dark";
    try {
      if (target === currentSystem) {
        localStorage.removeItem("color-scheme");
        setStored(null);
      } else {
        localStorage.setItem("color-scheme", target);
        setStored(target);
      }
    } catch {
      setStored(target === currentSystem ? null : target);
    }
  }

  return (
    <Button
      type="button"
      variant="secondary"
      size="sm"
      onClick={toggle}
      aria-label={rendered === "dark" ? "切换为浅色模式" : "切换为深色模式"}
      className="h-8 gap-1.5"
    >
      {rendered === "dark" ? <Sun size={15} aria-hidden="true" /> : <Moon size={15} aria-hidden="true" />}
      <span className="hidden sm:inline">{rendered === "dark" ? "浅色" : "深色"}</span>
    </Button>
  );
}
