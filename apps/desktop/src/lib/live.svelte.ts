/************************************************************************************************
 * @file   live.svelte.ts
 *
 * @brief  Reactive app state fed by the backend events
 *
 * @date   2026-12-22
 * @author Aryan Kashem
 ************************************************************************************************/

import { api, subscribe, type Interface, type NetEvent, type Snapshot, type Status } from "./api";

/** localStorage key of the chosen adapter */
const ADAPTER_KEY = "netscope.adapter";
/** localStorage key of the theme */
const THEME_KEY = "netscope.theme";
/** Most recent events kept on screen */
const MAX_EVENTS = 50;

/** Light or dark */
export type Theme = "light" | "dark";

/** Everything the views read */
class Live {
  /** Latest snapshot, null before the first run */
  snapshot = $state<Snapshot | null>(null);
  /** Recording status */
  status = $state<Status>({ running: false, source: null, demo: false });
  /** Events raised this session, newest first */
  events = $state<NetEvent[]>([]);
  /** Last error to show */
  error = $state<string | null>(null);
  /** Capture interfaces */
  interfaces = $state<Interface[]>([]);
  /** Chosen adapter name */
  adapter = $state<string>(localStorage.getItem(ADAPTER_KEY) ?? "");
  /** Current theme */
  theme = $state<Theme>(initialTheme());
  /** Bumped when stored history may have changed */
  historyRev = $state(0);
  /** Busy while start or stop runs */
  busy = $state(false);

  /** Wire up events and load interfaces, returns the cleanup */
  async init(): Promise<() => void> {
    applyTheme(this.theme);
    const off = await subscribe({
      snapshot: (s) => (this.snapshot = s),
      status: (s) => (this.status = s),
      events: (e) => {
        this.events = [...e.reverse(), ...this.events].slice(0, MAX_EVENTS);
        this.historyRev += 1;
      },
      stopped: (error) => {
        if (error) this.error = error;
        this.historyRev += 1;
      },
    });
    this.status = await api.status();
    await this.loadInterfaces();
    return off;
  }

  /** Fetch interfaces and keep the saved choice if it still exists */
  async loadInterfaces(): Promise<void> {
    try {
      this.interfaces = await api.interfaces();
    } catch (e) {
      this.interfaces = [];
      this.error = String(e);
    }
    if (!this.interfaces.some((i) => i.name === this.adapter)) {
      this.adapter = pickAdapter(this.interfaces);
    }
  }

  /** Record the chosen adapter, or the demo stream */
  async start(demo: boolean): Promise<void> {
    this.busy = true;
    this.error = null;
    this.snapshot = null;
    try {
      if (!demo) localStorage.setItem(ADAPTER_KEY, this.adapter);
      this.status = await api.start(demo ? null : this.adapter);
    } catch (e) {
      this.error = String(e);
    } finally {
      this.busy = false;
    }
  }

  /** Stop recording */
  async stop(): Promise<void> {
    this.busy = true;
    try {
      this.status = await api.stop();
      this.historyRev += 1;
    } catch (e) {
      this.error = String(e);
    } finally {
      this.busy = false;
    }
  }

  /** Switch between light and dark */
  toggleTheme(): void {
    this.theme = this.theme === "dark" ? "light" : "dark";
    localStorage.setItem(THEME_KEY, this.theme);
    applyTheme(this.theme);
  }
}

/** Saved theme, else the OS setting */
function initialTheme(): Theme {
  const saved = localStorage.getItem(THEME_KEY);
  if (saved === "light" || saved === "dark") return saved;
  return matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

/** Point the token variables at a theme */
function applyTheme(theme: Theme): void {
  document.documentElement.dataset.theme = theme;
}

/** Adapters that are not a real LAN, VMs, tunnels and loopback */
const NOT_LAN = /virtual|hyper-v|virtualbox|vmware|vpn|tunnel|\btap\b|\btun\b|loopback|bluetooth|miniport/i;

/** First physical adapter with a LAN IPv4 address, link-local ones have no DHCP lease */
function pickAdapter(list: Interface[]): string {
  const lan = (i: Interface) =>
    i.addresses.some((a) => a.includes(".") && !a.startsWith("169.254.") && !a.startsWith("127."));
  const usable =
    list.find((i) => lan(i) && !NOT_LAN.test(i.description ?? "")) ?? list.find(lan);
  return usable?.name ?? list[0]?.name ?? "";
}

/** The one app state */
export const live = new Live();
