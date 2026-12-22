/************************************************************************************************
 * @file   format.ts
 *
 * @brief  Display helpers for bytes, times and devices
 *
 * @date   2026-12-22
 * @author Aryan Kashem
 ************************************************************************************************/

import type { DeviceKind } from "./api";

/** Byte units, 1024 apart */
const UNITS = ["B", "KB", "MB", "GB", "TB"];

/** Bytes as `1.4 MB` */
export function bytes(n: number): string {
  let value = n;
  let unit = 0;
  while (value >= 1024 && unit < UNITS.length - 1) {
    value /= 1024;
    unit += 1;
  }
  const digits = unit === 0 || value >= 100 ? 0 : 1;
  return `${value.toFixed(digits)} ${UNITS[unit]}`;
}

/** Time since `iso` as `12s ago`, `4m ago`, `3h ago` or `2d ago` */
export function ago(iso: string, now = Date.now()): string {
  const secs = Math.max(0, Math.round((now - Date.parse(iso)) / 1000));
  if (secs < 60) return `${secs}s ago`;
  if (secs < 3600) return `${Math.floor(secs / 60)}m ago`;
  if (secs < 86400) return `${Math.floor(secs / 3600)}h ago`;
  return `${Math.floor(secs / 86400)}d ago`;
}

/** Local date and time to the minute */
export function stamp(iso: string): string {
  return new Date(iso).toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

/** Label for a device category */
export function kindLabel(kind: DeviceKind): string {
  switch (kind) {
    case "MediaDevice":
      return "Media";
    case "Iot":
      return "Smart home";
    default:
      return kind;
  }
}

/** Best name for a device, its own, then its vendor, then its category */
export function deviceName(d: {
  hostname: string | null;
  vendor: string | null;
  kind: DeviceKind;
}): string {
  return d.hostname ?? d.vendor ?? (d.kind === "Unknown" ? "Unknown device" : kindLabel(d.kind));
}

/** Cut `text` to `max` characters with an ellipsis */
export function fit(text: string, max: number): string {
  return text.length <= max ? text : `${text.slice(0, max - 1)}\u2026`;
}
