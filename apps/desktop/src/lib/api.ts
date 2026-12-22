/************************************************************************************************
 * @file   api.ts
 *
 * @brief  Typed wrappers over the Tauri commands and events
 *
 * @date   2026-12-22
 * @author Aryan Kashem
 ************************************************************************************************/

import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";

/** Guessed device category, as the Rust enum names it */
export type DeviceKind =
  | "Router"
  | "Computer"
  | "Phone"
  | "Printer"
  | "MediaDevice"
  | "Iot"
  | "Unknown";

/** Where a flow's hostname came from */
export type NameSource = "Sni" | "Dns";

/** A network this machine has been on */
export interface Network {
  /** Row id */
  id: number;
  /** Router hardware address */
  gateway_mac: string;
  /** Name given by the user */
  name: string | null;
  /** When it was trusted, null if devices are not saved */
  trusted_at: string | null;
  /** Last time this machine was on it */
  last_seen: string;
}

/** A device heard on the LAN */
export interface DeviceView {
  /** Hardware address */
  mac: string;
  /** Addresses in use */
  ips: string[];
  /** Announced name */
  hostname: string | null;
  /** Vendor from the MAC prefix */
  vendor: string | null;
  /** DHCP vendor class */
  vendor_class: string | null;
  /** mDNS and SSDP services */
  services: string[];
  /** Guessed category */
  kind: DeviceKind;
  /** Router of this network */
  is_router: boolean;
  /** This machine */
  is_me: boolean;
  /** First time heard */
  first_seen: string;
  /** Last time heard */
  last_seen: string;
}

/** One of this machine's connections */
export interface FlowView {
  /** Remote hostname */
  host: string | null;
  /** How the hostname was learned */
  name_source: NameSource | null;
  /** Remote address */
  remote: string;
  /** Remote port */
  port: number | null;
  /** Transport protocol, as TCP, UDP or IP47 */
  protocol: string;
  /** Bytes sent */
  bytes_up: number;
  /** Bytes received */
  bytes_down: number;
  /** Packets both ways */
  packets: number;
  /** Last time active */
  last_seen: string;
}

/** Live state, emitted once a second */
export interface Snapshot {
  /** Interface name or mock */
  source: string;
  /** Demo run */
  demo: boolean;
  /** Network of the latest save */
  network: Network | null;
  /** Router hardware address */
  gateway: string | null;
  /** LAN devices */
  devices: DeviceView[];
  /** Busiest flows */
  flows: FlowView[];
  /** Flows left out */
  flows_hidden: number;
}

/** Whether recording runs */
export interface Status {
  /** Recording now */
  running: boolean;
  /** Source of the current or last run */
  source: string | null;
  /** Current or last run was the demo */
  demo: boolean;
}

/** A capture interface */
export interface Interface {
  /** Backend name */
  name: string;
  /** Adapter description */
  description: string | null;
  /** Bound addresses */
  addresses: string[];
}

/** Something worth telling the user */
export interface NetEvent {
  /** When it happened */
  ts: string;
  /** What happened */
  message: string;
}

/** A stored device */
export interface DeviceRecord {
  /** Hardware address */
  mac: string;
  /** Latest IPv4 address */
  ip: string | null;
  /** Announced name */
  hostname: string | null;
  /** Vendor from the MAC prefix */
  vendor: string | null;
  /** Guessed category */
  kind: DeviceKind;
  /** First seen on this network */
  first_seen: string;
  /** Last seen on this network */
  last_seen: string;
}

/** Traffic total for one host */
export interface HostTotal {
  /** Hostname or address */
  host: string;
  /** Bytes sent */
  bytes_up: number;
  /** Bytes received */
  bytes_down: number;
}

/** Stored history of one network */
export interface HistoryView {
  /** The network */
  network: Network;
  /** Stored devices */
  devices: DeviceRecord[];
  /** Busiest hosts */
  top_hosts: HostTotal[];
  /** Latest events */
  events: NetEvent[];
}

/** Commands, named as in commands.rs */
export const api = {
  interfaces: () => invoke<Interface[]>("interfaces"),
  start: (iface: string | null) => invoke<Status>("start", { interface: iface }),
  stop: () => invoke<Status>("stop"),
  status: () => invoke<Status>("status"),
  networks: () => invoke<Network[]>("networks"),
  history: (network: number, days: number) => invoke<HistoryView>("history", { network, days }),
  trust: (network: number, name: string | null) => invoke<void>("trust", { network, name }),
  forget: (network: number) => invoke<void>("forget", { network }),
};

/** Subscribe to the backend events, returns one function that removes them all */
export async function subscribe(handlers: {
  snapshot: (s: Snapshot) => void;
  status: (s: Status) => void;
  events: (e: NetEvent[]) => void;
  stopped: (error: string | null) => void;
}): Promise<UnlistenFn> {
  const off = await Promise.all([
    listen<Snapshot>("snapshot", (e) => handlers.snapshot(e.payload)),
    listen<Status>("status", (e) => handlers.status(e.payload)),
    listen<NetEvent[]>("events", (e) => handlers.events(e.payload)),
    listen<string | null>("stopped", (e) => handlers.stopped(e.payload)),
  ]);
  return () => off.forEach((f) => f());
}
