<!--*********************************************************************************************
 * @file   NetworkMap.svelte
 *
 * @brief  SVG map of the router, this PC and the devices around them
 *
 * @date   2026-12-22
 * @author Aryan Kashem
 **********************************************************************************************-->

<script lang="ts">
  import type { DeviceKind, DeviceView } from "../api";
  import { deviceName, fit } from "../format";
  import KindIcon from "./KindIcon.svelte";

  /** Devices to draw, router address, the selected device and how to select */
  let {
    devices,
    gateway,
    selected,
    onselect,
  }: {
    devices: DeviceView[];
    gateway: string | null;
    selected: string | null;
    onselect: (mac: string) => void;
  } = $props();

  /** Canvas width, as in diagrams/STYLE.md */
  const W = 720;
  /** Canvas centre line */
  const CX = W / 2;
  /** Most devices drawn, the rest stay in the Devices table */
  const MAX_NODES = 24;
  /** Devices that fit on one ring */
  const ONE_RING = 12;
  /** Node radius */
  const NODE_R = 24;
  /** Longest label in characters */
  const LABEL_MAX = 18;
  /** Angle kept clear at the top for the internet link, in radians */
  const GAP = Math.PI / 6;

  /** One placed node */
  interface Node {
    mac: string | null;
    name: string;
    note: string;
    kind: DeviceKind;
    me: boolean;
    x: number;
    y: number;
  }

  let router = $derived(devices.find((d) => d.is_router) ?? null);
  let others = $derived(
    devices
      .filter((d) => !d.is_router)
      .sort((a, b) => Number(b.is_me) - Number(a.is_me) || b.last_seen.localeCompare(a.last_seen))
      .slice(0, MAX_NODES),
  );
  let hasMe = $derived(others.some((d) => d.is_me));
  let count = $derived(others.length + (hasMe ? 0 : 1));
  let rings = $derived(count > ONE_RING ? [170, 270] : [210]);
  let outer = $derived(rings[rings.length - 1]);
  let cy = $derived(outer + 110);
  let height = $derived(cy + outer + 100);
  let hiddenCount = $derived(devices.filter((d) => !d.is_router).length - others.length);

  /* This PC first, so it sits at the top left next to the internet link */
  let nodes = $derived.by((): Node[] => {
    const list: Omit<Node, "x" | "y">[] = [];
    if (!hasMe) {
      list.push({ mac: null, name: "This PC", note: "", kind: "Computer", me: true });
    }
    for (const d of others) {
      list.push({
        mac: d.mac,
        name: d.is_me ? "This PC" : fit(deviceName(d), LABEL_MAX),
        note: d.ips[0] ?? d.mac,
        kind: d.kind,
        me: d.is_me,
      });
    }
    // Spread over the circle minus the top gap, alternating rings so labels do not collide
    const span = 2 * Math.PI - 2 * GAP;
    return list.map((n, i) => {
      const angle = -(GAP + (span * (i + 0.5)) / list.length);
      const r = rings[i % rings.length];
      return { ...n, x: CX + r * Math.sin(angle), y: cy - r * Math.cos(angle) };
    });
  });

  let routerName = $derived(router ? fit(deviceName(router), LABEL_MAX) : "Router");
  let routerNote = $derived(gateway ?? "not seen yet");
</script>

<div class="wrap">
  <svg viewBox="0 0 {W} {height}" role="img" aria-label="Map of devices on this network">
    <defs>
      <marker id="arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="8" markerHeight="8" orient="auto">
        <path d="M0,0 L9,5 L0,10 Z" class="accent-fill" />
      </marker>
    </defs>

    <!-- Internet, reached only through the router -->
    <rect x={CX - 70} y="24" width="140" height="44" rx="8" class="box" />
    <text x={CX} y="51" class="name boxed" text-anchor="middle">Internet</text>
    <line x1={CX} y1={cy - 34} x2={CX} y2="72" class="main" marker-end="url(#arrow)" />

    {#each nodes as n, i (n.mac ?? `me-${i}`)}
      {#if n.me}
        <line x1={n.x} y1={n.y} x2={CX} y2={cy} class="main" />
      {:else}
        <line x1={n.x} y1={n.y} x2={CX} y2={cy} class="heard" />
      {/if}
    {/each}

    <!-- Router -->
    <g
      class={["node", { selected: router !== null && selected === router.mac }]}
      onclick={() => router && onselect(router.mac)}
      onkeydown={(e) => e.key === "Enter" && router && onselect(router.mac)}
      role="button"
      tabindex="0"
    >
      <rect x={CX - 34} y={cy - 34} width="68" height="68" rx="8" class="box key" />
      <g transform="translate({CX - 14} {cy - 14})" class="glyph"><KindIcon kind="Router" size={28} /></g>
      <text x={CX} y={cy + 56} class="name" text-anchor="middle">{routerName}</text>
      <text x={CX} y={cy + 74} class="note" text-anchor="middle">{routerNote}</text>
    </g>

    {#each nodes as n, i (n.mac ?? `me-${i}`)}
      <g
        class={["node", { selected: n.mac !== null && selected === n.mac }]}
        onclick={() => n.mac && onselect(n.mac)}
        onkeydown={(e) => e.key === "Enter" && n.mac && onselect(n.mac)}
        role="button"
        tabindex="0"
      >
        <circle cx={n.x} cy={n.y} r={NODE_R} class={["box", { key: n.me }]} />
        <g transform="translate({n.x - 11} {n.y - 11})" class="glyph"><KindIcon kind={n.kind} size={22} /></g>
        <text x={n.x} y={n.y + NODE_R + 20} class="name" text-anchor="middle">{n.name}</text>
        {#if n.note}
          <text x={n.x} y={n.y + NODE_R + 37} class="note" text-anchor="middle">{n.note}</text>
        {/if}
      </g>
    {/each}

    <!-- Legend -->
    <g transform="translate(40 {height - 28})">
      <line x1="0" y1="0" x2="28" y2="0" class="main" />
      <text x="36" y="5" class="note">traffic we see, this PC only</text>
      <line x1="300" y1="0" x2="328" y2="0" class="heard" />
      <text x="336" y="5" class="note">heard from its broadcasts</text>
    </g>
  </svg>
  {#if hiddenCount > 0}
    <p class="soft more">{hiddenCount} more in Devices</p>
  {/if}
</div>

<style>
  .wrap {
    flex: 1;
    min-height: 0;
    display: flex;
    flex-direction: column;
    align-items: center;
  }

  svg {
    width: 100%;
    max-width: 960px;
    max-height: 100%;
    background: var(--paper);
  }

  .box {
    fill: var(--paper-elev);
    stroke: var(--ink-soft);
    stroke-width: var(--stroke-rule);
  }

  .box.key {
    fill: var(--accent-fill);
    stroke: var(--accent);
    stroke-width: var(--stroke-line);
  }

  .main {
    stroke: var(--accent);
    stroke-width: var(--stroke-line);
  }

  .heard {
    stroke: var(--ink-soft);
    stroke-width: var(--stroke-hairline);
    stroke-dasharray: 2 4;
  }

  .accent-fill {
    fill: var(--accent);
  }

  .glyph {
    color: var(--ink);
    pointer-events: none;
  }

  .name,
  .note {
    paint-order: stroke;
    stroke: var(--paper);
    stroke-width: 6px;
    stroke-linejoin: round;
  }

  .boxed {
    stroke: none;
  }

  .name {
    font-family: var(--font-body);
    font-size: 15px;
    fill: var(--ink);
  }

  .note {
    font-family: var(--font-mono);
    font-size: 13px;
    fill: var(--ink-soft);
  }

  .node {
    cursor: pointer;
    outline: none;
  }

  .node:hover .box,
  .node:focus-visible .box,
  .node.selected .box {
    stroke: var(--accent);
    stroke-width: var(--stroke-line);
  }

  .more {
    margin: 0;
  }
</style>
