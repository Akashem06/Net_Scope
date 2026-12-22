<!--*********************************************************************************************
 * @file   +page.svelte
 *
 * @brief  App shell, sidebar, capture controls and the four views
 *
 * @date   2026-12-22
 * @author Aryan Kashem
 **********************************************************************************************-->

<script lang="ts">
  import { onMount } from "svelte";
  import { live } from "#lib/live.svelte.ts";
  import DeviceDetail from "#lib/components/DeviceDetail.svelte";
  import Devices from "#lib/components/Devices.svelte";
  import History from "#lib/components/History.svelte";
  import NetworkMap from "#lib/components/NetworkMap.svelte";
  import Traffic from "#lib/components/Traffic.svelte";

  /** Views in sidebar order */
  const VIEWS = [
    { id: "network", label: "Network" },
    { id: "devices", label: "Devices" },
    { id: "traffic", label: "Traffic" },
    { id: "history", label: "History" },
  ] as const;

  type ViewId = (typeof VIEWS)[number]["id"];

  let view = $state<ViewId>("network");
  let selected = $state<string | null>(null);

  let snap = $derived(live.snapshot);
  let devices = $derived(snap?.devices ?? []);
  let device = $derived(devices.find((d) => d.mac === selected) ?? null);
  let networkTitle = $derived(
    snap?.network
      ? (snap.network.name ?? `Network ${snap.network.id}`)
      : snap?.gateway
        ? "New network"
        : null,
  );

  onMount(() => {
    let off: (() => void) | undefined;
    live.init().then((f) => (off = f));
    return () => off?.();
  });

  /** Toggle the detail panel for a device */
  function select(mac: string): void {
    selected = selected === mac ? null : mac;
  }

  /** Label for an adapter in the picker */
  function adapterLabel(i: { description: string | null; addresses: string[] }): string {
    const v4 = i.addresses.find((a) => a.includes("."));
    return `${i.description ?? "Adapter"}${v4 ? `  (${v4})` : ""}`;
  }
</script>

<div class="app">
  <aside class="side">
    <div class="brand">net_scope</div>
    <nav>
      {#each VIEWS as v (v.id)}
        <button class={["nav", { active: view === v.id }]} onclick={() => (view = v.id)}>
          {v.label}
        </button>
      {/each}
    </nav>
    <div class="foot">
      <span class="label">Listens only, never sends</span>
      <button class="nav theme" onclick={() => live.toggleTheme()}>
        {live.theme === "dark" ? "Light theme" : "Dark theme"}
      </button>
    </div>
  </aside>

  <main>
    <header class="bar">
      <div class="where">
        <h1>{VIEWS.find((v) => v.id === view)?.label}</h1>
        {#if networkTitle}
          <span class="soft">
            {networkTitle}
            {#if snap?.network}
              {#if snap.network.trusted_at}<span class="pill good">trusted</span>{:else}<span
                  class="pill neutral">not trusted</span
                >{/if}
            {/if}
          </span>
        {/if}
        {#if live.status.running}
          <span class={["pill", { warn: live.status.demo }]}>
            {live.status.demo ? "demo" : "recording"}
          </span>
        {/if}
      </div>

      <div class="controls">
        {#if live.status.running}
          <button class="btn" disabled={live.busy} onclick={() => live.stop()}>Stop</button>
        {:else}
          <select class="card" bind:value={live.adapter} disabled={live.busy} aria-label="Adapter">
            {#if live.interfaces.length === 0}
              <option value="">No adapters, demo only</option>
            {/if}
            {#each live.interfaces as i (i.name)}
              <option value={i.name}>{adapterLabel(i)}</option>
            {/each}
          </select>
          <button
            class="btn"
            disabled={live.busy || !live.adapter}
            onclick={() => live.start(false)}>Start</button
          >
          <button class="btn ghost" disabled={live.busy} onclick={() => live.start(true)}>Demo</button>
        {/if}
      </div>
    </header>

    {#if live.error}
      <div class="callout error">
        <span>{live.error}</span>
        <button class="close" onclick={() => (live.error = null)} aria-label="Dismiss">&times;</button>
      </div>
    {/if}

    {#if live.events.length && view !== "history"}
      <div class="callout events">
        <span class="label">Latest</span>
        {live.events[0].message}
      </div>
    {/if}

    <div class="content">
      {#if view === "history"}
        <History rev={live.historyRev} demo={live.status.demo} />
      {:else if !snap}
        <div class="intro">
          <h2>Nothing is captured until you press Start</h2>
          <p>
            net_scope only listens. It sees this PC's own connections, and the announcements other
            devices broadcast to everyone on the network. It never sends a packet to another device,
            so it cannot see what they do online.
          </p>
          <p class="soft">
            Pick your Wi-Fi or Ethernet adapter and press Start, or press Demo to see a canned
            stream that never touches your real history.
          </p>
        </div>
      {:else}
        <div class="row">
          <div class="view">
            {#if view === "network"}
              <NetworkMap {devices} gateway={snap.gateway} {selected} onselect={select} />
            {:else if view === "devices"}
              <Devices {devices} {selected} onselect={select} />
            {:else}
              <Traffic flows={snap.flows} hidden={snap.flows_hidden} />
            {/if}
          </div>
          {#if device && view !== "traffic"}
            <DeviceDetail {device} onclose={() => (selected = null)} />
          {/if}
        </div>
      {/if}
    </div>
  </main>
</div>

<style>
  .app {
    display: grid;
    grid-template-columns: 200px 1fr;
    height: 100vh;
  }

  .side {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
    padding: var(--space-3) var(--space-2);
    background: var(--paper-elev);
    border-right: var(--stroke-hairline) solid var(--line);
  }

  .brand {
    font-family: var(--font-display);
    font-size: var(--step-h3);
    color: var(--accent);
    padding: 0 var(--space-1);
  }

  nav {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .nav {
    font-family: var(--font-mono);
    font-size: var(--step-label);
    letter-spacing: var(--step-tracking-label);
    text-transform: uppercase;
    text-align: left;
    background: none;
    border: none;
    border-radius: var(--radius-md);
    padding: var(--space-1);
    color: var(--ink-soft);
    cursor: pointer;
    transition: color var(--motion-fast) var(--motion-ease);
  }

  .nav:hover {
    color: var(--ink);
  }

  .nav.active {
    color: var(--accent);
    background: var(--pop-bg);
  }

  .foot {
    margin-top: auto;
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
    padding: 0 var(--space-1);
  }

  .theme {
    padding: 0;
  }

  main {
    display: flex;
    flex-direction: column;
    min-width: 0;
    min-height: 0;
    padding: var(--space-3) var(--space-4);
    gap: var(--space-2);
  }

  .bar {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: var(--space-3);
    padding-bottom: var(--space-2);
    border-bottom: var(--stroke-hairline) solid var(--line);
  }

  .where {
    display: flex;
    align-items: baseline;
    gap: var(--space-2);
    min-width: 0;
  }

  .where h1 {
    font-size: var(--step-h2);
  }

  .controls {
    display: flex;
    gap: var(--space-1);
    align-items: center;
  }

  select {
    padding: var(--space-1);
    max-width: 340px;
  }

  .error {
    display: flex;
    justify-content: space-between;
    gap: var(--space-2);
    border-left-color: var(--fail);
    color: var(--fail);
  }

  .events {
    display: flex;
    gap: var(--space-2);
    align-items: baseline;
  }

  .close {
    background: none;
    border: none;
    color: inherit;
    cursor: pointer;
    font-size: var(--step-h3);
    line-height: 1;
  }

  .content {
    flex: 1;
    min-height: 0;
    display: flex;
    flex-direction: column;
  }

  .row {
    flex: 1;
    min-height: 0;
    display: flex;
    gap: var(--space-3);
  }

  .view {
    flex: 1;
    min-width: 0;
    min-height: 0;
    display: flex;
    flex-direction: column;
    overflow: auto;
  }

  .intro {
    max-width: var(--measure);
    margin-top: var(--space-6);
  }

  .intro h2 {
    font-size: var(--step-h1);
    margin-bottom: var(--space-3);
  }
</style>
