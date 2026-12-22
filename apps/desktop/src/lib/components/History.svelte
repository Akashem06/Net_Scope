<!--*********************************************************************************************
 * @file   History.svelte
 *
 * @brief  Saved networks, their top sites, devices and events, plus trust and forget
 *
 * @date   2026-12-22
 * @author Aryan Kashem
 **********************************************************************************************-->

<script lang="ts">
  import { api, type HistoryView, type Network } from "../api";
  import { live } from "../live.svelte.ts";
  import { bytes, deviceName, stamp } from "../format";
  import KindIcon from "./KindIcon.svelte";

  /** Bumped by the app when saved data may have changed, and whether it is demo data */
  let { rev, demo }: { rev: number; demo: boolean } = $props();

  /** Day ranges offered for top sites */
  const RANGES = [1, 7, 30];

  let networks = $state<Network[]>([]);
  let chosen = $state<number | null>(null);
  let days = $state(7);
  let view = $state<HistoryView | null>(null);
  let error = $state<string | null>(null);
  let name = $state("");
  let armed = $state(false);

  let biggest = $derived(
    Math.max(1, ...(view?.top_hosts ?? []).map((h) => h.bytes_up + h.bytes_down)),
  );

  /* Reload the list whenever the app says history changed */
  $effect(() => {
    void rev;
    void demo;
    loadNetworks();
  });

  /* Reload the detail when the network or range changes */
  $effect(() => {
    void rev;
    if (chosen !== null) loadView(chosen, days);
  });

  /** Fetch networks and keep the choice if it still exists */
  async function loadNetworks(): Promise<void> {
    try {
      networks = await api.networks();
      if (!networks.some((n) => n.id === chosen)) chosen = networks[0]?.id ?? null;
      if (chosen === null) view = null;
    } catch (e) {
      error = String(e);
    }
  }

  /** Fetch one network's history */
  async function loadView(id: number, range: number): Promise<void> {
    try {
      view = await api.history(id, range);
      error = null;
    } catch (e) {
      error = String(e);
    }
  }

  /** Pick a network and reset the forms */
  function choose(id: number): void {
    chosen = id;
    armed = false;
    name = "";
  }

  /** Trust the chosen network under the typed name */
  async function trust(): Promise<void> {
    if (chosen === null) return;
    try {
      await api.trust(chosen, name.trim() || null);
      name = "";
      await refresh();
    } catch (e) {
      error = String(e);
    }
  }

  /** Delete the chosen network, on the second click */
  async function forget(): Promise<void> {
    if (chosen === null) return;
    if (!armed) {
      armed = true;
      return;
    }
    armed = false;
    try {
      await api.forget(chosen);
      chosen = null;
      await refresh();
    } catch (e) {
      error = String(e);
    }
  }

  /** Reload list and detail, and the header's copy of the current network */
  async function refresh(): Promise<void> {
    await loadNetworks();
    const current = live.snapshot?.network;
    if (live.snapshot && current) {
      live.snapshot.network = networks.find((n) => n.id === current.id) ?? null;
    }
    if (chosen !== null) await loadView(chosen, days);
  }

  /** Display name of a network */
  function title(n: Network): string {
    return n.name ?? `Network ${n.id}`;
  }
</script>

{#if demo}
  <p class="callout demo">Showing the demo database. Start a live recording to see your real history.</p>
{/if}
{#if error}<p class="callout error">{error}</p>{/if}

{#if networks.length === 0}
  <p class="empty">
    Nothing saved yet. A network is saved once internet traffic shows which router you are behind.
  </p>
{:else}
  <div class="layout">
    <nav class="list">
      {#each networks as n (n.id)}
        <button class={["card net", { active: n.id === chosen }]} onclick={() => choose(n.id)}>
          <strong>{title(n)}</strong>
          <span class="mono soft">router {n.gateway_mac}</span>
          <span>
            {#if n.trusted_at}<span class="pill good">trusted</span>{:else}<span class="pill neutral"
                >not trusted</span
              >{/if}
            <span class="soft small">{stamp(n.last_seen)}</span>
          </span>
        </button>
      {/each}
    </nav>

    {#if view}
      <section class="detail">
        <header class="head">
          <div>
            <h2>{title(view.network)}</h2>
            <span class="mono soft">router {view.network.gateway_mac}</span>
          </div>
          <button class={["btn danger", { armed }]} onclick={forget} onblur={() => (armed = false)}>
            {armed ? "Click again to delete" : "Forget network"}
          </button>
        </header>

        {#if !view.network.trusted_at}
          <div class="callout trust">
            <p>
              Only your own traffic is saved here. Trust this network to also keep a list of the
              devices on it for 30 days after they were last seen, and to be told when a new one
              joins. Do this only on a network you run, like home. A cafe's guests are none of your
              business.
            </p>
            <div class="row">
              <input class="card" placeholder="Name, e.g. Home" maxlength="40" bind:value={name} />
              <button class="btn" onclick={trust}>Trust network</button>
            </div>
          </div>
        {/if}

        <div class="grid">
          <div class="card block">
            <div class="block-head">
              <span class="label">Top sites</span>
              <span class="ranges">
                {#each RANGES as r (r)}
                  <button class={["range", { on: days === r }]} onclick={() => (days = r)}>
                    {r === 1 ? "Today" : `${r} days`}
                  </button>
                {/each}
              </span>
            </div>
            {#if view.top_hosts.length === 0}
              <p class="empty">No traffic saved in this range.</p>
            {:else}
              <table>
                <tbody>
                  {#each view.top_hosts as h (h.host)}
                    <tr>
                      <td class="host">
                        {h.host}
                        <span
                          class="bar"
                          style:width="{((h.bytes_up + h.bytes_down) / biggest) * 100}%"
                        ></span>
                      </td>
                      <td class="num soft">{bytes(h.bytes_up)} up</td>
                      <td class="num">{bytes(h.bytes_down)} down</td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            {/if}
          </div>

          <div class="side">
            <div class="card block">
              <span class="label">Events</span>
              {#if view.events.length === 0}
                <p class="empty">None yet.</p>
              {:else}
                <ul class="events">
                  {#each view.events as e, i (i)}
                    <li><span class="mono soft">{stamp(e.ts)}</span> {e.message}</li>
                  {/each}
                </ul>
              {/if}
            </div>

            <div class="card block">
              <span class="label">Known devices</span>
              {#if !view.network.trusted_at}
                <p class="empty">Not saved, this network is not trusted.</p>
              {:else if view.devices.length === 0}
                <p class="empty">None saved yet.</p>
              {:else}
                <ul class="devices">
                  {#each view.devices as d (d.mac)}
                    <li>
                      <span class="icon"><KindIcon kind={d.kind} size={16} /></span>
                      <span class="grow">
                        {deviceName(d)}
                        <span class="mono soft">{d.ip ?? d.mac}</span>
                      </span>
                      <span class="soft small">{stamp(d.last_seen)}</span>
                    </li>
                  {/each}
                </ul>
              {/if}
            </div>
          </div>
        </div>
      </section>
    {/if}
  </div>
{/if}

<style>
  .layout {
    display: flex;
    gap: var(--space-3);
    min-height: 0;
    flex: 1;
  }

  .list {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
    width: 240px;
    flex-shrink: 0;
    overflow: auto;
  }

  .net {
    display: flex;
    flex-direction: column;
    gap: 2px;
    text-align: left;
    padding: var(--space-2);
    cursor: pointer;
    transition:
      border-color var(--motion-fast) var(--motion-ease),
      transform var(--motion-fast) var(--motion-ease);
  }

  .net:hover {
    border-color: var(--accent);
  }

  .net.active {
    border-color: var(--accent);
    box-shadow: inset 3px 0 0 var(--accent);
  }

  .detail {
    flex: 1;
    min-width: 0;
    overflow: auto;
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
  }

  .head {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
  }

  .head h2 {
    font-size: var(--step-h2);
  }

  .trust p {
    margin: 0 0 var(--space-2);
    max-width: var(--measure);
  }

  .row {
    display: flex;
    gap: var(--space-1);
  }

  input {
    padding: var(--space-1) var(--space-2);
    min-width: 240px;
  }

  .grid {
    display: grid;
    grid-template-columns: minmax(0, 3fr) minmax(0, 2fr);
    gap: var(--space-3);
    align-items: start;
  }

  .side {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
  }

  .block {
    padding: var(--space-2);
  }

  .block-head {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: var(--space-1);
  }

  .range {
    font-family: var(--font-mono);
    font-size: var(--step-label);
    letter-spacing: var(--step-tracking-label);
    text-transform: uppercase;
    background: none;
    border: none;
    color: var(--ink-soft);
    cursor: pointer;
    padding: 2px var(--space-1);
    border-radius: var(--radius-pill);
  }

  .range.on {
    background: var(--pop-bg);
    color: var(--accent);
  }

  .host {
    overflow-wrap: anywhere;
    padding-left: 0;
  }

  .bar {
    display: block;
    height: 4px;
    margin-top: 4px;
    border-radius: var(--radius-pill);
    background: var(--accent);
    min-width: 2px;
  }

  td.num {
    white-space: nowrap;
  }

  ul {
    list-style: none;
    margin: var(--space-1) 0 0;
    padding: 0;
  }

  li {
    padding: 4px 0;
    border-bottom: var(--stroke-hairline) solid var(--line);
    overflow-wrap: anywhere;
  }

  .devices li {
    display: flex;
    gap: var(--space-1);
    align-items: baseline;
  }

  .devices .icon {
    color: var(--accent);
    align-self: center;
    display: inline-flex;
  }

  .grow {
    flex: 1;
    min-width: 0;
  }

  .small {
    font-size: var(--step-small);
  }

  .demo {
    margin-top: 0;
  }

  .error {
    border-left-color: var(--fail);
    color: var(--fail);
  }
</style>
