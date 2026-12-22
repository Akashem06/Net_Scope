<!--*********************************************************************************************
 * @file   Traffic.svelte
 *
 * @brief  Live table of this machine's connections by site
 *
 * @date   2026-12-22
 * @author Aryan Kashem
 **********************************************************************************************-->

<script lang="ts">
  import type { FlowView } from "../api";
  import { ago, bytes } from "../format";

  /** Flows to list, busiest first, and how many were left out */
  let { flows, hidden }: { flows: FlowView[]; hidden: number } = $props();

  /** Totals across the listed flows */
  let up = $derived(flows.reduce((sum, f) => sum + f.bytes_up, 0));
  let down = $derived(flows.reduce((sum, f) => sum + f.bytes_down, 0));
  let biggest = $derived(Math.max(1, ...flows.map((f) => f.bytes_up + f.bytes_down)));
</script>

<div class="totals">
  <div><span class="label">Connections</span><strong>{flows.length + hidden}</strong></div>
  <div><span class="label">Sent</span><strong>{bytes(up)}</strong></div>
  <div><span class="label">Received</span><strong>{bytes(down)}</strong></div>
</div>

{#if flows.length === 0}
  <p class="empty">No connections from this PC yet.</p>
{:else}
  <div class="card scroll">
    <table>
      <thead>
        <tr>
          <th>Site</th>
          <th>Port</th>
          <th class="num">Sent</th>
          <th class="num">Received</th>
          <th class="share">Share</th>
          <th class="num">Last active</th>
        </tr>
      </thead>
      <tbody>
        {#each flows as f, i (i)}
          <tr>
            <td class="site">
              {#if f.host}
                <span>{f.host}</span>
                {#if f.name_source === "Sni"}
                  <span class="pill good" title="Named by this connection's own TLS hello">exact</span>
                {:else}
                  <span
                    class="pill neutral"
                    title="Named by an earlier DNS lookup of this address. Shared CDN addresses can carry other sites too"
                    >likely</span
                  >
                {/if}
                <div class="mono soft">{f.remote}</div>
              {:else}
                <span class="mono">{f.remote}</span>
              {/if}
            </td>
            <td class="mono">{f.protocol}{f.port === null ? "" : ` ${f.port}`}</td>
            <td class="num">{bytes(f.bytes_up)}</td>
            <td class="num">{bytes(f.bytes_down)}</td>
            <td class="share">
              <span class="bar" style:width="{((f.bytes_up + f.bytes_down) / biggest) * 100}%"></span>
            </td>
            <td class="num soft">{ago(f.last_seen)}</td>
          </tr>
        {/each}
      </tbody>
    </table>
    {#if hidden > 0}
      <p class="soft more">{hidden} smaller connections not shown</p>
    {/if}
  </div>
{/if}

<style>
  .totals {
    display: flex;
    gap: var(--space-6);
    margin-bottom: var(--space-3);
  }

  .totals div {
    display: flex;
    flex-direction: column;
  }

  .totals strong {
    font-family: var(--font-display);
    font-weight: 400;
    font-size: var(--step-h2);
    color: var(--accent);
  }

  .scroll {
    overflow: auto;
    flex: 1;
  }

  .site {
    overflow-wrap: anywhere;
  }

  .site .pill {
    margin-left: var(--space-1);
  }

  .share {
    width: 18%;
  }

  .bar {
    display: block;
    height: 8px;
    margin-top: 10px;
    border-radius: var(--radius-pill);
    background: var(--accent);
    min-width: 2px;
  }

  .more {
    padding: var(--space-1) var(--space-2);
    margin: 0;
  }
</style>
