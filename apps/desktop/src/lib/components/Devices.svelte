<!--*********************************************************************************************
 * @file   Devices.svelte
 *
 * @brief  Live table of devices heard on the LAN
 *
 * @date   2026-12-22
 * @author Aryan Kashem
 **********************************************************************************************-->

<script lang="ts">
  import type { DeviceView } from "../api";
  import { ago, deviceName, kindLabel } from "../format";
  import KindIcon from "./KindIcon.svelte";

  /** Devices to list, the selected one and how to select */
  let {
    devices,
    selected,
    onselect,
  }: {
    devices: DeviceView[];
    selected: string | null;
    onselect: (mac: string) => void;
  } = $props();
</script>

{#if devices.length === 0}
  <p class="empty">
    No devices yet. They show up as they announce themselves, which can take a minute or two.
  </p>
{:else}
  <div class="card scroll">
    <table>
      <thead>
        <tr>
          <th>Name</th>
          <th>Type</th>
          <th>Address</th>
          <th>Hardware address</th>
          <th>Vendor</th>
          <th class="num">Last heard</th>
        </tr>
      </thead>
      <tbody>
        {#each devices as d (d.mac)}
          <tr
            class={["clickable", { selected: selected === d.mac }]}
            onclick={() => onselect(d.mac)}
          >
            <td>
              <span class="name">
                <span class="icon"><KindIcon kind={d.kind} size={18} /></span>
                <span>{deviceName(d)}</span>
                {#if d.is_me}<span class="pill">This PC</span>{/if}
                {#if d.is_router}<span class="pill">Router</span>{/if}
              </span>
            </td>
            <td>{kindLabel(d.kind)}</td>
            <td class="mono">{d.ips[0] ?? "-"}</td>
            <td class="mono">{d.mac}</td>
            <td class="soft">{d.vendor ?? "-"}</td>
            <td class="num soft">{ago(d.last_seen)}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
{/if}

<style>
  .scroll {
    overflow: auto;
    flex: 1;
  }

  .name {
    display: flex;
    gap: var(--space-1);
    align-items: center;
    min-width: 200px;
  }

  td.mono {
    white-space: nowrap;
  }

  .icon {
    color: var(--accent);
    display: inline-flex;
  }

  tr.selected td {
    background: var(--accent-fill);
  }
</style>
