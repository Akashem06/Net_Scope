<!--*********************************************************************************************
 * @file   DeviceDetail.svelte
 *
 * @brief  Side panel with everything known about one device
 *
 * @date   2026-12-22
 * @author Aryan Kashem
 **********************************************************************************************-->

<script lang="ts">
  import type { DeviceView } from "../api";
  import { ago, deviceName, kindLabel, stamp } from "../format";
  import KindIcon from "./KindIcon.svelte";

  /** Device shown, and how to close the panel */
  let { device, onclose }: { device: DeviceView; onclose: () => void } = $props();
</script>

<aside class="card panel">
  <header>
    <span class="icon"><KindIcon kind={device.kind} size={28} /></span>
    <div>
      <h3>{deviceName(device)}</h3>
      <span class="label">{kindLabel(device.kind)}</span>
      {#if device.is_me}<span class="pill">This PC</span>{/if}
      {#if device.is_router}<span class="pill">Router</span>{/if}
    </div>
    <button class="close" onclick={onclose} aria-label="Close">&times;</button>
  </header>

  <dl>
    <dt class="label">Addresses</dt>
    <dd class="mono">{device.ips.length ? device.ips.join(", ") : "none yet"}</dd>
    <dt class="label">Hardware address</dt>
    <dd class="mono">{device.mac}</dd>
    <dt class="label">Vendor</dt>
    <dd>{device.vendor ?? "Unknown, possibly a private random address"}</dd>
    {#if device.vendor_class}
      <dt class="label">DHCP class</dt>
      <dd class="mono">{device.vendor_class}</dd>
    {/if}
    {#if device.services.length}
      <dt class="label">Announces</dt>
      <dd class="mono services">
        {#each device.services as service (service)}<span>{service}</span>{/each}
      </dd>
    {/if}
    <dt class="label">First heard</dt>
    <dd>{stamp(device.first_seen)}</dd>
    <dt class="label">Last heard</dt>
    <dd>{ago(device.last_seen)}</dd>
  </dl>
  <p class="soft note">
    Names and services are what the device announced to everyone on the network. Anyone can
    announce anything, so treat them as claims.
  </p>
</aside>

<style>
  .panel {
    padding: var(--space-3);
    width: 340px;
    flex-shrink: 0;
    align-self: flex-start;
    position: sticky;
    top: 0;
  }

  header {
    display: flex;
    gap: var(--space-2);
    align-items: flex-start;
    margin-bottom: var(--space-2);
  }

  header > div {
    flex: 1;
    min-width: 0;
  }

  h3 {
    font-size: var(--step-h3);
    overflow-wrap: anywhere;
    margin-bottom: 4px;
  }

  .icon {
    color: var(--accent);
  }

  .close {
    background: none;
    border: none;
    font-size: var(--step-h3);
    line-height: 1;
    cursor: pointer;
    color: var(--ink-soft);
  }

  dl {
    margin: 0;
  }

  dt {
    margin-top: var(--space-2);
  }

  dd {
    margin: 0;
    overflow-wrap: anywhere;
  }

  .services {
    display: flex;
    flex-direction: column;
  }

  .note {
    font-size: var(--step-small);
    margin: var(--space-3) 0 0;
  }
</style>
