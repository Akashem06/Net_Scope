<!--*********************************************************************************************
 * @file   KindIcon.svelte
 *
 * @brief  Line icon for a device category
 *
 * @date   2026-12-22
 * @author Aryan Kashem
 **********************************************************************************************-->

<script lang="ts">
  import type { DeviceKind } from "../api";

  /** Category to draw, and the size in px */
  let { kind, size = 20 }: { kind: DeviceKind; size?: number } = $props();
</script>

<svg
  width={size}
  height={size}
  viewBox="0 0 24 24"
  fill="none"
  stroke="currentColor"
  stroke-width="1.5"
  stroke-linecap="round"
  stroke-linejoin="round"
  aria-hidden="true"
>
  {#if kind === "Router"}
    <rect x="3" y="13" width="18" height="7" rx="2" />
    <path d="M7 13 5 6M17 13l2-7M7 16.5h.01M10 16.5h.01" />
  {:else if kind === "Computer"}
    <rect x="3" y="4" width="18" height="12" rx="1.5" />
    <path d="M8 20h8M12 16v4" />
  {:else if kind === "Phone"}
    <rect x="7" y="2.5" width="10" height="19" rx="2" />
    <path d="M11 18.5h2" />
  {:else if kind === "Printer"}
    <path d="M7 9V3h10v6" />
    <rect x="3" y="9" width="18" height="8" rx="1.5" />
    <rect x="7" y="14" width="10" height="7" />
  {:else if kind === "MediaDevice"}
    <rect x="2.5" y="6" width="19" height="12" rx="1.5" />
    <path d="M9 2.5 12 6l3-3.5M8 21h8" />
  {:else if kind === "Iot"}
    <circle cx="12" cy="10" r="6" />
    <path d="M9.5 19h5M10 22h4M12 16v3" />
  {:else}
    <circle cx="12" cy="12" r="9" />
    <path d="M9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.7.3-1 .8-1 1.5v.7M12 17h.01" />
  {/if}
</svg>
