<!--*********************************************************************************************
 * @file   +layout.svelte
 *
 * @brief  Global styles for every page
 *
 * @date   2026-12-22
 * @author Aryan Kashem
 **********************************************************************************************-->

<script lang="ts">
  import "#lib/styles/tokens.css";
  import "#lib/styles/app.css";

  let { children } = $props();
</script>

{@render children()}
