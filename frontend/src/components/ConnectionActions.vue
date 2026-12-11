<script setup lang="ts">
import { ref } from 'vue'
import Modal from '@/components/Modal.vue'

// Shared connection actions used by the Overview and Computers page heads.
// The network-sensor modal lives here so the trio cannot drift between pages.
const showNetworkSensorModal = ref(false)
</script>

<template>
  <div class="row" style="gap: 8px">
    <button class="btn" title="Coming soon" @click="showNetworkSensorModal = true">
      Add network sensor
      <span class="badge">SOON</span>
    </button>
    <RouterLink to="/helper/linux" class="btn">Linux setup</RouterLink>
    <RouterLink to="/helper/windows" class="btn btn-primary">Monitor a Windows PC</RouterLink>
  </div>

  <Modal :open="showNetworkSensorModal" title="Network sensors — coming soon" @close="showNetworkSensorModal = false">
    <p style="margin: 0">
      A network sensor is a small companion container that watches traffic from a mirror port
      (for example on a Raspberry Pi outside the firewall) and reports what it sees — flows,
      denies, and anomalies — without needing an agent on each device. The collector's ingest
      contract already supports this source type; the sensor itself isn't shipped yet.
    </p>
    <template #footer>
      <button class="btn btn-ghost" @click="showNetworkSensorModal = false">Close</button>
    </template>
  </Modal>
</template>
