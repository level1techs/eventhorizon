<script setup lang="ts">
import { onMounted, ref } from 'vue'
import {
  createIoc,
  deleteIoc,
  getIocDisclaimer,
  getIocMatches,
  getIocs,
  updateIoc,
} from '@/api'
import type { Ioc, IocDisclaimer, IocMatch } from '@/types'
import Panel from '@/components/Panel.vue'
import EmptyState from '@/components/EmptyState.vue'
import LoadingSpinner from '@/components/LoadingSpinner.vue'
import StatusPill from '@/components/StatusPill.vue'
import { fmtTime } from '@/composables/useTimezone'

const iocs = ref<Ioc[]>([])
const matches = ref<IocMatch[]>([])
const disclaimer = ref<IocDisclaimer | null>(null)
const loading = ref(true)
const error = ref('')
const msg = ref('')

// Add-form
const newValue = ref('')
const newType = ref('domain')
const newSeverity = ref('high')
const newDescription = ref('')
const saving = ref(false)

const IOC_TYPES = [
  'domain', 'ipv4', 'ipv6', 'filehash', 'sha256', 'md5', 'sha1',
  'url', 'registry', 'process', 'substring',
]
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info']

async function load() {
  loading.value = true
  error.value = ''
  try {
    const [i, m, d] = await Promise.all([getIocs(), getIocMatches(), getIocDisclaimer()])
    iocs.value = i.items ?? []
    matches.value = m.items ?? []
    disclaimer.value = d
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    loading.value = false
  }
}

async function addIoc() {
  if (!newValue.value.trim()) return
  saving.value = true
  error.value = ''
  try {
    await createIoc({
      value: newValue.value.trim(),
      type: newType.value,
      severity: newSeverity.value,
      description: newDescription.value.trim(),
    })
    newValue.value = ''
    newDescription.value = ''
    msg.value = 'IOC added — matching is throttled to one finding per 15 minutes.'
    await load()
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    saving.value = false
  }
}

async function toggle(ioc: Ioc) {
  try {
    await updateIoc(ioc.id, { active: ioc.active ? false : true })
    await load()
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  }
}

async function remove(ioc: Ioc) {
  if (
    !window.confirm(
      `Delete IOC "${ioc.value}"? It stops matching. Its match history is kept, ` +
        'and adding the same value and type again restores it.',
    )
  ) {
    return
  }
  try {
    await deleteIoc(ioc.id)
    await load()
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  }
}

function sevCls(s?: string): string {
  const v = s || 'high'
  if (v === 'critical' || v === 'high') return 'err'
  if (v === 'medium') return 'warn'
  return 'info'
}

onMounted(load)
</script>

<template>
  <div class="stack">
    <div class="page-head">
      <div>
        <h1>Indicators of Compromise</h1>
        <p class="muted" style="margin: 0">Heuristic IOC matching — every hit becomes a Finding (max 1 per IOC per host per 15 min)</p>
      </div>
      <div class="spacer"></div>
      <button class="btn btn-primary" :disabled="saving" @click="addIoc">
        <span v-if="saving" class="spinner sm"></span> Add IOC
      </button>
    </div>

    <div v-if="disclaimer" class="alert alert-warn">
      <strong>Disclaimer.</strong> {{ disclaimer.disclaimer }}
      <span class="muted" style="display:block; margin-top:4px">
        Indicator checks run at most once every {{ disclaimer.interval_human }}.
      </span>
    </div>

    <div v-if="error" class="alert alert-error" role="alert">{{ error }}</div>
    <div v-if="msg" class="alert alert-success">{{ msg }}</div>

    <Panel title="Add an IOC">
      <div class="form-row">
        <div class="field grow">
          <label for="ioc-value">Value</label>
          <input id="ioc-value" v-model="newValue" type="text" placeholder="e.g. evil.example.com, 1.2.3.4, sha256hash, suspicious.exe, registry\key" />
        </div>
        <div class="field">
          <label for="ioc-type">Type</label>
          <select id="ioc-type" v-model="newType">
            <option v-for="t in IOC_TYPES" :key="t" :value="t">{{ t }}</option>
          </select>
        </div>
        <div class="field">
          <label for="ioc-sev">Severity</label>
          <select id="ioc-sev" v-model="newSeverity">
            <option v-for="s in SEVERITIES" :key="s" :value="s">{{ s }}</option>
          </select>
        </div>
        <div class="field grow">
          <label for="ioc-desc">Description (context)</label>
          <input id="ioc-desc" v-model="newDescription" type="text" placeholder="Optional — why this IOC matters" />
        </div>
      </div>
    </Panel>

    <Panel title="IOC library">
      <template #actions>
        <span class="muted" style="font-size: 0.78rem">{{ iocs.length }} indicators</span>
      </template>
      <LoadingSpinner v-if="loading" label="Loading IOCs…" />
      <EmptyState
        v-else-if="iocs.length === 0"
        title="No indicators added"
        body="Add a domain, IP, hash or process name above. Matching runs automatically against incoming events."
      />
      <div v-else class="stack" style="gap: 6px">
        <div
          v-for="ioc in iocs"
          :key="ioc.id"
          class="row"
          style="gap: 10px; padding: 8px 10px; background: var(--panel-inner); border-radius: 6px; opacity: 1"
          :style="{ opacity: ioc.active ? 1 : 0.45 }"
        >
          <StatusPill :status="sevCls(ioc.severity)" :label="ioc.severity || 'high'" :dot="false" />
          <div style="flex: 1; min-width: 0">
            <div class="mono truncate">{{ ioc.value }}</div>
            <div class="muted" style="font-size: 0.72rem">
              {{ ioc.type }} · source: {{ ioc.source || 'manual' }}
              <span v-if="ioc.description"> · {{ ioc.description }}</span>
              <span v-if="ioc.matches != null"> · {{ ioc.matches }} hit(s)</span>
            </div>
          </div>
          <button class="btn btn-sm btn-ghost" @click="toggle(ioc)">
            {{ ioc.active ? 'Disable' : 'Enable' }}
          </button>
          <button class="btn btn-sm btn-ghost" @click="remove(ioc)">Delete</button>
        </div>
      </div>
    </Panel>

    <Panel title="Recent matches">
      <template #actions>
        <span class="muted" style="font-size: 0.78rem">{{ matches.length }} recent</span>
      </template>
      <EmptyState v-if="matches.length === 0" title="No matches yet" body="Matching is throttled: one finding per indicator per host every 15 minutes." />
      <div v-else class="stack" style="gap: 4px">
        <div v-for="m in matches" :key="m.id" class="row" style="gap: 10px; font-size: 0.8rem">
          <span class="mono truncate" style="max-width: 220px">{{ m.value }}</span>
          <span
            v-if="m.ioc_deleted"
            class="badge badge-info"
            title="This indicator was deleted; its match history is kept"
          >deleted</span>
          <span class="muted" style="width: 100px">{{ m.type }}</span>
          <span class="mono truncate" style="flex: 1">{{ m.source_computer }}</span>
          <span class="mono muted">{{ fmtTime(m.created_at) }}</span>
        </div>
      </div>
    </Panel>
  </div>
</template>
