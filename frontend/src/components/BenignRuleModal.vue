<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import {
  createBenignRule,
  previewBenignRule,
  suggestBenignMatch,
} from '@/api'
import type {
  BenignMatch,
  BenignPreviewResponse,
  BenignRuleCreateResult,
} from '@/types'
import Modal from '@/components/Modal.vue'
import { fmtTime } from '@/composables/useTimezone'

const props = defineProps<{
  open: boolean
  eventId?: number | string | null
  findingId?: number | string | null
}>()

const emit = defineEmits<{
  (e: 'close'): void
  (e: 'created', rule: BenignRuleCreateResult): void
}>()

const name = ref('')
const note = ref('')
const imagePath = ref('')
const channel = ref('')
const eventIdMatch = ref<number | ''>('')
const destination = ref('')
const computerMatch = ref('')
// True only when the operator typed the optional scope=all pattern.  The
// anchor host is never treated as an explicit pattern.
const computerMatchExplicit = ref(false)

const scope = ref<'computer' | 'all'>('computer')
const computer = ref('')
const expiry = ref<'30' | '90' | '180' | 'never'>('30')
const shadowDays = ref<'7' | '14' | '0'>('7')

const preview = ref<BenignPreviewResponse | null>(null)
const previewError = ref('')
const previewLoading = ref(false)
const suggestionLoading = ref(false)
const existingRuleName = ref('')
const existingRuleId = ref<number | null>(null)
const creating = ref(false)
const error = ref('')

let previewTimer: ReturnType<typeof setTimeout> | undefined
let previewSeq = 0

const eventIdNumber = computed(() => {
  const value = props.eventId
  if (value === null || value === undefined || value === '') return null
  const parsed = Number(value)
  return Number.isFinite(parsed) ? parsed : null
})

const findingIdNumber = computed(() => {
  const value = props.findingId
  if (value === null || value === undefined || value === '') return null
  const parsed = Number(value)
  return Number.isFinite(parsed) ? parsed : null
})

const matchPreview = computed<BenignMatch>(() => {
  const match: BenignMatch = {}
  if (imagePath.value.trim()) match.image_path = imagePath.value.trim()
  if (channel.value.trim()) match.channel = channel.value.trim()
  if (eventIdMatch.value !== '' && eventIdMatch.value !== null) {
    match.event_id = Number(eventIdMatch.value)
  }
  if (destination.value.trim()) match.destination = destination.value.trim()
  if (scope.value === 'all' && computerMatch.value.trim()) {
    match.computer = computerMatch.value.trim()
  }
  return match
})

const hasStrongIdentity = computed(
  () =>
    imagePath.value.trim().length > 0 ||
    destination.value.trim().length > 0 ||
    (channel.value.trim().length > 0 && eventIdMatch.value !== ''),
)

const canCreate = computed(
  () =>
    !creating.value &&
    name.value.trim().length > 0 &&
    note.value.trim().length > 0 &&
    (scope.value === 'all' || computer.value.trim().length > 0) &&
    hasStrongIdentity.value,
)

function defaultName() {
  const image = imagePath.value.trim()
  if (image) {
    const base = image.split(/[\\/]/).pop() || ''
    const stem = base.replace(/\.[a-z0-9]+$/i, '')
    if (stem) return `${stem} baseline`
  }
  const chan = channel.value.trim().split('/').pop() || ''
  if (chan && eventIdMatch.value !== '') {
    return `${chan} ${eventIdMatch.value} baseline`
  }
  return ''
}

function reset() {
  name.value = ''
  note.value = ''
  imagePath.value = ''
  channel.value = ''
  eventIdMatch.value = ''
  destination.value = ''
  computerMatch.value = ''
  computerMatchExplicit.value = false
  scope.value = 'computer'
  computer.value = ''
  expiry.value = '30'
  shadowDays.value = '7'
  preview.value = null
  previewError.value = ''
  previewLoading.value = false
  suggestionLoading.value = false
  existingRuleName.value = ''
  existingRuleId.value = null
  creating.value = false
  error.value = ''
  if (previewTimer !== undefined) {
    clearTimeout(previewTimer)
    previewTimer = undefined
  }
}

async function initialize() {
  reset()
  const eventId = eventIdNumber.value
  if (eventId === null) {
    return
  }
  suggestionLoading.value = true
  try {
    const suggestion = await suggestBenignMatch(eventId)
    imagePath.value = suggestion.match.image_path || ''
    channel.value = suggestion.match.channel || ''
    eventIdMatch.value =
      suggestion.match.event_id === undefined ? '' : suggestion.match.event_id
    destination.value = suggestion.match.destination || ''
    // Do not seed the optional scope=all pattern with the anchor host.  The
    // host already lives in `computer` for scope=computer; carrying it into
    // match.computer would silently narrow an "All computers" rule to one PC.
    computerMatch.value = ''
    computerMatchExplicit.value = false
    computer.value = suggestion.computer || ''
    existingRuleId.value = suggestion.benign_rule_id ?? null
    existingRuleName.value = suggestion.benign_rule_name || ''
    name.value = defaultName()
    schedulePreview()
  } catch (e) {
    // Prefill is a convenience. If the anchor cannot be read, the operator can
    // still fill the fields by hand; the preview below explains the failure.
    previewError.value = e instanceof Error ? e.message : String(e)
  } finally {
    suggestionLoading.value = false
  }
}

function schedulePreview() {
  if (!props.open) return
  if (previewTimer !== undefined) clearTimeout(previewTimer)
  previewTimer = setTimeout(() => {
    previewTimer = undefined
    void runPreview()
  }, 300)
}

async function runPreview() {
  if (!props.open) return
  const match = matchPreview.value
  if (Object.keys(match).length === 0) {
    preview.value = null
    previewError.value = ''
    return
  }
  if (scope.value === 'computer' && !computer.value.trim()) {
    preview.value = null
    previewError.value = 'Choose a computer (or switch scope to all computers).'
    return
  }
  const seq = ++previewSeq
  previewLoading.value = true
  previewError.value = ''
  try {
    const result = await previewBenignRule({
      match,
      scope: scope.value,
      computer: scope.value === 'computer' ? computer.value.trim() : null,
      lookback_days: 7,
    })
    if (seq === previewSeq) preview.value = result
  } catch (e) {
    if (seq === previewSeq) {
      preview.value = null
      previewError.value = e instanceof Error ? e.message : String(e)
    }
  } finally {
    if (seq === previewSeq) previewLoading.value = false
  }
}

async function submit() {
  if (!canCreate.value) return
  creating.value = true
  error.value = ''
  try {
    const result = await createBenignRule({
      name: name.value.trim(),
      note: note.value.trim(),
      match: matchPreview.value,
      scope: scope.value,
      computer: scope.value === 'computer' ? computer.value.trim() : null,
      computer_match_explicit: computerMatchExplicit.value,
      expires_in_days: expiry.value === 'never' ? null : Number(expiry.value),
      shadow_days: Number(shadowDays.value),
      tag_event_id: eventIdNumber.value,
      tag_finding_id: findingIdNumber.value,
    })
    emit('created', result)
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    creating.value = false
  }
}

function close() {
  if (creating.value) return
  emit('close')
}

watch(
  () => props.open,
  (open) => {
    if (open) void initialize()
  },
)

// Switching to "All computers" starts a new scope: clear the anchor-derived
// pattern.  A pattern typed after this switch is explicit and is kept.
watch(scope, (value, previous) => {
  if (value === 'all' && previous !== 'all') {
    computerMatch.value = ''
    computerMatchExplicit.value = false
  }
})

watch(
  [imagePath, channel, eventIdMatch, destination, computerMatch, scope, computer],
  () => schedulePreview(),
)

onBeforeUnmount(() => {
  if (previewTimer !== undefined) clearTimeout(previewTimer)
})
</script>

<template>
  <Modal
    :open="open"
    title="Mark as benign baseline"
    width="780px"
    :close-on-esc="!creating"
    :close-on-overlay="!creating"
    @close="close"
  >
    <div class="stack" style="gap: 14px">
      <div class="alert alert-info" style="margin: 0">
        <strong>Benign rules tag; they never hide anything.</strong>
        Tagged events stay visible and searchable. The rule engine does not
        delete events or alter a finding's severity or status; normal retention
        still applies.
      </div>

      <div v-if="existingRuleId !== null" class="alert alert-warn" style="margin: 0">
        This anchor is already tagged by
        <strong>{{ existingRuleName || `rule ${existingRuleId}` }}</strong>.
        The existing tag is kept; a new rule starts matching future events.
      </div>

      <div class="form-grid">
        <div class="field grow">
          <label for="benign-name">Name</label>
          <input
            id="benign-name"
            v-model="name"
            type="text"
            placeholder="e.g. Discord cache timestamps"
            :disabled="creating || suggestionLoading"
          />
        </div>
        <div class="field">
          <label for="benign-scope">Scope</label>
          <select id="benign-scope" v-model="scope" :disabled="creating">
            <option value="computer">This computer</option>
            <option value="all">All computers</option>
          </select>
        </div>
      </div>

      <div class="form-grid">
        <div v-if="scope === 'computer'" class="field grow">
          <label for="benign-computer">Computer</label>
          <input
            id="benign-computer"
            v-model="computer"
            type="text"
            placeholder="HOSTNAME"
            :disabled="creating"
          />
        </div>
        <div v-else class="field grow">
          <label for="benign-computer-glob">Computer name pattern (optional)</label>
          <input
            id="benign-computer-glob"
            v-model="computerMatch"
            type="text"
            placeholder="e.g. LAPTOP-*"
            :disabled="creating"
            @input="computerMatchExplicit = true"
          />
        </div>
        <div class="field">
          <label for="benign-expiry">Expires</label>
          <select id="benign-expiry" v-model="expiry" :disabled="creating">
            <option value="30">30 days</option>
            <option value="90">90 days</option>
            <option value="180">180 days</option>
            <option value="never">Never</option>
          </select>
        </div>
        <div class="field">
          <label for="benign-shadow">Shadow period</label>
          <select id="benign-shadow" v-model="shadowDays" :disabled="creating">
            <option value="7">7 days (recommended)</option>
            <option value="14">14 days</option>
            <option value="0">No shadow — active now</option>
          </select>
        </div>
      </div>

      <div>
        <span class="eyebrow-label">Match fields</span>
        <p class="muted" style="margin: 4px 0 10px; font-size: 0.78rem">
          All supplied fields must match. At least one strong identity is
          required: an image path (with a folder), a destination, or channel +
          event ID.
        </p>
        <div class="form-grid">
          <div class="field" style="grid-column: 1 / -1">
            <label for="benign-image">Image path (glob; must include a folder)</label>
            <input
              id="benign-image"
              v-model="imagePath"
              type="text"
              placeholder="C:\Users\*\AppData\Local\Discord\app-*\Discord.exe"
              :disabled="creating || suggestionLoading"
            />
          </div>
          <div class="field">
            <label for="benign-channel">Channel</label>
            <input
              id="benign-channel"
              v-model="channel"
              type="text"
              placeholder="Microsoft-Windows-Sysmon/Operational"
              :disabled="creating || suggestionLoading"
            />
          </div>
          <div class="field">
            <label for="benign-event-id">Event ID</label>
            <input
              id="benign-event-id"
              v-model.number="eventIdMatch"
              type="number"
              min="0"
              max="2147483647"
              step="1"
              placeholder="e.g. 2"
              :disabled="creating || suggestionLoading"
            />
            <p class="muted" style="margin: 4px 0 0; font-size: 0.72rem">
              Windows event IDs are 0–65535. Linux events use synthetic codes ≥ 1,000,000.
            </p>
          </div>
          <div class="field" style="grid-column: 1 / -1">
            <label for="benign-destination">Destination (domain or IP glob)</label>
            <input
              id="benign-destination"
              v-model="destination"
              type="text"
              placeholder="e.g. *.discord.com or 203.0.113.9"
              :disabled="creating || suggestionLoading"
            />
          </div>
        </div>
      </div>

      <div class="preview-box">
        <div class="row" style="justify-content: space-between; gap: 12px">
          <div>
            <span class="eyebrow-label">Safety preview</span>
            <p v-if="previewLoading" class="muted" style="margin: 6px 0 0">
              <span class="spinner sm"></span> Counting matching events…
            </p>
            <p v-else-if="previewError" class="preview-error" style="margin: 6px 0 0">
              {{ previewError }}
            </p>
            <p v-else-if="preview" class="preview-count" style="margin: 6px 0 0">
              This rule would have matched
              <strong>{{ preview.matched }}</strong>
              event(s) in the last {{ preview.lookback_days }} days
              <span v-if="preview.truncated" class="muted">(scan capped)</span>
            </p>
            <p v-else class="muted" style="margin: 6px 0 0">
              Fill a match field to preview what this rule would have tagged.
            </p>
            <p v-if="preview && preview.matched > 0" class="muted preview-note">
              Only the reviewed event is tagged now; the other matches are not
              retroactively tagged.
            </p>
          </div>
          <span v-if="suggestionLoading" class="muted" style="font-size: 0.76rem">
            Reading anchor event…
          </span>
        </div>
        <ul v-if="preview && preview.samples.length > 0" class="preview-samples">
          <li v-for="sample in preview.samples" :key="sample.id">
            <span class="mono">#{{ sample.id }}</span>
            <span class="mono">#{{ sample.event_id }}</span>
            <span class="truncate">{{ sample.channel }}</span>
            <span class="muted truncate">{{ sample.source_computer }}</span>
            <span class="muted mono">{{ fmtTime(sample.timestamp || undefined) }}</span>
          </li>
        </ul>
      </div>

      <div class="field">
        <label for="benign-note">Note (required — why is this benign?)</label>
        <textarea
          id="benign-note"
          v-model="note"
          rows="3"
          placeholder="e.g. Discord rewrites cache timestamps during normal startup; the binary path is the signed Discord install."
          :disabled="creating"
        ></textarea>
      </div>

      <div v-if="error" class="alert alert-error" role="alert" style="margin: 0">{{ error }}</div>
    </div>

    <template #footer>
      <button class="btn btn-ghost" :disabled="creating" @click="close">Cancel</button>
      <button class="btn btn-primary" :disabled="!canCreate" @click="submit">
        <span v-if="creating" class="spinner sm"></span>
        {{ creating ? 'Creating…' : 'Create benign rule' }}
      </button>
    </template>
  </Modal>
</template>

<style scoped>
.preview-box {
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  background: var(--panel-inner);
  padding: 12px 14px;
}
.preview-count {
  color: var(--fg);
}
.preview-count strong {
  color: var(--cyan);
  font-family: var(--font-mono);
  font-size: 1.05rem;
}
.preview-error {
  color: var(--red);
  font-size: 0.82rem;
}
.preview-note {
  margin: 6px 0 0;
  font-size: 0.75rem;
}
.preview-samples {
  list-style: none;
  margin: 10px 0 0;
  padding: 8px 0 0;
  border-top: 1px solid var(--border);
  display: flex;
  flex-direction: column;
  gap: 5px;
  font-size: 0.76rem;
}
.preview-samples li {
  display: flex;
  gap: 10px;
  align-items: baseline;
  min-width: 0;
}
@media (max-width: 640px) {
  .preview-samples li {
    flex-wrap: wrap;
  }
}
</style>
