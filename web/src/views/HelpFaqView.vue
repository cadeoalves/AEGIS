<script setup lang="ts">
import { computed, ref } from 'vue'
import { t } from '../i18n'
import PageHeader from '../components/PageHeader.vue'

const query = ref('')

const emit = defineEmits<{ (e: 'navigate', id: string): void }>()

const topics = computed(() => [
  { id: 'access', route: 'users', title: t('vw_help.t_access'), body: t('vw_help.b_access') },
  { id: 'network', route: 'network', title: t('vw_help.t_network'), body: t('vw_help.b_network') },
  { id: 'dns', route: 'dns-shield', title: t('vw_help.t_dns'), body: t('vw_help.b_dns') },
  { id: 'firewall', route: 'firewall', title: t('vw_help.t_firewall'), body: t('vw_help.b_firewall') },
  { id: 'ha', route: 'ha', title: t('vw_help.t_ha'), body: t('vw_help.b_ha') },
  { id: 'ai', route: 'ai', title: t('vw_help.t_ai'), body: t('vw_help.b_ai') },
  { id: 'vpn', route: 'vpn', title: t('vw_help.t_vpn'), body: t('vw_help.b_vpn') },
  { id: 'updates', route: 'updates', title: t('vw_help.t_updates'), body: t('vw_help.b_updates') },
  { id: 'backup', route: 'backup', title: t('vw_help.t_backup'), body: t('vw_help.b_backup') },
  { id: 'obs', route: 'prometheus', title: t('vw_help.t_obs'), body: t('vw_help.b_obs') },
])

const filtered = computed(() => {
  const q = query.value.trim().toLowerCase()
  if (!q) return topics.value
  return topics.value.filter(x => x.title.toLowerCase().includes(q) || x.body.toLowerCase().includes(q))
})

function openRoute(route: string) {
  window.location.hash = '#' + route
  emit('navigate', route)
}
</script>
<template>
  <div>
    <PageHeader :title="t('vw_help.title')" :subtitle="t('vw_help.subtitle')" :status-label="t('vw_help.offline_ready')" status-tone="ok" />
    <div class="card mb-2">
      <div class="field">
        <label>{{ t('vw_help.search_lbl') }}</label>
        <input v-model="query" class="input" :placeholder="t('vw_help.search_ph')" />
      </div>
    </div>
    <div class="grid g-2">
      <div v-for="item in filtered" :key="item.id" class="card">
        <div class="card-hdr">
          <h2 class="card-title">{{ item.title }}</h2>
          <button class="btn btn-sm btn-primary" @click="openRoute(item.route)">{{ t('vw_help.open_view') }}</button>
        </div>
        <p style="font-size:13px;line-height:1.5;color:var(--im-ink-body)">{{ item.body }}</p>
      </div>
    </div>
  </div>
</template>
