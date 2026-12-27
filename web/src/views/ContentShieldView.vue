<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { api, notify } from '../api/client'
import { t } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import StatusPill from '../components/StatusPill.vue'
import MetricCard from '../components/MetricCard.vue'

const loading = ref(false)
const data = ref<any>(null)

async function load() {
  loading.value = true
  try { data.value = await api('/api/v1/content-shield') }
  catch (e: any) { notify(e.message, 'err') }
  finally { loading.value = false }
}

async function applyProfile(id: string) {
  try {
    await api('/api/v1/content-shield/profile', 'POST', { profile: id })
    notify(t('vw_contentshield.profile_synced', { id }), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

onMounted(load)
</script>

<template>
  <div>
    <PageHeader
      title="AEGIS Content Shield"
      :subtitle="t('vw_contentshield.subtitle')"
      :status-label="data?.config?.active_profile || 'balanced'"
      status-tone="ok"
      :loading="loading"
      @refresh="load"
    />
    <div class="grid g-3 mb-2">
      <MetricCard :label="t('vw_contentshield.active_profile')" :value="data?.config?.active_profile || 'balanced'" icon="shield" tone="ok" />
      <MetricCard :label="t('vw_contentshield.https_interception')" :value="t('vw_contentshield.disabled')" :hint="t('vw_contentshield.privacy_by_default')" icon="lock" tone="ok" />
      <MetricCard :label="t('vw_contentshield.dns_blocks')" :value="data?.dns_shield_stats?.blocked_queries ?? 0" :hint="`${data?.dns_shield_stats?.block_percent ?? 0}%`" icon="activity" />
    </div>
    <div class="grid g-3 mb-2">
      <div v-for="p in (data?.profiles || [])" :key="p.id" class="card">
        <div class="flex" style="justify-content:space-between;margin-bottom:6px">
          <strong>{{ p.name }}</strong>
          <StatusPill :label="data?.config?.active_profile === p.id ? t('vw_contentshield.status_active') : t('vw_contentshield.status_available')" :tone="data?.config?.active_profile === p.id ? 'ok' : 'muted'" />
        </div>
        <p style="font-size:12.5px;color:#64748b;margin:0 0 8px">{{ p.description }}</p>
        <div style="font-size:11.5px;margin-bottom:10px">{{ t('vw_contentshield.categories') }}: <code>{{ (p.categories || []).join(', ') }}</code></div>
        <button class="btn btn-sm" :class="data?.config?.active_profile === p.id ? 'btn-sec' : 'btn-primary'" @click="applyProfile(p.id)">{{ t('vw_contentshield.apply_profile') }}</button>
      </div>
    </div>
    <div class="card">
      <strong style="display:block;margin-bottom:6px">{{ t('vw_contentshield.limitations_title') }}</strong>
      <ul style="margin:0;padding-left:18px;font-size:12.5px;color:#64748b">
        <li v-for="l in (data?.limitations || [])" :key="l">{{ l }}</li>
      </ul>
    </div>
  </div>
</template>
