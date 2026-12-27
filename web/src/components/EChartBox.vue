<script setup lang="ts">
import { onMounted, onUnmounted, ref, watch } from 'vue'
import * as echarts from 'echarts'
import { resolvedTheme } from '../design/themes'
import { getChartTheme } from '../design/charts'

const props = defineProps<{
  option: Record<string, any>
  height?: number
  emptyText?: string
  hasData?: boolean
}>()

const el = ref<HTMLDivElement | null>(null)
let chart: echarts.ECharts | null = null
let ro: ResizeObserver | null = null
const onWinResize = () => chart?.resize()

function render() {
  if (!el.value) return
  if (props.hasData === false) {
    if (chart) { chart.dispose(); chart = null }
    return
  }
  if (!chart) {
    chart = echarts.init(el.value)
  }
  const ct = getChartTheme(resolvedTheme.value === 'dark')
  const merged = {
    color: ct.colors,
    backgroundColor: 'transparent',
    textStyle: { color: ct.axisText, fontFamily: 'Inter, -apple-system, sans-serif', fontSize: 11 },
    tooltip: {
      trigger: 'axis',
      backgroundColor: ct.tooltipBg,
      borderColor: ct.tooltipBorder,
      textStyle: { color: ct.tooltipText, fontSize: 12 },
      ...(props.option.tooltip || {}),
    },
    grid: { left: 48, right: 16, top: 28, bottom: 28, ...(props.option.grid || {}) },
    ...props.option,
  }
  chart.setOption(merged, true)
  chart.resize()
}

onMounted(() => {
  render()
  window.addEventListener('resize', onWinResize)
  if (el.value && typeof ResizeObserver !== 'undefined') {
    ro = new ResizeObserver(() => chart?.resize())
    ro.observe(el.value)
  }
})
watch(() => [props.option, resolvedTheme.value, props.hasData], () => {
  setTimeout(render, 0)
}, { deep: true })
onUnmounted(() => {
  window.removeEventListener('resize', onWinResize)
  ro?.disconnect()
  chart?.dispose()
  chart = null
})
</script>
<template>
  <div v-if="hasData === false" class="empty" :style="{ padding: '24px 12px', minHeight: (height || 200) + 'px', display: 'grid', placeItems: 'center' }">
    <span>{{ emptyText || 'No historical samples recorded yet.' }}</span>
  </div>
  <div v-else ref="el" :style="{ width: '100%', height: (height || 220) + 'px' }"></div>
</template>
