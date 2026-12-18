<script setup lang="ts">
import { computed } from 'vue';
import { Icon } from '@iconify/vue';
import { registerOfflineIcons } from '@/icons';

registerOfflineIcons();

export type IconName =
  | 'overview'
  | 'hosts'
  | 'workloads'
  | 'logs'
  | 'alerts'
  | 'backups'
  | 'automation'
  | 'settings'
  | 'search'
  | 'sun'
  | 'moon'
  | 'logout'
  | 'chevron-left'
  | 'chevron-right'
  | 'chevron-down'
  | 'x'
  | 'menu'
  | 'shield'
  | 'shield-check'
  | 'shield-alert'
  | 'download'
  | 'radar'
  | 'refresh-cw'
  | 'play'
  | 'pause'
  | 'eye'
  | 'eye-off'
  | 'check'
  | 'alert-circle'
  | 'alert-triangle'
  | 'refresh'
  | 'copy'
  | 'plus'
  | 'filter'
  | 'terminal'
  | 'chevron-up'
  | 'maximize'
  | 'minimize'
  | 'check-circle'
  | 'circle'
  | 'arrow-right'
  | 'arrow-up'
  | 'arrow-down'
  | 'arrow-up-down'
  | 'bell-off'
  | 'key-round'
  | 'users'
  | 'user'
  | 'mail'
  | 'webhook'
  | 'file-text'
  | 'trash'
  | 'external-link'
  | 'info'
  | 'bell'
  | 'activity'
  | 'more-horizontal'
  | 'inbox'
  | 'layers'
  | 'lock'
  | 'globe'
  | 'server'
  | 'database'
  | 'hard-drive'
  | 'cpu'
  | 'network'
  | 'wrench'
  | 'zap'
  | 'git-branch'
  | 'git-pull-request'
  | 'git-commit'
  | 'git-merge';

const ICON_MAP: Record<string, string> = {
  overview: 'lucide:layout-dashboard',
  hosts: 'lucide:server',
  server: 'lucide:server',
  workloads: 'lucide:layers',
  logs: 'lucide:terminal',
  alerts: 'lucide:bell',
  backups: 'lucide:hard-drive',
  database: 'lucide:database',
  'hard-drive': 'lucide:hard-drive',
  cpu: 'lucide:cpu',
  network: 'lucide:network',
  wrench: 'lucide:wrench',
  automation: 'lucide:zap',
  zap: 'lucide:zap',
  settings: 'lucide:sliders-horizontal',
  search: 'lucide:search',
  sun: 'lucide:sun',
  moon: 'lucide:moon',
  logout: 'lucide:log-out',
  'chevron-left': 'lucide:chevron-left',
  'chevron-right': 'lucide:chevron-right',
  'chevron-down': 'lucide:chevron-down',
  'chevron-up': 'lucide:chevron-up',
  x: 'lucide:x',
  menu: 'lucide:menu',
  shield: 'lucide:shield',
  'shield-check': 'lucide:shield-check',
  'shield-alert': 'lucide:shield-alert',
  download: 'lucide:download',
  radar: 'lucide:radar',
  'refresh-cw': 'lucide:refresh-cw',
  play: 'lucide:play',
  pause: 'lucide:pause',
  eye: 'lucide:eye',
  'eye-off': 'lucide:eye-off',
  check: 'lucide:check',
  'alert-circle': 'lucide:alert-circle',
  'alert-triangle': 'lucide:triangle-alert',
  refresh: 'lucide:refresh-cw',
  copy: 'lucide:copy',
  plus: 'lucide:plus',
  filter: 'lucide:funnel',
  terminal: 'lucide:terminal',
  maximize: 'lucide:maximize-2',
  minimize: 'lucide:minimize-2',
  'check-circle': 'lucide:circle-check',
  circle: 'lucide:circle',
  'arrow-right': 'lucide:arrow-right',
  'arrow-up': 'lucide:arrow-up',
  'arrow-down': 'lucide:arrow-down',
  'arrow-up-down': 'lucide:arrow-up-down',
  'bell-off': 'lucide:bell-off',
  'key-round': 'lucide:key-round',
  users: 'lucide:users',
  user: 'lucide:user',
  mail: 'lucide:mail',
  webhook: 'lucide:webhook',
  'file-text': 'lucide:file-text',
  trash: 'lucide:trash-2',
  'external-link': 'lucide:external-link',
  info: 'lucide:info',
  bell: 'lucide:bell',
  activity: 'lucide:activity',
  'more-horizontal': 'lucide:ellipsis',
  inbox: 'lucide:inbox',
  layers: 'lucide:layers',
  lock: 'lucide:lock',
  globe: 'lucide:globe',
  'git-branch': 'lucide:git-branch',
  'git-pull-request': 'lucide:git-pull-request',
  'git-commit': 'lucide:git-commit-horizontal',
  'git-merge': 'lucide:git-merge',
};

const props = withDefaults(
  defineProps<{
    name: IconName | string;
    size?: number;
  }>(),
  {
    size: 16,
  },
);

const iconifyName = computed(() => {
  const mapped = ICON_MAP[props.name];
  if (mapped) return mapped;
  if (props.name.startsWith('lucide:')) return props.name;
  return 'lucide:circle';
});
</script>

<template>
  <Icon
    :icon="iconifyName"
    :width="size"
    :height="size"
    :ssr="true"
    stroke-width="1.75"
    aria-hidden="true"
  />
</template>
