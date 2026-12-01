<script setup lang="ts">
import { computed, type Component } from 'vue';
import {
  Activity,
  ArrowRight,
  Bell,
  BellOff,
  Check,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  ChevronUp,
  Circle,
  CircleAlert,
  CircleCheck,
  Copy,
  Database,
  Ellipsis,
  ExternalLink,
  Eye,
  EyeOff,
  FileText,
  Funnel,
  Inbox,
  Info,
  KeyRound,
  Layers,
  LayoutDashboard,
  LogOut,
  Maximize2,
  Menu,
  Minimize2,
  Moon,
  Plus,
  RefreshCw,
  Search,
  Server,
  Shield,
  SlidersHorizontal,
  Sun,
  Terminal,
  Trash2,
  Users,
  Webhook,
  X,
  Zap,
} from 'lucide-vue-next';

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
  | 'eye'
  | 'eye-off'
  | 'check'
  | 'alert-circle'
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
  | 'bell-off'
  | 'key-round'
  | 'users'
  | 'webhook'
  | 'file-text'
  | 'trash'
  | 'external-link'
  | 'info'
  | 'bell'
  | 'activity'
  | 'more-horizontal'
  | 'inbox'
  | 'layers';

const ICON_MAP: Record<string, Component> = {
  overview: LayoutDashboard,
  hosts: Server,
  workloads: Layers,
  logs: Terminal,
  alerts: Bell,
  backups: Database,
  automation: Zap,
  settings: SlidersHorizontal,
  search: Search,
  sun: Sun,
  moon: Moon,
  logout: LogOut,
  'chevron-left': ChevronLeft,
  'chevron-right': ChevronRight,
  'chevron-down': ChevronDown,
  x: X,
  menu: Menu,
  shield: Shield,
  eye: Eye,
  'eye-off': EyeOff,
  check: Check,
  'alert-circle': CircleAlert,
  refresh: RefreshCw,
  copy: Copy,
  plus: Plus,
  filter: Funnel,
  terminal: Terminal,
  'chevron-up': ChevronUp,
  maximize: Maximize2,
  minimize: Minimize2,
  'check-circle': CircleCheck,
  circle: Circle,
  'arrow-right': ArrowRight,
  'bell-off': BellOff,
  'key-round': KeyRound,
  users: Users,
  webhook: Webhook,
  'file-text': FileText,
  trash: Trash2,
  'external-link': ExternalLink,
  info: Info,
  bell: Bell,
  activity: Activity,
  'more-horizontal': Ellipsis,
  inbox: Inbox,
  layers: Layers,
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

const iconComponent = computed<Component>(() => ICON_MAP[props.name] ?? Circle);
</script>

<template>
  <component
    :is="iconComponent"
    :size="size"
    :stroke-width="1.75"
    aria-hidden="true"
  />
</template>
