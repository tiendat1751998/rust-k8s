import {
  createRouter,
  createWebHistory,
  type RouteRecordRaw,
  type Router,
  type RouterHistory,
} from 'vue-router';
import { setUnauthorizedHandler } from '@/api/client';
import { useAuthStore } from '@/stores/authStore';

export const CANONICAL_ROUTES = [
  '/login',
  '/',
  '/hosts',
  '/workloads',
  '/logs',
  '/alerts',
  '/backups',
  '/automation',
  '/settings',
] as const;

export interface RouteMetaInfo {
  title: string;
  section?: 'Operations' | 'Governance & Admin';
  public?: boolean;
  requiresAdmin?: boolean;
  showContextSelector?: boolean;
  routeClass?: string;
}

export function isSafeRedirect(target: unknown): target is string {
  return (
    typeof target === 'string' &&
    target.startsWith('/') &&
    !target.startsWith('//') &&
    !target.startsWith('/login')
  );
}

const LoginView = () => import('@/views/LoginView.vue');
const OperationalHubStubView = () => import('@/views/OperationalHubStubView.vue');

const routes: RouteRecordRaw[] = [
  {
    path: '/login',
    name: 'login',
    component: LoginView,
    meta: { title: 'Sign In', public: true } satisfies RouteMetaInfo,
  },
  {
    path: '/',
    name: 'overview',
    component: OperationalHubStubView,
    props: {
      title: 'Fleet Overview',
      description: 'Live fleet telemetry, tunnel health, and unhealthy-first node matrix.',
      defaultTabs: [],
    },
    meta: {
      title: 'Fleet Overview',
      section: 'Operations',
      showContextSelector: true,
    } satisfies RouteMetaInfo,
  },
  {
    path: '/hosts',
    name: 'hosts',
    component: OperationalHubStubView,
    props: {
      title: 'Nodes & Clusters',
      description: 'Zero-SSH outbound tunnel agents, Linux hosts, and registered clusters.',
      defaultTabs: [
        { id: 'hosts', label: 'Linux & Agent Nodes' },
        { id: 'clusters', label: 'Kubernetes & Swarm Clusters' },
      ],
    },
    meta: {
      title: 'Nodes & Clusters',
      section: 'Operations',
      showContextSelector: true,
    } satisfies RouteMetaInfo,
  },
  {
    path: '/workloads',
    name: 'workloads',
    component: OperationalHubStubView,
    props: {
      title: 'Workloads',
      description: 'Unified Kubernetes Deployments, Standalone Docker, and Swarm services.',
      defaultTabs: [
        { id: 'deployments', label: 'K8s Deployments' },
        { id: 'containers', label: 'Docker & Swarm' },
        { id: 'explorer', label: 'Cluster Explorer' },
      ],
    },
    meta: {
      title: 'Workloads',
      section: 'Operations',
      showContextSelector: true,
    } satisfies RouteMetaInfo,
  },
  {
    path: '/logs',
    name: 'logs',
    component: OperationalHubStubView,
    props: {
      title: 'Log Stream',
      description: '100 ms micro-batched log tailing and 4 MiB ring buffer reverse scans.',
      defaultTabs: [],
    },
    meta: {
      title: 'Log Stream',
      section: 'Operations',
      showContextSelector: true,
      routeClass: 'route-logs',
    } satisfies RouteMetaInfo,
  },
  {
    path: '/alerts',
    name: 'alerts',
    component: OperationalHubStubView,
    props: {
      title: 'Alerts & SLOs',
      description: 'Threshold alert rules, active operational incidents, and 30-day SLOs.',
      defaultTabs: [
        { id: 'incidents', label: 'Incidents' },
        { id: 'rules', label: 'Alert Rules' },
        { id: 'slo', label: 'SLOs & Uptime' },
      ],
    },
    meta: {
      title: 'Alerts & SLOs',
      section: 'Governance & Admin',
    } satisfies RouteMetaInfo,
  },
  {
    path: '/backups',
    name: 'backups',
    component: OperationalHubStubView,
    props: {
      title: 'Backups',
      description: 'PostgreSQL and volume backups with env:* secret refs and X25519+AES-256-GCM.',
      defaultTabs: [
        { id: 'snapshots', label: 'Snapshots' },
        { id: 'policies', label: 'Policies' },
        { id: 'storage', label: 'Targets & X25519 Keys' },
      ],
    },
    meta: {
      title: 'Backups',
      section: 'Governance & Admin',
    } satisfies RouteMetaInfo,
  },
  {
    path: '/automation',
    name: 'automation',
    component: OperationalHubStubView,
    props: {
      title: 'Automation',
      description: 'Typed AgentCommand playbooks triggered by incidents, offline nodes, or cron.',
      defaultTabs: [
        { id: 'playbooks', label: 'Playbooks' },
        { id: 'history', label: 'Execution History' },
      ],
    },
    meta: {
      title: 'Automation',
      section: 'Governance & Admin',
    } satisfies RouteMetaInfo,
  },
  {
    path: '/settings',
    name: 'settings',
    component: OperationalHubStubView,
    props: {
      title: 'Settings',
      description: 'Workspace defaults, TOTP 2FA enrollment, RBAC members, channels, and audit ledger.',
      defaultTabs: [
        { id: 'general', label: 'General & Security' },
        { id: 'access', label: 'Users & RBAC' },
        { id: 'channels', label: 'Notification Channels' },
        { id: 'audit', label: 'Audit Ledger' },
      ],
    },
    meta: {
      title: 'Settings',
      section: 'Governance & Admin',
      requiresAdmin: true,
    } satisfies RouteMetaInfo,
  },
];

export function createAppRouter(history?: RouterHistory): Router {
  const router = createRouter({
    history: history ?? createWebHistory(),
    routes,
  });

  setUnauthorizedHandler(() => {
    const current = router.currentRoute.value;
    if (current.path !== '/login') {
      void router.push({
        path: '/login',
        query: { redirect: current.fullPath },
      });
    }
  });

  router.beforeEach(async (to) => {
    const auth = useAuthStore();
    const meta = to.meta as Partial<RouteMetaInfo>;

    if (!meta.public) {
      if (!auth.bootstrapped && !auth.isAuthenticated) {
        await auth.bootstrapSession();
      }
      if (!auth.isAuthenticated) {
        return {
          path: '/login',
          query: { redirect: to.fullPath },
        };
      }
      if (meta.requiresAdmin && !auth.isAdmin) {
        if (to.path === '/settings' && to.query.tab === 'security') {
          return true;
        }
        return { path: '/' };
      }
    }

    if (to.path === '/login' && auth.isAuthenticated) {
      const target = to.query.redirect;
      return isSafeRedirect(target) ? target : '/';
    }

    return true;
  });

  return router;
}
