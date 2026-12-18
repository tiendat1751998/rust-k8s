import {
  createRouter,
  createWebHistory,
  type RouteRecordRaw,
  type Router,
  type RouterHistory,
} from 'vue-router';
import { setUnauthorizedHandler } from '@/api/client';
import { ROUTE_CAPABILITY_MAP, type Capability } from '@/api/iam';
import { useAuthStore } from '@/stores/authStore';

export const CANONICAL_ROUTES = [
  '/login',
  '/',
  '/hosts',
  '/workloads',
  '/networking',
  '/databases',
  '/logs',
  '/github',
  '/cicd',
  '/automation',
  '/security',
  '/alerts',
  '/backups',
  '/settings',
] as const;

export interface RouteMetaInfo {
  title: string;
  section?: 'Operations' | 'DevOps & Delivery' | 'DevSecOps & Governance';
  public?: boolean;
  requiresAdmin?: boolean;
  requiredAnyCapabilities?: readonly Capability[];
  showContextSelector?: boolean;
  routeClass?: string;
}

const OPERATIONAL_ROUTE_ORDER = [
  '/',
  '/hosts',
  '/workloads',
  '/networking',
  '/databases',
  '/logs',
  '/github',
  '/cicd',
  '/automation',
  '/security',
  '/alerts',
  '/backups',
  '/settings',
] as const;

const LEGACY_DB_OPS_QUERY_TAB = 'db-ops' as const;

export function findFirstPermittedRoute(
  canAnyFn: (caps: readonly Capability[]) => boolean,
): string | null {
  for (const path of OPERATIONAL_ROUTE_ORDER) {
    const req = ROUTE_CAPABILITY_MAP[path];
    if (!req || req.length === 0 || canAnyFn(req)) {
      return path;
    }
  }
  return null;
}

export function canAccessRoute(
  auth: {
    isAdmin: boolean;
    isCustomPolicyOnly: boolean;
    canAny: (caps: readonly Capability[]) => boolean;
  },
  target: string,
): boolean {
  const [rawPath = '/'] = target.split(/[?#]/);
  const path = rawPath === '/' ? '/' : rawPath.replace(/\/+$/, '');
  if (path === '/login') {
    return true;
  }
  const queryIdx = target.indexOf('?');
  if (path === '/settings' && queryIdx >= 0) {
    const queryStr = target.slice(queryIdx + 1).split('#')[0] ?? '';
    if (new URLSearchParams(queryStr).get('tab') === 'security') {
      return true;
    }
  }
  const required = ROUTE_CAPABILITY_MAP[path];
  if (!required || required.length === 0) {
    return true;
  }
  if (!auth.canAny(required)) {
    return false;
  }
  return true;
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
const OverviewView = () => import('@/views/OverviewView.vue');
const HostsView = () => import('@/views/HostsView.vue');
const WorkloadsView = () => import('@/views/WorkloadsView.vue');
const NetworkingCenterView = () => import('@/views/NetworkingCenterView.vue');
const DatabasesCenterView = () => import('@/views/DatabasesCenterView.vue');
const LogsView = () => import('@/views/LogsView.vue');
const GitHubHubView = () => import('@/views/GitHubHubView.vue');
const CicdCenterView = () => import('@/views/CicdCenterView.vue');
const AutomationView = () => import('@/views/AutomationView.vue');
const SecurityCenterView = () => import('@/views/SecurityCenterView.vue');
const AlertsView = () => import('@/views/AlertsView.vue');
const BackupsView = () => import('@/views/BackupsView.vue');
const SettingsView = () => import('@/views/SettingsView.vue');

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
    component: OverviewView,
    meta: {
      title: 'Fleet Overview',
      section: 'Operations',
      requiredAnyCapabilities: ROUTE_CAPABILITY_MAP['/'],
      showContextSelector: true,
    } satisfies RouteMetaInfo,
  },
  {
    path: '/hosts',
    name: 'hosts',
    component: HostsView,
    meta: {
      title: 'Nodes & Clusters',
      section: 'Operations',
      requiredAnyCapabilities: ROUTE_CAPABILITY_MAP['/hosts'],
      showContextSelector: true,
    } satisfies RouteMetaInfo,
  },
  {
    path: '/workloads',
    name: 'workloads',
    component: WorkloadsView,
    meta: {
      title: 'Workloads',
      section: 'Operations',
      requiredAnyCapabilities: ROUTE_CAPABILITY_MAP['/workloads'],
      showContextSelector: true,
    } satisfies RouteMetaInfo,
  },
  {
    path: '/networking',
    name: 'networking',
    component: NetworkingCenterView,
    meta: {
      title: 'Ingress & Network',
      section: 'Operations',
      requiredAnyCapabilities: ROUTE_CAPABILITY_MAP['/networking'],
    } satisfies RouteMetaInfo,
  },
  {
    path: '/databases',
    name: 'databases',
    component: DatabasesCenterView,
    meta: {
      title: 'Databases & Cache',
      section: 'Operations',
      requiredAnyCapabilities: ROUTE_CAPABILITY_MAP['/databases'],
    } satisfies RouteMetaInfo,
  },
  {
    path: '/logs',
    name: 'logs',
    component: LogsView,
    meta: {
      title: 'Logs & Traces',
      section: 'Operations',
      requiredAnyCapabilities: ROUTE_CAPABILITY_MAP['/logs'],
      showContextSelector: true,
      routeClass: 'route-logs',
    } satisfies RouteMetaInfo,
  },
  {
    path: '/github',
    name: 'github',
    component: GitHubHubView,
    meta: {
      title: 'GitHub & GitOps',
      section: 'DevOps & Delivery',
      requiredAnyCapabilities: ROUTE_CAPABILITY_MAP['/github'],
    } satisfies RouteMetaInfo,
  },
  {
    path: '/cicd',
    name: 'cicd',
    component: CicdCenterView,
    meta: {
      title: 'CI/CD & Registries',
      section: 'DevOps & Delivery',
      requiredAnyCapabilities: ROUTE_CAPABILITY_MAP['/cicd'],
    } satisfies RouteMetaInfo,
  },
  {
    path: '/automation',
    name: 'automation',
    component: AutomationView,
    meta: {
      title: 'Automation & Fleet',
      section: 'DevOps & Delivery',
      requiredAnyCapabilities: ROUTE_CAPABILITY_MAP['/automation'],
    } satisfies RouteMetaInfo,
  },
  {
    path: '/security',
    name: 'security',
    component: SecurityCenterView,
    meta: {
      title: 'Security & Threat',
      section: 'DevSecOps & Governance',
      requiredAnyCapabilities: ROUTE_CAPABILITY_MAP['/security'],
    } satisfies RouteMetaInfo,
  },
  {
    path: '/alerts',
    name: 'alerts',
    component: AlertsView,
    meta: {
      title: 'Alerts & Incidents',
      section: 'DevSecOps & Governance',
      requiredAnyCapabilities: ROUTE_CAPABILITY_MAP['/alerts'],
    } satisfies RouteMetaInfo,
  },
  {
    path: '/backups',
    name: 'backups',
    component: BackupsView,
    meta: {
      title: 'Backups & DR',
      section: 'DevSecOps & Governance',
      requiredAnyCapabilities: ROUTE_CAPABILITY_MAP['/backups'],
    } satisfies RouteMetaInfo,
  },
  {
    path: '/settings',
    name: 'settings',
    component: SettingsView,
    meta: {
      title: 'Settings & IAM',
      section: 'DevSecOps & Governance',
      requiresAdmin: true,
      requiredAnyCapabilities: ROUTE_CAPABILITY_MAP['/settings'],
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
      if (
        to.path === '/backups' &&
        to.query.tab === LEGACY_DB_OPS_QUERY_TAB &&
        !auth.canAny(ROUTE_CAPABILITY_MAP['/backups']) &&
        auth.canAny(ROUTE_CAPABILITY_MAP['/databases'])
      ) {
        return { path: '/databases' };
      }
      const isPersonalSecurityRoute = to.path === '/settings' && to.query.tab === 'security';
      if (!isPersonalSecurityRoute) {
        const required = meta.requiredAnyCapabilities;
        if (required && required.length > 0 && !auth.canAny(required)) {
          const firstPermitted = findFirstPermittedRoute((caps) => auth.canAny(caps));
          if (firstPermitted && firstPermitted !== to.path) {
            return { path: firstPermitted };
          }
          return { path: '/settings', query: { tab: 'security' } };
        }
      }
      if (
        meta.requiresAdmin &&
        !auth.isAdmin &&
        !(meta.requiredAnyCapabilities && auth.canAny(meta.requiredAnyCapabilities))
      ) {
        if (isPersonalSecurityRoute) {
          return true;
        }
        const fallback = auth.isCustomPolicyOnly
          ? (findFirstPermittedRoute((caps) => auth.canAny(caps)) ?? '/settings')
          : '/';
        if (fallback === '/settings') {
          return { path: '/settings', query: { tab: 'security' } };
        }
        return { path: fallback };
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
