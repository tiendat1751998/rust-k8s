import { ref } from 'vue';
import { apiClient, requireWorkspaceId } from '@/api/client';
import {
  CONTAINER_SHELL_PRESET,
  buildContainerExecWsUrl,
  isValidContainerExecUser,
  sanitizeStepUpToken,
  shellPresetDisplayCmd,
  type ContainerShellPreset,
} from '@/api/dockerOps';
import {
  WORKLOAD_RUNTIME,
  extractRawWorkloadId,
  type WorkloadSummary,
} from '@/api/workloads';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import {
  useTerminalStore,
  type ReconnectSessionResult,
} from '@/stores/terminalStore';
import { isAbortError } from '@/utils/format';

const EXEC_IDLE_TIMEOUT_SECS = 15 * 60;
const EXEC_ACTION_NAME = 'workload.exec';

export interface OpenDockerShellTarget {
  nodeId: string;
  containerId: string;
  containerName: string;
  shellPreset?: ContainerShellPreset;
  user?: string;
  cmd?: string;
  tabId?: string;
}

export interface OpenWorkloadExecOptions {
  workload: WorkloadSummary;
  container?: string;
  approvalRequestId?: string;
  explicitClusterId?: string | null;
  requireFourEyes?: boolean;
  shellPreset?: ContainerShellPreset;
  user?: string;
  cmd?: string;
}

export function resolveExecTargetId(workload: WorkloadSummary, rawId: string): string {
  if (workload.runtime !== WORKLOAD_RUNTIME.K8S) return rawId;
  const parts = rawId.split(':');
  if (parts.length === 3) return `pod:${parts[1]}:${parts[2]}`;
  if (parts.length === 2) return `pod:${rawId}`;
  return `pod:${workload.namespace || 'default'}:${rawId}`;
}

export function useContainerExec() {
  const auth = useAuthStore();
  const app = useAppStore();
  const terminalStore = useTerminalStore();

  const openingExecId = ref<string | null>(null);
  const execError = ref<string | null>(null);
  const defaultShellPreset = ref<ContainerShellPreset>(CONTAINER_SHELL_PRESET.AUTO);

  async function acquireExecTicket(
    execTargetId: string,
    actionSummary: string,
    wsAtOpen: string,
  ): Promise<string> {
    let stepUpToken: string | undefined;

    // 1-click container shell in Solo DevOps mode (no TOTP enrolled & MFA not required):
    // omit X-Step-Up-Token cleanly so backend authorizes directly without StepUpTotpModal friction.
    // If backend policy changed concurrently and returns 403 STEP_UP_REQUIRED, apiClient transparently
    // falls back to StepUpTotpModal (forceTotp: true) and retries.
    if (!auth.canUseSoloStepUp) {
      const requested = await app.requestStepUp({
        actionSummary,
        resourceId: execTargetId,
        action: EXEC_ACTION_NAME,
        targetId: execTargetId,
      });
      if (!requested) {
        const cancelErr = new Error('Step-up authentication cancelled.');
        cancelErr.name = 'AbortError';
        throw cancelErr;
      }
      if (auth.workspaceId !== wsAtOpen) {
        const wsErr = new Error('Workspace changed during terminal authentication.');
        wsErr.name = 'AbortError';
        throw wsErr;
      }
      stepUpToken = sanitizeStepUpToken(requested);
    }

    return apiClient.getWsTicket('exec', execTargetId, stepUpToken);
  }

  async function openDockerContainerShell(target: OpenDockerShellTarget): Promise<boolean> {
    if (!auth.isOperatorOrHigher) return false;
    const rawCid = target.containerId.trim();
    if (!rawCid || !target.nodeId.trim()) return false;
    const lockKey = target.tabId ?? `exec:container:${target.nodeId}:${rawCid}`;
    if (openingExecId.value === lockKey) return false;

    openingExecId.value = lockKey;
    execError.value = null;
    try {
      const wsAtOpen = auth.workspaceId;
      let activePreset = target.shellPreset ?? defaultShellPreset.value;
      let activeUser = target.user?.trim() ?? '';
      if (activeUser && !isValidContainerExecUser(activeUser)) {
        execError.value =
          'Invalid container exec --user (use user or uid[:gid], max 64 chars, no leading dash).';
        return false;
      }
      const label = target.containerName.trim() || rawCid.slice(0, 12);

      const buildConn = async (
        presetOverride?: ContainerShellPreset,
        userOverride?: string,
      ): Promise<ReconnectSessionResult> => {
        const workspaceId = requireWorkspaceId(auth.workspaceId);
        const chosenPreset = presetOverride ?? activePreset;
        const chosenUser = userOverride !== undefined ? userOverride.trim() : activeUser;
        if (chosenUser && !isValidContainerExecUser(chosenUser)) {
          throw new Error(
            'Invalid container exec --user (use user or uid[:gid], max 64 chars, no leading dash).',
          );
        }
        const ticket = await acquireExecTicket(
          rawCid,
          `Open interactive shell on ${label}`,
          wsAtOpen,
        );
        activePreset = chosenPreset;
        activeUser = chosenUser;
        return {
          wsUrl: buildContainerExecWsUrl({
            workspaceId,
            containerId: rawCid,
            nodeId: target.nodeId,
            runtime: 'docker',
            shellPreset: chosenPreset,
            user: chosenUser || undefined,
            cmd: presetOverride ? undefined : target.cmd,
          }),
          ticket,
        };
      };

      const conn = await buildConn();
      terminalStore.openSession({
        id: lockKey,
        kind: 'exec',
        title: `Shell ${label}`,
        subtitle: `docker · 15m idle`,
        wsUrl: conn.wsUrl,
        ticket: conn.ticket,
        shellCmd: target.cmd?.trim() || shellPresetDisplayCmd(activePreset),
        shellPreset: activePreset,
        execUser: activeUser,
        defaultTimeoutSecs: EXEC_IDLE_TIMEOUT_SECS,
        idleResetOnActivity: true,
        onReconnect: () => buildConn(),
        onShellChange: (nextPreset) => buildConn(nextPreset),
        onUserChange: (nextUser) => buildConn(undefined, nextUser),
      });
      return true;
    } catch (err) {
      if (isAbortError(err)) return false;
      execError.value =
        err instanceof Error ? err.message : 'Unable to start container shell session.';
      return false;
    } finally {
      if (openingExecId.value === lockKey) {
        openingExecId.value = null;
      }
    }
  }

  async function openWorkloadExec(opts: OpenWorkloadExecOptions): Promise<boolean> {
    const { workload, container, approvalRequestId, explicitClusterId } = opts;
    if (!auth.isOperatorOrHigher || openingExecId.value === workload.id) return false;

    const isK8s = workload.runtime === WORKLOAD_RUNTIME.K8S;
    const isDocker = workload.runtime === WORKLOAD_RUNTIME.DOCKER;
    if (!isDocker && !isK8s) return false;

    openingExecId.value = workload.id;
    execError.value = null;
    try {
      const rawId = extractRawWorkloadId(workload);
      const execTargetId = resolveExecTargetId(workload, rawId);
      const clusterAtOpen =
        explicitClusterId && explicitClusterId !== 'all'
          ? explicitClusterId
          : app.selectedClusterId && app.selectedClusterId !== 'all'
            ? app.selectedClusterId
            : null;
      const isKubeSysFourEyes =
        isK8s &&
        workload.namespace?.toLowerCase() === 'kube-system' &&
        Boolean(opts.requireFourEyes) &&
        !auth.canBypassFourEyes;
      const wsAtOpen = auth.workspaceId;
      let activePreset: ContainerShellPreset =
        opts.shellPreset ?? (isDocker ? defaultShellPreset.value : CONTAINER_SHELL_PRESET.SH);
      let activeUser = isDocker ? (opts.user?.trim() ?? '') : '';
      if (activeUser && !isValidContainerExecUser(activeUser)) {
        execError.value =
          'Invalid container exec --user (use user or uid[:gid], max 64 chars, no leading dash).';
        return false;
      }

      const buildConn = async (
        singleUseApprovalId?: string,
        isReconnect = false,
        presetOverride?: ContainerShellPreset,
        userOverride?: string,
      ): Promise<ReconnectSessionResult> => {
        if (isReconnect && isKubeSysFourEyes) {
          throw new Error(
            'Single-use kube-system 4-Eyes approval was already consumed — close and re-open Exec to authorize a fresh ticket.',
          );
        }
        const workspaceId = requireWorkspaceId(auth.workspaceId);
        const chosenPreset = presetOverride ?? activePreset;
        const chosenUser = isDocker
          ? userOverride !== undefined
            ? userOverride.trim()
            : activeUser
          : '';
        if (chosenUser && !isValidContainerExecUser(chosenUser)) {
          throw new Error(
            'Invalid container exec --user (use user or uid[:gid], max 64 chars, no leading dash).',
          );
        }
        const ticket = await acquireExecTicket(
          execTargetId,
          `Open interactive terminal on ${workload.name}`,
          wsAtOpen,
        );
        activePreset = chosenPreset;
        activeUser = chosenUser;

        const effectiveCmd =
          presetOverride !== undefined
            ? undefined
            : opts.cmd?.trim() || (isK8s ? '/bin/sh -i' : undefined);
        return {
          wsUrl: buildContainerExecWsUrl({
            workspaceId,
            containerId: rawId,
            nodeId: workload.node_id,
            runtime: isK8s ? 'k8s' : 'docker',
            shellPreset: chosenPreset,
            user: chosenUser || undefined,
            cmd: effectiveCmd,
            namespace: workload.namespace,
            clusterId: clusterAtOpen,
            container,
            approvalRequestId: singleUseApprovalId,
          }),
          ticket,
        };
      };

      const conn = await buildConn(approvalRequestId, false);
      terminalStore.openSession({
        id: `exec:${workload.id}${container ? `:${container}` : ''}`,
        kind: 'exec',
        title: container ? `Exec ${workload.name} (${container})` : `${isDocker ? 'Shell' : 'Exec'} ${workload.name}`,
        subtitle: `${workload.runtime} · 15m idle`,
        wsUrl: conn.wsUrl,
        ticket: conn.ticket,
        shellCmd: isDocker ? shellPresetDisplayCmd(activePreset) : '/bin/sh',
        shellPreset: activePreset,
        execUser: activeUser,
        defaultTimeoutSecs: EXEC_IDLE_TIMEOUT_SECS,
        idleResetOnActivity: true,
        onReconnect: () => buildConn(undefined, true),
        ...(isDocker
          ? {
              onShellChange: (nextPreset: ContainerShellPreset) =>
                buildConn(undefined, false, nextPreset),
              onUserChange: (nextUser: string) =>
                buildConn(undefined, false, undefined, nextUser),
            }
          : {}),
      });
      return true;
    } catch (err) {
      if (isAbortError(err)) return false;
      execError.value =
        err instanceof Error ? err.message : 'Unable to start container exec session.';
      return false;
    } finally {
      if (openingExecId.value === workload.id) {
        openingExecId.value = null;
      }
    }
  }

  function resetExecState(): void {
    openingExecId.value = null;
    execError.value = null;
  }

  return {
    openingExecId,
    execError,
    defaultShellPreset,
    openDockerContainerShell,
    openWorkloadExec,
    resetExecState,
  };
}
