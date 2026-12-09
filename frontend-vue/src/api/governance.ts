export const GOVERNANCE_MODE = {
  SOLO_DEVOPS: 'solo_devops',
  TEAM_FOUR_EYES: 'team_four_eyes',
} as const;

export type GovernanceMode = (typeof GOVERNANCE_MODE)[keyof typeof GOVERNANCE_MODE];

export const WORKSPACE_ROLE_KIND = {
  ADMIN: 'admin',
  OPERATOR: 'operator',
  VIEWER: 'viewer',
} as const;

export const SOLO_DIRECT_CONFIRMATION_TOKEN = '__k8sagents_solo_direct_confirmation__';

export function normalizeGovernanceMode(raw: unknown): GovernanceMode {
  return raw === GOVERNANCE_MODE.SOLO_DEVOPS
    ? GOVERNANCE_MODE.SOLO_DEVOPS
    : GOVERNANCE_MODE.TEAM_FOUR_EYES;
}

export function isSoloDirectConfirmationToken(token: string | null | undefined): boolean {
  return token === SOLO_DIRECT_CONFIRMATION_TOKEN;
}

export function governanceModeLabel(mode: GovernanceMode): string {
  return mode === GOVERNANCE_MODE.SOLO_DEVOPS
    ? 'Solo DevOps (Single-Admin)'
    : 'Team 4-Eyes (Dual-Admin Required)';
}

export function canBypassFourEyes(opts: {
  governanceMode: GovernanceMode;
  isAdmin: boolean;
}): boolean {
  return opts.isAdmin && opts.governanceMode === GOVERNANCE_MODE.SOLO_DEVOPS;
}

export function canUseSoloStepUpConfirmation(opts: {
  governanceMode: GovernanceMode;
  isAdmin: boolean;
  totpEnabled: boolean;
  requireMfa: boolean;
  allowSingleAdminTransition?: boolean;
}): boolean {
  if (!opts.isAdmin || opts.totpEnabled || opts.requireMfa) {
    return false;
  }
  if (opts.governanceMode === GOVERNANCE_MODE.SOLO_DEVOPS) {
    return true;
  }
  return Boolean(opts.allowSingleAdminTransition);
}
