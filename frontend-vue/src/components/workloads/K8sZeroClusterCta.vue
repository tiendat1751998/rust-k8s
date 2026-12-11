<script setup lang="ts">
import BaseIcon from '@/components/common/BaseIcon.vue';
import EmptyState from '@/components/common/EmptyState.vue';

withDefaults(
  defineProps<{
    icon?: string;
    title?: string;
    description?: string;
  }>(),
  {
    icon: 'layers',
    title: 'No Kubernetes Cluster Configured',
    description:
      'Import a kubeconfig, connect an AWS EKS cluster, or attach a NAT-relay cluster to inspect pods, ConfigMaps, Helm releases, topology, and RBAC.',
  },
);
</script>

<template>
  <EmptyState
    :icon="icon"
    :title="title"
    :description="description"
    data-testid="k8s-zero-cluster-cta"
  >
    <template #actions>
      <router-link
        to="/hosts?tab=clusters"
        class="btn btn-primary btn-sm"
        data-testid="k8s-connect-cluster-cta"
      >
        <BaseIcon name="plus" :size="14" />
        <span>Import Kubeconfig / Connect Cluster</span>
      </router-link>
    </template>
  </EmptyState>
</template>
