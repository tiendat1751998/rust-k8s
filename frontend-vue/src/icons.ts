import { addCollection } from '@iconify/vue';
import lucideIcons from '@iconify-json/lucide/icons.json';

let registered = false;

export function registerOfflineIcons(): void {
  if (registered) return;
  addCollection(lucideIcons as Parameters<typeof addCollection>[0]);
  registered = true;
}
