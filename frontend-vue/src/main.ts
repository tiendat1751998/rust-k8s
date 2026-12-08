import { createPinia } from 'pinia';
import { createApp } from 'vue';
import ui from '@nuxt/ui/vue-plugin';
import App from './App.vue';
import { registerOfflineIcons } from './icons';
import { createAppRouter } from './router';
import { useAppStore } from './stores/appStore';
import '@fontsource-variable/inter';
import '@fontsource-variable/jetbrains-mono';
import '@xterm/xterm/css/xterm.css';
import 'uplot/dist/uPlot.min.css';
import './style.css';

registerOfflineIcons();

const app = createApp(App);
const pinia = createPinia();

app.use(pinia);
useAppStore(pinia).initTheme();
app.use(createAppRouter());
app.use(ui);

app.mount('#app');
