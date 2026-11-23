import { createPinia } from 'pinia';
import { createApp } from 'vue';
import App from './App.vue';
import { createAppRouter } from './router';
import { useAppStore } from './stores/appStore';
import './style.css';

const app = createApp(App);
const pinia = createPinia();

app.use(pinia);
useAppStore(pinia).initTheme();
app.use(createAppRouter());

app.mount('#app');
