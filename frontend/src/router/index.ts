import { createRouter, createWebHistory } from 'vue-router'

const router = createRouter({
  history: createWebHistory(import.meta.env.BASE_URL),
  routes: [
    {
      path: '/',
      name: 'dashboard',
      component: () => import('@/views/Dashboard.vue'),
      meta: { title: 'Dashboard' },
    },
    {
      path: '/events',
      name: 'events',
      component: () => import('@/views/EventLog.vue'),
      meta: { title: 'Event Log' },
    },
    {
      path: '/events/:id',
      name: 'event-detail',
      component: () => import('@/views/EventDetail.vue'),
      meta: { title: 'Event Detail' },
      props: true,
    },
    {
      path: '/computers',
      name: 'computers',
      component: () => import('@/views/Computers.vue'),
      meta: { title: 'Computers' },
    },
    {
      path: '/computers/:id',
      name: 'computer-detail',
      component: () => import('@/views/ComputerDetail.vue'),
      meta: { title: 'Computer Detail' },
      props: true,
    },
    {
      path: '/findings',
      name: 'findings',
      component: () => import('@/views/Findings.vue'),
      meta: { title: 'Findings' },
    },
    {
      path: '/findings/:id',
      name: 'finding-detail',
      component: () => import('@/views/FindingDetail.vue'),
      meta: { title: 'Finding Detail' },
      props: true,
    },
    {
      path: '/iocs',
      name: 'iocs',
      component: () => import('@/views/IOCs.vue'),
      meta: { title: 'Indicators of Compromise' },
    },
    {
      path: '/benign',
      name: 'benign-rules',
      component: () => import('@/views/BenignRules.vue'),
      meta: { title: 'Benign Baselines' },
    },
    {
      path: '/config',
      name: 'config',
      component: () => import('@/views/Configuration.vue'),
      meta: { title: 'Configuration' },
    },
    {
      path: '/helper/windows',
      name: 'windows-helper',
      component: () => import('@/views/WindowsHelper.vue'),
      meta: { title: 'Windows Helper' },
    },
    {
      path: '/helper/linux',
      name: 'linux-helper',
      component: () => import('@/views/LinuxHelper.vue'),
      meta: { title: 'Linux Helper' },
    },
    // Back-compat redirects for the old /config/helper URLs.
    {
      path: '/config/windows-helper',
      redirect: '/helper/windows',
    },
    {
      path: '/config/linux-helper',
      redirect: '/helper/linux',
    },
    {
      path: '/:pathMatch(.*)*',
      name: 'not-found',
      redirect: '/',
    },
  ],
  scrollBehavior() {
    return { top: 0 }
  },
})

router.afterEach((to) => {
  const title = typeof to.meta.title === 'string' ? to.meta.title : 'Event Horizon'
  document.title = `${title} · Event Horizon`
})

export default router
