// Shows notifications, and keeps a copy of the page so it opens without internet.
const FILES = ['./', 'app.js', 'style.css', 'manifest.json', 'font.woff2', 'icon-192.png']
const TITLES = {trap: 'Something touched a trap', threat: 'Malware site blocked', device: 'New device at home',
  router: 'Your router changed', login: 'Login to your Pi', checkup: 'Weekly check-up', clues: 'What the visitor gave away', test: 'Home watch'}
const SECTION = {trap: 'traps', clues: 'traps', threat: 'pihole', device: 'network', router: 'network', checkup: 'network', login: 'pi'}

self.addEventListener('install', e => {
  self.skipWaiting()
  e.waitUntil(caches.open('app').then(c => c.addAll(FILES)))
})
self.addEventListener('activate', e => e.waitUntil(clients.claim()))
self.addEventListener('fetch', e => {
  if (e.request.method !== 'GET' || !e.request.url.startsWith(registration.scope)) return
  e.respondWith(fetch(e.request).then(r => {
    if (r.ok) { const copy = r.clone(); e.waitUntil(caches.open('app').then(c => c.put(e.request, copy))) }
    return r
  }).catch(() => caches.match(e.request, {ignoreSearch: true}).then(r => r ?? Response.error())))
})
self.addEventListener('push', e => {
  let m = {}
  try { m = e.data.json() } catch {}
  e.waitUntil(Promise.all([
    registration.showNotification(TITLES[m.kind] ?? 'Home watch', {body: m.text ?? '', icon: 'icon-192.png', badge: 'badge.png', data: SECTION[m.kind] ?? 'overview'}),
    clients.matchAll({type: 'window'}).then(all => all.forEach(c => c.postMessage('alert')))
  ]))
})
self.addEventListener('notificationclick', e => {
  e.notification.close()
  const url = new URL('./#' + e.notification.data, registration.scope).href
  e.waitUntil(clients.matchAll({type: 'window'}).then(async all => {
    if (!all.length) return clients.openWindow(url)
    all[0].postMessage({go: e.notification.data})
    return all[0].focus()
  }))
})
