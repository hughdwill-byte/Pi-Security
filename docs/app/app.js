// Everything the Pi reports includes text that attackers and strangers' devices chose:
// only ever insert it with textContent.
const $ = id => document.getElementById(id)
const el = (tag, props = {}, ...kids) => {
  const {cls, attrs, ...rest} = typeof props === 'string' ? {textContent: props} : props
  const e = Object.assign(document.createElement(tag), rest)
  if (cls) e.className = cls
  for (const [k, v] of Object.entries(attrs ?? {})) e.setAttribute(k, v)
  e.append(...kids.filter(k => k != null && k !== false))
  return e
}
const num = n => n.toLocaleString()
const plural = (n, one, many = one + 's') => `${num(n)} ${n === 1 ? one : many}`
const sum = a => a.reduce((x, y) => x + y, 0)
const clock = t => new Date(t * 1000).toLocaleTimeString([], {hour: 'numeric', minute: '2-digit'})
const day = t => {
  const d = new Date(t * 1000), days = Math.round((new Date().setHours(0, 0, 0, 0) - new Date(d).setHours(0, 0, 0, 0)) / 864e5)
  return days === 0 ? 'Today' : days === 1 ? 'Yesterday' : d.toLocaleDateString([], {weekday: 'short', day: 'numeric', month: 'short'})
}
const when = t => `${day(t)}, ${clock(t)}`
const now = () => Date.now() / 1000

const ICONS = {
  overview: 'M3 11 12 4l9 7M5 10v10h14V10M12 13v3',
  traps: 'M4 8h16M4 8v12h16V8M8 8V5a4 4 0 0 1 8 0v3M9 12v4M15 12v4',
  pihole: 'M12 3 4 6v6c0 5 3.500 8 8 9 4.500-1 8-4 8-9V6zM9 9l6 6M15 9l-6 6',
  network: 'M2.500 9.500a14 14 0 0 1 19 0M6 13.200a9 9 0 0 1 12 0M9.300 16.700a4 4 0 0 1 5.400 0M12 20h.010',
  pi: 'M7 7h10v10H7zM10 3v4M14 3v4M10 17v4M14 17v4M3 10h4M3 14h4M17 10h4M17 14h4',
}
const icon = name => {
  const s = document.createElementNS('http://www.w3.org/2000/svg', 'svg'), p = document.createElementNS(s.namespaceURI, 'path')
  for (const [k, v] of Object.entries({viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', 'stroke-width': 2, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': true})) s.setAttribute(k, v)
  p.setAttribute('d', ICONS[name]); s.append(p)
  return s
}
const SECTIONS = {overview: 'Home', traps: 'Traps', pihole: 'Pi-hole', network: 'Network', pi: 'The Pi'}
const KINDS = {
  trap: ['traps', 'Trap touched'], threat: ['pihole', 'Malware site blocked'], device: ['network', 'New device'],
  router: ['network', 'Router changed'], clues: ['traps', 'What the visitor gave away'], checkup: ['network', 'Weekly check-up'], login: ['pi', 'Login to the Pi'],
}
const section = a => KINDS[a.kind]?.[0] ?? 'pi'
const colours = (e, name) => { e.style.setProperty('--c', `var(--${name})`); e.style.setProperty('--mark', `var(--${name}-mark)`); e.style.setProperty('--m', `var(--${name}-mark)`); return e }

// ---- Talking to the Pi: encrypted messages through an ntfy server ----

const store = {get: k => { try { return localStorage.getItem('homewatch-' + k) } catch { return null } },
  set: (k, v) => { try { v == null ? localStorage.removeItem('homewatch-' + k) : localStorage.setItem('homewatch-' + k, v) } catch {} }}
// The houses this device can see. Each keeps its own data under its id. The first has none, so
// what was saved before there could be several still works.
let homes = JSON.parse(store.get('homes') ?? 'null') ?? (store.get('code') ? [{id: '', code: store.get('code')}] : [])
let home = homes.find(h => h.id === store.get('at')) ?? homes[0]
const mine = key => home.id ? `${key}-${home.id}` : key
const saveHomes = () => { store.set('homes', JSON.stringify(homes)); store.set('code') }
const CODE = /^([\w-]{43})(?:@(https:\/\/[\w.:-]+|http:\/\/localhost:\d+))?$/
const text = new TextEncoder()
const unb64 = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0))
const tob64 = b => btoa(Array.from(b, c => String.fromCharCode(c)).join('')).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
let link, source, data, demo = false, silent = false, waiting = 0, lastTouch = Date.now()

async function connect() {
  const h = home, code = h.code
  const [, k, server = 'https://ntfy.sh'] = code.match(CODE), raw = unb64(k)
  const topic = async dir => {
    const h = await crypto.subtle.digest('SHA-256', new Uint8Array([...text.encode(`topic ${dir} `), ...raw]))
    return `${server}/pi-` + Array.from(new Uint8Array(h).slice(0, 16), b => b.toString(16).padStart(2, '0')).join('')
  }
  const l = {server, key: await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']), up: await topic('to-pi'), down: await topic('to-app')}
  if (h !== home) return // switched houses meanwhile
  link = l
  outbox()
  source?.close()
  const from = source = new EventSource(link.down + '/sse?since=latest')
  source.onmessage = async e => {
    try {
      const m = JSON.parse(e.data)
      let body = m.message
      if (m.attachment) { // long messages arrive as a file
        if (new URL(m.attachment.url).origin !== new URL(server).origin) return
        const r = await fetch(m.attachment.url)
        if (!r.ok) return
        body = await r.text()
      }
      const b = unb64(body.trim())
      const zipped = await crypto.subtle.decrypt({name: 'AES-GCM', iv: b.slice(0, 12), additionalData: text.encode('to-app')}, l.key, b.slice(12))
      const fresh = JSON.parse(await new Response(new Blob([zipped]).stream().pipeThrough(new DecompressionStream('gzip'))).text())
      if (from !== source || data && fresh.t < data.t) return
      data = fresh; silent = false; clearTimeout(waiting); waiting = 0
      store.set(mine('last'), JSON.stringify(data))
      if (h.name !== data.host) { h.name = data.host; saveHomes() }
      render(); outbox()
    } catch (err) { console.warn('Skipped a message', err) }
  }
  ask()
}

// ntfy.sh doesn't let web pages send. With it, messages wait here until the person opens a link
// that carries them to the Pi, which works at home or through Tailscale. The Pi confirms by sending 'done'.
const LABELS = {subscribe: 'notifications', look: 'a closer look', name: 'a name'}
const viaLink = () => link.server === 'https://ntfy.sh'
let pending = []
async function sealed(content) {
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const box = await crypto.subtle.encrypt({name: 'AES-GCM', iv, additionalData: text.encode('to-pi')}, link.key, text.encode(JSON.stringify(content)))
  return tob64(new Uint8Array([...iv, ...new Uint8Array(box)]))
}
async function outbox() {
  const box = $('outbox'), h = home
  if (!h || demo) return box.replaceChildren()
  pending = pending.filter(p => !p.sent || p.sent > (data?.done ?? 0))
  store.set(mine('pending'), pending.length ? JSON.stringify(pending) : null)
  if (!pending.length || !link || !data) return box.replaceChildren()
  if (!data.home && !data.tail) return box.replaceChildren(el('p', 'Your Pi needs an update before the app can send to it. Install the newest version on it first.'))
  const t = Date.now(), {home: lan, tail} = data, path = '/do?m=' + await sealed({t, list: pending.map(p => p.command)})
  if (h !== home) return
  const go = (base, label, cls) => base && el('a', {cls, href: base + path, target: '_blank', rel: 'noreferrer', textContent: label, onclick: () => { for (const p of pending) p.sent = t; store.set(mine('pending'), JSON.stringify(pending)) }})
  const kinds = Object.entries(LABELS).map(([k, v]) => [pending.filter(p => p.command.do === k).length, v]).filter(([n]) => n).map(([n, v]) => n > 1 ? `${n} × ${v.replace(/^a /, '')}` : v)
  box.replaceChildren(el('p', {}, el('strong', `Waiting to send: ${kinds.join(', ')}. `), homes.length > 1 ? `Use the Wi-Fi at ${data.host}${tail ? ', or Tailscale from anywhere' : ''}.` : 'Use your home Wi-Fi.'),
    go(lan, 'Send to your Pi', 'btn'), go(tail, 'Send with Tailscale', 'btn quiet'),
    button('Discard', () => {
      if (pending.some(p => p.command.do === 'subscribe')) { store.set(mine('push')); subscribed = false; render() }
      pending = []; outbox()
    }, 'btn quiet'))
}
setInterval(outbox, 120e3) // the link works for 10 minutes

async function send(command) {
  if (demo) return toast('This is sample data, so nothing was changed.')
  if (viaLink()) {
    pending = pending.filter(p => p.command.do !== command.do || p.command.mac !== command.mac)
    pending.push({command})
    return outbox()
  }
  const r = await fetch(link.up, {method: 'POST', body: await sealed({t: Date.now(), ...command}), headers: {Firebase: 'no'}})
  if (!r.ok) throw Error(r.status)
}

// ask gets fresh numbers. If none come, the page says how old the ones on screen are.
async function ask() {
  if (!link || demo) return
  if (viaLink() && data) return status() // the Pi sends by itself
  clearTimeout(waiting)
  waiting = setTimeout(() => { waiting = 0; silent = true; render() }, 25000)
  status()
  if (!viaLink()) await send({do: 'refresh'}).catch(() => {})
}
setInterval(() => { // often while someone is using it, rarely when it's just left open
  if (document.visibilityState === 'visible' && (Date.now() - lastTouch < 180e3 || Date.now() / 1000 - (data?.t ?? 0) > 900)) ask()
  else status()
}, 60e3)
for (const e of ['pointerdown', 'keydown', 'scroll']) addEventListener(e, () => { lastTouch = Date.now() }, {passive: true})
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState !== 'visible' || !link || demo) return
  lastTouch = Date.now()
  if (source?.readyState === 2) connect(); else ask()
})

// ---- Notifications ----

const canPush = 'serviceWorker' in navigator && 'PushManager' in window && 'Notification' in window
const isApple = /iP(hone|ad|od)/.test(navigator.userAgent) || navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1
const installed = matchMedia('(display-mode: standalone)').matches || navigator.standalone
let subscribed = false

let worker // kept ready, because phones only allow subscribing straight after a tap

async function checkPush() {
  if (!canPush || !home) return
  const h = home, w = h.id ? await navigator.serviceWorker.register('sw.js', {scope: `./${h.id}/`}) : await navigator.serviceWorker.ready
  if (!w.active) await new Promise(done => { const n = w.installing ?? w.waiting; n.onstatechange = () => { if (n.state === 'activated') done() } })
  const s = await w.pushManager.getSubscription()
  if (h !== home) return
  worker = w
  subscribed = !!s && Notification.permission === 'granted' && store.get(mine('push')) === s.endpoint
  if (data) render()
}
async function turnOn() {
  if (demo) return toast('Connect your own Pi first.')
  if (!worker) return toast('The app is still starting. Try again in a few seconds.')
  const options = {userVisibleOnly: true, applicationServerKey: unb64(data.push)}
  const h = home, w = worker
  let step = 'asking permission'
  try {
    if (Notification.permission !== 'granted') {
      const answer = await Notification.requestPermission()
      if (answer !== 'granted') return toast(answer === 'denied' ? "Notifications are blocked. Allow them for this app in your device's settings, then try again." : 'Notifications were not allowed. Tap the button again and choose Allow.')
    }
    step = 'registering this device'
    const s = await w.pushManager.subscribe(options).catch(async e => {
      if (e.name !== 'InvalidStateError') throw e
      await (await w.pushManager.getSubscription())?.unsubscribe() // left over from an earlier pairing
      return w.pushManager.subscribe(options)
    })
    if (h !== home) return toast('You switched houses. Go back and tap Turn on notifications again.')
    step = 'telling your Pi'
    await send({do: 'subscribe', sub: s.toJSON()})
    store.set(mine('push'), s.endpoint)
    subscribed = true; render()
    toast(viaLink() ? 'One step left: tap Send to your Pi.' : 'Your Pi is sending a test notification. It should arrive within a minute.')
  } catch (e) {
    console.warn(e)
    toast(step === 'registering this device' && e.name === 'NotAllowedError' && Notification.permission === 'granted' ? 'Almost there. Tap Turn on notifications once more.'
      : `That didn't work while ${step}: ${e.name} ${e.message}`.slice(0, 200))
  }
}
async function turnOff() {
  const s = await worker?.pushManager.getSubscription()
  await s?.unsubscribe() // the Pi forgets this device when its next notification is refused
  pending = pending.filter(p => p.command.do !== 'subscribe'); outbox()
  store.set(mine('push')); subscribed = false; render()
}

// ---- Pieces ----

let toastTimer
function toast(message) { $('toast').textContent = message; clearTimeout(toastTimer); toastTimer = setTimeout(() => { $('toast').textContent = '' }, 6000 + message.length * 60) }

const button = (label, onclick, cls = 'btn') => el('button', {type: 'button', textContent: label, onclick, cls})
const panel = (title, ...kids) => el('section', {cls: 'panel'}, el('h2', title), ...kids)
const band = (title, sub, ...kids) => {
  const status = el('button', {type: 'button', id: 'status', title: 'Get fresh numbers', onclick: () => { lastTouch = Date.now(); if (link && viaLink()) toast('Your Pi sends new numbers every 10 minutes, and after each alert.'); ask() }})
  return el('header', {cls: 'band'}, el('div', {cls: 'top'}, demo ? el('span', 'Sample data') : homes.length < 2 ? el('span', data.host) : houses(), status), el('h1', title), sub && el('p', {cls: 'sub', textContent: sub}), ...kids)
}
const houses = () => el('select', {onchange: e => visit(homes[e.target.value]), attrs: {'aria-label': 'House'}},
  ...homes.map((h, i) => el('option', {value: i, selected: h === home, textContent: h.name ?? 'New house'})))
function status() {
  const s = $('status')
  if (!s) return
  const age = now() - data.t
  s.textContent = demo ? 'Exit' : waiting ? 'Checking' : age < 90 ? 'Up to date' : `As of ${age < 72e3 ? clock(data.t) : when(data.t)}`
  if (demo) s.onclick = () => { location.hash = ''; location.reload() }
}

const memory = {} // choices that survive a redraw
const seg = (key, options, cls = '') => el('div', {cls: 'seg ' + cls}, ...Object.entries(options).map(([value, label]) =>
  el('button', {type: 'button', textContent: label, attrs: {'aria-pressed': memory[key] === value}, onclick: () => { memory[key] = value; render() }})))

function alertList(alerts, key) {
  if (!alerts.length) return el('p', {cls: 'muted', textContent: 'Nothing in the past week.'})
  const show = memory[key + 'all'] ? alerts.length : 6
  return el('div', {}, el('ul', {cls: 'alerts'}, ...alerts.slice(0, show).map(a => {
    const name = section(a), t = a.text.replace(/^weekly check-up\n/, ''), words = a.kind === 'login' ? t : t.charAt(0).toUpperCase() + t.slice(1)
    return colours(el('li', {}, el('span', {cls: 'ico'}, icon(name)), el('div', {}, el('p', {}, el('strong', KINDS[a.kind]?.[1] ?? 'Alert'), el('span', {cls: 'muted', textContent: `  ${when(a.t)}`})), el('p', words))), name)
  })), alerts.length > show && button(`Show all ${alerts.length}`, () => { memory[key + 'all'] = true; render() }, 'btn quiet'))
}

// bars draws hourly numbers for the last day, or daily ones for the week.
function bars(key, title, unit, main, rest, names) {
  memory[key] ??= 'day'
  const week = memory[key] === 'week', cols = []
  if (week) {
    for (let i = 0; i < main.length; i++) {
      const t = (data.hour + i) * 3600, d = new Date(t * 1000).toDateString()
      if (cols.at(-1)?.d !== d) cols.push({t, d, a: 0, b: 0})
      cols.at(-1).a += main[i]; cols.at(-1).b += rest?.[i] ?? 0
    }
    if (cols.length > 7) cols.shift() // the oldest day is only partly covered
  } else for (let i = main.length - 24; i < main.length; i++) cols.push({t: (data.hour + i) * 3600, a: main[i], b: rest?.[i] ?? 0})
  const label = c => week ? day(c.t) : `${clock(c.t)} to ${clock(c.t + 3600)}`
  const peak = Math.max(2, ...cols.map(c => c.a + c.b)), mag = 10 ** Math.floor(Math.log10(peak))
  const max = [1, 2, 4, 6, 8, 10].map(k => k * mag).find(k => k >= peak && k % 2 === 0)
  const plot = el('div', {cls: 'plot', tabIndex: 0, attrs: {role: 'img', 'aria-label': `${title}. Use the left and right arrow keys to read values, or open the table below.`}},
    ...cols.map(c => {
      const bar = (n, cls) => { const i = el('i', {cls}); i.style.height = 100 * n / max + '%'; return i }
      return el('div', {cls: 'col'}, c.b > 0 && bar(c.b, 'rest'), c.a > 0 && bar(c.a, ''))
    }))
  const chart = el('div', {cls: 'chart'}, plot, ...[max, max / 2, 0].map((v, i) => { const t = el('span', {cls: 'tick', textContent: num(v)}); t.style.top = i * 85 + 'px'; return t }))
  let at = -1
  const point = i => {
    chart.querySelector('.tip')?.remove(); chart.querySelector('.on')?.classList.remove('on'); at = i
    if (i < 0) return
    plot.children[i].classList.add('on')
    const c = cols[i], tip = el('div', {cls: 'tip', textContent: names ? `${label(c)}: ${num(c.a)} ${names[0]}, ${num(c.b)} ${names[1]}` : `${label(c)}: ${plural(c.a, unit)}`, attrs: {role: 'status'}})
    const x = (i + .5) / cols.length
    tip.style.left = 100 * x + '%'; tip.style.transform = `translateX(-${100 * x}%)`
    chart.append(tip)
  }
  plot.onpointermove = plot.onpointerdown = e => { const r = plot.getBoundingClientRect(); point(Math.min(cols.length - 1, Math.max(0, Math.floor((e.clientX - r.left) / r.width * cols.length)))) }
  plot.onpointerleave = plot.onblur = () => point(-1)
  plot.onkeydown = e => {
    const d = {ArrowLeft: -1, ArrowRight: 1}[e.key]
    if (d) { e.preventDefault(); point(at < 0 ? cols.length - 1 : Math.min(cols.length - 1, Math.max(0, at + d))) }
  }
  chart.append(el('div', {cls: 'axis'}, el('span', week ? day(cols[0].t) : when(cols[0].t)), el('span', week ? 'Today' : 'Now')))
  const details = el('details', {open: !!memory[key + 'table'], ontoggle: e => { memory[key + 'table'] = e.target.open }}, el('summary', 'Show as a table'), el('table', {},
    el('thead', {}, el('tr', {}, el('th', 'Time'), ...(names ?? [unit + 's']).map(n => el('th', {cls: 'n', textContent: n})))),
    el('tbody', {}, ...cols.filter(c => c.a + c.b).reverse().map(c => el('tr', {}, el('td', label(c)), el('td', {cls: 'n', textContent: num(c.a)}), names && el('td', {cls: 'n', textContent: num(c.b)}))))))
  return el('section', {cls: 'panel'}, el('div', {cls: 'head'}, el('h2', title), seg(key, {day: '24 hours', week: '7 days'})),
    names && el('div', {cls: 'legend'}, el('span', {}, el('i'), names[0]), el('span', {}, el('i', {cls: 'rest'}), names[1])), chart, details)
}

function ranking(title, list, empty, extra) {
  return panel(title, list.length ? el('ul', {cls: 'rank'}, ...list.map(r => {
    const bar = el('i')
    bar.style.width = 100 * r.n / list[0].n + '%'
    return el('li', {}, el('div', {}, el('span', r.name || '(empty)'), el('span', num(r.n))), bar, extra && el('span', {cls: 'muted', textContent: extra(r)}))
  })) : el('p', {cls: 'muted', textContent: empty}))
}

function meter(name, value, part, note) {
  const bar = el('i')
  bar.style.width = 100 * Math.min(1, Math.max(0, part)) + '%'
  return el('div', {cls: 'meter'}, el('div', {}, el('strong', name), el('span', value)), el('div', {cls: 'bar'}, bar), note && el('p', {cls: 'risk small', textContent: note}))
}

// ---- Pages ----

const dayOf = list => sum(list.slice(-24))
const unknown = () => Object.values(data.devices).filter(d => !d.Known).length
const alertsIn = name => data.alerts.filter(a => section(a) === name)
const whose = ip => { const d = Object.values(data.devices).filter(d => d.IP === ip).sort((a, b) => b.Last.localeCompare(a.Last))[0]; return d?.Name || d?.Host || (d?.Kind ? 'Probably ' + d.Kind : '') }
const offline = () => !demo && now() - data.t > 2400
const share = () => { const t = dayOf(data.pihole.total); return t ? Math.round(100 * dayOf(data.pihole.blocked) / t) : 0 }

const pages = {
  overview() {
    const since = now() - 86400, recent = data.alerts.filter(a => a.t > since)
    const check = recent.filter(a => ['trap', 'threat', 'device', 'router'].includes(a.kind)).length, broken = Object.keys(data.problems).length
    const title = offline() ? "Your Pi isn't reporting" : check ? `${plural(check, 'thing')} to check` : broken ? 'Part of the watch is down' : 'All quiet at home'
    const sub = offline() ? `The last word from it was ${when(data.t).replace('Today, ', 'at ').replace('Y', 'y')}. Check that it has power and internet.`
      : check ? 'Alerts from the past 24 hours, on the hour they happened.' : 'No alerts to act on in the past 24 hours.'
    const deg = data.system.temp
    const values = {traps: plural(dayOf(data.traps.conns), 'visit'), pihole: data.pihole ? `${share()}% of lookups blocked` : 'Not set up',
      network: unknown() ? `${unknown()} not confirmed` : `${plural(Object.keys(data.devices).length, 'device')}, all yours`, pi: broken ? `${plural(broken, 'check')} not working` : deg ? `${Math.round(deg)} °C, all working` : 'All working'}
    const watch = el('div', {cls: 'watch'}, ...['traps', 'pihole', 'network', 'pi'].map(name => {
      const marks = recent.filter(a => section(a) === name)
      return el('a', {cls: 'lane ' + name, href: '#' + name, attrs: {'aria-label': `${SECTIONS[name]}: ${values[name]}, ${plural(marks.length, 'alert')} in 24 hours`}},
        el('span', {cls: 'name'}, el('i'), SECTIONS[name]), el('span', {cls: 'val', textContent: values[name]}),
        el('span', {cls: 'track'}, ...marks.map(a => { const b = el('b', {title: when(a.t)}); b.style.left = `clamp(6px, ${100 * (a.t - since) / 86400}%, calc(100% - 6px))`; return b })))
    }), el('div', {cls: 'hours'}, el('span', `Yesterday, ${clock(since)}`), el('span', 'Now')))
    memory.filter ??= 'all'
    const shown = memory.filter === 'all' ? data.alerts : alertsIn(memory.filter)
    return [band(title, sub, watch), el('div', {cls: 'body'}, pushCard(),
      el('section', {cls: 'panel'}, el('div', {cls: 'head'}, el('h2', 'Alerts this week'), seg('filter', {all: 'All', traps: 'Traps', pihole: 'Pi-hole', network: 'Network', pi: 'Pi'}, 'all')), alertList(shown, 'home')))]
  },
  traps() {
    const t = data.traps, n = sum(t.conns)
    return [band(n ? `${plural(n, 'visit')} to your traps` : 'Nobody has touched the traps', n ? `From ${plural(t.sources, 'address', 'addresses')} in the past week. Nobody gets in: the computer behind them is fake.` : 'The fake logins are waiting. Nothing at home should ever use them.'),
      el('div', {cls: 'body'}, bars('traps', 'Login attempts', 'attempt', t.logins),
        el('div', {cls: 'ranks'}, ranking('Which trap', t.byTrap, 'No visits yet.'), ranking('Who came', t.ips.map(r => ({...r, name: whose(r.name) ? `${whose(r.name)} (${r.name})` : r.name})), 'No visits yet.')),
        el('div', {cls: 'ranks'}, ranking('Usernames tried', t.users, 'None yet.'), ranking('Passwords tried', t.passwords, 'None yet.')),
        panel('What they gave away', el('p', {cls: 'muted', textContent: 'Some guesses open a fake computer. It runs nothing, but records what they do. To report someone, open your Pi\'s dashboard at home and choose Evidence.'}), t.clues?.length ? el('ul', {cls: 'tries'}, ...t.clues.slice(0, memory.clues ? 40 : 10).map(c => el('li', {}, el('span', {}, `${c.what}: `, el('code', c.text)), el('span', {cls: 'muted', textContent: c.trap}), el('span', {cls: 'muted', textContent: whose(c.ip) || c.ip}), el('span', {cls: 'muted', textContent: when(c.t)})))) : el('p', {cls: 'muted', textContent: 'Nothing yet.'}),
          t.clues?.length > 10 && !memory.clues && button(`Show all ${t.clues.length}`, () => { memory.clues = true; render() }, 'btn quiet')),
        panel('Latest attempts', t.recent.length ? el('ul', {cls: 'tries'}, ...t.recent.map(r => el('li', {}, el('span', {}, el('code', r.user || '(empty)'), ' with ', el('code', r.pass || '(empty)')), el('span', {cls: 'muted', textContent: r.trap}), el('span', {cls: 'muted', textContent: r.ip}), el('span', {cls: 'muted', textContent: when(r.t)})))) : el('p', {cls: 'muted', textContent: 'No login attempts yet.'})),
        panel('Trap alerts', alertList(alertsIn('traps'), 'traps')))]
  },
  pihole() {
    const p = data.pihole
    if (!p) return [band('No Pi-hole numbers', data.problems['Pi-hole numbers'] ?? "Pi-hole isn't installed on this Pi. Adding it blocks ads and malware for the whole house."), el('div', {cls: 'body'}, panel('Malware alerts', alertList(alertsIn('pihole'), 'pihole')))]
    return [band(`${share()}% of lookups blocked`, `${num(dayOf(p.blocked))} of ${num(dayOf(p.total))} in the past 24 hours: ads, trackers and harmful sites.`),
      el('div', {cls: 'body'}, bars('pihole', 'Website lookups', 'lookup', p.blocked, p.total.map((n, i) => n - p.blocked[i]), ['blocked', 'allowed']),
        panel('Malware alerts', alertList(alertsIn('pihole'), 'pihole')),
        el('div', {cls: 'ranks'}, ranking('Most blocked sites, 24 hours', p.sites, 'Nothing blocked yet.'), ranking('Busiest devices, 24 hours', p.devices, 'No lookups yet.', r => `${Math.round(100 * (r.of ?? 0) / r.n)}% blocked`)))]
  },
  network() {
    const list = Object.entries(data.devices).sort(([, a], [, b]) => a.Known - b.Known || b.Last.localeCompare(a.Last)), n = unknown()
    const risky = list.filter(([, d]) => d.Open?.length)
    return [band(n ? `${plural(n, 'device')} to confirm` : `${plural(list.length, 'device')}, all yours`, n ? "Name the ones you recognise. If one isn't yours, change your Wi-Fi password." : 'You get an alert when something new joins.'),
      el('div', {cls: 'body'},
        panel('Devices', el('ul', {cls: 'devices'}, ...list.map(([mac, d]) => {
          const last = Date.parse(d.Last) / 1000, kind = d.Kind ? 'Probably ' + d.Kind : '', name = d.Name || d.Host || kind || 'Unknown device'
          const input = el('input', {value: d.Name || d.Host, maxLength: 60, placeholder: 'Name', attrs: {'aria-label': `Name for ${name}`}}), go = el('button', {textContent: d.Known ? 'Rename' : "It's mine", cls: d.Known ? 'btn quiet' : 'btn'})
          const form = el('form', {onsubmit: async e => {
            e.preventDefault(); go.disabled = true
            try { await send({do: 'name', mac, name: input.value}); if (!demo) { d.Name = input.value; d.Known = true; input.blur(); toast(viaLink() ? 'Name any others, then tap Send to your Pi.' : `Saved as ${input.value || 'yours'}.`); render() } } catch { toast("That didn't save. Check your connection and try again.") }
            go.disabled = false
          }}, input, go)
          const look = button('Look closer', async () => {
            if (demo) return toast('This is sample data, so there is nothing to look at.')
            look.disabled = true; look.textContent = viaLink() ? 'Added' : 'Looking'; memory['d' + mac] = true
            try { await send({do: 'look', mac}); toast(viaLink() ? 'Tap Send to your Pi. The details update about 20 seconds later.' : 'Your Pi is checking it now. The details update in about 20 seconds.') } catch { toast("That didn't send. Check your connection and try again."); look.disabled = false; look.textContent = 'Look closer' }
          }, 'btn quiet')
          const more = el('details', {open: !!memory['d' + mac], ontoggle: e => { memory['d' + mac] = e.target.open }}, el('summary', 'Details'),
            el('dl', {}, ...(d.Info ?? []).flatMap(f => [el('dt', f.K), el('dd', f.V)])),
            el('p', {cls: 'muted small', textContent: Date.parse(d.Looked) > 0 ? `Checked ${when(Date.parse(d.Looked) / 1000)}. Devices describe themselves, so they can lie.` : 'Not checked yet.'}), look)
          return el('li', {}, el('div', {}, el('h3', {}, name, !d.Known && el('span', {cls: 'tag', textContent: 'New'})), el('p', {cls: 'small', textContent: [name !== kind && kind, d.Vendor && 'made by ' + d.Vendor].filter(Boolean).join(', ').replace(/^m/, 'M')}), el('p', {cls: 'muted small', textContent: `${d.IP}, ${data.t - last < 600 ? 'here now' : 'last seen ' + when(last).replace(/^[TY]/, c => c.toLowerCase())}` }), el('p', {cls: 'muted small', textContent: mac}),
            ...(d.Open ?? []).map(o => el('p', {cls: 'risk small', textContent: `Open: ${o}`})), more), form)
        }))),
        panel('Weekly check-up', el('p', data.checkup > 0 ? `Last done ${when(data.checkup)}. ${risky.length ? `${plural(risky.length, 'device')} left a risky service open, marked in the list above.` : 'No risky services were open.'}` : 'The first one runs an hour after setup.'), el('p', {cls: 'muted', textContent: data.router ? `Router: ${data.router}` : 'The router has not been found yet.'})),
        panel('Network alerts', alertList(alertsIn('network'), 'network')))]
  },
  pi() {
    const s = data.system, gb = n => n < 1e9 ? Math.round(n / 1e6) + ' MB' : (n / 1e9).toFixed(1) + ' GB', used = (s.memTotal - s.memFree) / s.memTotal, disk = (s.diskTotal - s.diskFree) / s.diskTotal, bad = Object.entries(data.problems)
    const up = s.uptime > 172800 ? `${Math.floor(s.uptime / 86400)} days` : plural(Math.max(1, Math.floor(s.uptime / 3600)), 'hour')
    const features = {traps: 'Traps', devices: 'New devices', identify: 'Device details', threats: 'Infected devices', router: 'Router check', logins: 'Logins to the Pi', checkup: 'Weekly check-up'}
    return [band(bad.length ? `${plural(bad.length, 'check')} not working` : 'The Pi is healthy', s.uptime ? `Running for ${up} without a restart.` : null),
      el('div', {cls: 'body'},
        bad.length > 0 && panel('Needs fixing', el('ul', {cls: 'checks'}, ...bad.map(([k, v]) => el('li', {}, el('strong', k), el('span', {cls: 'bad', textContent: v}))))),
        panel('Health', el('div', {cls: 'meters'},
          s.temp && meter('Temperature', `${Math.round(s.temp)} °C`, s.temp / 85, s.temp >= 75 && 'Hot: it slows down at 80 °C. Give it more air.'),
          s.memTotal && meter('Memory', `${Math.round(used * 100)}% of ${gb(s.memTotal)}`, used, used > .9 && 'Nearly full.'),
          s.diskTotal && meter('Memory card', `${Math.round(disk * 100)}% of ${gb(s.diskTotal)}`, disk, disk > .9 && 'Nearly full.'),
          s.load != null && meter('Processor', `${Math.round(100 * s.load / s.cpus)}% busy`, s.load / s.cpus))),
        panel('What it watches', el('ul', {cls: 'checks'}, ...Object.entries(features).map(([k, v]) => el('li', {}, el('span', v), el('span', {cls: 'muted', textContent: data.off?.includes(k) ? 'Off' : 'On'}))))),
        panel('Logins', alertList(alertsIn('pi'), 'pi')),
        settings())]
  },
}

function pushCard() {
  if (demo || subscribed) return null
  if (canPush && data.push) return el('section', {cls: 'notice calm'}, el('p', 'Get alerts on this device, even when the app is closed.'), button('Turn on notifications', turnOn))
  if (isApple && !installed) return el('section', {cls: 'notice calm'}, el('p', 'For notifications, add this to your Home Screen: tap Share, then Add to Home Screen. Open it from there and paste your code.'), button('Copy code', copyCode))
  return null
}
const copyCode = () => navigator.clipboard.writeText(home.code).then(() => toast('Copied. Treat it like a password.'), () => toast('Copying was blocked by the browser.'))
function settings() {
  if (demo) return null
  return panel('This device', el('p', {cls: 'muted', textContent: subscribed ? 'Notifications are on.' : 'Notifications are off.'}), el('div', {cls: 'row'},
    subscribed && button('Send a test notification', turnOn, 'btn quiet'), subscribed ? button('Turn off notifications', turnOff, 'btn quiet') : canPush && data.push && button('Turn on notifications', turnOn), button('Copy code for another device', copyCode, 'btn quiet'),
    button('Add another house', () => { $('nav').replaceChildren(); setup() }, 'btn quiet'), button(homes.length > 1 ? `Remove ${data.host}` : 'Disconnect this device', leave, 'btn quiet')))
}
async function leave() {
  if (!confirm(`Disconnect this device from ${home.name ?? 'this Pi'}?`)) return
  if (data && canPush && subscribed) await turnOff()
  if (home.id) await (await navigator.serviceWorker?.getRegistration(`./${home.id}/`))?.unregister()
  for (const k of ['last', 'pending', 'push']) store.set(mine(k))
  homes = homes.filter(h => h !== home); saveHomes(); store.set('at')
  location.hash = ''; location.reload()
}

function setup(message) {
  const back = homes.filter(h => h !== home || !silent)
  $('nav').replaceChildren()
  const input = el('input', {placeholder: 'Paste your code', autocomplete: 'off', spellcheck: false, attrs: {'aria-label': 'Pairing code'}})
  $('main').replaceChildren(colours(el('header', {cls: 'band'}, el('h1', homes.length ? 'Add a house' : 'Connect to your Pi'), el('p', {cls: 'sub', textContent: 'See what your home security Pi has noticed, and get its alerts, wherever you are.'})), 'overview'),
    el('div', {cls: 'setup'}, message && el('p', {cls: 'notice', textContent: message}),
      homes.length > 0 && el('div', {cls: 'row'}, ...back.map(h => button(`Open ${h.name ?? 'the other house'}`, () => visit(h), 'btn quiet')), home && silent && button(`Remove ${home.name ?? 'this house'}`, leave, 'btn quiet')),
      el('form', {onsubmit: e => { e.preventDefault(); const v = input.value.trim().split('#').at(-1); CODE.test(v) ? pair(v) : setup("That isn't a pairing code. Copy the whole code from your Pi's dashboard.") }}, input, el('button', {cls: 'btn', textContent: 'Connect'})),
      el('div', {}, el('h2', 'Where to find the code'), el('ol', {}, el('li', "At home, open your Pi's dashboard."), el('li', 'Under Phone app, press Connect a device.'), el('li', 'Copy the code and paste it here.'))),
      isApple && !installed && el('p', {cls: 'notice calm', textContent: 'On iPhone and iPad, first tap Share, then Add to Home Screen, and open the app from there. Then paste the code.'}),
      el('div', {}, button('Look around with sample data', showDemo, 'btn quiet'))))
}
function pair(code) {
  let h = homes.find(h => h.code === code)
  if (!h) homes.push(h = {id: homes.some(h => !h.id) ? 'h' + Date.now().toString(36) : '', code})
  saveHomes(); visit(h)
}
// visit shows one of the houses, starting with what this device last knew about it.
function visit(h) {
  home = h; store.set('at', h.id)
  source?.close(); source = null; link = null; worker = null; subscribed = silent = demo = false
  try { data = JSON.parse(store.get(mine('last'))) } catch { data = null }
  try { pending = JSON.parse(store.get(mine('pending'))) ?? [] } catch { pending = [] }
  document.activeElement?.blur(); $('outbox').replaceChildren()
  data ? render() : ($('nav').replaceChildren(), $('main').replaceChildren(el('p', {cls: 'boot', textContent: 'Contacting your Pi'})))
  connect(); checkPush().catch(() => {})
}
async function showDemo() {
  data = await (await fetch('demo.json')).json(); demo = true; source?.close(); source = null; outbox()
  const shift = Math.floor((now() - data.t) / 3600) * 3600 // move it to the present, in whole hours
  data.t += shift; data.hour += shift / 3600; data.checkup += shift
  for (const x of [...data.alerts, ...data.traps.recent, ...data.traps.clues]) x.t += shift
  for (const d of Object.values(data.devices)) for (const k of ['First', 'Last', 'Looked']) d[k] = new Date(Date.parse(d[k]) + shift * 1000).toISOString()
  render()
}

function render() {
  if (!data) return silent ? setup("Your Pi didn't answer. Check that it's on, or paste a new code.") : undefined
  if ($('main').contains(document.activeElement) && document.activeElement.tagName === 'INPUT') return status() // don't redraw while typing
  const name = SECTIONS[location.hash.slice(1)] ? location.hash.slice(1) : 'overview'
  const counts = {network: unknown(), pi: Object.keys(data.problems).length}
  $('nav').replaceChildren(...Object.entries(SECTIONS).map(([k, label]) => colours(el('a', {href: '#' + k, attrs: k === name ? {'aria-current': 'page'} : {}}, icon(k), el('span', label), counts[k] > 0 && el('b', {cls: 'count', textContent: counts[k]})), k)))
  $('main').replaceChildren(...pages[name]())
  colours($('main'), name)
  status()
}
addEventListener('hashchange', () => { const h = location.hash.slice(1); if (CODE.test(h) || h.includes('@')) return start(); render(); scrollTo(0, 0); $('main').focus({preventScroll: true}) })

function start() {
  const h = location.hash.slice(1)
  if (CODE.test(h)) { history.replaceState(null, '', location.pathname); return pair(h) } // keep the code out of the address bar
  if (h === 'demo') return showDemo()
  const [page, id] = h.split('@') // from a notification
  if (id != null) { history.replaceState(null, '', '#' + page); home = homes.find(h => h.id === id) ?? home }
  home ? visit(home) : setup()
}
if ('serviceWorker' in navigator) {
  navigator.serviceWorker.register('sw.js').then(checkPush).catch(() => {})
  navigator.serviceWorker.onmessage = e => { if (e.data?.go) location.hash = e.data.go; else ask() }
}
start()
