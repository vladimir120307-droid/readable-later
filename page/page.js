const $ = id => document.getElementById(id)
const live = 'live' in document.documentElement.dataset

const make = (tag, name, ...inside) => {
  const e = document.createElement(tag)
  if (name) e.className = name
  e.append(...inside)
  return e
}
const picture = id => {
  const ns = 'http://www.w3.org/2000/svg'
  const svg = document.createElementNS(ns, 'svg')
  const box = document.querySelector('#' + id).getAttribute('viewBox')
  const use = document.createElementNS(ns, 'use')
  use.setAttribute('href', '#' + id)
  svg.setAttribute('viewBox', box)
  svg.setAttribute('aria-hidden', 'true')
  svg.append(use)
  return svg
}

const size = n => {
  for (const unit of ['B', 'kB', 'MB', 'GB']) {
    if (n < 999.5 || unit === 'GB') return `${unit === 'B' || n >= 99.5 ? Math.round(n) : +n.toFixed(1)} ${unit}`
    n /= 1000
  }
}
const time = s => s < 90 ? `${Math.round(s)} seconds` : s < 5400 ? `${Math.round(s / 60)} minutes` : `${+(s / 3600).toFixed(1)} hours`

const CLASSES = {
  open: ['Postcards', 'Not encrypted. Everybody on the way can read them.', 'card', 'card'],
  later: ['Thin envelopes', 'Encrypted, but a quantum computer can work out the key from the recording.', 'thin', 'letter'],
  sealed: ['Sealed letters', 'A key exchange that also withstands quantum computers.', 'sealed'],
  unknown: ['Unknown', 'The start is missing, or the protocol is not known.', 'unknown'],
}

/// Shares out 100 letters. Whatever is there gets at least one.
function letters(bytes) {
  const all = Object.values(bytes).reduce((a, b) => a + b, 0)
  const shares = Object.entries(bytes).map(([name, n]) => ({ name, exact: 100 * n / (all || 1), n: 0 }))
  for (const s of shares) s.n = s.exact ? Math.max(1, Math.floor(s.exact)) : 0
  let left = 100 - shares.reduce((a, s) => a + s.n, 0)
  if (!all) return bytes
  while (left) {
    const step = Math.sign(left)
    shares.filter(s => step > 0 ? s.exact : s.n > 1).sort((a, b) => step * ((b.exact - b.n) - (a.exact - a.n)))[0].n += step
    left -= step
  }
  return Object.fromEntries(shares.map(s => [s.name, s.n]))
}

const trays = {}
for (const [name, [title, text, lies, stands]] of Object.entries(CLASSES)) {
  const top = make('div', 'top', make('div', 'lies', picture(lies)))
  if (stands) top.append(make('div', 'stands', picture(stands)))
  const pile = make('div', 'pile')
  const number = make('b')
  const tray = make('figure', 'tray ' + name, top, pile, make('figcaption', '', number, make('strong', '', title), make('span', '', text)))
  trays[name] = { tray, pile, number, top }
  $('trays').append(tray)
}

function piles(report) {
  const n = letters(report.bytes)
  for (const [name, t] of Object.entries(trays)) {
    t.tray.hidden = name === 'unknown' && !n[name]
    t.top.hidden = !n[name]
    t.number.textContent = n[name]
    while (t.pile.children.length > n[name]) t.pile.lastChild.remove()
    while (t.pile.children.length < n[name]) {
      // nobody stacks letters exactly
      const letter = make('i')
      const chance = Math.sin(t.pile.children.length * 12.9898) * 43758.5453
      letter.style.transform = `translateX(${(4 * (chance - Math.floor(chance)) - 2).toFixed(1)}px)`
      t.pile.append(letter)
    }
  }
  return n
}

const GROUPS = [
  ['open', '', 'Not encrypted', 'Everybody on the way can read this today: the Wi-Fi, the provider and whoever runs a cable in between. Look for a way with encryption, for example https, or DNS over HTTPS in the browser.'],
  ['later', 'client', 'Your program is behind', 'Update it. The new key exchange comes on its own with Firefox 132, OpenSSL 3.5, Go 1.24, Java 27, OpenSSH 9.0, iOS 26 and macOS 26, or anything newer.'],
  ['later', 'server', 'The server is behind', 'Whoever runs it has to act. nginx, for example, offers the new key exchange on its own with OpenSSL 3.5 and TLS 1.3, as long as no ssl_ecdh_curve line says something else.'],
  ['later', '', 'Can be opened later', ''],
  ['unknown', '', 'Unknown', ''],
  ['sealed', '', 'Sealed', 'Both sides know the new key exchange. Nothing to do.'],
]

const opened = new Set()
const seen = new Map()
let when = 'today'
let last

function list(report) {
  const { mail } = report
  if (live) {
    // new ones come first and stay where they are
    for (const m of mail) {
      m.key = [m.from, m.to, m.port, m.how, m.why].join('|')
      if (!seen.has(m.key)) seen.set(m.key, seen.size)
    }
    mail.sort((a, b) => seen.get(b.key) - seen.get(a.key))
  }
  const senders = new Set(mail.map(m => m.from)).size > 1 || live
  const out = []
  for (const [kind, fault, title, advice] of GROUPS) {
    const here = mail.filter(m => m.class === kind && (kind !== 'later' || m.fault === fault))
    if (!here.length) continue
    const rows = make('div')
    for (const why of new Set(here.map(m => m.why))) {
      if (why) rows.append(make('p', 'why', why))
      const all = here.filter(m => m.why === why)
      const key = kind + fault + why
      const table = make('table')
      for (const m of opened.has(key) ? all : all.slice(0, 12)) {
        const icon = picture('i-' + (kind === 'later' && when === 'later' ? 'letter' : kind))
        const to = m.port && ![443, 80, 53].includes(m.port) ? `${m.to}:${m.port}` : m.to
        const how = m.count > 1 ? `${m.how || 'port ' + m.port} (${m.count} times)` : m.how || 'port ' + m.port
        const row = make('tr', '', make('td', 'icon', icon))
        if (senders) row.append(make('td', 'from', m.from))
        row.append(make('td', 'to', to), make('td', 'how', how), make('td', 'size', size(m.bytes)))
        table.append(row)
      }
      rows.append(table)
      if (all.length > 12 && !opened.has(key)) {
        const more = make('button', 'more', `Show all ${all.length}`)
        more.onclick = () => { opened.add(key); show(last) }
        rows.append(more)
      }
    }
    out.push(make('section', 'group', make('div', '', make('h3', '', title), make('p', '', advice)), rows))
  }
  $('list').replaceChildren(...out)
}

function show(report, about) {
  last = report
  if (about) $('about').textContent = about
  $('result').hidden = false
  const n = piles(report)
  const all = report.mail.length
  const can = n.open + (when === 'later' ? n.later : 0)
  $('sum').textContent = !all ? (live ? 'Nothing has been sent yet.' : 'There are no connections in this recording.')
    : when === 'today'
      ? can ? `${can} of 100 letters can be read by everybody on the way.` : 'Nobody on the way can read any of this today.'
      : can ? `${can} of 100 letters can be read once there is a large quantum computer.` : 'Nobody can read any of this later either, as far as is known today.'
  $('trays').className = 'trays ' + when
  if (getSelection().isCollapsed) list(report)
}

document.querySelector('.when').onclick = e => {
  when = e.target.dataset.when ?? when
  for (const b of document.querySelectorAll('[data-when]')) b.setAttribute('aria-pressed', b.dataset.when === when)
  show(last)
}

const fail = message => {
  $('wrong').hidden = !message
  $('wrong').textContent = message
}

async function follow() {
  for (;;) {
    try {
      const report = await (await fetch('report')).json()
      show(report, `Watching for ${time(report.seconds)}, ${report.packets.toLocaleString('en')} packets`)
    } catch {
      $('about').textContent = 'The program has stopped. This is its last result.'
      return
    }
    await new Promise(done => setTimeout(done, 1000))
  }
}

async function open() {
  const wasm = (await WebAssembly.instantiateStreaming(fetch('readable_later.wasm'))).instance.exports
  const text = at => {
    if (!at) return ''
    const memory = new Uint8Array(wasm.memory.buffer)
    const s = new TextDecoder().decode(memory.slice(at, memory.indexOf(0, at)))
    wasm.done(at)
    return s
  }

  async function judge(files) {
    wasm.begin()
    for (const f of files) {
      wasm.file()
      const start = new Uint8Array(await f.slice(0, 2).arrayBuffer())
      if (f.name?.toLowerCase().endsWith('.etl')) throw Error(`Windows cannot be read directly. Turn the file into a recording first:\npktmon etl2pcap ${f.name}`)
      const packed = start[0] === 0x1f && start[1] === 0x8b
      const from = (packed ? f.stream().pipeThrough(new DecompressionStream('gzip')) : f.stream()).getReader()
      for (let done = 0; ;) {
        const piece = (await from.read()).value
        if (!piece) break
        const at = wasm.room(piece.length)
        new Uint8Array(wasm.memory.buffer, at, piece.length).set(piece)
        const wrong = text(wasm.feed(at, piece.length))
        if (wrong) throw Error(wrong)
        done += piece.length
        if (f.size > 5e7) $('about').textContent = `Reading ${f.name}, ${size(done)}`
      }
    }
    return JSON.parse(text(wasm.report()))
  }

  async function take(files) {
    if (!files.length) return
    fail('')
    opened.clear()
    try {
      const report = await judge(files)
      const names = [...files].map(f => f.name).join(', ')
      show(report, `${names}: ${report.packets.toLocaleString('en')} packets in ${time(report.seconds)}`)
      if (report.foreign !== null) fail(`Some packets could not be read. Their kind is number ${report.foreign} in https://www.tcpdump.org/linktypes.html`)
    } catch (e) {
      fail(e.message)
    }
  }

  $('file').onchange = e => take(e.target.files)
  addEventListener('dragover', e => { e.preventDefault(); $('slot').classList.add('over') })
  addEventListener('dragleave', e => e.relatedTarget || $('slot').classList.remove('over'))
  addEventListener('drop', e => { e.preventDefault(); $('slot').classList.remove('over'); take(e.dataTransfer.files) })

  const example = await (await fetch('example.pcap')).blob()
  const report = await judge([example])
  show(report, 'An example: a Linux computer on 25 December 2026')
}

live ? follow() : open().catch(e => fail(String(e)))
