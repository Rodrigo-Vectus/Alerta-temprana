import { createContext, useCallback, useContext, useEffect, useLayoutEffect, useRef, useState } from 'react'
import { createPortal } from 'react-dom'

// ---------- Formato ----------
export const fmtDate = (d) => (d ? new Date(d.length === 10 ? `${d}T12:00:00` : d).toLocaleDateString('es-AR', { day: '2-digit', month: '2-digit', year: 'numeric' }) : '—')
export const fmtDateTime = (d) => (d ? new Date(d).toLocaleString('es-AR', { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false }) : '—')
export const fmtPct = (v, digits = 1) => (v === null || v === undefined ? '—' : `${(v * 100).toFixed(digits)}%`)
export function timeAgo(d) {
  if (!d) return '—'
  const s = Math.round((Date.now() - new Date(d).getTime()) / 1000)
  if (s < 60) return 'hace instantes'
  if (s < 3600) return `hace ${Math.round(s / 60)} min`
  if (s < 86400) return `hace ${Math.round(s / 3600)} h`
  return `hace ${Math.round(s / 86400)} d`
}
export function daysUntil(d) {
  if (!d) return null
  const target = new Date(`${d}T23:59:59`)
  return Math.ceil((target - Date.now()) / 86400000)
}

// ---------- Badges ----------
export const STATUS = {
  candidata: { label: 'Candidata', cls: 'b-danger' },
  en_revision: { label: 'En revisión', cls: 'b-warn' },
  aprobada: { label: 'Aprobada', cls: 'b-cyan' },
  enviada: { label: 'Enviada', cls: 'b-ok' },
  monitoreo: { label: 'Monitoreo', cls: 'b-info' },
  descartada_auto: { label: 'Sin aviso', cls: 'b-muted' },
  descartada: { label: 'Descartada', cls: 'b-muted' },
  no_enviada: { label: 'No enviada', cls: 'b-muted' },
  cerrada: { label: 'Cerrada', cls: 'b-ok' },
}

export function StatusBadge({ status }) {
  const s = STATUS[status] || { label: status, cls: 'b-muted' }
  return <span className={`badge ${s.cls}`}>{s.label}</span>
}

export const scoreClass = (v) => (v >= 60 ? 's-high' : v >= 40 ? 's-med' : 's-low')
export function Score({ value, xl = false, label }) {
  return (
    <span className={`score ${scoreClass(value)} ${xl ? 'score-xl' : ''}`} title="Puntaje de riesgo (0-100)">
      {value}{xl && <small>{label || (value >= 60 ? 'Riesgo alto' : value >= 40 ? 'Riesgo medio' : 'Riesgo bajo')}</small>}
    </span>
  )
}

export const RoleBadge = ({ role }) => {
  const map = { admin: 'b-danger', analista: 'b-info', lector: 'b-muted' }
  return <span className={`badge ${map[role] || 'b-muted'}`}>{role}</span>
}

// ---------- Estados de carga ----------
export const Loading = ({ text = 'Cargando' }) => <div className="loading"><div className="spinner" />{text.toUpperCase()}…</div>
export const Empty = ({ icon = '◎', children }) => <div className="empty"><div className="big">{icon}</div>{children}</div>
export const ErrorBox = ({ error }) => (error ? <div className="alert-box err">{error.message || String(error)}</div> : null)

// ---------- Hook de datos ----------
export function useFetch(fn, deps = [], { interval } = {}) {
  const [data, setData] = useState(null)
  const [error, setError] = useState(null)
  const [loading, setLoading] = useState(true)
  const load = useCallback(async (silent = false) => {
    if (!silent) setLoading(true)
    try { setData(await fn()); setError(null) } catch (e) { setError(e) }
    setLoading(false)
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps)
  useEffect(() => { load() }, [load])
  useEffect(() => {
    if (!interval) return undefined
    const t = setInterval(() => load(true), interval)
    return () => clearInterval(t)
  }, [load, interval])
  return { data, error, loading, reload: load, setData }
}

// ---------- Modal ----------
export function Modal({ title, desc, children, onClose, actions }) {
  useEffect(() => {
    const onKey = (e) => e.key === 'Escape' && onClose?.()
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])
  // Se renderiza en <body> para que quede centrado en la pantalla, sin importar el scroll
  // ni las animaciones de la página que lo contiene.
  return createPortal(
    <div className="modal-bg" onMouseDown={(e) => e.target === e.currentTarget && onClose?.()}>
      <div className="modal" role="dialog" aria-modal="true">
        <h3>{title}</h3>
        {desc && <p className="desc">{desc}</p>}
        {children}
        {actions && <div className="modal-actions">{actions}</div>}
      </div>
    </div>,
    document.body,
  )
}

// ---------- Toasts ----------
const ToastCtx = createContext(() => {})
export function ToastProvider({ children }) {
  const [items, setItems] = useState([])
  const push = useCallback((msg, kind = 'ok') => {
    const id = Math.random().toString(36).slice(2)
    setItems((xs) => [...xs, { id, msg, kind }])
    setTimeout(() => setItems((xs) => xs.filter((x) => x.id !== id)), 4500)
  }, [])
  return (
    <ToastCtx.Provider value={push}>
      {children}
      <div className="toasts">{items.map((t) => <div key={t.id} className={`toast ${t.kind}`}>{t.msg}</div>)}</div>
    </ToastCtx.Provider>
  )
}
export const useToast = () => useContext(ToastCtx)

// ---------- Textarea que se agranda según el contenido ----------
export function AutoTextarea({ value, minRows = 2, style, ...props }) {
  const ref = useRef(null)
  useLayoutEffect(() => {
    const el = ref.current
    if (!el) return
    el.style.height = 'auto'
    el.style.height = `${el.scrollHeight + 2}px`
  }, [value])
  return <textarea ref={ref} rows={minRows} value={value} {...props} style={{ minHeight: 0, overflow: 'hidden', resize: 'none', ...style }} />
}

// ---------- Lista de emails como etiquetas ----------
const EMAIL_RE = /^[^@\s]+@[^@\s]+\.[^@\s]+$/
export function EmailChips({ value, onChange, disabled, placeholder = 'nombre@vectus.la' }) {
  const [text, setText] = useState('')
  const [err, setErr] = useState('')
  const add = () => {
    const parts = text.split(/[,;\s]+/).map((x) => x.trim().toLowerCase()).filter(Boolean)
    if (!parts.length) return
    const bad = parts.filter((x) => !EMAIL_RE.test(x))
    if (bad.length) { setErr(`Email inválido: ${bad.join(', ')}`); return }
    onChange([...new Set([...value, ...parts])])
    setText(''); setErr('')
  }
  return (
    <div className="stack" style={{ gap: 10 }}>
      <div className="chips">
        {value.length === 0 && <span className="hint">Sin destinatarios: nadie del SOC recibe el aviso previo.</span>}
        {value.map((e) => (
          <span key={e} className="chip" style={{ cursor: 'default' }}>{e}
            {!disabled && <span className="x" title="Quitar" onClick={() => onChange(value.filter((x) => x !== e))}>×</span>}
          </span>
        ))}
      </div>
      {!disabled && (
        <div className="row">
          <input value={text} placeholder={placeholder} onChange={(e) => { setText(e.target.value); setErr('') }}
            onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ',') { e.preventDefault(); add() } }} />
          <button type="button" className="btn btn-secondary" onClick={add} disabled={!text.trim()}>Agregar</button>
        </div>
      )}
      {err && <div className="alert-box err">{err}</div>}
    </div>
  )
}

// ---------------------------------------------------------------- Combo: selector con búsqueda
// Lista desplegable que filtra mientras se escribe. Acepta un valor que no esté en la lista
// (allowCustom) para no trabar la carga. La lista se dibuja en un portal (position: fixed)
// para que no la recorte el scroll de los modales ni de las tarjetas.
// options: [{ value, label?, hint?, group? }]
export function Combo({ value, onChange, options, placeholder, allowCustom = true, emptyLabel, autoFocus, required, maxItems = 80, searchInList, searchPlaceholder = 'Buscar…' }) {
  // searchInList: el campo se comporta como un selector y la búsqueda va dentro de la lista (para listas largas)
  const ref = useRef(null)
  const listRef = useRef(null)
  const searchRef = useRef(null)
  const [open, setOpen] = useState(false)
  const [query, setQuery] = useState(null)       // null = mostrando el valor elegido
  const [hi, setHi] = useState(0)
  const [rect, setRect] = useState(null)

  const norm = (t) => (t || '').normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase()
  const q = norm(query ?? '')
  const filtered = (options || []).filter((o) => !q || norm(o.label || o.value).includes(q) || norm(o.hint).includes(q)).slice(0, maxItems)
  const exact = (options || []).some((o) => norm(o.value) === q)
  const items = [...filtered]
  if (allowCustom && query && query.trim() && !exact) items.push({ value: query.trim(), label: `Usar «${query.trim()}»`, custom: true })
  const usable = (i) => items[i] && !items[i].disabled
  const firstUsable = () => Math.max(0, items.findIndex((o) => !o.disabled))

  const place = () => { const r = ref.current?.getBoundingClientRect(); if (r) setRect({ left: r.left, top: r.bottom + 4, width: r.width, up: window.innerHeight - r.bottom < 320 && r.top > 320, bottomUp: window.innerHeight - r.top + 4 }) }
  const show = () => { place(); setOpen(true); setHi(firstUsable()) }
  const close = () => { setOpen(false); setQuery(null) }
  const pick = (o) => { if (o.disabled) return; onChange(o.value); close() }

  useEffect(() => {
    if (!open) return undefined
    // Al salir sin elegir, lo escrito queda como valor (si se permiten valores nuevos y no se busca dentro de la lista)
    const out = (e) => {
      if (ref.current?.contains(e.target) || listRef.current?.contains(e.target)) return
      setQuery((cur) => { if (!searchInList && allowCustom && cur && cur.trim()) onChange(cur.trim()); return null })
      setOpen(false)
    }
    const move = () => place()
    document.addEventListener('mousedown', out)
    window.addEventListener('resize', move)
    window.addEventListener('scroll', move, true)
    return () => { document.removeEventListener('mousedown', out); window.removeEventListener('resize', move); window.removeEventListener('scroll', move, true) }
  }, [open, allowCustom, onChange, searchInList])

  useEffect(() => { if (open && searchInList) setTimeout(() => searchRef.current?.focus(), 0) }, [open, searchInList])
  useEffect(() => { listRef.current?.querySelector('.combo-opt.hi')?.scrollIntoView({ block: 'nearest' }) }, [hi])

  const step = (d) => setHi((h) => { let i = h + d; while (i >= 0 && i < items.length && !usable(i)) i += d; return i >= 0 && i < items.length ? i : h })
  const onKey = (e) => {
    if (e.key === 'ArrowDown') { e.preventDefault(); if (!open) show(); else step(1) }
    else if (e.key === 'ArrowUp') { e.preventDefault(); step(-1) }
    else if (e.key === 'Enter' && open) { e.preventDefault(); if (usable(hi)) pick(items[hi]) }
    else if (e.key === 'Enter' && searchInList && !open) { e.preventDefault(); show() }
    else if (e.key === 'Escape') { close(); if (searchInList) ref.current?.querySelector('input')?.focus() }
    else if (e.key === 'Enter' && !open && allowCustom && query && query.trim()) { e.preventDefault(); onChange(query.trim()); setQuery(null) }
    else if (e.key === 'Tab' && open && query && usable(hi)) pick(items[hi])
  }
  const typed = (v) => { setQuery(v); setHi(0); setTimeout(() => setHi(firstUsable()), 0); if (!open) show() }

  // Sin valor elegido el campo queda vacío (se ve el placeholder), así lo que se escribe no se mezcla con un texto previo
  const label = value ? ((options || []).find((o) => o.value === value)?.label || value) : ''
  const shown = searchInList ? label : (query ?? label)
  let lastGroup = null
  return (
    <div className={`combo ${searchInList ? 'combo-select' : ''}`} ref={ref}>
      <input value={shown} placeholder={placeholder} autoFocus={autoFocus} required={required} readOnly={searchInList}
        onFocus={(e) => { if (!searchInList) { e.target.select(); show() } }} onMouseDown={() => searchInList && (open ? close() : show())}
        onClick={() => !searchInList && !open && show()} onKeyDown={onKey}
        onChange={(e) => { typed(e.target.value); if (!e.target.value) onChange('') }} />
      {value && <button type="button" className="combo-clear" tabIndex={-1} title="Borrar" onClick={() => { onChange(''); setQuery(null); ref.current?.querySelector('input')?.focus() }}>×</button>}
      <span className="combo-caret" aria-hidden>▾</span>
      {open && rect && createPortal(
        <div ref={listRef} className={`combo-list ${searchInList ? 'with-search' : ''}`} style={{ left: rect.left, width: rect.width, ...(rect.up ? { bottom: rect.bottomUp } : { top: rect.top }) }}>
          {searchInList && (
            <div className="combo-search">
              <input ref={searchRef} value={query ?? ''} placeholder={searchPlaceholder} onChange={(e) => typed(e.target.value)} onKeyDown={onKey} />
              <span className="combo-count">{filtered.length}</span>
            </div>
          )}
          <div className="combo-scroll">
            {items.length === 0 && <div className="combo-empty">{emptyLabel || 'Sin coincidencias'}</div>}
            {items.map((o, i) => {
              const head = o.group && o.group !== lastGroup ? <div className="combo-group" key={`g-${o.group}`}>{o.group}</div> : null
              lastGroup = o.group || lastGroup
              return [head,
                <div key={`${o.value}-${i}`} title={o.disabled ? o.disabledTitle || 'No disponible' : undefined}
                  className={`combo-opt ${i === hi && !o.disabled ? 'hi' : ''} ${o.value === value ? 'sel' : ''} ${o.custom ? 'custom' : ''} ${o.disabled ? 'off' : ''}`}
                  onMouseEnter={() => !o.disabled && setHi(i)} onMouseDown={(e) => { e.preventDefault(); pick(o) }}>
                  <span>{o.disabled ? '✓ ' : ''}{o.label || o.value}</span>{o.hint && <span className="combo-hint">{o.hint}</span>}
                </div>]
            })}
          </div>
        </div>, document.body)}
    </div>
  )
}


// Selector múltiple con búsqueda: casillas, la lista queda abierta mientras se eligen varias.
// Una opción con `exclusive` (p. ej. «Todos los productos») desmarca el resto y viceversa.
export function MultiCombo({ values, onChange, options, placeholder, emptyLabel, searchPlaceholder = 'Buscar…', allowCustom = true, disabled }) {
  const ref = useRef(null)
  const listRef = useRef(null)
  const searchRef = useRef(null)
  const [open, setOpen] = useState(false)
  const [query, setQuery] = useState('')
  const [hi, setHi] = useState(0)
  const [rect, setRect] = useState(null)

  const norm = (t) => (t || '').normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase()
  const q = norm(query)
  const filtered = (options || []).filter((o) => !q || norm(o.label || o.value).includes(q))
  const exact = (options || []).some((o) => norm(o.value) === q) || values.some((v) => norm(v) === q)
  const custom = values.filter((v) => !(options || []).some((o) => o.value === v)).map((v) => ({ value: v, hint: 'escrito a mano' }))
  const items = [...custom.filter((o) => !q || norm(o.value).includes(q)), ...filtered]
  if (allowCustom && query.trim() && !exact) items.push({ value: query.trim(), label: `Agregar «${query.trim()}»`, custom: true })
  const usable = (i) => items[i] && !items[i].disabled

  const place = () => { const r = ref.current?.getBoundingClientRect(); if (r) setRect({ left: r.left, top: r.bottom + 4, width: r.width, up: window.innerHeight - r.bottom < 340 && r.top > 340, bottomUp: window.innerHeight - r.top + 4 }) }
  const show = () => { if (disabled) return; place(); setOpen(true); setHi(Math.max(0, items.findIndex((o) => !o.disabled))) }
  const close = () => { setOpen(false); setQuery('') }
  const toggle = (o) => {
    if (o.disabled) return
    const on = values.includes(o.value)
    if (o.exclusive) onChange(on ? [] : [o.value])
    else {
      const excl = (options || []).filter((x) => x.exclusive).map((x) => x.value)
      onChange(on ? values.filter((v) => v !== o.value) : [...values.filter((v) => !excl.includes(v)), o.value])
    }
    if (o.custom) setQuery('')
  }

  useEffect(() => {
    if (!open) return undefined
    const out = (e) => { if (!ref.current?.contains(e.target) && !listRef.current?.contains(e.target)) close() }
    const move = () => place()
    document.addEventListener('mousedown', out)
    window.addEventListener('resize', move)
    window.addEventListener('scroll', move, true)
    return () => { document.removeEventListener('mousedown', out); window.removeEventListener('resize', move); window.removeEventListener('scroll', move, true) }
  }, [open])
  useEffect(() => { if (open) setTimeout(() => searchRef.current?.focus(), 0) }, [open])
  useEffect(() => { listRef.current?.querySelector('.combo-opt.hi')?.scrollIntoView({ block: 'nearest' }) }, [hi])

  const step = (d) => setHi((h) => { let i = h + d; while (i >= 0 && i < items.length && !usable(i)) i += d; return i >= 0 && i < items.length ? i : h })
  const onKey = (e) => {
    if (e.key === 'ArrowDown') { e.preventDefault(); if (!open) show(); else step(1) }
    else if (e.key === 'ArrowUp') { e.preventDefault(); step(-1) }
    else if (e.key === 'Enter') { e.preventDefault(); if (!open) show(); else if (usable(hi)) toggle(items[hi]) }
    else if (e.key === 'Escape') { close(); ref.current?.querySelector('input')?.focus() }
  }
  const labelOf = (v) => (options || []).find((o) => o.value === v)?.label || v
  const summary = values.length === 0 ? '' : values.length <= 2 ? values.map(labelOf).join(', ') : `${labelOf(values[0])}, ${labelOf(values[1])} y ${values.length - 2} más`
  const selectable = filtered.filter((o) => !o.disabled && !o.exclusive)
  const allOn = selectable.length > 0 && selectable.every((o) => values.includes(o.value))

  return (
    <div className="combo combo-select" ref={ref}>
      <input readOnly value={summary} placeholder={placeholder} disabled={disabled} onMouseDown={() => (open ? close() : show())} onKeyDown={onKey} />
      {values.length > 0 && <button type="button" className="combo-clear" tabIndex={-1} title="Quitar todos" onClick={() => onChange([])}>×</button>}
      <span className="combo-caret" aria-hidden>▾</span>
      {open && rect && createPortal(
        <div ref={listRef} className="combo-list with-search" style={{ left: rect.left, width: rect.width, ...(rect.up ? { bottom: rect.bottomUp } : { top: rect.top }) }}>
          <div className="combo-search">
            <input ref={searchRef} value={query} placeholder={searchPlaceholder} onChange={(e) => { setQuery(e.target.value); setHi(0) }} onKeyDown={onKey} />
            <span className="combo-count">{values.length ? `${values.length} elegido(s)` : filtered.length}</span>
          </div>
          <div className="combo-scroll">
            {items.length === 0 && <div className="combo-empty">{emptyLabel || 'Sin coincidencias'}</div>}
            {items.map((o, i) => {
              const on = values.includes(o.value)
              return (
                <div key={`${o.value}-${i}`} title={o.disabled ? o.disabledTitle || 'No disponible' : undefined}
                  className={`combo-opt multi ${i === hi && !o.disabled ? 'hi' : ''} ${on ? 'sel' : ''} ${o.custom ? 'custom' : ''} ${o.disabled ? 'off' : ''} ${o.exclusive ? 'excl' : ''}`}
                  onMouseEnter={() => !o.disabled && setHi(i)} onMouseDown={(e) => { e.preventDefault(); toggle(o) }}>
                  <span className="combo-box" aria-hidden>{on || o.disabled ? '✓' : ''}</span>
                  <span className="combo-lbl">{o.label || o.value}</span>{o.hint && <span className="combo-hint">{o.hint}</span>}
                </div>
              )
            })}
          </div>
          <div className="combo-foot">
            {selectable.length > 1 && (
              <button type="button" className="link-btn" onMouseDown={(e) => {
                e.preventDefault()
                const vals = selectable.map((o) => o.value)
                const excl = (options || []).filter((x) => x.exclusive).map((x) => x.value)
                onChange(allOn ? values.filter((v) => !vals.includes(v)) : [...new Set([...values.filter((v) => !excl.includes(v)), ...vals])])
              }}>{allOn ? 'Desmarcar' : 'Marcar'} {q ? 'los filtrados' : 'todos'} ({selectable.length})</button>
            )}
            <span className="spacer" />
            <button type="button" className="btn btn-sm btn-primary" onMouseDown={(e) => { e.preventDefault(); close() }}>Listo</button>
          </div>
        </div>, document.body)}
    </div>
  )
}
