import { useEffect, useMemo, useRef, useState } from 'react'
import { createPortal } from 'react-dom'

// Filtros por facetas: las opciones salen del contenido que se está viendo, con su cantidad,
// y se recalculan según lo elegido en los demás filtros (si elegís «Microsoft», el filtro
// Producto muestra solo productos de Microsoft). Varios valores dentro de un filtro = «o»;
// entre filtros distintos = «y». Lo elegido queda en la URL (se puede compartir el link).
//
// facets: [{ key, label, get: (item) => valor | [valores] | null, order?: [valores en orden fijo] }]

const vals = (f, it) => { const v = f.get(it); return (Array.isArray(v) ? v : [v]).filter((x) => x !== null && x !== undefined && x !== '') }

export function applyFacets(items, facets, selected, skipKey) {
  return (items || []).filter((it) => facets.every((f) => {
    if (f.key === skipKey) return true
    const sel = selected[f.key]
    if (!sel?.length) return true
    return vals(f, it).some((v) => sel.includes(v))
  }))
}

// Lectura/escritura en la URL: ?fl_vendor=Microsoft~Apache&fl_kind=…
export function facetsFromParams(params, facets) {
  const out = {}
  facets.forEach((f) => { const v = params.get(`fl_${f.key}`); if (v) out[f.key] = v.split('~') })
  return out
}
export function facetsToParams(params, facets, selected) {
  const p = new URLSearchParams(params)
  facets.forEach((f) => { const v = selected[f.key]; if (v?.length) p.set(`fl_${f.key}`, v.join('~')); else p.delete(`fl_${f.key}`) })
  return p
}

export function FacetBar({ items, facets, selected, onChange, total }) {
  const [open, setOpen] = useState(null)
  const active = facets.filter((f) => selected[f.key]?.length)
  const shown = applyFacets(items, facets, selected).length

  const options = useMemo(() => {
    const out = {}
    facets.forEach((f) => {
      const counts = new Map()
      applyFacets(items, facets, selected, f.key).forEach((it) => vals(f, it).forEach((v) => counts.set(v, (counts.get(v) || 0) + 1)))
      ;(selected[f.key] || []).forEach((v) => { if (!counts.has(v)) counts.set(v, 0) })
      let list = [...counts.entries()].map(([value, n]) => ({ value, n }))
      if (f.order) list.sort((a, b) => (f.order.indexOf(a.value) + 1 || 999) - (f.order.indexOf(b.value) + 1 || 999))
      else list.sort((a, b) => b.n - a.n || String(a.value).localeCompare(String(b.value)))
      out[f.key] = list
    })
    return out
  }, [items, facets, selected])

  const toggle = (key, value) => {
    const cur = selected[key] || []
    onChange({ ...selected, [key]: cur.includes(value) ? cur.filter((v) => v !== value) : [...cur, value] })
  }

  return (
    <div className="facets">
      <div className="facet-row">
        <span className="facet-lbl">Filtrar</span>
        {facets.map((f) => {
          const n = selected[f.key]?.length || 0
          const disabled = !options[f.key]?.length
          return (
            <FacetButton key={f.key} facet={f} count={n} disabled={disabled} open={open === f.key}
              onOpen={() => setOpen(open === f.key ? null : f.key)} onClose={() => setOpen(null)}
              options={options[f.key] || []} selected={selected[f.key] || []}
              onToggle={(v) => toggle(f.key, v)} onClear={() => onChange({ ...selected, [f.key]: [] })} />
          )
        })}
        {active.length > 0 && <span className="facet-result">{shown} de {total ?? (items || []).length}</span>}
      </div>
      {active.length > 0 && (
        <div className="facet-chips">
          {active.map((f) => selected[f.key].map((v) => (
            <button key={`${f.key}-${v}`} className="facet-chip" onClick={() => toggle(f.key, v)} title="Quitar">
              <span className="dim">{f.label}:</span> {v} <span className="x">✕</span>
            </button>
          )))}
          <button className="link-btn" onClick={() => onChange({})}>Limpiar filtros</button>
        </div>
      )}
    </div>
  )
}

function FacetButton({ facet, count, disabled, open, onOpen, onClose, options, selected, onToggle, onClear }) {
  const btn = useRef(null)
  const panel = useRef(null)
  const [q, setQ] = useState('')
  const [pos, setPos] = useState(null)

  useEffect(() => {
    if (!open) { setQ(''); return undefined }
    const place = () => { const r = btn.current?.getBoundingClientRect(); if (r) setPos({ left: Math.min(r.left, window.innerWidth - 330), top: r.bottom + 6 }) }
    place()
    const close = (e) => { if (!btn.current?.contains(e.target) && !panel.current?.contains(e.target)) onClose() }
    const esc = (e) => { if (e.key === 'Escape') onClose() }
    document.addEventListener('mousedown', close); document.addEventListener('keydown', esc)
    window.addEventListener('resize', place); window.addEventListener('scroll', place, true)
    return () => { document.removeEventListener('mousedown', close); document.removeEventListener('keydown', esc); window.removeEventListener('resize', place); window.removeEventListener('scroll', place, true) }
  }, [open, onClose])

  const norm = (t) => String(t).normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase()
  const list = options.filter((o) => !q || norm(o.value).includes(norm(q)))
  return (
    <>
      <button ref={btn} className={`facet-btn ${count ? 'on' : ''} ${open ? 'open' : ''}`} onClick={onOpen} disabled={disabled}
        title={disabled ? 'No hay valores para filtrar en lo que se está viendo' : undefined}>
        {facet.label}{count > 0 && <span className="facet-n">{count}</span>}<span className="caret">▾</span>
      </button>
      {open && pos && createPortal(
        <div ref={panel} className="facet-panel" style={{ left: pos.left, top: pos.top }}>
          {options.length > 7 && <input className="facet-search" autoFocus placeholder={`Buscar ${facet.label.toLowerCase()}…`} value={q} onChange={(e) => setQ(e.target.value)} />}
          <div className="facet-list">
            {list.length === 0 && <div className="facet-empty">Sin coincidencias</div>}
            {list.map((o) => (
              <label key={o.value} className={`facet-opt ${o.n === 0 ? 'zero' : ''}`}>
                <input type="checkbox" checked={selected.includes(o.value)} onChange={() => onToggle(o.value)} />
                <span className="facet-val">{o.value}</span><span className="facet-cnt">{o.n}</span>
              </label>
            ))}
          </div>
          {selected.length > 0 && <div className="facet-foot"><button className="link-btn" onClick={onClear}>Quitar este filtro</button></div>}
        </div>, document.body)}
    </>
  )
}
