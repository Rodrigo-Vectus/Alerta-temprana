import { useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { api } from '../api'
import { applyFacets, FacetBar, facetsFromParams, facetsToParams } from '../components/Facets'
import { IconSearch } from '../components/icons'
import { usePageHeader } from '../components/Layout'
import { Empty, ErrorBox, fmtDateTime, Loading, Score, useFetch } from '../components/ui'

export const UcBadge = ({ status }) => (status === 'cerrado'
  ? <span className="badge b-ok">Cerrado</span>
  : <span className="badge b-warn">Abierto</span>)

const BANDS = ['Crítico (80–100)', 'Alto (60–79)', 'Medio (40–59)', 'Bajo (menos de 40)']
const band = (s) => (s >= 80 ? BANDS[0] : s >= 60 ? BANDS[1] : s >= 40 ? BANDS[2] : BANDS[3])
const STAGES = ['Sin empezar', 'En curso', 'Playbook completo']
const stage = (u) => (!u.progress.done ? STAGES[0] : u.progress.done >= u.progress.total ? STAGES[2] : STAGES[1])

const UC_FACETS = [
  { key: 'vendor', label: 'Fabricante', get: (u) => u.vendor },
  { key: 'product', label: 'Producto', get: (u) => u.product },
  { key: 'category', label: 'Tecnología', get: (u) => u.category },
  { key: 'kind', label: 'Tipo de falla', get: (u) => u.kind },
  { key: 'band', label: 'Puntaje', get: (u) => band(u.score), order: BANDS },
  { key: 'status', label: 'Estado', get: (u) => (u.status === 'cerrado' ? 'Cerrado' : 'Abierto'), order: ['Abierto', 'Cerrado'] },
  { key: 'stage', label: 'Avance', get: stage, order: STAGES },
  { key: 'flags', label: 'Atención', get: (u) => [u.clients.ioc > 0 && 'Con indicios de compromiso', u.clients.exposed > 0 && 'Con clientes expuestos',
    u.ransomware === 'Known' && 'Usada en ransomware'].filter(Boolean) },
]

export default function UseCases() {
  usePageHeader('Casos de uso SOC', 'Flujo, playbook y seguimiento de remediación por alerta')
  const navigate = useNavigate()
  const [params, setParams] = useSearchParams()
  const [q, setQ] = useState('')
  const { data, error, loading } = useFetch(() => api.get('/usecases'), [], { interval: 60000 })

  const selected = facetsFromParams(params, UC_FACETS)
  const norm = (t) => (t || '').normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase()
  const searched = (data || []).filter((u) => !q.trim() || norm(`${u.code} ${u.alert_code} ${u.cve_id} ${u.vendor} ${u.product} ${u.title}`).includes(norm(q.trim())))
  const rows = applyFacets(searched, UC_FACETS, selected)

  return (
    <>
      {data?.length > 0 && (
        <div className="toolbar" style={{ marginBottom: 12 }}>
          <span className="spacer" />
          <div className="search"><IconSearch /><input placeholder="Buscar caso, CVE, fabricante…" value={q} onChange={(e) => setQ(e.target.value)} /></div>
        </div>
      )}
      {data?.length > 0 && <FacetBar items={searched} facets={UC_FACETS} selected={selected} onChange={(sel) => setParams(facetsToParams(params, UC_FACETS, sel))} />}
      <div className="card" style={{ padding: '6px 22px' }}>
        <ErrorBox error={error} />
        {loading && !data ? <Loading /> : data?.length === 0 ? (
          <Empty icon="⑂">Todavía no hay casos de uso. Se crean solos cuando se genera un comunicado, o desde el detalle de una alerta.</Empty>
        ) : data && rows.length === 0 ? <Empty>Ningún caso cumple la búsqueda o los filtros elegidos.</Empty> : data && (
          <div className="table-wrap">
            <table className="tbl">
              <thead><tr><th>Caso</th><th>Score</th><th>Alerta</th><th>Vulnerabilidad</th><th>Playbook</th><th>Clientes parcheados</th><th>Estado</th><th>Actualizado</th></tr></thead>
              <tbody>{rows.map((u) => {
                const pct = u.progress.total ? Math.round((u.progress.done / u.progress.total) * 100) : 0
                return (
                  <tr key={u.code} className="click" onClick={() => navigate(`/casos-de-uso/${u.code}`)}>
                    <td className="code">{u.code}</td>
                    <td><Score value={u.score} /></td>
                    <td style={{ whiteSpace: 'nowrap' }}><div className="code" style={{ color: 'var(--text)' }}>{u.alert_code}</div><div className="sub mono">{u.cve_id}</div></td>
                    <td><div className="prod">{u.vendor} {u.product}</div><div className="sub">{u.kind} · {u.category}</div></td>
                    <td style={{ minWidth: 140 }}><div className="progress"><span style={{ width: `${pct}%` }} /></div><div className="sub mono">{u.progress.done}/{u.progress.total} pasos</div></td>
                    <td className="num">{u.clients.patched}/{u.clients.total}{u.clients.ioc > 0 && <span className="badge b-danger" style={{ marginLeft: 6 }}>IoC</span>}</td>
                    <td><UcBadge status={u.status} /></td>
                    <td className="num" style={{ whiteSpace: 'nowrap' }}>{fmtDateTime(u.updated_at)}</td>
                  </tr>
                )
              })}</tbody>
            </table>
          </div>
        )}
      </div>
    </>
  )
}
