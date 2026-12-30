import { Fragment, useEffect, useRef, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { api, download } from '../api'
import { useAuth } from '../auth'
import { usePageHeader } from '../components/Layout'
import { IconArrowLeft, IconMail, IconPlus, IconRefresh, IconTrash } from '../components/icons'
import { AutoTextarea, ErrorBox, fmtDateTime, Loading, Modal, Score, StatusBadge, useFetch, useToast } from '../components/ui'
import { CommBadge } from './Communications'

// ---------- Editores reutilizables ----------
function Field({ label, value, onChange, area = false, rows = 3, disabled }) {
  return (
    <div className="fg full">
      <label>{label}</label>
      {area
        ? <AutoTextarea minRows={rows} value={value || ''} onChange={(e) => onChange(e.target.value)} disabled={disabled} />
        : <input value={value || ''} onChange={(e) => onChange(e.target.value)} disabled={disabled} />}
    </div>
  )
}

function ListEditor({ label, items, onChange, disabled, numbered = false, rows = 2, addLabel = 'Agregar' }) {
  const set = (i, v) => onChange(items.map((x, j) => (j === i ? v : x)))
  return (
    <div className="fg full">
      <label>{label}</label>
      <div className="stack" style={{ gap: 8 }}>
        {items.map((it, i) => (
          <div key={i} className="row" style={{ alignItems: 'flex-start' }}>
            {numbered && <span className="badge b-info" style={{ marginTop: 10 }}>{String(i + 1).padStart(2, '0')}</span>}
            <AutoTextarea minRows={rows} value={it} onChange={(e) => set(i, e.target.value)} disabled={disabled} />
            {!disabled && <button className="icon-btn" title="Quitar" onClick={() => onChange(items.filter((_, j) => j !== i))} style={{ marginTop: 6 }}><IconTrash /></button>}
          </div>
        ))}
        {!disabled && <button className="btn btn-sm btn-secondary" style={{ alignSelf: 'flex-start' }} onClick={() => onChange([...items, ''])}><IconPlus />{addLabel}</button>}
      </div>
    </div>
  )
}

function ObjListEditor({ label, items, onChange, fields, disabled, addLabel = 'Agregar', empty }) {
  const set = (i, k, v) => onChange(items.map((x, j) => (j === i ? { ...x, [k]: v } : x)))
  return (
    <div className="fg full">
      <label>{label}</label>
      <div className="stack" style={{ gap: 8 }}>
        {items.map((it, i) => (
          <div key={i} className="row" style={{ alignItems: 'flex-start' }}>
            {fields.map((f) => (f.area
              ? <AutoTextarea key={f.k} minRows={2} value={it[f.k] || ''} placeholder={f.ph} onChange={(e) => set(i, f.k, e.target.value)} disabled={disabled} style={{ flex: f.flex || 1 }} />
              : <input key={f.k} value={it[f.k] || ''} placeholder={f.ph} onChange={(e) => set(i, f.k, e.target.value)} disabled={disabled} style={{ flex: f.flex || 1 }} />))}
            {!disabled && <button className="icon-btn" title="Quitar" onClick={() => onChange(items.filter((_, j) => j !== i))} style={{ marginTop: 6 }}><IconTrash /></button>}
          </div>
        ))}
        {!disabled && <button className="btn btn-sm btn-secondary" style={{ alignSelf: 'flex-start' }} onClick={() => onChange([...items, empty])}><IconPlus />{addLabel}</button>}
      </div>
    </div>
  )
}

const TECH_LABELS = { cve: 'CVE', vendor: 'Fabricante', product: 'Producto', cvss: 'CVSS', vector: 'Vector', epss: 'EPSS', cwe: 'CWE', date_added: 'Agregada KEV', due_date: 'Plazo CISA', ransomware: 'Ransomware' }

// ---------- Página ----------
export default function CommunicationEditor() {
  const { code } = useParams()
  const { user, canWrite, isAdmin } = useAuth()
  const navigate = useNavigate()
  const [confirmDelete, setConfirmDelete] = useState(false)
  const [cancelReason, setCancelReason] = useState(null)
  const [elapsed, setElapsed] = useState(0)
  const toast = useToast()
  const { data, error, loading, setData } = useFetch(() => api.get(`/communications/${code}`), [code])
  const mail = useFetch(() => api.get('/communications/mail-status'), [])
  const uc = useFetch(() => (data?.alert_code ? api.get(`/usecases/by-alert/${data.alert_code}`) : Promise.resolve(null)), [data?.alert_code, data?.status])
  const [variant, setVariant] = useState(null)   // null = la de la mayoría de los destinatarios
  const rcptRes = useFetch(() => api.get(`/communications/${code}/recipients`), [code, data?.status])
  const rcpt = { data: rcptRes.data?.recipients, skipped: rcptRes.data?.skipped_clients || [], variants: rcptRes.data?.variants || {} }
  // Versión que se está viendo: la elegida, o la que recibe la mayoría de los contactos
  const view = variant || ((rcpt.variants.generico || 0) > (rcpt.variants.fortinet || 0) ? 'generico' : 'fortinet')
  const [confirmSend, setConfirmSend] = useState(false)
  const [, tick] = useState(0)
  const [content, setContent] = useState(null)
  const [dirty, setDirty] = useState(false)
  const [tab, setTab] = useState('newsletter')
  const [html, setHtml] = useState('')
  const [pdfUrl, setPdfUrl] = useState(null)
  const [busy, setBusy] = useState('')
  const [sendModal, setSendModal] = useState(null)
  const [confirmRegen, setConfirmRegen] = useState(false)
  const previewTimer = useRef(null)
  usePageHeader(data ? `${data.code} · ${data.cve_id}` : code, data ? data.title : 'Comunicado')

  useEffect(() => { if (data) { setContent(data.content); setDirty(false) } }, [data])

  // Vista previa en vivo del newsletter
  useEffect(() => {
    if (!content) return undefined
    clearTimeout(previewTimer.current)
    previewTimer.current = setTimeout(() => {
      api.text(`/communications/preview?variant=${view}`, 'POST', { content }).then(setHtml).catch(() => {})
    }, 400)
    return () => clearTimeout(previewTimer.current)
  }, [content, view])

  useEffect(() => () => pdfUrl && URL.revokeObjectURL(pdfUrl), [pdfUrl])

  // Mientras está programado: refrescar el contador y el estado (el worker lo envía solo)
  useEffect(() => {
    if (data?.status !== 'programado') return undefined
    const t = setInterval(async () => {
      tick((n) => n + 1)
      try { const r = await api.get(`/communications/${code}`); if (r.status !== 'programado') setData(r) } catch { /* reintenta */ }
    }, 15000)
    return () => clearInterval(t)
  }, [data?.status, code, setData])

  // Contador de segundos mientras hay una operación en curso (antes de cualquier return)
  useEffect(() => {
    if (!busy) { setElapsed(0); return undefined }
    const t = setInterval(() => setElapsed((e) => e + 1), 1000)
    return () => clearInterval(t)
  }, [busy])
  if (loading && !data) return <Loading />
  if (error) return <><Link to="/comunicados" className="back"><IconArrowLeft width={14} />Volver</Link><ErrorBox error={error} /></>
  if (!content) return <Loading />

  const locked = !canWrite || data.status === 'enviado'
  const set = (k) => (v) => { setContent((c) => ({ ...c, [k]: v })); setDirty(true) }

  const run = async (key, fn, okMsg) => {
    setBusy(key)
    try { const r = await fn(); if (okMsg) toast(okMsg); return r } catch (e) { toast(e.message, 'err') } finally { setBusy('') }
    return null
  }
  const save = () => run('save', async () => { const r = await api.patch(`/communications/${code}`, { content }); setData(r) }, 'Cambios guardados')
  const sendNow = async () => {
    if (dirty) await save()
    await run('now', async () => { setData(await api.post(`/communications/${code}/send-now`)); setConfirmSend(false) }, 'Envío en curso: sale en menos de un minuto')
  }
  const remove = () => run('del', async () => {
    await api.del(`/communications/${code}`)
    setConfirmDelete(false)
    navigate(`/alertas/${data.alert_code}`)
  }, 'Comunicado eliminado. Podés generarlo de nuevo desde la alerta.')
  const cancelSend = () => run('cancel', async () => { setData(await api.post(`/communications/${code}/cancel`, { reason: cancelReason || '' })); setCancelReason(null) }, 'Envío cancelado: la alerta quedó en «No enviadas»')
  const regenerate = () => run('regen', async () => { setData(await api.post(`/communications/from-alert/${data.alert_code}?regenerate=true`)); setConfirmRegen(false) }, 'Contenido regenerado desde la plantilla')
  const loadPdf = () => run('pdf', async () => {
    if (dirty) await save()
    const { blob } = await api.blob(`/communications/${code}/document.pdf?inline=true&variant=${view}`)
    if (pdfUrl) URL.revokeObjectURL(pdfUrl)
    setPdfUrl(URL.createObjectURL(blob))
  })
  const sendTest = () => run('send', async () => {
    if (dirty) await save()
    const r = await api.post(`/communications/${code}/send-test`, { to: sendModal.to, attach_docx: sendModal.docx, variant: sendModal.variant })
    setSendModal(null)
    setData(await api.get(`/communications/${code}`))
    if (r.warning) toast(r.warning, 'err')
    return r
  }, 'Mail de prueba enviado')

  return (
    <>
      <Link to="/comunicados" className="back"><IconArrowLeft width={14} />Volver a comunicados</Link>

      <div className="hero">
        <Score value={data.score} xl />
        <div style={{ minWidth: 0, flex: 1 }}>
          <h2>{content.title}</h2>
          <div className="hero-meta">
            <CommBadge status={data.status} />
            <Link to={`/alertas/${data.alert_code}`} className="badge b-info" style={{ textDecoration: 'none' }}>{data.alert_code}</Link>
            {uc.data?.code && <Link to={`/casos-de-uso/${uc.data.code}`} className="badge b-cyan" style={{ textDecoration: 'none' }} title="Caso de uso del SOC">Caso de uso {uc.data.code} →</Link>}
            <StatusBadge status={data.alert_status} />
            {data.clients.length > 0 && <span className="badge b-danger">Clientes afectados: {data.clients.join(', ')}</span>}
            {dirty && <span className="badge b-warn">Cambios sin guardar</span>}
          </div>
          {data.auto && <div className="hint" style={{ marginTop: 8 }}>Generado automáticamente al detectar la vulnerabilidad en CISA KEV</div>}
        </div>
        {canWrite && (
          <div className="row wrap" style={{ justifyContent: 'flex-end', maxWidth: 380 }}>
            {dirty && <button className="btn btn-sm btn-primary" onClick={save} disabled={!!busy}>{busy === 'save' ? 'Guardando…' : 'Guardar cambios'}</button>}
            {data.status === 'programado' && <>
              <button className="btn btn-sm btn-success" onClick={sendNow} disabled={!!busy}>Enviar ahora</button>
              <button className="btn btn-sm btn-danger" onClick={() => setCancelReason('')} disabled={!!busy}>Cancelar envío</button>
            </>}
            {['borrador', 'aprobado', 'cancelado', 'error'].includes(data.status) && <button className="btn btn-sm btn-success" onClick={() => setConfirmSend(true)} disabled={!!busy}>Enviar a clientes</button>}
            {data.status === 'enviado' && rcpt.data?.some((r) => !r.sent) && <button className="btn btn-sm btn-secondary" onClick={() => setConfirmSend(true)} disabled={!!busy}>Enviar a pendientes</button>}
            <button className="btn btn-sm btn-secondary" onClick={() => setSendModal({ to: user.email, docx: false, variant: view })} disabled={!!busy}><IconMail />Enviar prueba</button>
            {isAdmin && <button className="btn btn-sm btn-danger" onClick={() => setConfirmDelete(true)} disabled={!!busy} title="Solo administradores"><IconTrash />Eliminar</button>}
          </div>
        )}
      </div>

      {data.status === 'programado' && data.scheduled_at && (() => {
        const mins = Math.max(0, Math.ceil((new Date(data.scheduled_at) - Date.now()) / 60000))
        return (
          <div className="alert-box info" style={{ marginBottom: 18, borderColor: 'var(--warn)', background: 'var(--warn-bg)' }}>
            <b>Envío automático programado</b> para las <b>{new Date(data.scheduled_at).toLocaleTimeString('es-AR', { hour: '2-digit', minute: '2-digit', hour12: false })} hs</b>
            {mins > 0 ? ` (en ${mins} min)` : ' (en curso)'} a <b>{rcpt.data?.length ?? '…'} contacto(s)</b>.
            {' '}Podés editar el texto hasta esa hora: los cambios guardados se incluyen en el envío. Si no hay que enviarlo, tocá <b>Cancelar envío</b>.
          </div>
        )
      })()}
      {data.status === 'error' && <div className="alert-box err" style={{ marginBottom: 18 }}>El último envío falló. Revisá la pestaña Envíos y volvé a intentar con <b>Enviar a clientes</b>.</div>}

      <div className="toolbar">
        <div className="chips">
          {[['newsletter', 'Newsletter (cuerpo del mail)'], ['informe', 'Informe (adjunto)'], ['envios', `Envíos (${data.sends_log.length})`]].map(([k, l]) => (
            <button key={k} className={`chip ${tab === k ? 'on' : ''}`} onClick={() => setTab(k)}>{l}</button>
          ))}
        </div>
        <span className="spacer" />
        <div className="seg" title="Cada cliente recibe la versión según su inventario: con Fortinet cargado, la sección de Fortinet; si no, la genérica">
          <span className="seg-lbl">Versión</span>
          {[['fortinet', 'Con Fortinet'], ['generico', 'Genérica']].map(([k, l]) => (
            <button key={k} className={view === k ? 'on' : ''} onClick={() => { setVariant(k); setPdfUrl(null) }}>
              {l}<span className="seg-n">{rcpt.variants[k] ?? 0}</span>
            </button>
          ))}
        </div>
        <button className="btn btn-sm btn-secondary" onClick={() => run('docx', () => download(`/communications/${code}/document.docx?variant=${view}`))} disabled={!!busy || dirty} title={dirty ? 'Guardá los cambios primero' : ''}>Descargar DOCX</button>
        <button className="btn btn-sm btn-secondary" onClick={() => run('dl', () => download(`/communications/${code}/document.pdf?variant=${view}`))} disabled={!!busy || dirty} title={dirty ? 'Guardá los cambios primero' : ''}>{busy === 'dl' ? 'Generando…' : 'Descargar PDF'}</button>
        {canWrite && data.status !== 'enviado' && <button className="btn btn-sm btn-secondary" onClick={() => setConfirmRegen(true)} disabled={!!busy}><IconRefresh />Regenerar</button>}
      </div>

      {tab === 'newsletter' && (
        <div className="grid" style={{ gridTemplateColumns: 'minmax(0, 1fr) minmax(0, 1.05fr)', alignItems: 'start' }}>
          <div className="stack">
            <div className="card">
              <div className="card-title">Encabezado</div>
              <div className="form-grid">
                <Field label="Asunto del mail" value={content.subject} onChange={set('subject')} disabled={locked} />
                <div className="fg"><label>Etiqueta</label>
                  <select value={content.badge} onChange={(e) => set('badge')(e.target.value)} disabled={locked}>
                    {['ALERTA DE SEGURIDAD · EXPLOTACIÓN ACTIVA', 'ALERTA DE SEGURIDAD · ZERO-DAY', 'ALERTA DE SEGURIDAD · CRÍTICA', 'AVISO DE SEGURIDAD'].map((b) => <option key={b}>{b}</option>)}
                  </select>
                </div>
                <div className="fg"><label>Fecha de emisión</label><input type="date" value={content.emitted || ''} onChange={(e) => set('emitted')(e.target.value)} disabled={locked} /></div>
                <Field label="Título" value={content.title} onChange={set('title')} disabled={locked} area rows={2} />
                <Field label="Subtítulo" value={content.subtitle} onChange={set('subtitle')} disabled={locked} />
              </div>
            </div>
            <div className="card">
              <div className="card-title">¿Qué pasó?</div>
              <Field label="Texto" value={content.what_happened} onChange={set('what_happened')} disabled={locked} area rows={6} />
            </div>
            <div className="card">
              <div className="card-title">¿Qué hacer?</div>
              <ListEditor label="Pasos" items={content.actions} onChange={set('actions')} disabled={locked} numbered addLabel="Agregar paso" />
            </div>
            <ProtectionCards title="Cómo te protege Fortinet" hint="Para los clientes con Fortinet en su inventario."
              active={view === 'fortinet'} onShow={() => setVariant('fortinet')}
              intro={content.fortinet_intro} onIntro={set('fortinet_intro')} cards={content.fortinet || []} onCards={set('fortinet')} disabled={locked} />
            <ProtectionCards title="Cómo protegerte (versión genérica)" hint="Para el resto de los clientes: controles sin nombrar marcas."
              active={view === 'generico'} onShow={() => setVariant('generico')}
              intro={content.proteccion_intro} onIntro={set('proteccion_intro')} cards={content.proteccion || []} onCards={set('proteccion')} disabled={locked} />
            <div className="card">
              <div className="card-title">Cierre</div>
              <Field label="Importante" value={content.important} onChange={set('important')} disabled={locked} area rows={2} />
              <div style={{ height: 14 }} />
              <ObjListEditor label="Referencias" items={content.references} onChange={set('references')} disabled={locked}
                fields={[{ k: 'label', ph: 'Nombre', flex: 0.35 }, { k: 'url', ph: 'https://…' }]} empty={{ label: '', url: '' }} addLabel="Agregar referencia" />
            </div>
          </div>

          <div className="card" style={{ position: 'sticky', top: 100, padding: 0, overflow: 'hidden' }}>
            <div className="card-title" style={{ padding: '16px 20px 0' }}>Vista previa del mail <span className="spacer" /><span className="mono dim" style={{ fontSize: 10 }}>en vivo</span></div>
            <div className="mail-head">
              {mail.data?.from && <div><span>De</span><b>{mail.data.from_name}</b> &lt;{mail.data.from}&gt;</div>}
              <div><span>Para</span>{view === 'fortinet' ? 'clientes con Fortinet en su inventario' : 'clientes sin Fortinet en su inventario'} ({rcpt.variants[view] ?? 0} contacto(s), un mail por persona)</div>
              <div><span>Asunto</span><b className="mail-subject">{content.subject || '(sin asunto)'}</b></div>
              <div><span>Adjunto</span>Informe de impacto (PDF)</div>
            </div>
            <iframe title="Vista previa del newsletter" srcDoc={html} sandbox="allow-popups" style={{ width: '100%', height: 'calc(100vh - 330px)', border: 0, background: '#f3f6fb' }} />
          </div>
        </div>
      )}

      {tab === 'informe' && (
        <div className="grid" style={{ gridTemplateColumns: 'minmax(0, 1fr) minmax(0, 1.05fr)', alignItems: 'start' }}>
          <div className="stack">
            <div className="alert-box info">El informe usa además el título, ¿Qué pasó?, ¿Qué hacer?, Fortinet e Importante de la pestaña Newsletter. Acá se editan las secciones propias del documento.</div>
            <div className="card">
              <div className="card-title">Portada y resumen</div>
              <Field label="Clasificación" value={content.classification} onChange={set('classification')} disabled={locked} />
              <div style={{ height: 14 }} />
              <Field label="1. Resumen ejecutivo" value={content.executive_summary} onChange={set('executive_summary')} disabled={locked} area rows={6} />
            </div>
            <div className="card">
              <div className="card-title">2. Datos técnicos (de CISA / NVD)</div>
              <dl className="kv">{Object.keys(TECH_LABELS).filter((k) => content.technical?.[k] != null).map((k) => [k, content.technical[k]]).map(([k, v]) => <Fragment key={k}><dt>{TECH_LABELS[k] || k}</dt><dd className="mono" style={{ fontSize: 12 }}>{v}</dd></Fragment>)}</dl>
            </div>
            <div className="card">
              <ListEditor label="3. Estado actual y explotación" items={content.status_items} onChange={set('status_items')} disabled={locked} />
            </div>
            <div className="card">
              <Field label="4. Impacto · introducción" value={content.impact_intro} onChange={set('impact_intro')} disabled={locked} />
              <div style={{ height: 14 }} />
              <ObjListEditor label="Tabla de impacto" items={content.impact_rows} onChange={set('impact_rows')} disabled={locked}
                fields={[{ k: 'area', ph: 'Área', flex: 0.35 }, { k: 'text', ph: 'Descripción e impacto', area: true }]} empty={{ area: '', text: '' }} addLabel="Agregar fila" />
            </div>
            <div className="card">
              <ListEditor label="5. Productos afectados" items={content.affected_products} onChange={set('affected_products')} disabled={locked} rows={1} />
            </div>
            <div className="card">
              <ListEditor label="6. Recomendaciones de hardening" items={content.hardening} onChange={set('hardening')} disabled={locked} />
            </div>
            <div className="card">
              <Field label="8. Próximos pasos y soporte" value={content.next_steps} onChange={set('next_steps')} disabled={locked} area rows={5} />
            </div>
          </div>
          <div className="card" style={{ position: 'sticky', top: 100, padding: 0, overflow: 'hidden' }}>
            <div className="card-title" style={{ padding: '16px 20px 0' }}>Vista previa del PDF <span className="spacer" />
              <button className="btn btn-sm btn-primary" onClick={loadPdf} disabled={!!busy}>{busy === 'pdf' ? 'Generando…' : pdfUrl ? 'Actualizar' : 'Generar vista previa'}</button>
            </div>
            {pdfUrl
              ? <iframe title="Informe PDF" src={pdfUrl} style={{ width: '100%', height: 'calc(100vh - 200px)', border: 0, marginTop: 12 }} />
              : <div className="empty" style={{ padding: '80px 20px' }}><div className="big">▤</div>Generá la vista previa para ver el informe tal como lo recibe el cliente.</div>}
          </div>
        </div>
      )}

      {tab === 'envios' && (
        <div className="grid g2" style={{ alignItems: 'start' }}>
          <div className="card">
            <div className="card-title">Historial de envíos</div>
            {data.sends_log.length === 0 ? <div className="empty">Todavía no se envió este comunicado.</div> : (
              <div className="timeline">
                {[...data.sends_log].reverse().map((s, i) => (
                  <div className="tl-item" key={i}>
                    <div className="tl-head">{{ prueba: 'Envío de prueba', aviso_soc: 'Aviso al SOC', clientes: `Envío a cliente${s.cliente ? ` · ${s.cliente}` : ''}` }[s.tipo] || s.tipo} · {s.ok ? <span className="badge b-ok">OK</span> : <span className="badge b-danger">Error</span>}</div>
                    <div className="tl-meta">{fmtDateTime(s.fecha)} · {s.usuario} → {s.to.join(', ')}</div>
                    {s.adjuntos?.length > 0 && <div className="tl-body">Adjuntos: {s.adjuntos.join(', ')}</div>}
                    {s.error && <div className="tl-body" style={{ color: 'var(--danger)' }}>{s.error}</div>}
                  </div>
                ))}
              </div>
            )}
          </div>
          <div className="stack">
          <div className="card">
            <div className="card-title">Destinatarios ({rcpt.data?.length ?? 0})</div>
            {rcpt.data?.length === 0 ? <div className="alert-box err">{rcpt.skipped.length ? 'Ningún cliente recibe esta alerta: los que tienen contactos están configurados como «solo su stack» y no usan esta tecnología.' : <>No hay contactos activos. Cargalos en <Link to="/clientes">Clientes</Link>.</>}</div> : (
              <div className="table-wrap">
                <table className="tbl"><thead><tr><th>Cliente</th><th>Contacto</th><th>Versión</th><th>Estado</th></tr></thead>
                  <tbody>{(rcpt.data || []).map((r) => (
                    <tr key={r.email}><td className="prod">{r.client}</td><td><div>{r.name || '—'}</div><div className="sub mono">{r.email}</div></td>
                      <td>{r.variant === 'fortinet' ? <span className="badge b-info">Con Fortinet</span> : <span className="badge b-muted">Genérica</span>}</td>
                      <td>{r.sent ? <span className="badge b-ok">Enviado</span> : <span className="badge b-muted">Pendiente</span>}</td></tr>
                  ))}</tbody>
                </table>
              </div>
            )}
            {rcpt.skipped.length > 0 && <p className="hint" style={{ marginTop: 10 }}>No lo reciben por estar configurados como «solo su stack» y no tener esta tecnología: <b>{rcpt.skipped.join(', ')}</b>.</p>}
          </div>
          <div className="card">
            <div className="card-title">Configuración de correo</div>
            {mail.data && (mail.data.configured ? (
              <dl className="kv">
                <dt>Remitente</dt><dd>{mail.data.from_name} &lt;{mail.data.from}&gt;</dd>
                <dt>Servidor</dt><dd className="mono" style={{ fontSize: 12 }}>{mail.data.host}:{mail.data.port} ({mail.data.security})</dd>
              </dl>
            ) : <div className="alert-box info">Falta configurar el SMTP en el <span className="mono">.env</span> del servidor.</div>)}
            <p className="hint" style={{ marginTop: 14 }}>Cada contacto recibe un mail individual: nadie ve las direcciones de otros clientes.</p>
          </div>
          </div>
        </div>
      )}

      {sendModal && (
        <Modal title="Enviar mail de prueba" desc="Se envía solo a esta dirección, con el asunto marcado como [PRUEBA]. No llega a ningún cliente."
          onClose={() => setSendModal(null)}
          actions={<><button className="btn btn-secondary" onClick={() => setSendModal(null)}>Cancelar</button>
            <button className="btn btn-primary" onClick={sendTest} disabled={busy === 'send' || !mail.data?.configured}>{busy === 'send' ? 'Enviando…' : 'Enviar'}</button></>}>
          <div className="stack" style={{ gap: 14 }}>
            <div className="fg"><label>Destinatario</label><input type="email" value={sendModal.to} onChange={(e) => setSendModal({ ...sendModal, to: e.target.value })} /></div>
            <div className="fg"><label>Versión</label>
              <div className="row" style={{ gap: 8 }}>
                {[['fortinet', 'Con Fortinet'], ['generico', 'Genérica (sin marcas)']].map(([k, l]) => (
                  <button key={k} type="button" className={`chip ${sendModal.variant === k ? 'on' : ''}`} onClick={() => setSendModal({ ...sendModal, variant: k })}>{l}</button>
                ))}
              </div>
            </div>
            <label className="check"><input type="checkbox" checked={sendModal.docx} onChange={(e) => setSendModal({ ...sendModal, docx: e.target.checked })} />Adjuntar también el DOCX editable</label>
            {mail.data && !mail.data.configured && <div className="alert-box err">El correo no está configurado en el servidor.</div>}
            {busy === 'send' && <div className="alert-box info">Armando el informe PDF y enviando por correo… suele tardar entre 10 y 20 segundos. <b>{elapsed} s</b></div>}
          </div>
        </Modal>
      )}

      {confirmSend && (() => {
        const pending = (rcpt.data || []).filter((r) => !r.sent)
        const byClient = Object.entries(pending.reduce((acc, r) => ({ ...acc, [r.client]: (acc[r.client] || 0) + 1 }), {}))
          .sort((a, b) => a[0].localeCompare(b[0]))
        return (
          <Modal title="Enviar a clientes"
            desc={pending.length === 0
              ? (rcpt.data?.length ? 'Todos los contactos ya recibieron este comunicado.' : 'Todavía no hay destinatarios: no hay clientes activos con contactos cargados.')
              : `El newsletter y el informe PDF se envían ahora a ${byClient.length} cliente(s). Cada persona de contacto recibe su propio mail.`}
            onClose={() => setConfirmSend(false)}
            actions={<><button className="btn btn-secondary" onClick={() => setConfirmSend(false)}>Cancelar</button>
              <button className="btn btn-success" onClick={sendNow} disabled={!!busy || pending.length === 0}>{busy === 'now' ? 'Programando…' : 'Enviar'}</button></>}>
            {pending.length === 0 && !rcpt.data?.length && (
              <div className="alert-box info">Cargá al menos un cliente con su persona de contacto en <Link to="/clientes"><b>Gestión › Clientes</b></Link> y volvé a tocar <b>Enviar a clientes</b>.</div>
            )}
            {rcpt.skipped.length > 0 && <p className="hint" style={{ marginTop: 10 }}>No lo reciben por estar configurados como «solo su stack» y no tener esta tecnología: <b>{rcpt.skipped.join(', ')}</b>.</p>}
            <div className="chips" style={{ maxHeight: 220, overflowY: 'auto' }}>
              {byClient.map(([client, n]) => (
                <span key={client} className="chip" style={{ cursor: 'default' }}>{client}<span className="badge b-info" style={{ marginLeft: 4 }}>{n} contacto{n > 1 ? 's' : ''}</span></span>
              ))}
            </div>
          </Modal>
        )
      })()}

      {cancelReason !== null && (
        <Modal title="No enviar este comunicado" desc="Se cancela el envío a los clientes y la alerta pasa a la pestaña «No enviadas». El comunicado queda guardado: si más adelante cambia la decisión, se puede enviar desde acá."
          onClose={() => setCancelReason(null)}
          actions={<><button className="btn btn-secondary" onClick={() => setCancelReason(null)}>Volver</button>
            <button className="btn btn-danger" onClick={cancelSend} disabled={!!busy}>{busy === 'cancel' ? 'Cancelando…' : 'Cancelar envío'}</button></>}>
          <div className="fg"><label>Motivo (opcional, queda en el historial)</label>
            <textarea value={cancelReason} onChange={(e) => setCancelReason(e.target.value)} placeholder="Ej.: no aplica a la cartera de clientes, producto sin uso en la región…" autoFocus /></div>
        </Modal>
      )}

      {confirmDelete && (
        <Modal title={`Eliminar ${data.code}`}
          desc={data.status === 'enviado'
            ? 'Este comunicado ya fue enviado. Se borra junto con su historial de envíos; en el historial de la alerta y en la auditoría queda constancia de que existió y a qué clientes se envió. Después podés generarlo de nuevo desde la alerta.'
            : 'Se borra el comunicado' + (data.status === 'programado' ? ' y se cancela el envío programado' : '') + '. Después podés generarlo de nuevo desde la alerta.'}
          onClose={() => setConfirmDelete(false)}
          actions={<><button className="btn btn-secondary" onClick={() => setConfirmDelete(false)}>Cancelar</button>
            <button className="btn btn-danger" onClick={remove} disabled={!!busy}>{busy === 'del' ? 'Eliminando…' : 'Eliminar'}</button></>} />
      )}

      {confirmRegen && (
        <Modal title="Regenerar desde la plantilla" desc="Se descartan las ediciones y se vuelve a armar todo el contenido con los datos actuales de CISA y NVD. Si estaba programado, sigue programado para la misma hora."
          onClose={() => setConfirmRegen(false)}
          actions={<><button className="btn btn-secondary" onClick={() => setConfirmRegen(false)}>Cancelar</button><button className="btn btn-danger" onClick={regenerate} disabled={!!busy}>Regenerar</button></>} />
      )}
    </>
  )
}


// Sección de protección del newsletter e informe: Fortinet o genérica (misma edición)
function ProtectionCards({ title, hint, active, onShow, intro, onIntro, cards, onCards, disabled }) {
  return (
    <div className={`card ${active ? 'card-active' : ''}`}>
      <div className="card-title">{title}<span className="spacer" />
        {active ? <span className="badge b-info">en la vista previa</span> : <button className="link-btn" onClick={onShow}>Ver en la vista previa</button>}</div>
      <p className="hint" style={{ marginTop: -6 }}>{hint}</p>
      <Field label="Bajada" value={intro} onChange={onIntro} disabled={disabled} />
      <div className="stack" style={{ gap: 10, marginTop: 14 }}>
        {cards.map((f, i) => (
          <div key={f.key || i} className="list-item" style={{ cursor: 'default', alignItems: 'flex-start', opacity: f.included ? 1 : 0.5 }}>
            <input type="checkbox" checked={f.included} disabled={disabled} style={{ marginTop: 12 }}
              onChange={(e) => onCards(cards.map((x, j) => (j === i ? { ...x, included: e.target.checked } : x)))} />
            <div className="stack" style={{ gap: 6, flex: 1 }}>
              <input value={f.product} disabled={disabled} onChange={(e) => onCards(cards.map((x, j) => (j === i ? { ...x, product: e.target.value } : x)))} style={{ fontWeight: 700 }} />
              <AutoTextarea minRows={2} value={f.text} disabled={disabled} onChange={(e) => onCards(cards.map((x, j) => (j === i ? { ...x, text: e.target.value } : x)))} />
            </div>
          </div>
        ))}
      </div>
    </div>
  )
}
