import { useEffect, useState } from 'react'
import { api } from '../api'
import { useAuth } from '../auth'
import { usePageHeader } from '../components/Layout'
import { IconPlus, IconRefresh, IconTrash } from '../components/icons'
import { Combo, Empty, MultiCombo, ErrorBox, Loading, Modal, useFetch, useToast } from '../components/ui'
import { COUNTRIES, SECTORS } from '../catalogs'

const EMPTY_CLIENT = { name: '', country: '', sector: '', contact_email: '', alert_scope: 'todas' }
const EMPTY_TECH = { vendor: '', products: [], version: '', internet_exposed: false }
const EMPTY_CONTACT = { name: '', email: '', position: '' }

export default function Clients() {
  usePageHeader('Clientes', 'Contactos que reciben las alertas automáticas')
  const { canWrite, isAdmin } = useAuth()
  const [confirmDel, setConfirmDel] = useState(false)
  const toast = useToast()
  const { data, error, loading, reload } = useFetch(() => api.get('/clients'), [])
  const summary = useFetch(() => api.get('/clients/recipients'), [data])
  const [contact, setContact] = useState(EMPTY_CONTACT)
  const [showInventory, setShowInventory] = useState(false)
  const [selId, setSelId] = useState(null)
  const [newClient, setNewClient] = useState(null)
  const [editClient, setEditClient] = useState(null)
  const [tech, setTech] = useState(EMPTY_TECH)
  const [products, setProducts] = useState([])
  const [dirty, setDirty] = useState(false)
  const vendors = useFetch(() => api.get('/catalog/vendor-list'), [])
  const frequent = useFetch(() => api.get('/catalog/vendors?limit=40'), [])

  const sel = data?.find((c) => c.id === selId) || data?.[0]

  // Productos del fabricante elegido (nombres exactos de CISA)
  useEffect(() => {
    if (!tech.vendor.trim()) { setProducts([]); return undefined }
    const t = setTimeout(() => api.get(`/catalog/products?vendor=${encodeURIComponent(tech.vendor.trim())}`).then(setProducts).catch(() => setProducts([])), 200)
    return () => clearTimeout(t)
  }, [tech.vendor])

  // Si el cliente solo recibe alertas de su stack, el inventario es necesario: se muestra abierto
  useEffect(() => { if (sel?.alert_scope === 'stack') setShowInventory(true) }, [sel?.id, sel?.alert_scope])

  // Lo que el cliente ya tiene cargado queda bloqueado en las listas
  const lc = (t) => (t || '').trim().toLowerCase()
  const whole = new Set((sel?.technologies || []).filter((t) => !t.product).map((t) => lc(t.vendor)))
  const loaded = new Set((sel?.technologies || []).map((t) => `${lc(t.vendor)}|${lc(t.product)}`))
  const letter = (t) => { const c = (t || '').normalize('NFD')[0]?.toUpperCase() || '#'; return /[A-Z]/.test(c) ? c : '#' }
  const vendorOptions = [...(vendors.data || [])].sort((a, b) => a.vendor.localeCompare(b.vendor, 'es', { sensitivity: 'base' }))
    .map((v) => {
      const off = whole.has(lc(v.vendor))
      return { value: v.vendor, group: letter(v.vendor), hint: off ? 'ya cargado' : v.count ? `${v.count} en KEV` : 'sin alertas aún', disabled: off,
        disabledTitle: 'Ya está cargado completo (todo el fabricante)' }
    })
  const vendorWhole = whole.has(lc(tech.vendor))
  const productOptions = [
    { value: '*', label: 'Todos los productos del fabricante', exclusive: true, disabled: vendorWhole, hint: vendorWhole ? 'ya cargado' : undefined, disabledTitle: 'Ya está cargado' },
    ...[...products].sort((a, b) => a.product.localeCompare(b.product, 'es', { sensitivity: 'base' })).map((p) => {
      const off = vendorWhole || loaded.has(`${lc(tech.vendor)}|${lc(p.product)}`)
      return { value: p.product, hint: off ? 'ya cargado' : p.count ? `${p.count} en KEV` : 'sin alertas aún', disabled: off,
        disabledTitle: vendorWhole ? 'El fabricante ya está cargado completo' : 'Ya está en el inventario' }
    })]
  // Sin productos elegidos = todo el fabricante
  const picked = tech.products.filter((p) => p !== '*')
  const dupTech = tech.vendor.trim() && (vendorWhole || (picked.length > 0 && picked.every((p) => loaded.has(`${lc(tech.vendor)}|${lc(p)}`))))
  const quick = (frequent.data || []).filter((f) => !/multiple products/i.test(f.product)).slice(0, 16)
  const hasTech = (v, p) => whole.has(lc(v)) || loaded.has(`${lc(v)}|${lc(p)}`)
  const addQuick = (f) => run(() => api.post(`/clients/${sel.id}/technologies`, [{ vendor: f.vendor, product: f.product, version: null, internet_exposed: false }]), `${f.vendor} ${f.product} agregado`).then((ok) => ok && setDirty(true))

  const run = async (fn, okMsg) => {
    try { await fn(); if (okMsg) toast(okMsg); await reload(true); return true } catch (e) { toast(e.message, 'err'); return false }
  }

  const createClient = async () => {
    let created
    const ok = await run(async () => { created = await api.post('/clients', clean(newClient)) }, 'Cliente creado')
    if (ok) { setNewClient(null); setSelId(created.id) }
  }
  const saveClient = async () => {
    const ok = await run(() => api.patch(`/clients/${editClient.id}`, clean(editClient)), 'Cliente actualizado')
    if (ok) { setEditClient(null); setDirty(true) }
  }
  const addTech = async (e) => {
    e.preventDefault()
    const fresh = picked.filter((p) => !loaded.has(`${lc(tech.vendor)}|${lc(p)}`))
    const body = (fresh.length ? fresh : ['']).map((p) => ({ vendor: tech.vendor, product: p, version: tech.version || null, internet_exposed: tech.internet_exposed }))
    const ok = await run(() => api.post(`/clients/${sel.id}/technologies`, body),
      body.length > 1 ? `${body.length} productos de ${tech.vendor} agregados` : 'Tecnología agregada')
    if (ok) { setTech(EMPTY_TECH); setDirty(true) }
  }
  const addContact = async (e) => {
    e.preventDefault()
    const ok = await run(() => api.post(`/clients/${sel.id}/contacts`, { ...contact, position: contact.position || null }), 'Contacto agregado')
    if (ok) setContact(EMPTY_CONTACT)
  }
  const toggleContact = (x) => run(() => api.patch(`/clients/${sel.id}/contacts/${x.id}`, { active: !x.active }), x.active ? 'Contacto pausado' : 'Contacto activado')
  const delContact = (x) => run(() => api.del(`/clients/${sel.id}/contacts/${x.id}`), 'Contacto eliminado')
  const delTech = (t) => run(() => api.del(`/clients/${sel.id}/technologies/${t.id}`), 'Tecnología eliminada').then((ok) => ok && setDirty(true))
  const toggleActive = () => run(() => api.patch(`/clients/${sel.id}`, { active: !sel.active }), sel.active ? 'Cliente desactivado' : 'Cliente activado').then((ok) => ok && setDirty(true))
  const removeClient = async () => {
    const ok = await run(() => api.del(`/clients/${sel.id}`), `Cliente ${sel.name} eliminado`)
    if (ok) { setConfirmDel(false); setSelId(null) }
  }
  const rescore = async () => {
    try { const r = await api.post('/alerts/rescore-all'); toast(`Puntajes recalculados: ${r.changed} de ${r.total} cambiaron`); setDirty(false) } catch (e) { toast(e.message, 'err') }
  }

  if (loading && !data) return <Loading />
  if (error) return <ErrorBox error={error} />

  return (
    <>
      {summary.data && (
        <div className={`alert-box ${summary.data.contacts ? 'info' : 'err'}`} style={{ marginBottom: 18 }}>
          {summary.data.contacts
            ? <>Las alertas automáticas se envían a <b>{summary.data.contacts} contacto(s)</b> de <b>{summary.data.clients} cliente(s)</b> activos.</>
            : <>Todavía no hay contactos activos: cargá al menos uno para que las alertas se envíen automáticamente.</>}
        </div>
      )}
      {dirty && canWrite && (
        <div className="alert-box info row" style={{ marginBottom: 18 }}>
          El inventario cambió. Recalculá los puntajes para que las alertas reflejen los clientes afectados.
          <span className="spacer" />
          <button className="btn btn-sm btn-primary" onClick={rescore}><IconRefresh />Recalcular ahora</button>
        </div>
      )}

      <div className="grid" style={{ gridTemplateColumns: 'minmax(240px, 320px) minmax(0, 1fr)' }}>
        <div>
          <div className="row" style={{ marginBottom: 12 }}>
            <span className="lbl">{data.length} cliente(s)</span><span className="spacer" />
            {canWrite && <button className="btn btn-sm btn-primary" onClick={() => setNewClient(EMPTY_CLIENT)}><IconPlus />Nuevo</button>}
          </div>
          {data.length === 0 && <Empty>Todavía no hay clientes cargados.</Empty>}
          {data.map((c) => (
            <div key={c.id} className={`list-item ${sel?.id === c.id ? 'on' : ''}`} onClick={() => setSelId(c.id)} style={{ opacity: c.active ? 1 : 0.55 }}>
              <div className="avatar" style={{ width: 30, height: 30, fontSize: 11 }}>{c.name.slice(0, 2).toUpperCase()}</div>
              <div style={{ minWidth: 0, flex: 1 }}>
                <div className="name">{c.name}</div>
                <div className="mono dim" style={{ fontSize: 10.5 }}>{[c.sector, c.country].filter(Boolean).join(' · ') || 'Sin datos'}</div>
              </div>
              <span className="badge b-info" title="Contactos activos">{c.contacts.filter((x) => x.active).length} ✉</span>
            </div>
          ))}
        </div>

        {sel ? (
          <div className="stack">
            <div className="card">
              <div className="row">
                <div>
                  <h2 style={{ fontSize: 20, fontWeight: 800, color: 'var(--bright)' }}>{sel.name}</h2>
                  <div className="row wrap" style={{ marginTop: 8 }}>
                    {sel.sector && <span className="badge b-muted">{sel.sector}</span>}
                    {sel.country && <span className="badge b-muted">{sel.country}</span>}
                    {sel.alert_scope === 'stack'
                      ? <span className="badge b-cyan" title="Solo recibe las alertas que afectan las tecnologías cargadas en su inventario">Solo su stack</span>
                      : <span className="badge b-info" title="Recibe todas las alertas altas y críticas">Todas las alertas</span>}
                    {!sel.active && <span className="badge b-warn">Inactivo</span>}
                  </div>
                </div>
                <span className="spacer" />
                {canWrite && <>
                  <button className="btn btn-sm btn-secondary" onClick={() => setEditClient({ ...sel })}>Editar</button>
                  <button className="btn btn-sm btn-secondary" onClick={toggleActive}>{sel.active ? 'Desactivar' : 'Activar'}</button>
                </>}
                {isAdmin && <button className="btn btn-sm btn-danger" onClick={() => setConfirmDel(true)} title="Solo administradores"><IconTrash />Eliminar</button>}
              </div>
            </div>

            {sel.alert_scope === 'stack' && sel.technologies.length === 0 && (
              <div className="alert-box err">
                Este cliente solo recibe las alertas de <b>su stack tecnológico</b>, pero todavía no tiene tecnologías cargadas: <b>no le va a llegar ninguna alerta</b>. Cargalas abajo, en <b>Inventario tecnológico</b>.
              </div>
            )}

            <div className="card">
              <div className="card-title">Contactos que reciben las alertas <span className="spacer" /><span className="mono dim" style={{ fontSize: 10 }}>{sel.contacts.filter((x) => x.active).length} activo(s)</span></div>
              {sel.contacts.length === 0 ? <Empty icon="✉">Sin contactos. Agregá las personas de este cliente que deben recibir las alertas.</Empty> : (
                <div className="table-wrap">
                  <table className="tbl">
                    <thead><tr><th>Nombre</th><th>Email</th><th>Cargo</th><th>Estado</th>{canWrite && <th />}</tr></thead>
                    <tbody>{sel.contacts.map((x) => (
                      <tr key={x.id} style={{ opacity: x.active ? 1 : 0.55 }}>
                        <td className="prod">{x.name || '—'}</td>
                        <td className="mono" style={{ fontSize: 12 }}>{x.email}</td>
                        <td>{x.position || <span className="dim">—</span>}</td>
                        <td>{x.active ? <span className="badge b-ok">Recibe</span> : <span className="badge b-muted">Pausado</span>}</td>
                        {canWrite && <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                          <button className="btn btn-sm btn-secondary" onClick={() => toggleContact(x)}>{x.active ? 'Pausar' : 'Activar'}</button>
                          <button className="icon-btn" style={{ display: 'inline-flex', marginLeft: 6 }} title="Eliminar" onClick={() => delContact(x)}><IconTrash /></button>
                        </td>}
                      </tr>
                    ))}</tbody>
                  </table>
                </div>
              )}
              {canWrite && (
                <form onSubmit={addContact} className="row wrap" style={{ marginTop: 16, alignItems: 'flex-end' }}>
                  <div className="fg" style={{ flex: 1, minWidth: 160 }}><label>Nombre</label><input value={contact.name} onChange={(e) => setContact({ ...contact, name: e.target.value })} placeholder="Nombre y apellido" /></div>
                  <div className="fg" style={{ flex: 1.3, minWidth: 200 }}><label>Email <span className="req">*</span></label><input type="email" value={contact.email} onChange={(e) => setContact({ ...contact, email: e.target.value })} placeholder="persona@cliente.com" required /></div>
                  <div className="fg" style={{ flex: 0.8, minWidth: 130 }}><label>Cargo</label><input value={contact.position} onChange={(e) => setContact({ ...contact, position: e.target.value })} placeholder="CISO, IT…" /></div>
                  <button className="btn btn-primary" disabled={!contact.email.trim()}><IconPlus />Agregar</button>
                </form>
              )}
            </div>

            <div className="card" style={{ padding: showInventory ? 22 : '16px 22px' }}>
              <div className="row" style={{ cursor: 'pointer' }} onClick={() => setShowInventory((v) => !v)}>
                <div className="card-title" style={{ margin: 0 }}>Inventario tecnológico {sel.alert_scope === 'stack' ? <span className="badge b-cyan">define qué recibe</span> : <span className="badge b-muted">opcional</span>} <span className="badge b-info">{sel.technologies.length}</span></div>
                <span className="spacer" /><span className="mono dim" style={{ fontSize: 11 }}>{showInventory ? 'OCULTAR ▲' : 'MOSTRAR ▼'}</span>
              </div>
              {showInventory && <p className="hint" style={{ margin: '12px 0 4px' }}>{sel.alert_scope === 'stack'
                ? 'Este cliente solo recibe las alertas de los fabricantes y productos que cargues acá. Además, la alerta sube de prioridad cuando afecta su stack.'
                : 'No es obligatorio: este cliente recibe todas las alertas igual. Si cargás sus tecnologías, la alerta sube de prioridad y el informe indica qué clientes están afectados.'}</p>}
            </div>

            {showInventory && <div className="card">
              <div className="card-title">Tecnologías registradas</div>
              {sel.technologies.length === 0 ? <Empty>Sin tecnologías. Cargá las que usa el cliente para que el motor detecte cuándo lo afecta una vulnerabilidad.</Empty> : (
                <div className="table-wrap">
                  <table className="tbl">
                    <thead><tr><th>Fabricante</th><th>Producto</th><th>Versión</th><th>Expuesta a internet</th>{canWrite && <th />}</tr></thead>
                    <tbody>{sel.technologies.map((t) => (
                      <tr key={t.id}>
                        <td className="prod">{t.vendor}</td>
                        <td>{t.product || <span className="dim">Todo el fabricante</span>}</td>
                        <td className="num">{t.version || '—'}</td>
                        <td>{t.internet_exposed ? <span className="badge b-danger">Sí</span> : <span className="badge b-muted">No</span>}</td>
                        {canWrite && <td style={{ textAlign: 'right' }}><button className="icon-btn" title="Eliminar" onClick={() => delTech(t)}><IconTrash /></button></td>}
                      </tr>
                    ))}</tbody>
                  </table>
                </div>
              )}
            </div>}

            {canWrite && showInventory && (
              <form className="card" onSubmit={addTech}>
                <div className="card-title">Agregar tecnología</div>
                {quick.length > 0 && <>
                  <div className="lbl" style={{ marginBottom: 6 }}>Más frecuentes en el catálogo de CISA · un clic para agregar</div>
                  <div className="quick-tech">
                    {quick.map((f) => {
                      const on = hasTech(f.vendor, f.product)
                      return <button type="button" key={`${f.vendor}|${f.product}`} className={on ? 'on' : ''} disabled={on} title={on ? 'Ya está en el inventario' : `${f.count} vulnerabilidades explotadas en KEV`}
                        onClick={() => addQuick(f)}>{on ? '✓ ' : '+ '}{f.vendor} · {f.product}</button>
                    })}
                  </div>
                </>}
                <div className="form-grid">
                  <div className="fg"><label>Fabricante <span className="req">*</span></label>
                    <Combo value={tech.vendor} onChange={(v) => setTech({ ...tech, vendor: v, products: [] })} options={vendorOptions}
                      searchInList maxItems={Infinity} searchPlaceholder={`Buscar entre ${vendorOptions.length} fabricantes…`}
                      placeholder="Elegí el fabricante" emptyLabel="No está en el catálogo de CISA" /></div>
                  <div className="fg"><label>Productos o frameworks {picked.length > 0 && <span className="dim">· {picked.length}</span>}</label>
                    <MultiCombo values={tech.products} onChange={(v) => setTech({ ...tech, products: v })} options={tech.vendor ? productOptions : []}
                      disabled={!tech.vendor} searchPlaceholder={`Buscar entre ${productOptions.length - 1} productos…`}
                      placeholder={tech.vendor ? 'Todos los productos (o elegí uno o varios)' : 'Primero elegí el fabricante'}
                      emptyLabel="Sin coincidencias: escribilo y elegí «Agregar»" /></div>
                  <div className="fg"><label>Versión</label><input value={tech.version} onChange={(e) => setTech({ ...tech, version: e.target.value })} placeholder="Opcional" /></div>
                  <div className="fg" style={{ justifyContent: 'flex-end' }}>
                    <label className="check"><input type="checkbox" checked={tech.internet_exposed} onChange={(e) => setTech({ ...tech, internet_exposed: e.target.checked })} />Expuesta a internet</label>
                  </div>
                </div>
                <div className="row" style={{ marginTop: 16 }}>
                  <p className="hint">Las opciones combinan el catálogo de CISA KEV («N en KEV») con el portafolio completo de los principales fabricantes («sin alertas aún»). Si algo no está, buscalo y elegí «Usar…».</p>
                  <span className="spacer" />
                  {dupTech && <span className="hint" style={{ color: 'var(--warn, #d97706)' }}>{vendorWhole ? `${tech.vendor} ya está cargado completo` : 'Ya está en el inventario'}</span>}
                  <button className="btn btn-primary" disabled={!tech.vendor.trim() || dupTech}><IconPlus />{picked.length > 1 ? `Agregar ${picked.length}` : 'Agregar'}</button>
                </div>
              </form>
            )}
          </div>
        ) : <div className="card"><Empty>Seleccioná o creá un cliente.</Empty></div>}
      </div>

      {confirmDel && sel && (
        <Modal title={`Eliminar ${sel.name}`}
          desc={`Se borra el cliente con sus ${sel.contacts.length} contacto(s) y ${sel.technologies.length} tecnología(s). Deja de recibir alertas de inmediato. Los comunicados que ya se le enviaron quedan registrados. Esta acción no se puede deshacer.`}
          onClose={() => setConfirmDel(false)}
          actions={<><button className="btn btn-secondary" onClick={() => setConfirmDel(false)}>Cancelar</button>
            <button className="btn btn-danger" onClick={removeClient}>Eliminar definitivamente</button></>} />
      )}
      {newClient && <ClientModal title="Nuevo cliente" value={newClient} onChange={setNewClient} onClose={() => setNewClient(null)} onSave={createClient} />}
      {editClient && <ClientModal title="Editar cliente" value={editClient} onChange={setEditClient} onClose={() => setEditClient(null)} onSave={saveClient} />}
    </>
  )
}

const clean = (c) => ({ name: c.name.trim(), country: c.country || null, sector: c.sector || null, alert_scope: c.alert_scope || 'todas' })

function ClientModal({ title, value, onChange, onClose, onSave }) {
  const set = (k) => (v) => onChange({ ...value, [k]: v })
  const scope = value.alert_scope || 'todas'
  return (
    <Modal title={title} onClose={onClose} actions={<>
      <button className="btn btn-secondary" onClick={onClose}>Cancelar</button>
      <button className="btn btn-primary" onClick={onSave} disabled={!value.name.trim()}>Guardar</button>
    </>}>
      <div className="form-grid">
        <div className="fg full"><label>Empresa <span className="req">*</span></label><input value={value.name} onChange={(e) => set('name')(e.target.value)} autoFocus /></div>
        <div className="fg"><label>País</label><Combo value={value.country || ''} onChange={set('country')} options={COUNTRIES} placeholder="Elegí o escribí" /></div>
        <div className="fg"><label>Rubro</label><Combo value={value.sector || ''} onChange={set('sector')} options={SECTORS} placeholder="Elegí o escribí" /></div>
        <div className="fg full"><label>Qué alertas recibe</label>
          <div className="stack" style={{ gap: 8 }}>
            <label className={`scope-opt ${scope === 'todas' ? 'on' : ''}`}>
              <input type="radio" name="scope" checked={scope === 'todas'} onChange={() => set('alert_scope')('todas')} />
              <span><b>Todas las alertas altas y críticas</b><br /><span className="dim">Recibe cada vulnerabilidad significativa que publica CISA, use o no esa tecnología.</span></span>
            </label>
            <label className={`scope-opt ${scope === 'stack' ? 'on' : ''}`}>
              <input type="radio" name="scope" checked={scope === 'stack'} onChange={() => set('alert_scope')('stack')} />
              <span><b>Solo las que afectan su stack tecnológico</b><br /><span className="dim">Recibe únicamente las alertas de los fabricantes y productos cargados en su inventario. Menos ruido, pero hay que mantener el inventario al día.</span></span>
            </label>
          </div>
        </div>
      </div>
    </Modal>
  )
}
