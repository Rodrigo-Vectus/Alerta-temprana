// Opciones para el alta de clientes. Se puede escribir otro valor si no está en la lista.

const LATAM = ['Argentina', 'Chile', 'Uruguay', 'Paraguay', 'Bolivia', 'Perú', 'Brasil', 'Colombia', 'Ecuador',
  'Venezuela', 'México', 'Panamá', 'Costa Rica', 'Guatemala', 'Honduras', 'El Salvador', 'Nicaragua',
  'República Dominicana', 'Puerto Rico', 'Cuba']
const OTHERS = ['Estados Unidos', 'Canadá', 'España', 'Portugal', 'Italia', 'Francia', 'Alemania', 'Reino Unido',
  'Países Bajos', 'Suiza', 'Israel', 'Emiratos Árabes Unidos', 'China', 'India', 'Japón', 'Australia']

export const COUNTRIES = [
  ...LATAM.map((value) => ({ value, group: 'Latinoamérica' })),
  ...OTHERS.map((value) => ({ value, group: 'Resto del mundo' })),
  { value: 'Multinacional / varios países', group: 'Otros' },
]

export const SECTORS = [
  'Banca y servicios financieros', 'Seguros', 'Fintech y medios de pago', 'Salud', 'Laboratorios y farmacéuticas',
  'Gobierno y sector público', 'Defensa y seguridad', 'Educación', 'Energía, petróleo y gas', 'Agua y servicios públicos',
  'Telecomunicaciones', 'Tecnología y software', 'Retail y comercio', 'E-commerce', 'Industria y manufactura',
  'Minería', 'Agro y agroindustria', 'Alimentos y bebidas', 'Logística y transporte', 'Automotriz',
  'Construcción e inmobiliario', 'Hotelería y turismo', 'Medios y entretenimiento', 'Servicios profesionales',
  'ONG y fundaciones',
].map((value) => ({ value }))
