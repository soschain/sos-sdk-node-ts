import { randomUUID } from 'node:crypto'
import { AppointmentClaim, ScheduleClaim, SlotClaim } from 'fhir-data-utils-ts/claims'
import type { AppInfo, PollOptions, RouteContext } from 'sos-data-utils-ts/gateway-transport-contract'
import { AppointmentResponseStatuses, AppointmentStatuses, normalizeSchedulingFlatClaimsResource, SlotStatuses } from 'sos-data-utils-ts/scheduling'
import {
  ClaimsDirectoryServiceSchemaorg as Service, ClaimsPlaceSchemaorg as Place, normalizeDirectoryFlatClaimsResource,
} from 'sos-data-utils-ts/place-service-directory'
import { buildTenantResourceActionPath } from 'sos-sdk-core-ts/gateway-routing'
import {
  createVerifiedGatewaySecureAdapter,
  gatewayResponseEntries,
  RegisteredGatewayTransport,
} from './registered-gateway-transport.js'

type ReservationCoordinates = Readonly<{
  appointmentId: string
  locationReference: string
  departmentReference?: string
  serviceReference: string
  scheduleReference: string
  slotReference: string
  recipient: Readonly<{ providerDid: string; locator: string }>
  replacement?: Readonly<{ previousSlotReference: string; expectedRevision: number }>
}>

type Options = Omit<Parameters<typeof createVerifiedGatewaySecureAdapter>[0], 'gatewayDid' | 'errorPrefix'>
  & Readonly<{
    baseUrl: string
    bearerToken: string
    route: RouteContext
    providerDid: string
    actorDid: string
    clientId: string
    appInfo?: AppInfo
    fetchImpl?: typeof fetch
    pollOptions?: PollOptions
  }>

type ReservationRevision = Readonly<{ appointmentId: string; slotReference: string; expectedRevision: number }>

const decisionStatus = {
  [AppointmentResponseStatuses.Accepted]: AppointmentStatuses.Booked,
  [AppointmentStatuses.Cancelled]: AppointmentStatuses.Cancelled,
  [AppointmentStatuses.Arrived]: AppointmentStatuses.Arrived,
  [AppointmentStatuses.Fulfilled]: AppointmentStatuses.Fulfilled,
} as const

type SearchResource = 'Appointment' | 'Schedule' | 'Slot' | 'Service' | 'Place'
const calendarRoutes = Object.freeze({
  Appointment: 'org.hl7.fhir.api',
  AppointmentResponse: 'org.hl7.fhir.api',
  Communication: 'org.hl7.fhir.api',
  Location: 'org.hl7.fhir.api',
  Schedule: 'org.hl7.fhir.api',
  Slot: 'org.hl7.fhir.api',
  HealthcareService: 'org.hl7.fhir.r5',
  Place: 'org.schema',
  Service: 'org.schema',
} as const)
export type RegisteredCalendarResource = keyof typeof calendarRoutes
export type RegisteredCalendarAction = '_search' | '_batch'
const calendarReadOnly = new Set<RegisteredCalendarResource>(['HealthcareService', 'Location', 'Place', 'Service'])

const errorPrefix = 'registered_appointment'
const appointmentSubject = 'Appointment.subject'

/** Fixed scheduling operations for a wallet the host has opened from registered employee custody. */
export class RegisteredAppointmentReservationClient {
  readonly #transport: RegisteredGatewayTransport
  readonly #options: Options

  constructor(options: Options) {
    const url = new URL(options.baseUrl)
    const loopback = url.hostname === '127.0.0.1' || url.hostname === '[::1]' || url.hostname === 'localhost'
    if ((url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback))
      || url.username || url.password || url.search || url.hash) {
      throw new TypeError('registered_appointment_gateway_url_invalid')
    }
    const route = Object.freeze({ ...options.route })
    if (![route.tenantId, route.jurisdiction, route.sector].every(segment => /^[A-Za-z0-9][A-Za-z0-9._-]*$/u.test(segment))) {
      throw new TypeError('registered_appointment_gateway_route_invalid')
    }
    this.#options = Object.freeze({ ...options, route })
    this.#transport = new RegisteredGatewayTransport({
      baseUrl: url.href.replace(/\/+$/u, ''),
      bearerToken: options.bearerToken,
      appInfo: options.appInfo,
      fetchImpl: options.fetchImpl,
      secureTransportAdapter: createVerifiedGatewaySecureAdapter({
        gatewayDid: options.providerDid,
        pack: options.pack,
        decrypt: options.decrypt,
        resolveGatewaySigningJwk: options.resolveGatewaySigningJwk,
        errorPrefix,
      }),
      errorPrefix,
      submitError: status => Object.assign(new Error('registered_appointment_gateway_denied'), { status }),
    })
  }

  async reserve(selection: ReservationCoordinates) {
    const { appointmentId, locationReference, departmentReference, serviceReference, scheduleReference, slotReference, recipient, replacement } = selection
    const receipt = readReceipt(await this.#exchange('_reserve', {
      appointmentId, locationReference, departmentReference, serviceReference, scheduleReference, slotReference,
      recipient: { providerDid: recipient.providerDid, locator: recipient.locator },
      replacement: replacement && { previousSlotReference: replacement.previousSlotReference, expectedRevision: replacement.expectedRevision },
    }), appointmentId, 'transaction-response')
    if (!receipt || receipt.appointment.meta.claims[AppointmentClaim.Slot]?.length !== 1
      || receipt.appointment.meta.claims[AppointmentClaim.Slot][0] !== slotReference
      || receipt.revision !== (replacement?.expectedRevision ?? 0) + 1) {
      throw invalidReceipt()
    }
    return receipt
  }

  async cancelReservation(selection: ReservationRevision) {
    return this.respondToReservation({ ...selection, response: AppointmentStatuses.Cancelled })
  }

  async respondToReservation(selection: ReservationRevision & Readonly<{ response: keyof typeof decisionStatus }>) {
    const { appointmentId, slotReference, expectedRevision, response } = selection
    if (!Object.hasOwn(decisionStatus, response)) throw new TypeError('registered_appointment_decision_invalid')
    const receipt = readReceipt(await this.#exchange('_respond', {
      appointmentId, slotReference, expectedRevision, response,
    }), appointmentId, 'transaction-response')
    if (!receipt || receipt.revision !== expectedRevision + 1
      || receipt.appointment.meta.claims[AppointmentClaim.Slot]?.join() !== slotReference
      || receipt.appointment.meta.claims[AppointmentClaim.Status]?.join() !== decisionStatus[response]) {
      throw invalidReceipt()
    }
    return receipt
  }

  async readReservation(appointmentId: string) {
    if (!/^[A-Za-z0-9.-]{1,64}$/u.test(appointmentId) || appointmentId === '.' || appointmentId === '..') {
      throw new TypeError('registered_appointment_identifier_invalid')
    }
    const response = await this.#exchange('_search', {
      resourceType: 'Bundle', type: 'batch',
      data: [{ resource: { resourceType: 'Appointment', id: 'search',
        meta: { claims: { [AppointmentClaim.Identifier]: appointmentId } } } }],
    })
    return readReceipt(response, appointmentId, 'searchset')
  }

  /** Lists calendars for published services at registered organization locations. */
  async listOfferCalendars() {
    const [serviceRows, placeRows, scheduleRows] = await Promise.all([
      this.#search('Service'), this.#search('Place'), this.#search('Schedule', { [ScheduleClaim.Active]: 'true' }),
    ])
    const services = new Map(serviceRows.map(row => {
      const resource = normalizeDirectoryFlatClaimsResource(row.resource)
      if (resource.resourceType !== 'Service') throw invalidReceipt()
      return [`HealthcareService/${resource.id}`, resource.meta.claims]
    }))
    const places = new Map(placeRows.map(row => {
      const resource = normalizeDirectoryFlatClaimsResource(row.resource)
      if (resource.resourceType !== 'Place') throw invalidReceipt()
      return [`Location/${resource.id}`, resource.meta.claims]
    }))

    return scheduleRows.flatMap(row => {
      const schedule = normalizeSchedulingFlatClaimsResource(row.resource)
      if (schedule.resourceType !== 'Schedule') throw invalidReceipt()
      const claims = schedule.meta.claims
      const actors = claims[ScheduleClaim.Actor] ?? []
      const locations = actors.filter(actor => actor.startsWith('Location/'))
      const serviceActors = actors.filter(actor => actor.startsWith('HealthcareService/'))
      const [locationReference] = locations
      const [serviceReference] = serviceActors
      const service = serviceReference && services.get(serviceReference)
      const place = locationReference && places.get(locationReference)
      if (claims[ScheduleClaim.Active]?.join() !== 'true' || locations.length !== 1 || serviceActors.length !== 1
        || !service || !place || place[Place.ownerIdentifier]?.join() !== this.#options.providerDid
        || !service[Service.placeIdentifier]?.includes(locationReference.slice('Location/'.length))) return []
      const departmentId = service[Service.providerIdentifier]?.[0]
      if (!departmentId || service[Service.providerIdentifier].length !== 1 || !/^[A-Za-z0-9][A-Za-z0-9.-]{0,63}$/u.test(departmentId)) return []
      const label = [service[Service.name]?.[0], place[Place.name]?.[0]].filter(Boolean).join(' · ')
      return [{ serviceReference, locationReference, scheduleReference: `Schedule/${schedule.id}`, label,
        ...(departmentId === this.#options.route.tenantId ? {} : { departmentReference: `Organization/${departmentId}` }),
      }]
    })
  }

  async listOfferSlots(scheduleReference: string) {
    if (!/^Schedule\/[A-Za-z0-9][A-Za-z0-9.-]{0,63}$/u.test(scheduleReference)) throw new TypeError('registered_appointment_schedule_invalid')
    const rows = await this.#search('Slot', { [SlotClaim.Schedule]: scheduleReference, [SlotClaim.Status]: SlotStatuses.Free })
    const now = Date.now()
    return rows.flatMap(row => {
      const slot = normalizeSchedulingFlatClaimsResource(row.resource)
      if (slot.resourceType !== 'Slot') throw invalidReceipt()
      const claims = slot.meta.claims
      const start = claims[SlotClaim.Start]?.[0]
      const end = claims[SlotClaim.End]?.[0]
      const startMs = Date.parse(start)
      const endMs = Date.parse(end)
      if (claims[SlotClaim.Schedule]?.join() !== scheduleReference || claims[SlotClaim.Status]?.join() !== SlotStatuses.Free
        || !Number.isFinite(startMs) || !Number.isFinite(endMs) || startMs <= now || startMs >= endMs) return []
      return [{ reference: `Slot/${slot.id}`, scheduleReference, start, end }]
    }).sort((left, right) => Date.parse(left.start) - Date.parse(right.start))
  }

  async listReservations(subjectDid: string) {
    if (!/^did:web:[^/?#\s\\]{1,1000}$/u.test(subjectDid)) throw new TypeError('registered_appointment_subject_invalid')
    const rows = await this.#search('Appointment', { [appointmentSubject]: subjectDid })
    return rows.flatMap(row => {
      if (row.meta === undefined) return []
      const appointment = normalizeSchedulingFlatClaimsResource(row.resource)
      if (appointment.resourceType !== 'Appointment') throw invalidReceipt()
      if (appointment.meta.claims[appointmentSubject]?.join() !== subjectDid) return []
      return [readReservationEntry(row, appointment.id)]
    })
  }

  /** Reads the routed organization's calendar for at most 31 UTC dates. */
  async listOrganizationAppointments(startDate: string, endDate: string) {
    const start = `${startDate}T00:00:00.000Z`
    const end = `${endDate}T23:59:59.999Z`
    const from = Date.parse(start)
    const to = Date.parse(end)
    if (![startDate, endDate].every(day => /^\d{4}-\d{2}-\d{2}$/u.test(day))
      || !Number.isFinite(from) || !Number.isFinite(to)
      || new Date(from).toISOString() !== start || new Date(to).toISOString() !== end
      || from > to || to - from >= 31 * 86_400_000) {
      throw new TypeError('registered_appointment_period_invalid')
    }

    const rows = await this.#search('Appointment', { [AppointmentClaim.Date]: [`ge${start}`, `le${end}`] })
    return rows.map(row => {
      let appointment
      try { appointment = normalizeSchedulingFlatClaimsResource(row.resource) }
      catch { throw invalidReceipt() }
      if (appointment.resourceType !== 'Appointment') throw invalidReceipt()
      const date = Date.parse(appointment.meta.claims[AppointmentClaim.Date]?.[0])
      if (!Number.isFinite(date) || date < from || date > to) throw invalidReceipt()
      return row.meta === undefined ? { appointment, revision: undefined } : readReservationEntry(row, appointment.id)
    }).sort((a, b) => Date.parse(a.appointment.meta.claims[AppointmentClaim.Date][0])
      - Date.parse(b.appointment.meta.claims[AppointmentClaim.Date][0]))
  }

  async #search(resourceType: SearchResource, claims: Record<string, string | readonly string[]> = {}) {
    const value = await this.#exchange('_search', {
      resourceType: 'Bundle', type: 'batch', data: [{ resource: { resourceType, id: 'search', meta: { claims } } }],
    }, resourceType)
    const bundle = readBundle(value, 'searchset')
    const entries = gatewayResponseEntries(value)
    if (entries.length !== bundle.data.length || entries.some(entry => String((entry.response as { status?: unknown })?.status) !== '200')) {
      throw invalidReceipt()
    }
    return entries
  }

  /** Submits operational calendar requests using the enrolled organization's registered transport. */
  async submitCalendarOperation(
    resourceType: RegisteredCalendarResource,
    action: RegisteredCalendarAction,
    body: unknown,
    thid: string = randomUUID(),
  ) {
    if (!Object.hasOwn(calendarRoutes, resourceType) || (action !== '_search' && action !== '_batch')
      || (action === '_batch' && calendarReadOnly.has(resourceType))) {
      throw new TypeError('registered_appointment_calendar_operation_invalid')
    }
    return this.#submit(action, body, resourceType, thid)
  }

  async #exchange(action: '_reserve' | '_respond' | '_search', body: unknown, resourceType: SearchResource = 'Appointment') {
    return (await this.#submit(action, body, resourceType)).poll.body
  }

  async #submit(
    action: RegisteredCalendarAction | '_reserve' | '_respond',
    body: unknown,
    resourceType: RegisteredCalendarResource,
    thid: string = randomUUID(),
  ) {
    const { actorDid, providerDid, clientId, route, pollOptions } = this.#options
    const path = buildTenantResourceActionPath({
      ...route, section: 'organization', version: 'v1', format: calendarRoutes[resourceType],
      resourceType, action,
    })
    return this.#transport.exchange(path, {
      iss: actorDid, aud: providerDid, client_id: clientId, thid, jti: randomUUID(), body,
    }, providerDid, pollOptions)
  }
}

function invalidReceipt() {
  return Object.assign(new Error('registered_appointment_reservation_receipt_invalid'), { status: 502 })
}

function readReceipt(value: unknown, appointmentId: string, type: 'searchset' | 'transaction-response') {
  const bundle = readBundle(value, type)
  if (bundle.type === 'searchset' && bundle.data.length === 0) return undefined

  const [entry] = gatewayResponseEntries(value)
  if (bundle.data.length !== 1 || !entry || String((entry.response as { status?: unknown })?.status) !== '200') throw invalidReceipt()
  return readReservationEntry(entry, appointmentId)
}

function readBundle(value: unknown, type: 'searchset' | 'transaction-response') {
  const bundle = (value as { body?: { resourceType?: string; type?: string; data?: unknown[] } })?.body
  if (bundle?.resourceType !== 'Bundle' || bundle.type !== type || !Array.isArray(bundle.data)) throw invalidReceipt()
  return { type, data: bundle.data }
}

function readReservationEntry(entry: Record<string, unknown>, appointmentId: string) {
  const { revision, attendanceConfirmedAt } = (entry.meta as { revision?: unknown; attendanceConfirmedAt?: unknown }) ?? {}
  if (typeof revision !== 'number' || !Number.isSafeInteger(revision) || revision < 1
    || (attendanceConfirmedAt !== undefined && (typeof attendanceConfirmedAt !== 'string' || !Number.isFinite(Date.parse(attendanceConfirmedAt))))) {
    throw invalidReceipt()
  }
  let appointment
  try { appointment = normalizeSchedulingFlatClaimsResource(entry.resource) }
  catch { throw invalidReceipt() }
  if (appointment.resourceType !== 'Appointment' || appointment.id !== appointmentId
    || appointment.meta.claims[AppointmentClaim.Identifier]?.length !== 1
    || appointment.meta.claims[AppointmentClaim.Identifier][0] !== appointmentId) throw invalidReceipt()
  return { appointment, revision, ...(attendanceConfirmedAt && { attendanceConfirmedAt }) }
}
