import { randomUUID } from 'node:crypto'
import { AppointmentClaim, AppointmentResponseClaim, SlotClaim } from 'fhir-data-utils-ts/claims'
import { buildTenantResourceActionPath } from 'sos-sdk-core-ts/gateway-routing'
import { GatewayRouteFormats, GatewayRouteSections } from 'sos-data-utils-ts/gateway-response-contract'
import type { AppInfo, PollOptions, RouteContext } from 'sos-data-utils-ts/gateway-transport-contract'
import type { PortalAppointmentSlotView, PortalCareResourceView } from 'sos-data-utils-ts/portal-care-view'
import { AppointmentResponseStatuses, AppointmentStatuses, SlotStatuses } from 'sos-data-utils-ts/scheduling'
import { gatewayResponseEntries, RegisteredGatewayTransport } from './registered-gateway-transport.js'

type Options = Readonly<{
  baseUrl: string
  bearerToken: string
  route: RouteContext
  providerDid: string
  actorDid: string
  clientId?: string
  secureTransportAdapter: Readonly<{
    pack: (message: Record<string, unknown>) => Promise<string>
    unpack: (message: string) => Promise<unknown>
  }>
  appInfo?: AppInfo
  fetchImpl?: typeof fetch
  pollOptions?: PollOptions
}>

type CurrentAppointment = Pick<PortalCareResourceView, 'id' | 'status' | 'revision' | 'slotReference' | 'location' | 'actorReferences'>
  & Readonly<{ organizationDid?: string; canRespondToOffer?: boolean }>

type ReplacementSlot = PortalAppointmentSlotView & Readonly<{
  serviceReference: string
  locationReference: string
  departmentReference?: string
}>

type Action = '_availability' | '_reserve' | '_respond' | '_confirm-attendance'
type Row = Record<string, unknown>

const appointmentSubject = 'Appointment.subject'
const attendanceTimestamp = 'AppointmentResponse._lastUpdated'
const attendanceStatusClaims = ['AppointmentResponse.part-status', AppointmentResponseClaim.ParticipantStatus] as const
const didWeb = /^did:web:[^/?#\s\\]{1,1000}$/u
const localHosts = new Set(['127.0.0.1', '[::1]', 'localhost'])

export type AppointmentOfferDecision = 'accept-offer' | 'decline-offer'

export class AppointmentOfferConflictError extends Error {
  readonly status = 409
  constructor() { super('The proposed appointment time has changed. Reload your appointments before responding.') }
}

/** Fixed individual scheduling commands for a trusted, opened Personal profile. */
export class RegisteredIndividualAppointmentClient {
  readonly #transport: RegisteredGatewayTransport
  readonly #options: Options

  constructor(options: Options) {
    const url = new URL(options.baseUrl)
    if ((url.protocol !== 'https:' && !(url.protocol === 'http:' && localHosts.has(url.hostname)))
      || url.username || url.password || url.search || url.hash || !didWeb.test(options.providerDid)
      || !didWeb.test(options.actorDid) || !options.bearerToken.trim()) {
      throw new TypeError('registered_individual_appointment_context_invalid')
    }
    this.#options = Object.freeze({ ...options, route: Object.freeze({ ...options.route }) })
    const { pack, unpack } = options.secureTransportAdapter
    this.#transport = new RegisteredGatewayTransport({
      baseUrl: url.href.replace(/\/+$/u, ''),
      bearerToken: options.bearerToken,
      appInfo: options.appInfo,
      fetchImpl: options.fetchImpl,
      secureTransportAdapter: { gatewayDid: options.providerDid, pack, unpackVerified: unpack },
      errorPrefix: 'registered_individual_appointment',
      submitError: status => status === 409 ? new AppointmentOfferConflictError()
        : Object.assign(new Error('The Gateway denied the appointment operation.'), { status }),
    })
  }

  async respond(appointment: CurrentAppointment, subjectDid: string, decision: AppointmentOfferDecision | 'cancel') {
    const { appointmentId, organizationDid, expectedRevision, previousSlotReference: slotReference } = current(appointment)
    const canCancel = appointment.status === AppointmentStatuses.Booked || appointment.status === AppointmentStatuses.Proposed
    if (decision === 'cancel' ? !canCancel : !appointment.canRespondToOffer) throw new AppointmentOfferConflictError()
    if (decision !== 'cancel' && decision !== 'accept-offer' && decision !== 'decline-offer') {
      throw new TypeError('registered_individual_appointment_decision_invalid')
    }
    const accepted = decision === 'accept-offer'
    const status = accepted ? AppointmentStatuses.Booked : AppointmentStatuses.Cancelled
    const rows = await this.#exchange('_respond', {
      appointmentId, organizationDid, slotReference, expectedRevision,
      response: decision === 'cancel' ? AppointmentStatuses.Cancelled
        : accepted ? AppointmentResponseStatuses.Accepted : AppointmentResponseStatuses.Declined,
    })
    readCommittedAppointment(rows, { appointmentId, revision: expectedRevision + 1, slotReference, status, subjectDid })
    return { revision: expectedRevision + 1, status }
  }

  async listReplacementSlots(appointment: CurrentAppointment): Promise<ReplacementSlot[]> {
    const { appointmentId, organizationDid, expectedRevision, previousSlotReference } = current(appointment)
    const rows = await this.#exchange('_availability', { appointmentId, organizationDid, expectedRevision })
    return rows.map(row => {
      const resource = record(row.resource)
      const claims = record(record(resource?.meta)?.claims)
      const meta = record(row.meta)
      const id = resource?.id
      const scheduleReference = single(claims, SlotClaim.Schedule)
      const start = single(claims, SlotClaim.Start)
      const end = single(claims, SlotClaim.End)
      const serviceReference = meta?.serviceReference
      const locationReference = meta?.locationReference
      const departmentReference = meta?.departmentReference
      const reference = `Slot/${id}`
      if (Number(record(row.response)?.status) !== 200 || resource?.resourceType !== 'Slot'
        || typeof id !== 'string' || !id || reference === previousSlotReference
        || !scheduleReference || !start || !end || single(claims, SlotClaim.Status) !== SlotStatuses.Free
        || typeof locationReference !== 'string' || locationReference !== appointment.location
        || typeof serviceReference !== 'string' || !appointment.actorReferences?.includes(serviceReference)
        || (departmentReference !== undefined && (typeof departmentReference !== 'string' || !departmentReference.startsWith('Organization/')))) {
        throw new Error('The Gateway returned an invalid replacement time.')
      }
      return { id, reference, scheduleReference, start, end, serviceReference, locationReference, departmentReference }
    })
  }

  async move(appointment: CurrentAppointment, subjectDid: string, selectedSlotReference: string) {
    const { appointmentId, organizationDid, expectedRevision, previousSlotReference } = current(appointment)
    const slots = await this.listReplacementSlots(appointment)
    const selected = slots.find(slot => slot.reference === selectedSlotReference)
    if (!selected) throw new AppointmentOfferConflictError()
    const { reference: slotReference, scheduleReference, locationReference, serviceReference, departmentReference } = selected
    const rows = await this.#exchange('_reserve', {
      appointmentId, organizationDid, slotReference, scheduleReference, locationReference, serviceReference,
      ...(departmentReference && { departmentReference }),
      replacement: { previousSlotReference, expectedRevision },
    })
    const status = AppointmentStatuses.Proposed
    readCommittedAppointment(rows, { appointmentId, revision: expectedRevision + 1, slotReference, status, subjectDid, locationReference })
    return { revision: expectedRevision + 1, status, slotReference }
  }

  async confirmAttendance(appointment: CurrentAppointment, subjectDid: string) {
    const { appointmentId, organizationDid, expectedRevision, previousSlotReference: slotReference } = current(appointment)
    if (appointment.status !== AppointmentStatuses.Booked) throw new AppointmentOfferConflictError()
    const rows = await this.#exchange('_confirm-attendance', { appointmentId, organizationDid, expectedRevision, slotReference })
    const [entry] = rows
    const resource = record(entry?.resource)
    const meta = record(entry?.meta)
    const claims = record(record(resource?.meta)?.claims)
    const attendanceConfirmedAt = single(claims, attendanceTimestamp)
    const presentStatusClaims = attendanceStatusClaims.filter(claim => claims && Object.hasOwn(claims, claim))
    if (rows.length !== 1 || Number(record(entry?.response)?.status) !== 200 || meta?.revision !== expectedRevision
      || meta?.slotReference !== slotReference || resource?.resourceType !== 'AppointmentResponse'
      || single(claims, AppointmentResponseClaim.Appointment) !== `Appointment/${appointmentId}`
      || single(claims, AppointmentResponseClaim.Actor) !== subjectDid
      || presentStatusClaims.length === 0
      || presentStatusClaims.some(claim => single(claims, claim) !== AppointmentResponseStatuses.Accepted)
      || !attendanceConfirmedAt || !Number.isFinite(Date.parse(attendanceConfirmedAt))) {
      throw new Error('The Gateway did not confirm attendance for the booked appointment.')
    }
    return { revision: expectedRevision, slotReference, status: AppointmentStatuses.Booked, attendanceConfirmedAt }
  }

  async #exchange(action: Action, body: Row) {
    const { route, actorDid, providerDid, clientId, pollOptions } = this.#options
    const path = buildTenantResourceActionPath({
      ...route, version: 'v1', section: GatewayRouteSections.Individual, format: GatewayRouteFormats.FhirApi,
      resourceType: 'Appointment', action,
    })
    const message = { iss: actorDid, aud: providerDid, ...(clientId && { client_id: clientId }),
      thid: randomUUID(), jti: randomUUID(), body }
    const submit = await this.#transport.post(path, message)
    if (submit.status !== 202) throw new Error('The Gateway did not accept the appointment operation.')
    const poll = await this.#transport.poll(path, message, providerDid, pollOptions)
    const envelope = record(poll.body)
    const bundle = record(envelope?.body)
    const rows = gatewayResponseEntries(poll.body)
    if (bundle?.resourceType !== 'Bundle' || bundle.type !== (action === '_availability' ? 'searchset' : 'transaction-response')
      || !Array.isArray(bundle.data) || rows.length !== bundle.data.length) {
      throw new Error('The Gateway appointment response did not match the request.')
    }
    return rows
  }
}

function current(appointment: CurrentAppointment) {
  const { id: appointmentId, revision: expectedRevision, organizationDid, slotReference: previousSlotReference, status } = appointment
  if (!/^[A-Za-z0-9][A-Za-z0-9.-]{0,63}$/u.test(appointmentId) || !organizationDid || !didWeb.test(organizationDid)
    || !previousSlotReference || typeof expectedRevision !== 'number' || !Number.isSafeInteger(expectedRevision) || expectedRevision < 1
    || ![AppointmentStatuses.Booked, AppointmentStatuses.Proposed, AppointmentStatuses.Pending].some(value => value === status)) {
    throw new AppointmentOfferConflictError()
  }
  return { appointmentId, organizationDid, expectedRevision, previousSlotReference }
}

function record(value: unknown): Row | undefined {
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? value as Row : undefined
}

function single(claims: Row | undefined, key: string): string | undefined {
  const values = claims?.[key]
  return Array.isArray(values) && values.length === 1 && typeof values[0] === 'string' ? values[0] : undefined
}

function readCommittedAppointment(rows: Row[], expected: Readonly<{
  appointmentId: string; revision: number; slotReference: string; status: string; subjectDid: string; locationReference?: string
}>) {
  const [entry] = rows
  const resource = record(entry?.resource)
  const claims = record(record(resource?.meta)?.claims)
  if (rows.length !== 1 || Number(record(entry?.response)?.status) !== 200 || record(entry?.meta)?.revision !== expected.revision
    || resource?.resourceType !== 'Appointment' || resource.id !== expected.appointmentId
    || single(claims, AppointmentClaim.Slot) !== expected.slotReference || single(claims, AppointmentClaim.Status) !== expected.status
    || single(claims, appointmentSubject) !== expected.subjectDid
    || (expected.locationReference !== undefined && single(claims, AppointmentClaim.Location) !== expected.locationReference)) {
    throw new Error('The Gateway did not confirm the appointment operation.')
  }
}
