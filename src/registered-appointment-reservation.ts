import { randomUUID } from 'node:crypto'
import { AppointmentClaim } from 'fhir-data-utils-ts/claims'
import type { AppInfo, PollOptions, RouteContext } from 'sos-data-utils-ts/gateway-transport-contract'
import { normalizeSchedulingFlatClaimsResource } from 'sos-data-utils-ts/scheduling'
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

const errorPrefix = 'registered_appointment'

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

  async #exchange(action: '_reserve' | '_search', body: unknown) {
    const { actorDid, providerDid, clientId, route, pollOptions } = this.#options
    const path = buildTenantResourceActionPath({
      ...route, section: 'organization', version: 'v1', format: 'org.hl7.fhir.api', resourceType: 'Appointment', action,
    })
    const response = await this.#transport.exchange(path, {
      iss: actorDid, aud: providerDid, client_id: clientId, thid: randomUUID(), jti: randomUUID(), body,
    }, providerDid, pollOptions)
    return response.poll.body
  }
}

function invalidReceipt() {
  return Object.assign(new Error('registered_appointment_reservation_receipt_invalid'), { status: 502 })
}

function readReceipt(value: unknown, appointmentId: string, type: 'searchset' | 'transaction-response') {
  const bundle = (value as { body?: { resourceType?: string; type?: string; data?: unknown[] } })?.body
  if (bundle?.resourceType !== 'Bundle' || bundle.type !== type || !Array.isArray(bundle.data)) throw invalidReceipt()
  if (bundle.type === 'searchset' && bundle.data.length === 0) return undefined

  const [entry] = gatewayResponseEntries(value)
  if (bundle.data.length !== 1 || !entry || String((entry.response as { status?: unknown })?.status) !== '200') throw invalidReceipt()
  const revision = (entry.meta as { revision?: unknown })?.revision
  if (typeof revision !== 'number' || !Number.isSafeInteger(revision) || revision < 1) throw invalidReceipt()
  let appointment
  try { appointment = normalizeSchedulingFlatClaimsResource(entry.resource) }
  catch { throw invalidReceipt() }
  if (appointment.resourceType !== 'Appointment' || appointment.id !== appointmentId
    || appointment.meta.claims[AppointmentClaim.Identifier]?.length !== 1
    || appointment.meta.claims[AppointmentClaim.Identifier][0] !== appointmentId) throw invalidReceipt()
  return { appointment, revision }
}
