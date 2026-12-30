import { SlotClaim } from 'fhir-data-utils-ts/claims'
import { buildTenantResourceActionPath } from 'sos-sdk-core-ts/gateway-routing'
import { BundleTypes } from 'sos-data-utils-ts/bundle-contract'
import { GatewayRouteFormats, GatewayRouteSections } from 'sos-data-utils-ts/gateway-response-contract'
import type { RouteContext } from 'sos-data-utils-ts/gateway-transport-contract'
import type { PortalAppointmentResponseAction, PortalAppointmentSlotView, PortalCareResourceView } from 'sos-data-utils-ts/portal-care-view'
import {
  AppointmentResponseStatuses, AppointmentStatuses, SlotStatuses, buildAppointmentResource,
  buildAppointmentResponseResource, normalizeSchedulingFlatClaimsResource,
} from 'sos-data-utils-ts/scheduling'
import { gatewayResponseEntries } from './registered-gateway-transport.js'

type ImportedAppointment = Pick<PortalCareResourceView,
  'kind' | 'id' | 'revision' | 'slotReference' | 'dateTime' | 'endDateTime' | 'location' | 'actorReferences'
  | 'userSelected' | 'organizationReference' | 'notificationEmail'> & Readonly<{ organizationDid?: string }>
type Resource = 'Appointment' | 'AppointmentResponse' | 'Slot'
type Row = Record<string, unknown>
type BoundSubmit = (path: string, input: Readonly<{ body: Row; operation: string }>) => Promise<unknown>
type Slot = PortalAppointmentSlotView
const responseStatus = {
  confirm: AppointmentResponseStatuses.Accepted,
  cancel: AppointmentResponseStatuses.Declined,
  reschedule: AppointmentResponseStatuses.Tentative,
} as const

function record(value: unknown): Row | undefined {
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? value as Row : undefined
}

function importedAppointment(appointment: ImportedAppointment) {
  if (appointment.kind !== 'appointment' || appointment.organizationDid || appointment.revision !== undefined) {
    throw new TypeError('An imported appointment without a managed reservation is required.')
  }
}

function normalizeSlot(row: unknown, requireFree: boolean): Slot | undefined {
  const outer = record(row)
  const resource = record(outer?.resource)
  const claims = record(record(resource?.meta)?.claims) ?? record(record(outer?.meta)?.claims) ?? outer
  const value = (key: string) => {
    const raw = claims?.[key] ?? claims?.[`org.hl7.fhir.api.${key}`] ?? claims?.[`org.hl7.fhir.r4.${key}`]
    return String((Array.isArray(raw) ? raw[0] : raw) ?? '').trim()
  }
  const id = String(outer?.id || resource?.id || value(SlotClaim.Identifier)).trim()
  const scheduleReference = value(SlotClaim.Schedule)
  const start = value(SlotClaim.Start)
  const end = value(SlotClaim.End)
  if (!id || !scheduleReference || !start || !end || (requireFree && value(SlotClaim.Status) !== SlotStatuses.Free)) return
  return { id, reference: `Slot/${id}`, scheduleReference, start, end, locationReference: undefined }
}

/**
 * Preserves the legacy multi-request flow for appointments already read from the
 * selected patient's provider. The BFF supplies its bound, authenticated submit
 * adapter. Managed records must use the reservation client and its atomic operations.
 */
export function createImportedAppointmentClient({ route, subjectDid, submit }: Readonly<{
  route: RouteContext
  subjectDid: string
  submit: BoundSubmit
}>) {
  const subject = subjectDid.trim()
  if (!subject) throw new TypeError('The selected subject is required.')
  const context = {
    tenantId: encodeURIComponent(route.tenantId),
    jurisdiction: encodeURIComponent(route.jurisdiction),
    sector: encodeURIComponent(route.sector),
  }

  async function send(resourceType: Resource, action: '_batch' | '_search', data: readonly Row[], operation: string) {
    const path = buildTenantResourceActionPath({
      ...context, version: 'v1', format: GatewayRouteFormats.FhirApi, resourceType, action,
      section: resourceType === 'Slot' ? 'organization' : GatewayRouteSections.Individual,
    })
    const result = await submit(path, {
      operation, body: { resourceType: 'Bundle', type: BundleTypes.batch, data },
    })
    const envelope = record(result)
    const responseData = (record(envelope?.body) ?? envelope)?.data
    const entries = gatewayResponseEntries(result)
    if (!Array.isArray(responseData) || responseData.length !== entries.length) {
      throw new Error(`GW did not return a valid result for ${operation}.`)
    }
    const failed = entries.map(entry => record(entry.response)).find(response => Number(response?.status) >= 400)
    if (failed) {
      const issues = record(failed.outcome)?.issue
      const diagnostics = Array.isArray(issues) ? record(issues[0])?.diagnostics : undefined
      throw new Error(typeof diagnostics === 'string' && diagnostics ? diagnostics : `GW could not ${operation}.`)
    }
    return entries
  }

  async function write(resource: Readonly<{ resourceType: Resource; id: string; meta: unknown }>, method: 'POST' | 'PUT') {
    const { resourceType, id } = resource
    const normalized = normalizeSchedulingFlatClaimsResource(resource)
    const entries = await send(resourceType, '_batch', [{
      type: `${resourceType}-v5.0.0`, resource: normalized, request: { method, url: `${resourceType}/${id}` },
    }], `save ${resourceType}`)
    const status = Number(record(entries[0]?.response)?.status)
    if (entries.length !== 1 || ![200, 201, 204].includes(status)) {
      throw new Error(`GW did not confirm the ${resourceType} write.`)
    }
  }

  async function readSlots(claims: Readonly<Record<string, string>>, operation: string, requireFree: boolean) {
    const resource = normalizeSchedulingFlatClaimsResource({ resourceType: 'Slot', id: 'search', meta: { claims } })
    const entries = await send('Slot', '_search', [{ resource }], operation)
    const nested = record(entries[0]?.resource)?.data
    const rows = Array.isArray(nested) ? nested : requireFree
      ? entries.filter(entry => record(entry.resource)?.resourceType === 'Slot')
      : entries.map(entry => record(entry.resource) ?? entry)
    return rows.flatMap(row => {
      const slot = normalizeSlot(row, requireFree)
      return slot ? [slot] : []
    })
  }

  const writeSlot = (slot: Slot, status: typeof SlotStatuses.Busy | typeof SlotStatuses.Free) => write({
    resourceType: 'Slot', id: slot.id, meta: { claims: {
      [SlotClaim.Identifier]: slot.id, [SlotClaim.Schedule]: slot.scheduleReference, [SlotClaim.Status]: status,
      [SlotClaim.Start]: slot.start, [SlotClaim.End]: slot.end,
    } },
  }, 'PUT')

  return {
    listAvailableSlots(appointment: ImportedAppointment): Promise<Slot[]> {
      importedAppointment(appointment)
      return readSlots({ [SlotClaim.Status]: SlotStatuses.Free }, 'read available appointment slots', true)
    },

    async respond({ appointment, action, newSlot }: Readonly<{
      appointment: ImportedAppointment
      action: PortalAppointmentResponseAction
      newSlot?: Slot
    }>): Promise<void> {
      importedAppointment(appointment)
      if (!Object.hasOwn(responseStatus, action)) throw new TypeError('An appointment response action is required.')
      const currentSlotReference = appointment.slotReference
      if (!currentSlotReference) throw new TypeError('The current appointment slot is required.')
      if (action === 'reschedule' && !newSlot) throw new TypeError('A new free slot is required.')
      const replacement = action === 'reschedule' ? newSlot : undefined
      const clinic = appointment.organizationReference && appointment.notificationEmail
        ? { organizationReference: appointment.organizationReference, notificationEmail: appointment.notificationEmail }
        : undefined

      const response = buildAppointmentResponseResource({
        id: `response-${appointment.id}`, appointmentReference: `Appointment/${appointment.id}`, actorReference: subject,
        participantStatus: responseStatus[action],
        ...(clinic && { notificationRecipientReference: clinic.organizationReference, notificationRecipientEmail: clinic.notificationEmail }),
        ...(replacement && { proposedNewTime: true, start: replacement.start, end: replacement.end }),
      })
      await write({ resourceType: 'AppointmentResponse', id: response.id, meta: response.meta }, 'POST')
      if (action === 'confirm') return

      const currentSlotId = currentSlotReference.split('/').at(-1) ?? ''
      if (!currentSlotId.trim()) throw new TypeError('The current appointment slot is required.')
      const currentSlot = (await readSlots({ [SlotClaim.Identifier]: currentSlotId }, 'read current appointment slot', false))
        .find(slot => slot.id === currentSlotId)
      if (!currentSlot) throw new Error('GW did not return the current appointment Slot.')
      const previousStart = appointment.dateTime || currentSlot.start
      const recordedSlotEnd = Date.parse(previousStart) === Date.parse(currentSlot.start) ? currentSlot.end : undefined
      const start = replacement?.start || previousStart
      const end = replacement?.end || appointment.endDateTime || recordedSlotEnd
      const locationReference = replacement?.locationReference || appointment.location
      const updated = buildAppointmentResource({
        id: appointment.id, status: action === 'cancel' ? AppointmentStatuses.Cancelled : AppointmentStatuses.Booked,
        start, end: end || '', slotReferences: [replacement?.reference || currentSlotReference],
        actorReferences: appointment.actorReferences?.length ? appointment.actorReferences : [subject],
        userSelected: appointment.userSelected ?? false,
        ...(locationReference && { locationReference }), ...clinic,
      })
      await writeSlot(currentSlot, SlotStatuses.Free)
      if (replacement) await writeSlot(replacement, SlotStatuses.Busy)
      await write({ resourceType: 'Appointment', id: updated.id, meta: {
        ...updated.meta, claims: { ...updated.meta.claims, 'Appointment.subject': subject },
      } }, 'PUT')
    },
  }
}
