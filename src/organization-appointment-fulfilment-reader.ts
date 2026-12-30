import { randomUUID } from 'node:crypto'
import { AppointmentClaim, EncounterClaim, ScheduleClaim, SlotClaim } from 'fhir-data-utils-ts/claims'
import { extractBundleSearchResources } from 'sos-sdk-core-ts/gateway-response-reader'
import { buildTenantResourceActionPath } from 'sos-sdk-core-ts/gateway-routing'
import type { RouteContext } from 'sos-data-utils-ts/gateway-transport-contract'
import { AppointmentStatuses, normalizeSchedulingFlatClaimsResource } from 'sos-data-utils-ts/scheduling'
import { bindRegisteredGatewayRoute } from './registered-gateway-transport.js'

type SearchResourceType = 'Appointment' | 'Slot' | 'Schedule' | 'Encounter'
type SearchMessage = { thid: string; body: Record<string, unknown> }
type SearchResult = Readonly<{ poll: Readonly<{ status?: number; body: unknown }> }>
const resourceId = /^[A-Za-z0-9.-]{1,64}$/u

function record(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? value as Record<string, unknown> : undefined
}

/** Uses the existing authorized organization exchange to resolve one fulfilled appointment's references. */
export function createOrganizationAppointmentFulfilmentReader({ route, submitAndPoll }: Readonly<{
  route: RouteContext
  submitAndPoll(submitPath: string, pollPath: string, payload: SearchMessage): Promise<SearchResult>
}>) {
  const tenant = bindRegisteredGatewayRoute(route)
  async function search(resourceType: SearchResourceType, resource: Record<string, unknown>) {
    const appointment = resourceType === 'Appointment'
    const selector = {
      ...tenant, version: 'v1', section: 'organization',
      format: resourceType === 'Encounter' ? 'org.hl7.fhir.r5' : 'org.hl7.fhir.api', resourceType,
    }
    const { poll } = await submitAndPoll(
      buildTenantResourceActionPath({ ...selector, action: '_search' }),
      buildTenantResourceActionPath({ ...selector, action: '_search-response' }),
      { thid: `appointment-encounter-${appointment ? 'search' : 'existing'}-${randomUUID()}`,
        body: { resourceType: 'Bundle', type: 'batch', data: [{ resource }] } },
    )
    const envelope = record(poll.body)
    const body = record(envelope?.body) ?? envelope
    const entries = body?.data ?? record(body?.result)?.data
    if ((poll.status !== undefined && poll.status !== 200) || !Array.isArray(entries)
      || entries.some(entry => Number(record(record(entry)?.response)?.status) >= 400)) {
      throw new Error('appointment_encounter_receipt_invalid')
    }
    return extractBundleSearchResources({ data: entries })
  }

  async function readAppointment(appointmentId: string) {
      if (!resourceId.test(appointmentId)) throw new TypeError('appointment_reference_invalid')
      const resources = await search('Appointment', normalizeSchedulingFlatClaimsResource({
        resourceType: 'Appointment', id: 'search', meta: { claims: { [AppointmentClaim.Identifier]: appointmentId } },
      }))
      return resources.map(resource => {
        const appointment = normalizeSchedulingFlatClaimsResource(resource)
        if (appointment.resourceType !== 'Appointment') throw new Error('appointment_encounter_receipt_invalid')
        return appointment
      }).find(appointment => appointment.id === appointmentId)
  }

  async function readCalendarResource(type: 'Slot' | 'Schedule', id: string, query: Record<string, string>) {
    const resources = await search(type, normalizeSchedulingFlatClaimsResource({
      resourceType: type, id: 'search', meta: { claims: query },
    }))
    const matches = resources.map(normalizeSchedulingFlatClaimsResource)
      .filter(resource => resource.resourceType === type && resource.id === id)
    if (matches.length !== 1) throw new Error('appointment_encounter_calendar_binding_required')
    return matches[0]!
  }

  return {
    readAppointment,

    /** Imported appointments carry an exact Patient reference. Resolve their
     * stored slot and schedule before deriving the owning HealthcareService. */
    async readImportedCoordinates(appointmentId: string) {
      const appointment = await readAppointment(appointmentId)
      if (!appointment) throw new Error('appointment_not_found')
      const claims = appointment.meta.claims
      if (claims[AppointmentClaim.Status]?.join() !== AppointmentStatuses.Fulfilled) {
        throw new Error('appointment_fulfilled_required')
      }
      const organizationReference = `Organization/${tenant.tenantId}`
      const subjects = claims[AppointmentClaim.ParticipantActor]?.filter(value => /^Patient\/[A-Za-z0-9][A-Za-z0-9.-]{0,63}$/u.test(value))
      const locationReference = claims[AppointmentClaim.Location]?.join()
      const slotReference = claims[AppointmentClaim.Slot]?.join()
      const start = claims[AppointmentClaim.Date]?.join()
      const slotId = /^Slot\/([A-Za-z0-9][A-Za-z0-9.-]{0,63})$/u.exec(slotReference ?? '')?.[1]
      if (claims[AppointmentClaim.SupportingInfo]?.join() !== organizationReference || subjects?.length !== 1
        || !locationReference || !/^Location\/[A-Za-z0-9][A-Za-z0-9.-]{0,63}$/u.test(locationReference)
        || !slotId || !start || !Number.isFinite(Date.parse(start))) {
        throw new Error('appointment_encounter_coordinates_incomplete')
      }
      const slot = await readCalendarResource('Slot', slotId, { [SlotClaim.Start]: start })
      const scheduleReference = slot.meta.claims[SlotClaim.Schedule]?.join()
      const scheduleId = /^Schedule\/([A-Za-z0-9][A-Za-z0-9.-]{0,63})$/u.exec(scheduleReference ?? '')?.[1]
      if (!scheduleId || slot.meta.claims[SlotClaim.Start]?.join() !== start) {
        throw new Error('appointment_encounter_calendar_binding_required')
      }
      const schedule = await readCalendarResource('Schedule', scheduleId, { [ScheduleClaim.Actor]: locationReference })
      const actors = schedule.meta.claims[ScheduleClaim.Actor] ?? []
      const service = actors.filter(actor => /^HealthcareService\/[A-Za-z0-9][A-Za-z0-9.-]{0,63}$/u.test(actor))
      if (service.length !== 1 || !actors.includes(locationReference)) {
        throw new Error('appointment_encounter_calendar_binding_required')
      }
      return { subjectReference: subjects[0]!, serviceProviderReference: organizationReference,
        locationReference, healthcareServiceReference: service[0]! }
    },

    async readExistingEncounterReference(appointmentId: string) {
      if (!resourceId.test(appointmentId)) throw new TypeError('appointment_reference_invalid')
      const appointment = `Appointment/${appointmentId}`
      const resources = await search('Encounter', {
        resourceType: 'Encounter', id: 'search', meta: { claims: { [EncounterClaim.Appointment]: appointment } },
      })
      const references = resources.map(resource => {
        const claimed = record(record(resource.meta)?.claims)?.[EncounterClaim.Appointment]
        const reference = Array.isArray(claimed) ? claimed : [claimed]
        if (resource.resourceType !== 'Encounter' || typeof resource.id !== 'string' || !resourceId.test(resource.id)
          || !reference.includes(appointment)) throw new Error('appointment_encounter_receipt_invalid')
        return `Encounter/${resource.id}`
      })
      return references[0]
    },
  }
}
