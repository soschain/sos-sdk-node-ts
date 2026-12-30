// Flow contract: an opened organization actor reads one Appointment and its correlated Encounter through the existing API and R5 routes; a mismatched or incomplete Encounter search cannot confirm fulfilment.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { AppointmentClaim, EncounterClaim, ScheduleClaim as S, SlotClaim as L } from 'fhir-data-utils-ts/claims'
import { REPOSITORY_SAFE_EXAMPLES as safe } from 'sos-data-utils-ts/repository-privacy'
import { createOrganizationAppointmentFulfilmentReader } from '../dist/organization-appointment-fulfilment-reader.js'

const route = { tenantId: safe.tenantId, jurisdiction: 'CA-BC', sector: 'health-care' }
const appointmentId = safe.resourceUuid
const appointmentReference = `Appointment/${appointmentId}`

const resource = (resourceType, id, claims) => ({ resourceType, id, meta: { claims } })
const sdkResponse = (...resources) => ({ poll: { status: 200, body: { data: resources.map(resource => ({ resource })) } } })

test('uses the existing protected exchange for the exact R4 Appointment and R5 Encounter filters', async () => {
  const calls = []
  const appointment = resource('Appointment', appointmentId, { [AppointmentClaim.Identifier]: [appointmentId] })
  const encounter = resource('Encounter', safe.wearableUuid, { [EncounterClaim.Appointment]: [appointmentReference] })
  const reader = createOrganizationAppointmentFulfilmentReader({
    route,
    async submitAndPoll(...args) {
      calls.push(args)
      return calls.length === 1 ? { poll: { body: { result: sdkResponse(appointment).poll.body } } } : sdkResponse(encounter)
    },
  })
  assert.equal((await reader.readAppointment(appointmentId))?.id, appointmentId)
  assert.equal(await reader.readExistingEncounterReference(appointmentId), `Encounter/${encounter.id}`)
  assert.deepEqual(calls.map(([submit, poll, { body }]) => [
    submit.split('/').slice(-4).join('/'), poll.split('/').at(-1), body.data[0].resource.meta.claims,
  ]), [
    ['organization/org.hl7.fhir.api/Appointment/_search', '_search-response', { [AppointmentClaim.Identifier]: [appointmentId] }],
    ['organization/org.hl7.fhir.r5/Encounter/_search', '_search-response', { [EncounterClaim.Appointment]: appointmentReference }],
  ])
})

test('rejects a received Encounter from a different Appointment and requires a completed search', async () => {
  const foreign = resource('Encounter', safe.wearableUuid, {
    [EncounterClaim.Appointment]: [`Appointment/${safe.wearableUuid}`],
  })
  const opened = result => createOrganizationAppointmentFulfilmentReader({ route, async submitAndPoll() { return result } })
  await assert.rejects(opened(sdkResponse(foreign)).readExistingEncounterReference(appointmentId), /appointment_encounter_receipt_invalid/u)
  await assert.rejects(opened({ poll: { status: 200, body: { status: 'completed' } } })
    .readExistingEncounterReference(appointmentId), /appointment_encounter_receipt_invalid/u)
  assert.equal(await opened(sdkResponse()).readExistingEncounterReference(appointmentId), undefined)
  await assert.rejects(opened(sdkResponse()).readAppointment('../foreign'), /appointment_reference_invalid/u)
})

const subjectReference = `Patient/${safe.wearableUuid}`
const serviceProviderReference = `Organization/${route.tenantId}`
const healthcareServiceReference = 'HealthcareService/synthetic-encounter-service'
const locationReference = 'Location/synthetic-location'
const start = '2026-12-29T15:00:00.000Z'
const appointment = resource('Appointment', appointmentId, {
  [AppointmentClaim.Identifier]: appointmentId, [AppointmentClaim.Status]: 'fulfilled', [AppointmentClaim.ParticipantActor]: [subjectReference],
  [AppointmentClaim.SupportingInfo]: serviceProviderReference, [AppointmentClaim.Location]: locationReference, [AppointmentClaim.Slot]: 'Slot/local-slot', [AppointmentClaim.Date]: start,
})
const slot = resource('Slot', 'local-slot', { [L.Start]: start, [L.Schedule]: 'Schedule/local-schedule' })
const schedule = resource('Schedule', 'local-schedule', { [S.Actor]: [locationReference, healthcareServiceReference] })

function setup(replies) {
  const calls = []
  const reader = createOrganizationAppointmentFulfilmentReader({
    route,
    async submitAndPoll(path, _poll, message) {
      calls.push([path.split('/').slice(-2).join('/'), message.body.data[0].resource.meta.claims])
      return { poll: { status: 200, body: { data: replies.shift().map(resource => ({ resource })) } } }
    },
  })
  return { reader, calls }
}

test('reads the exact fulfilled appointment and follows its persisted slot and schedule to the service', async () => {
  const { reader, calls } = setup([[appointment], [slot], [schedule]])
  assert.deepEqual(await reader.readImportedCoordinates(appointmentId),
    { subjectReference, serviceProviderReference, locationReference, healthcareServiceReference })
  assert.deepEqual(calls, [
    ['Appointment/_search', { [AppointmentClaim.Identifier]: [appointmentId] }],
    ['Slot/_search', { [L.Start]: [start] }],
    ['Schedule/_search', { [S.Actor]: [locationReference] }],
  ])
})

test('rejects an opaque managed subject or a mismatched slot without attempting to infer a patient or service', async () => {
  const managed = resource('Appointment', appointmentId, {
    ...appointment.meta.claims, [AppointmentClaim.ParticipantActor]: [safe.didWeb, healthcareServiceReference],
  })
  const first = setup([[managed]])
  await assert.rejects(first.reader.readImportedCoordinates(appointmentId), /coordinates_incomplete/u)
  assert.equal(first.calls.length, 1)
  const second = setup([[appointment], [{ ...slot, id: 'foreign-slot' }]])
  await assert.rejects(second.reader.readImportedCoordinates(appointmentId), /calendar_binding_required/u)
  assert.equal(second.calls.length, 2)
})
