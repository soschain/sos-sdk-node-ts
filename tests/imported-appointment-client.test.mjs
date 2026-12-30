// Flow contract: an already bound individual session can confirm, cancel or move one imported appointment through its exact legacy operations. A rejected write stops the remaining sequence, managed reservations are refused, and no transaction claim is made for the multi-request flow.
import assert from 'node:assert/strict'
import test from 'node:test'
import { AppointmentClaim, AppointmentResponseClaim, SlotClaim } from 'fhir-data-utils-ts/claims'
import { AppointmentResponseStatuses, AppointmentStatuses, SlotStatuses } from 'sos-data-utils-ts/scheduling'
import { REPOSITORY_SAFE_EXAMPLES as safe } from 'sos-data-utils-ts/repository-privacy'
import * as sdk from '../dist/index.js'

const route = { tenantId: safe.tenantId, jurisdiction: 'ES', sector: 'health-care' }
const subjectDid = `${safe.subjectCardProviders.humanIndexDid}:individual:legacy-record`
const base = `/${route.tenantId}/cds-${route.jurisdiction}/v1/${route.sector}`
const individual = `${base}/individual/org.hl7.fhir.api`
const organization = `${base}/organization/org.hl7.fhir.api`
const oldSlot = { id: 'prior-slot', reference: 'Slot/prior-slot', scheduleReference: 'Schedule/imported-calendar',
  start: '2099-04-08T12:00:00Z', end: '2099-04-08T12:30:00Z' }
const newSlot = { ...oldSlot, id: 'next-slot', reference: 'Slot/next-slot',
  start: '2099-04-09T12:00:00Z', end: '2099-04-09T12:30:00Z' }
const appointment = { kind: 'appointment', id: safe.resourceUuid, title: 'Historical appointment', status: AppointmentStatuses.Booked,
  dateTime: oldSlot.start, endDateTime: oldSlot.end, slotReference: oldSlot.reference,
  actorReferences: ['Practitioner/prior-clinician', subjectDid] }
const slotRow = (slot, status) => ({
  resource: { resourceType: 'Slot', id: slot.id, meta: { claims: {
    [SlotClaim.Schedule]: [slot.scheduleReference], [SlotClaim.Start]: [slot.start],
    [SlotClaim.End]: [slot.end], [SlotClaim.Status]: [status],
  } } },
})
const reply = (data) => ({ body: { data } })

function fixture({ denied = false, currentSlot = true, missingReceipt = false } = {}) {
  assert.equal(typeof sdk.createImportedAppointmentClient, 'function', 'missing shared imported appointment client')
  const calls = []
  const client = sdk.createImportedAppointmentClient({ route, subjectDid, async submit(path, { body, operation }) {
    const [{ resource, request }] = body.data
    calls.push({ path, resource, request, operation })
    if (path.endsWith('/_search')) {
      const claims = resource.meta.claims
      if (claims[SlotClaim.Status]) return reply([{ resource: { data: [
        slotRow(oldSlot, SlotStatuses.Busy), slotRow(newSlot, SlotStatuses.Free),
      ] } }])
      assert.deepEqual(claims[SlotClaim.Identifier], [oldSlot.id])
      return reply(currentSlot ? [slotRow(oldSlot, SlotStatuses.Busy)] : [])
    }
    if (denied && path === `${organization}/Slot/_batch`) {
      return reply([{ response: { status: '403', outcome: { issue: [{ diagnostics: 'Denied slot operation' }] } } }])
    }
    if (missingReceipt) return reply([])
    return reply([{ response: { status: request.method === 'POST' ? '201' : '200' } }])
  } })
  return { client, calls }
}

test('confirms one imported appointment response for the bound patient and no slot mutation', async () => {
  const { client, calls } = fixture()
  await client.respond({ appointment, action: 'confirm' })
  assert.deepEqual(calls.map(({ path }) => path), [`${individual}/AppointmentResponse/_batch`])
  assert.deepEqual(calls[0].resource.meta.claims[AppointmentResponseClaim.Actor], [subjectDid])
  assert.deepEqual(calls[0].resource.meta.claims['AppointmentResponse.part-status'], [AppointmentResponseStatuses.Accepted])
})

test('cancels the selected imported appointment and releases only its current slot', async () => {
  const { client, calls } = fixture()
  await client.respond({ appointment, action: 'cancel' })
  assert.deepEqual(calls.map(({ path }) => path), [
    `${individual}/AppointmentResponse/_batch`, `${organization}/Slot/_search`,
    `${organization}/Slot/_batch`, `${individual}/Appointment/_batch`,
  ])
  assert.deepEqual(calls[0].resource.meta.claims['AppointmentResponse.part-status'], [AppointmentResponseStatuses.Declined])
  assert.deepEqual(calls[2].resource.meta.claims[SlotClaim.Status], [SlotStatuses.Free])
  assert.deepEqual(calls[3].resource.meta.claims[AppointmentClaim.Status], [AppointmentStatuses.Cancelled])
  assert.deepEqual(calls[3].resource.meta.claims['Appointment.subject'], [subjectDid])
  assert.deepEqual(calls[3].resource.meta.claims[AppointmentClaim.ParticipantActor], appointment.actorReferences)
  assert.deepEqual(calls[3].resource.meta.claims[AppointmentClaim.Slot], [oldSlot.reference])
})

test('lists an offered free slot and preserves move order with the exact selected slot', async () => {
  const { client, calls } = fixture()
  assert.deepEqual(await client.listAvailableSlots(appointment), [{ ...newSlot, locationReference: undefined }])
  await client.respond({ appointment, action: 'reschedule', newSlot })
  assert.deepEqual(calls.slice(1).map(({ path }) => path), [
    `${individual}/AppointmentResponse/_batch`, `${organization}/Slot/_search`, `${organization}/Slot/_batch`,
    `${organization}/Slot/_batch`, `${individual}/Appointment/_batch`,
  ])
  assert.deepEqual(calls[1].resource.meta.claims['AppointmentResponse.part-status'], [AppointmentResponseStatuses.Tentative])
  assert.deepEqual(calls[3].resource.meta.claims[SlotClaim.Status], [SlotStatuses.Free])
  assert.deepEqual(calls[4].resource.meta.claims[SlotClaim.Status], [SlotStatuses.Busy])
  assert.deepEqual(calls[5].resource.meta.claims[AppointmentClaim.Slot], [newSlot.reference])
  assert.deepEqual(calls[5].resource.meta.claims['Appointment.subject'], [subjectDid])
  assert.deepEqual(calls[5].resource.meta.claims[AppointmentClaim.ParticipantActor], appointment.actorReferences)
})

test('cancels a claims-first imported appointment without an end time using the exact current Slot', async () => {
  const { client, calls } = fixture()
  const { endDateTime, ...claimsOnlyAppointment } = appointment
  await client.respond({ appointment: claimsOnlyAppointment, action: 'cancel' })
  assert.deepEqual(calls.map(({ path }) => path), [
    `${individual}/AppointmentResponse/_batch`, `${organization}/Slot/_search`,
    `${organization}/Slot/_batch`, `${individual}/Appointment/_batch`,
  ])
  assert.deepEqual(calls[2].resource.meta.claims[SlotClaim.End], [oldSlot.end])
  assert.deepEqual(calls[3].resource.meta.claims[AppointmentClaim.Status], [AppointmentStatuses.Cancelled])
  assert.deepEqual(calls[3].resource.meta.claims['Appointment.subject'], [subjectDid])
})

test('stops on a denied slot mutation and refuses managed reservations before sending any request', async () => {
  const managed = fixture()
  await assert.rejects(managed.client.respond({ appointment: { ...appointment, revision: 3, organizationDid: safe.didWeb }, action: 'cancel' }))
  assert.equal(managed.calls.length, 0)
  const { client, calls } = fixture({ denied: true })
  await assert.rejects(client.respond({ appointment, action: 'reschedule', newSlot }), /Denied slot operation/u)
  assert.deepEqual(calls.map(({ path }) => path), [
    `${individual}/AppointmentResponse/_batch`, `${organization}/Slot/_search`, `${organization}/Slot/_batch`,
  ])
  const missing = fixture({ missingReceipt: true })
  await assert.rejects(missing.client.respond({ appointment, action: 'cancel' }), /did not confirm/u)
  assert.equal(missing.calls.length, 1)
})
