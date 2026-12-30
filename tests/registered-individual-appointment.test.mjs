// Flow contract: a registered individual uses only governed appointment operations, accepts verified readback for the exact appointment, and never changes an unverified slot.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { AppointmentClaim, AppointmentResponseClaim, SlotClaim } from 'fhir-data-utils-ts/claims'
import { AppointmentResponseStatuses, AppointmentStatuses, SlotStatuses } from 'sos-data-utils-ts/scheduling'
import { REPOSITORY_SAFE_EXAMPLES as safe } from 'sos-data-utils-ts/repository-privacy'
import * as sdk from '../dist/index.js'

const providerDid = safe.subjectCardProviders.humanIndexDid
const subjectDid = `${providerDid}:individual:fixture`
const actorDid = `${subjectDid}:member:controller`
const organizationDid = safe.didWeb
const route = { tenantId: safe.tenantId, jurisdiction: 'CA', sector: safe.sector }
const id = safe.resourceUuid
const location = 'Location/donation-room'
const serviceReference = 'HealthcareService/plasma'
const appointment = { id, organizationDid, slotReference: 'Slot/current', revision: 2,
  status: AppointmentStatuses.Booked, location, actorReferences: [serviceReference] }
const replacementId = 'replacement'
const replacementReference = `Slot/${replacementId}`
const time = '2099-01-03T10:00:00Z'
const gatewayBase = `/${route.tenantId}/cds-${route.jurisdiction}/v1/${route.sector}/individual/org.hl7.fhir.api/Appointment`
const row = (resourceType, resourceId, claims, meta) => ({
  resource: { resourceType, id: resourceId, meta: { claims } }, response: { status: 200 }, meta,
})

function fixture() {
  assert.equal(typeof sdk.RegisteredIndividualAppointmentClient, 'function', 'missing the shared registered individual appointment client')
  const calls = []
  const jobs = new Map()
  const state = { fault: undefined }
  const client = new sdk.RegisteredIndividualAppointmentClient({
    baseUrl: safe.httpsBaseUrl, bearerToken: 'synthetic-individual-token', route, actorDid, providerDid,
    secureTransportAdapter: { pack: async message => JSON.stringify(message), unpack: async message => JSON.parse(message) },
    fetchImpl: async (url, init) => {
      assert.equal(init.headers.Authorization, 'Bearer synthetic-individual-token')
      const path = new URL(url).pathname
      const message = JSON.parse(new URLSearchParams(init.body).get('request'))
      assert.equal(message.iss, actorDid)
      assert.equal(message.aud, providerDid)
      calls.push({ path, message })
      if (!path.endsWith('-response')) {
        jobs.set(message.thid, message)
        return new Response(null, { status: 202 })
      }
      const original = jobs.get(message.thid)
      assert.ok(original)
      const input = original.body
      const isAvailability = path.endsWith('/_availability-response')
      const isAttendance = path.endsWith('/_confirm-attendance-response')
      const expectedStatus = path.endsWith('/_reserve-response') ? AppointmentStatuses.Proposed
        : input.response === AppointmentResponseStatuses.Accepted ? AppointmentStatuses.Booked : AppointmentStatuses.Cancelled
      const data = state.fault === 'stale' ? [{ response: { status: 409 } }]
        : isAvailability ? [
          row('Slot', replacementId, { [SlotClaim.Status]: [SlotStatuses.Free], [SlotClaim.Schedule]: ['Schedule/calendar'],
            [SlotClaim.Start]: [time], [SlotClaim.End]: ['2099-01-03T11:00:00Z'] },
          { serviceReference, locationReference: location }),
        ] : isAttendance ? [
          row('AppointmentResponse', 'attendance', { [AppointmentResponseClaim.Actor]: [subjectDid],
            [AppointmentResponseClaim.Appointment]: [`Appointment/${id}`],
            'AppointmentResponse.part-status': [AppointmentResponseStatuses.Accepted],
            ...(state.fault === 'attendance-status-conflict' && {
              [AppointmentResponseClaim.ParticipantStatus]: [AppointmentResponseStatuses.Declined],
            }),
            'AppointmentResponse._lastUpdated': [time] },
          { revision: input.expectedRevision, slotReference: appointment.slotReference }),
        ] : [
          row('Appointment', id, { [AppointmentClaim.Status]: [expectedStatus],
            [AppointmentClaim.Slot]: [state.fault === 'wrong-slot' ? 'Slot/unrelated' : input.slotReference],
            [AppointmentClaim.Location]: [location], 'Appointment.subject': [subjectDid] },
          { revision: (input.expectedRevision ?? input.replacement.expectedRevision) + 1 }),
        ]
      const response = JSON.stringify({ iss: providerDid, aud: actorDid,
        thid: state.fault === 'foreign-thread' ? 'foreign' : message.thid, body: {
          resourceType: 'Bundle', type: isAvailability ? 'searchset' : 'transaction-response', data,
        } })
      return new Response(new URLSearchParams({ response }).toString())
    },
  })
  return { client, calls, state }
}

test('accepts, cancels, replaces and confirms the exact Gateway reservation on the individual adapter', async () => {
  const { client, calls } = fixture()
  assert.deepEqual(await client.respond({ ...appointment, canRespondToOffer: true }, subjectDid, 'accept-offer'),
    { revision: 3, status: AppointmentStatuses.Booked })
  assert.deepEqual(await client.respond(appointment, subjectDid, 'cancel'),
    { revision: 3, status: AppointmentStatuses.Cancelled })
  assert.deepEqual(await client.move(appointment, subjectDid, replacementReference),
    { revision: 3, status: AppointmentStatuses.Proposed, slotReference: replacementReference })
  assert.deepEqual(await client.confirmAttendance(appointment, subjectDid),
    { revision: 2, status: AppointmentStatuses.Booked, slotReference: appointment.slotReference, attendanceConfirmedAt: time })
  assert.deepEqual(calls.filter(call => !call.path.endsWith('-response')).map(call => call.path),
    ['_respond', '_respond', '_availability', '_reserve', '_confirm-attendance'].map(action => `${gatewayBase}/${action}`))
  const replacement = calls.find(call => call.path.endsWith('/_reserve')).message.body
  assert.deepEqual(replacement.replacement, { previousSlotReference: appointment.slotReference, expectedRevision: 2 })
  assert.equal(replacement.organizationDid, organizationDid)
})

test('rejects a conflicting, foreign or unrelated receipt and never reserves an unoffered slot', async () => {
  const { client, calls, state } = fixture()
  await assert.rejects(client.move(appointment, subjectDid, 'Slot/unoffered'), { status: 409 })
  assert.equal(calls.some(call => call.path.endsWith('/_reserve')), false)
  state.fault = 'stale'
  await assert.rejects(client.respond(appointment, subjectDid, 'cancel'), { status: 409 })
  state.fault = 'wrong-slot'
  await assert.rejects(client.respond(appointment, subjectDid, 'cancel'), /did not confirm/)
  state.fault = 'foreign-thread'
  await assert.rejects(client.confirmAttendance(appointment, subjectDid), /response_binding_invalid/)
  state.fault = 'attendance-status-conflict'
  await assert.rejects(client.confirmAttendance(appointment, subjectDid), /did not confirm/)
})
