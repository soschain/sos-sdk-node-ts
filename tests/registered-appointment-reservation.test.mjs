// Flow contract: a registered scheduling wallet sends only fixed Appointment reservation and readback actions. The Gateway response must match the signed actor, thread, appointment and slot. The SDK preserves the stored revision and never treats an incomplete receipt as committed. Centre decisions verify the exact next revision and resulting status for the signed action. Managed readback retains verified attendance time without treating it as a new appointment decision. The organization calendar uses a bounded date search without a subject index request.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { createHash, randomBytes, randomUUID } from 'node:crypto'
import { CryptographyService } from 'antifraud-data-utils-ts/cryptography'
import { buildIndividualDidWeb, buildSecureIdValueIndividual } from 'sos-data-utils-ts/hosted-did'
import { SecureIdTypesIndividual } from 'sos-data-utils-ts/identity-identifiers'
import { REPOSITORY_SAFE_EXAMPLES as safe } from 'sos-data-utils-ts/repository-privacy'
import * as sdk from '../dist/index.js'
import { OrganizationRegistrationWallet } from '../dist/organization-registration-wallet.js'

const crypto = new CryptographyService({
  getRandomBytes: async count => randomBytes(count),
  digestString: async (value, algorithm) => createHash(algorithm.replaceAll('-', '').toLowerCase()).update(value).digest('hex'),
  randomUUID,
})
const providerDid = safe.didWeb
const actorDid = `${providerDid}:employee:synthetic-scheduler`
const route = { tenantId: safe.tenantId, jurisdiction: 'CA', sector: safe.sector }
const appointmentId = safe.resourceUuid
const locationReference = 'Location/donation-room'
const slotReference = 'Slot/plasma-one'
const recipientProvider = safe.subjectCardProviders.humanIndexDid
const offer = {
  appointmentId, locationReference, slotReference,
  scheduleReference: 'Schedule/plasma-calendar',
  serviceReference: 'HealthcareService/plasma',
  recipient: {
    providerDid: recipientProvider,
    locator: buildIndividualDidWeb({
      providerDidWeb: recipientProvider,
      secureIdTypeIndividual: SecureIdTypesIndividual.Uuid,
      secureIdValueIndividual: buildSecureIdValueIndividual({
        secureIdTypeIndividual: SecureIdTypesIndividual.Uuid, privateIdValueIndividual: appointmentId,
      }),
    }),
  },
}
const appointment = {
  resourceType: 'Appointment', id: appointmentId,
  meta: { claims: { 'Appointment.identifier': [appointmentId], 'Appointment.status': ['pending'],
    'Appointment.actor': ['Patient/donor', `Organization/${route.tenantId}`, offer.serviceReference],
    'Appointment.location': [locationReference], 'Appointment.slot': [slotReference],
    'Appointment.date': ['2027-01-01T10:00:00Z'] } },
}
const path = `/${route.tenantId}/cds-${route.jurisdiction}/v1/${route.sector}/organization/org.hl7.fhir.api/Appointment`

async function fixture() {
  assert.equal(typeof sdk.RegisteredAppointmentReservationClient, 'function', 'missing fixed scheduling client')
  const actorContext = { runtime: { runtimeId: 'scheduling-employee', runtimeType: 'backend-service' } }
  const peerContext = { runtime: { runtimeId: 'scheduling-provider', runtimeType: 'backend-service' } }
  const actor = new OrganizationRegistrationWallet({ resolveRecipientJwk: async did => {
    assert.equal(did, providerDid)
    return peer.getPublicJwks(peerContext).encryption
  } })
  const peer = new OrganizationRegistrationWallet({ resolveRecipientJwk: async did => {
    assert.equal(did, actorDid)
    return actor.getPublicJwks(actorContext).encryption
  } })
  await actor.provisionCommunicationKeys(actorContext, Buffer.alloc(32, 31).toString('base64url'))
  await peer.provisionCommunicationKeys(peerContext, Buffer.alloc(32, 32).toString('base64url'))
  const state = { requests: [], fault: '', jobs: new Map(), searches: new Map() }
  const client = new sdk.RegisteredAppointmentReservationClient({
    baseUrl: safe.httpsBaseUrl, bearerToken: 'synthetic-verified-id-token', route,
    providerDid, actorDid, clientId: 'registered-scheduling-client',
    pack: message => actor.packForRecipientWithContext(message, providerDid, { context: actorContext }),
    decrypt: packed => actor.unpackWithContext(packed, { context: actorContext }),
    resolveGatewaySigningJwk: async did => {
      assert.equal(did, providerDid)
      return peer.getPublicJwks(peerContext).signing
    },
    fetchImpl: async (url, init) => {
      const currentPath = new URL(url).pathname
      assert.equal(init.headers.Authorization, 'Bearer synthetic-verified-id-token')
      assert.equal(init.headers['Content-Type'], 'application/x-www-form-urlencoded')
      const packed = new URLSearchParams(init.body).get('request')
      const opened = await peer.unpackWithContext(packed, { context: peerContext })
      assert.equal(await crypto.verifyJws(opened.meta.jws.compact, actor.getPublicJwks(actorContext).signing), true)
      const message = opened.content
      assert.equal(message.iss, actorDid)
      assert.equal(message.aud, providerDid)
      assert.equal(message.client_id, 'registered-scheduling-client')
      state.requests.push({ path: currentPath, message })
      if (state.fault === 'forbidden') return Response.json({}, { status: 403 })
      if (!currentPath.endsWith('-response')) {
        state.jobs.set(message.thid, currentPath)
        return new Response(null, { status: 202 })
      }
      const submitted = state.jobs.get(message.thid)
      assert.equal(currentPath, `${submitted}-response`)
      const decision = submitted.endsWith('/_respond')
        ? state.requests.find(item => item.path === submitted && item.message.thid === message.thid).message.body
        : undefined
      const status = decision?.response === 'accepted' ? 'booked' : decision?.response
      const resource = decision ? { ...appointment, meta: { claims: { ...appointment.meta.claims,
        'Appointment.status': [state.fault === 'wrong-status' ? 'pending' : status],
      } } } : appointment
      const row = { resource, response: { status: '200' },
        meta: { revision: state.fault === 'missing-revision' ? undefined : decision ? decision.expectedRevision + 1 : 2 } }
      const type = (decision || submitted.endsWith('/_reserve')) && state.fault !== 'search-bundle'
        ? 'transaction-response' : 'searchset'
      const body = { resourceType: 'Bundle', type, data: state.searches.get(submitted) ?? (state.fault === 'no-matches' ? [] : [row]) }
      const response = await peer.packForRecipientWithContext({
        iss: providerDid, aud: actorDid, thid: state.fault === 'thread' ? 'wrong-thread' : message.thid, body,
      }, actorDid, { context: peerContext })
      return new Response(new URLSearchParams({ response }).toString())
    },
  })
  return { client, state }
}

test('proposes an exact selected slot and reads its server-controlled revision using only the signed Gateway actions', async () => {
  const { client, state } = await fixture()
  assert.equal((await client.reserve({ ...offer, replacement: { previousSlotReference: 'Slot/old', expectedRevision: 1 } })).revision, 2)
  assert.equal((await client.readReservation(appointmentId)).revision, 2)
  assert.deepEqual(state.requests.map(item => item.path), [
    `${path}/_reserve`, `${path}/_reserve-response`, `${path}/_search`, `${path}/_search-response`,
  ])
  assert.match(state.requests[0].message.jti ?? '', /^[a-f0-9-]{36}$/u)
  assert.match(state.requests[2].message.jti ?? '', /^[a-f0-9-]{36}$/u)
  assert.notEqual(state.requests[0].message.jti, state.requests[2].message.jti)
  assert.equal(state.requests[0].message.body.slotReference, slotReference)
  assert.deepEqual(state.requests[0].message.body.recipient, offer.recipient)
  assert.deepEqual(state.requests[2].message.body.data[0].resource.meta.claims, { 'Appointment.identifier': appointmentId })
})

test('rejects a denied offer, an incomplete result and a signed result for another thread', async () => {
  const { client, state } = await fixture()
  state.fault = 'forbidden'
  await assert.rejects(client.reserve(offer), { status: 403 })
  state.fault = 'missing-revision'
  await assert.rejects(client.reserve(offer), /reservation_receipt_invalid/)
  state.fault = 'thread'
  await assert.rejects(client.reserve(offer), /response_binding_invalid/)
})

test('distinguishes an empty search from a reservation response with the wrong Bundle type', async () => {
  const { client, state } = await fixture()
  state.fault = 'no-matches'
  assert.equal(await client.readReservation(appointmentId), undefined)
  state.fault = 'search-bundle'
  await assert.rejects(client.reserve({ ...offer, replacement: { previousSlotReference: 'Slot/old', expectedRevision: 1 } }), /reservation_receipt_invalid/)
})

test('finds published service calendars, filters their available slots and reads only the selected donor reservations', async () => {
  const { client, state } = await fixture()
  const directoryPath = path.replace('/org.hl7.fhir.api/Appointment', '/org.schema')
  const row = (resourceType, id, claims, revision) => ({
    resource: { resourceType, id, meta: { claims } }, response: { status: '200' },
    ...(revision ? { meta: { revision } } : {}),
  })
  state.searches.set(`${directoryPath}/Service/_search`, [row('Service', 'plasma', {
    'org.schema.Service.identifier': ['plasma'], 'org.schema.Service.provider.identifier': [route.tenantId],
    'org.schema.Service.availableChannel.serviceLocation.identifier': ['donation-room'], 'org.schema.Service.name': ['Plasma donation'],
  })])
  state.searches.set(`${directoryPath}/Place/_search`, [row('Place', 'donation-room', {
    'org.schema.Place.identifier': ['donation-room'], 'org.schema.Place.name': ['Collection room'],
    'org.schema.Place.owner.identifier': [providerDid],
  })])
  state.searches.set(path.replace('/Appointment', '/Schedule/_search'), [
    row('Schedule', 'plasma-calendar', { 'Schedule.active': ['true'], 'Schedule.actor': [offer.serviceReference, locationReference] }),
    row('Schedule', 'unpublished-calendar', { 'Schedule.active': ['true'], 'Schedule.actor': ['HealthcareService/private', locationReference] }),
  ])
  state.searches.set(path.replace('/Appointment', '/Slot/_search'), [
    row('Slot', 'plasma-one', { 'Slot.schedule': ['Schedule/plasma-calendar'], 'Slot.status': ['free'],
      'Slot.start': ['2099-01-03T10:00:00Z'], 'Slot.end': ['2099-01-03T11:00:00Z'] }),
    row('Slot', 'plasma-busy', { 'Slot.schedule': ['Schedule/plasma-calendar'], 'Slot.status': ['busy'],
      'Slot.start': ['2099-01-03T12:00:00Z'], 'Slot.end': ['2099-01-03T13:00:00Z'] }),
  ])
  const reservations = [
    { ...appointment, meta: { claims: { ...appointment.meta.claims, 'Appointment.subject': [offer.recipient.locator] } } },
    { ...appointment, meta: { claims: { ...appointment.meta.claims, 'Appointment.subject': ['Patient/another-donor'] } } },
  ]
  state.searches.set(`${path}/_search`, reservations.map(resource => ({ resource, response: { status: '200' }, meta: { revision: 2 } })))
  assert.deepEqual(await client.listOfferCalendars(), [{
    serviceReference: offer.serviceReference, locationReference, scheduleReference: offer.scheduleReference,
    label: 'Plasma donation · Collection room',
  }])
  assert.deepEqual(await client.listOfferSlots(offer.scheduleReference), [{
    reference: slotReference, scheduleReference: offer.scheduleReference, start: '2099-01-03T10:00:00Z', end: '2099-01-03T11:00:00Z',
  }])
  assert.deepEqual(await client.listReservations(offer.recipient.locator), [{ appointment: reservations[0], revision: 2 }])
})

test('cancels the exact managed booking with the signed organization reply and verifies the stored revision', async () => {
  const { client, state } = await fixture()
  const cancelled = await client.cancelReservation({ appointmentId, slotReference, expectedRevision: 2 })
  assert.equal(cancelled.revision, 3)
  assert.deepEqual(cancelled.appointment.meta.claims['Appointment.status'], ['cancelled'])
  assert.deepEqual(state.requests.map(item => item.path), [
    `${path}/_respond`, `${path}/_respond-response`,
  ])
  assert.deepEqual(state.requests[0].message.body, { appointmentId, slotReference, expectedRevision: 2, response: 'cancelled' })
  assert.match(state.requests[0].message.jti ?? '', /^[a-f0-9-]{36}$/u)
})

test('signs the centre acceptance and visit updates and rejects a different committed status', async () => {
  const { client, state } = await fixture()
  for (const [response, status, expectedRevision] of [['accepted', 'booked', 1], ['arrived', 'arrived', 2], ['fulfilled', 'fulfilled', 3]]) {
    const request = { appointmentId, slotReference, expectedRevision, response }
    const receipt = await client.respondToReservation(request)
    assert.equal(receipt.revision, expectedRevision + 1)
    assert.deepEqual(receipt.appointment.meta.claims['Appointment.status'], [status])
    assert.deepEqual(state.requests.at(-2).message.body, request)
  }
  state.fault = 'wrong-status'
  await assert.rejects(client.respondToReservation({ appointmentId, slotReference, expectedRevision: 2, response: 'arrived' }),
    /reservation_receipt_invalid/)
  const submissions = state.requests.length
  await assert.rejects(client.respondToReservation({ appointmentId, slotReference, expectedRevision: 2, response: 'declined' }),
    /registered_appointment_decision_invalid/)
  assert.equal(state.requests.length, submissions)
})

test('retains the centre attendance timestamp from the signed appointment readback', async () => {
  const { client, state } = await fixture()
  const attendanceConfirmedAt = '2099-01-02T10:00:00Z'
  const row = { resource: { ...appointment, meta: { claims: {
    ...appointment.meta.claims, 'Appointment.status': ['booked'], 'Appointment.subject': [offer.recipient.locator],
  } } }, response: { status: '200' }, meta: { revision: 2, attendanceConfirmedAt } }
  state.searches.set(`${path}/_search`, [row])
  assert.deepEqual(await client.listReservations(offer.recipient.locator), [{ appointment: row.resource, revision: 2, attendanceConfirmedAt }])
  state.searches.set(`${path}/_search`, [{ ...row, meta: { ...row.meta, attendanceConfirmedAt: 'not-a-timestamp' } }])
  await assert.rejects(client.listReservations(offer.recipient.locator), /reservation_receipt_invalid/)
})


test('reads managed and imported appointments only within the organization calendar date range', async () => {
  const { client, state } = await fixture()
  const start = '2027-01-01'
  const end = '2027-01-07'
  const imported = { ...appointment, id: safe.demoOrganizationUuids.healthCare }
  state.searches.set(`${path}/_search`, [
    { resource: appointment, response: { status: '200' }, meta: { revision: 2 } },
    { resource: imported, response: { status: '200' } },
  ])

  const rows = await client.listOrganizationAppointments(start, end)
  assert.deepEqual(rows.map(row => [row.appointment.id, row.revision]), [
    [appointment.id, 2], [imported.id, undefined],
  ])
  assert.equal(state.requests[0].path, `${path}/_search`)
  assert.deepEqual(state.requests[0].message.body.data[0].resource.meta.claims, {
    'Appointment.date': [`ge${start}T00:00:00.000Z`, `le${end}T23:59:59.999Z`],
  })
  await assert.rejects(client.listOrganizationAppointments('2027-02-30', end), /appointment_period_invalid/)
  await assert.rejects(client.listOrganizationAppointments(start, '2027-03-01'), /appointment_period_invalid/)
  state.searches.set(`${path}/_search`, [{ resource: { ...imported, meta: { claims: {
    ...imported.meta.claims, 'Appointment.date': ['2027-02-01T10:00:00Z'],
  } } }, response: { status: '200' } }])
  await assert.rejects(client.listOrganizationAppointments(start, end), /reservation_receipt_invalid/)
})

test('submits signed scheduling resource searches and batches inside the enrolled organization', async () => {
  const { client, state } = await fixture()
  const healthcarePath = path.replace('org.hl7.fhir.api/Appointment', 'org.hl7.fhir.r5/HealthcareService')
  state.searches.set(`${healthcarePath}/_search`, [])
  const search = { data: [{ resource: { resourceType: 'HealthcareService', id: 'search', meta: { claims: {} } } }] }
  const result = await client.submitCalendarOperation('HealthcareService', '_search', search)
  assert.equal(result.poll.status, 200)
  assert.deepEqual(state.requests[0].message.body, search)
  assert.equal(state.requests[0].path, `${healthcarePath}/_search`)

  const schedulePath = path.replace('/Appointment', '/Schedule')
  const schedule = { resourceType: 'Schedule', id: 'plasma-calendar' }
  state.searches.set(`${schedulePath}/_batch`, [{ resource: schedule, response: { status: '201' } }])
  const batch = { data: [{ request: { method: 'PUT' }, resource: schedule }] }
  assert.equal((await client.submitCalendarOperation('Schedule', '_batch', batch)).poll.status, 200)
  assert.equal(state.requests[2].path, `${schedulePath}/_batch`)
  assert.deepEqual(state.requests[2].message.body, batch)

  await assert.rejects(client.submitCalendarOperation('HealthcareService', '_batch', batch), /calendar_operation_invalid/)
  await assert.rejects(client.submitCalendarOperation('Employee', '_search', search), /calendar_operation_invalid/)
  assert.equal(state.requests.length, 4)
})
