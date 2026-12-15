// Flow contract: a registered scheduling wallet sends only fixed Appointment reservation and readback actions. The Gateway response must match the signed actor, thread, appointment and slot. The SDK preserves the stored revision and never treats an incomplete receipt as committed.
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
  const state = { requests: [], fault: '', jobs: new Map() }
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
      const row = { resource: appointment, response: { status: '200' },
        meta: { revision: state.fault === 'missing-revision' ? undefined : 2 } }
      const type = submitted.endsWith('/_reserve') && state.fault !== 'search-bundle' ? 'transaction-response' : 'searchset'
      const body = { resourceType: 'Bundle', type, data: state.fault === 'no-matches' ? [] : [row] }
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
