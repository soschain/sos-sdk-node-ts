// Flow contract: authenticate an encrypted appointment delivery, correlate each attachment with its current grant and exact original, and project only after rechecking the enrollment and all grants.
import assert from 'node:assert/strict'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import test from 'node:test'
import {pathToFileURL} from 'node:url'
import {CryptographyService} from 'antifraud-data-utils-ts/cryptography'
import {
  buildDidCommInlineBinaryAttachment, buildSha3_384EvidenceContentIdFromDigest,
} from 'antifraud-data-utils-ts/identity-assurance'
import {FHIR_APPOINTMENT_COMMUNICATION_TEST_DATA as appointmentFixture} from 'fhir-data-utils-ts'
import * as sdk from '../dist/index.js'

const candidatePath = process.env.SOS_CALENDAR_FHIR_CANDIDATE
const fhirCandidate = candidatePath ? await import(pathToFileURL(candidatePath).href) : undefined
if (candidatePath) {
  assert.equal(typeof fhirCandidate.buildAppointmentCalendarBatch, 'function')
  assert.equal(typeof fhirCandidate.readAppointmentCalendarOriginal, 'function')
}

const cryptography = new CryptographyService({
  async getRandomBytes(length) { return randomBytes(length) },
  async digestString(data, algorithm) { return createHash(algorithm.replace('-', '').toLowerCase()).update(data).digest('hex') },
  randomUUID,
})
const senderKey = await cryptography.generateKeyPairMlKem()
const recipientKey = await cryptography.generateKeyPairMlKem()
const signingKey = await cryptography.generateKeyPairMlDsa(undefined, 'ML-DSA-65')
const now = 1800000000
const enrollment = {
  sender: 'did:example:issuer', recipient: 'did:example:receiver',
  audience: 'https://example.invalid/communications', clientId: 'registered-client',
  messageType: 'https://example.invalid/communication/batch', senderSigningKey: signingKey.publicJWKey,
  recipientKeyId: recipientKey.publicJWKey.kid, maximumLifetimeSeconds: 60, maximumEnvelopeBytes: 131072,
}
const custody = {
  async decryptForRecipient(encrypted) {
    return (await cryptography.decryptJwe(encrypted, {...recipientKey.publicJWKey, dBytes: recipientKey.secretKeyBytes})).decryptedBytes
  },
  verifyJws: cryptography.verifyJws.bind(cryptography),
}
const bytes = Buffer.from('BEGIN:VCALENDAR\r\nVERSION:2.0\r\nEND:VCALENDAR\r\n')
const secondBytes = Buffer.from('BEGIN:VCALENDAR\r\nX-WR-CALNAME:Révision\r\nEND:VCALENDAR\r\n')
const originals = [bytes, secondBytes].map((bytes, index) => {
  const id = `calendar-${index}`
  return {
    attachmentId: id, bytes, communicationId: `communication-${index}`,
    original: {reference: `document:${id}`, version: 'version-one', issuerReference: 'Organization/approved-issuer',
      contentId: buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())},
  }
})
const selections = originals.map(({communicationId, original}, index) => ({
  original: {...original, privateReview: 'not disclosed'},
  grantRevision: 'approval-one',
  communication: {resourceType: 'Communication', id: communicationId, status: 'completed', subject: {reference: 'Patient/subject'}},
  appointment: {...appointmentFixture.appointment, id: `appointment-${index}`, supportingInformation: undefined},
  documentId: `document-${index}`,
}))
const messageId = 'registered-delivery'
const payload = {
  id: messageId, type: enrollment.messageType, from: enrollment.sender, to: [enrollment.recipient],
  jti: messageId, iss: enrollment.sender, aud: enrollment.audience, iat: now - 1, exp: now + 30, client_id: enrollment.clientId,
  body: {data: originals.map(({attachmentId, communicationId}) => ({type: 'Communication', id: communicationId,
    relationships: {attachments: {data: [{type: 'Attachment', id: attachmentId}]}}}))},
  attachments: originals.map(({attachmentId, bytes}) => buildDidCommInlineBinaryAttachment({id: attachmentId, mediaType: 'text/calendar', bytes})),
}

async function seal(message) {
  const signature = await cryptography.signDataJws(message, {alg: 'ML-DSA-65', kid: signingKey.publicJWKey.kid},
    signingKey.secretKeyBytes)
  return cryptography.encryptJweToCompact(cryptography.jwsToCompact(signature), {
    typ: 'application/didcomm-encrypted+json', cty: 'JWS', enc: 'A256GCM',
  }, {...senderKey.publicJWKey, dBytes: senderKey.secretKeyBytes}, recipientKey.publicJWKey)
}
const encrypted = await seal(payload)
const bundle = {resourceType: 'Bundle', type: 'batch'}

function configuration(overrides = {}) {
  return {
    cryptography: custody, now: () => now, release: 'r5', fhirBaseUrl: 'https://example.invalid/fhir',
    async resolveEnrollment() { return enrollment },
    async resolveDelivery(scope) {
      assert.equal(scope.sender, enrollment.sender)
      assert.equal(scope.recipient, enrollment.recipient)
      assert.equal(scope.clientId, enrollment.clientId)
      assert.equal(scope.messageId, messageId)
      assert.equal(scope.attachmentId, originals.find(item => item.communicationId === scope.communicationId)?.attachmentId)
      return selections.find(item => item.communication.id === scope.communicationId)
    },
    buildCalendarBatch(items, release, base) {
      assert.equal(release, 'r5')
      assert.equal(base, 'https://example.invalid/fhir')
      assert.equal(items.length, 2)
      for (const [index, item] of items.entries()) {
        assert.deepEqual(Buffer.from(item.bytes), originals[index].bytes)
        assert.equal(item.documentId, selections[index].documentId)
      }
      if (fhirCandidate) {
        const authored = fhirCandidate.buildAppointmentCalendarBatch(items, release, base)
        for (const [index, item] of items.entries()) {
          const readback = fhirCandidate.readAppointmentCalendarOriginal(authored, release, {
            communicationId: item.communication.id, appointmentId: item.appointment.id,
            documentId: item.documentId, subjectReference: item.communication.subject.reference,
          })
          assert.deepEqual(Buffer.from(readback), originals[index].bytes)
        }
        return authored
      }
      return bundle
    },
    ...overrides,
  }
}

test('opens a real signed and encrypted batch and binds exact original evidence to the projection', async () => {
  const result = await sdk.projectAuthorizedCalendarDelivery(encrypted, configuration())
  if (fhirCandidate) assert.equal(result.bundle.entry.length, 2)
  else assert.deepEqual(result.bundle, bundle)
  assert.deepEqual(result.originals, originals.map(({communicationId, original}) => ({communicationId, ...original})))
})

test('denies another recipient, exchanged calendar bytes, and work inside a delivery-only message', async () => {
  const work = {id: 'index-work', media_type: 'application/vnd.api+json',
    data: {json: {data: [{type: 'DigitalDocument', id: 'example', meta: {request: {method: 'POST', operation: 'file-document'}}}]}}}
  const altered = await seal({...payload, attachments: [
    buildDidCommInlineBinaryAttachment({id: originals[0].attachmentId, mediaType: 'text/calendar', bytes: secondBytes}),
    payload.attachments[1],
  ]})
  const withWork = await seal({...payload, attachments: [...payload.attachments, work], body: {data: [
    {...payload.body.data[0], relationships: {...payload.body.data[0].relationships, operationDocument: {data: {type: 'Attachment', id: work.id}}}},
    payload.body.data[1],
  ]}})
  const neverProject = () => assert.fail('unauthorized input reached the calendar builder')
  for (const [input, overrides] of [
    [encrypted, {async resolveEnrollment() { return {...enrollment, recipient: 'did:example:other'} }}],
    [altered, {}],
    [withWork, {}],
    [encrypted, {async resolveDelivery() { return undefined }}],
  ]) {
    await assert.rejects(() => sdk.projectAuthorizedCalendarDelivery(input,
      configuration({...overrides, buildCalendarBatch: neverProject})), /calendar_delivery_unavailable/)
  }
})

test('withholds the entire result when any grant is revoked during projection', async () => {
  let revoked = false
  const config = configuration()
  await assert.rejects(() => sdk.projectAuthorizedCalendarDelivery(encrypted, configuration({
    async resolveDelivery(scope) { return revoked && scope.communicationId === originals[1].communicationId ? undefined : config.resolveDelivery(scope) },
    buildCalendarBatch(items, release, base) {
      revoked = true
      return config.buildCalendarBatch(items, release, base)
    },
  })), /calendar_delivery_unavailable/)
})

test('withholds the projection when the authenticated enrollment changes during conversion', async () => {
  let changed = false
  const config = configuration()
  await assert.rejects(() => sdk.projectAuthorizedCalendarDelivery(encrypted, configuration({
    async resolveEnrollment() {
      return changed ? {...enrollment, clientId: 'replacement-installation'} : enrollment
    },
    buildCalendarBatch(items, release, base) {
      changed = true
      return config.buildCalendarBatch(items, release, base)
    },
  })), /calendar_delivery_unavailable/)
})
