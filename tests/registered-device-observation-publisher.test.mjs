// Flow contract: a registered publisher posts the shared observation collection and accepts only a bound, verified completion.
import assert from 'node:assert/strict'
import test from 'node:test'
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy'
import { createRegisteredDeviceObservationPublisher } from '../dist/registered-device-observation-publisher.js'

const subjectDid = example.subjectCardProviders.humanIndexDid
const publication = {
  communicationId: example.resourceUuid,
  subjectDid,
  patientReference: 'Patient/' + example.resourceUuid,
  deviceReference: 'urn:uuid:' + example.wearableUuid,
  readings: [{ entryId: example.resourceUuid, kind: 'heart-rate', value: 78, measuredAt: example.organizationScopedResources.slotStart }],
}

function publisher(replies) {
  const sent = []
  let last
  const gatewayDid = example.subjectCardProviders.animalIndexDid
  const publish = createRegisteredDeviceObservationPublisher({
    baseUrl: 'https://gateway.example.invalid', route: { tenantId: example.tenantId, jurisdiction: 'CA-BC', sector: 'health-care' },
    actorDid: example.didWeb, clientId: example.resourceUuid, bearerToken: 'fixture-scoped-bearer',
    adapter: {
      gatewayDid,
      async pack(message) { last = message; return 'encrypted-fixture' },
      async unpackVerified() {
        return { iss: gatewayDid, aud: example.didWeb, thid: last.thid, body: { data: replies } }
      },
    },
    async fetchImpl(url, init) {
      sent.push({ url, init, message: last })
      return sent.length % 2 === 1 ? new Response(null, { status: 202 })
        : new Response('response=verified-fixture', { status: 200 })
    },
  })
  return { publish, sent }
}

test('publishes with a signed and encrypted transport and verifies exactly one completed receipt', async () => {
  const { publish, sent } = publisher([{ id: publication.communicationId, response: { status: '200' } }])
  await publish(publication)
  assert.deepEqual(sent.map(({ url }) => new URL(url).pathname.split('/').slice(-2).join('/')), ['Communication/_batch', 'Communication/_batch-response'])
  assert.equal(sent[0].message.body.data[0].resource.resourceType, 'Communication')
  assert.equal(sent[0].message.iss, example.didWeb)
  assert.equal(sent[0].init.body, 'request=encrypted-fixture')
  assert.equal(sent[1].message.thid, sent[0].message.thid)
})

test('refuses an empty or denied Gateway receipt', async () => {
  await assert.rejects(publisher([]).publish(publication), /receipt_invalid/u)
  await assert.rejects(publisher([{ id: example.wearableUuid, response: { status: '200' } }]).publish(publication), /receipt_invalid/u)
  await assert.rejects(publisher([{ response: { status: '403' } }]).publish(publication), /gateway_denied/u)
})
