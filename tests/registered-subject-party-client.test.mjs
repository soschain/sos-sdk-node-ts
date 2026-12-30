// Flow contract: registered subject-party reads and mutations keep one verified actor/provider and return authoritative selected-subject readback only after an accepted mutation.
import assert from 'node:assert/strict'
import test from 'node:test'
import { ClaimConsent, RelatedPersonClaim } from 'fhir-data-utils-ts'
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy'
import { buildSubjectPermissionConsentSearchBundle } from 'sos-data-utils-ts/multichannel-permission-forms'
import { createRegisteredSubjectPartyClient } from '../dist/registered-subject-party-client.js'

const providerDid = example.subjectCardProviders.humanIndexDid
const actorDid = example.didWeb
const subjectDid = providerDid + ':individual:record'
const foreignSubject = example.subjectCardProviders.animalIndexDid + ':individual:record'
const route = { tenantId: example.tenantId, jurisdiction: 'CA-BC', sector: 'health-care' }
const bearerToken = 'selected-subject-access-grant'
const actor = { providerDid, actorDid, clientId: example.resourceUuid }
const consent = {
  resourceType: 'Bundle',
  type: 'batch',
  data: [{ resource: { resourceType: 'Consent', meta: { claims: { [ClaimConsent.subject]: subjectDid } } } }],
}
const contact = {
  resourceType: 'RelatedPerson',
  id: example.resourceUuid,
  meta: { claims: { [RelatedPersonClaim.Patient]: subjectDid, [RelatedPersonClaim.Identifier]: 'urn:uuid:' + example.resourceUuid } },
}
const writeReceipt = [{ response: { status: '201' } }]

function setup(replies) {
  const calls = []
  const messages = []
  const client = createRegisteredSubjectPartyClient({
    baseUrl: example.httpsBaseUrl,
    route,
    bearerToken,
    ...actor,
    adapter: {
      gatewayDid: providerDid,
      async pack(message) {
        messages.push(message)
        return 'encrypted-fixture'
      },
      async unpackVerified() {
        const message = messages.at(-1)
        return { iss: providerDid, aud: actorDid, thid: message.thid, body: { data: replies.shift() } }
      },
    },
    async fetchImpl(url, init) {
      const headers = new Headers(init.headers)
      assert.equal(headers.get('authorization'), 'Bearer ' + bearerToken)
      assert.equal(headers.get('content-type'), 'application/x-www-form-urlencoded')
      assert.equal(init.body, 'request=encrypted-fixture')
      calls.push(new URL(url).pathname)
      return calls.length % 2 === 1 ? new Response(null, { status: 202 }) : new Response('response=verified-fixture')
    },
  })
  return { client, calls, messages }
}

test('saves a subject-only Consent batch and reuses the shared Consent query for readback', async () => {
  const readback = [{ type: 'Subject-search-response-v1.0', resource: { id: example.resourceUuid, [ClaimConsent.subject]: subjectDid } }]
  const { client, calls, messages } = setup([writeReceipt, readback])
  const outcome = await client.saveConsent({ subjectDid, bundle: consent })

  assert.deepEqual(outcome.body.data, readback)
  assert.deepEqual(calls.map(path => path.split('/').slice(-2).join('/')), [
    'Consent/_batch', 'Consent/_batch-response', 'Communication/_batch', 'Communication/_batch-response',
  ])
  assert.deepEqual(messages[0].body, consent)
  assert.deepEqual(messages[2].body, buildSubjectPermissionConsentSearchBundle(subjectDid))
  for (const message of messages) {
    assert.equal(message.iss, actorDid)
    assert.equal(message.aud, providerDid)
    assert.equal(message.client_id, actor.clientId)
  }
})

test('submits an edited Consent search result as the canonical write batch', async () => {
  const { client, calls, messages } = setup([writeReceipt, []])
  const data = [{ ...consent.data[0], request: { method: 'POST' } }]
  const edited = { ...consent, type: 'searchset', data }
  await client.saveConsent({ subjectDid, bundle: edited })

  assert.deepEqual(messages[0].body, { ...consent, data })
  assert.equal(edited.type, 'searchset')
  assert.equal(calls.length, 4)
  await assert.rejects(client.saveConsent({ subjectDid: foreignSubject, bundle: edited }), /subject_mismatch/u)
  assert.equal(calls.length, 4)
})

test('saves only the explicit Consent mutation from a search result with an existing projection', async () => {
  const { client, calls, messages } = setup([writeReceipt, []])
  const projection = {
    resource: { resourceType: 'Consent', meta: { claims: {
      [ClaimConsent.subject]: subjectDid, [ClaimConsent.attachmentId]: 'stored-attachment',
    } } },
  }
  const change = { ...consent.data[0], request: { method: 'POST' } }
  const edited = { ...consent, type: 'searchset', data: [projection, change] }

  await client.saveConsent({ subjectDid, bundle: edited })
  assert.deepEqual(messages[0].body, { ...consent, data: [change] })
  assert.deepEqual(edited.data, [projection, change])
  assert.equal(calls.length, 4)
  await assert.rejects(client.saveConsent({ subjectDid, bundle: { ...edited, data: [projection] } }), /consent_mutation_required/u)
  assert.equal(calls.length, 4)
})

test('attaches one exact contact and reads only the authorized subject after confirmation', async () => {
  const readback = [{ type: 'RelatedPerson-search-response-v1.0', resource: contact }]
  const { client, calls, messages } = setup([writeReceipt, readback])

  const outcome = await client.saveContact({ subjectDid, resource: contact })

  assert.deepEqual(outcome.body.data, readback)
  assert.deepEqual(calls.map(path => path.split('/').slice(-2).join('/')), [
    'Communication/_batch', 'Communication/_batch-response', 'RelatedPerson/_search', 'RelatedPerson/_search-response',
  ])
  const publication = messages[0].body.entry[0].resource
  assert.equal(publication.subject.reference, subjectDid)
  assert.deepEqual(JSON.parse(Buffer.from(publication.payload[0].contentAttachment.data, 'base64').toString('utf8')), contact)
  assert.deepEqual(messages[2].body.parameter, [{ name: 'patient', valueString: subjectDid }])
})

test('refuses foreign subject claims and a denied write before the readback', async () => {
  const { client, calls } = setup([[{ response: { status: '403' } }]])
  await assert.rejects(client.saveConsent({ subjectDid: foreignSubject, bundle: consent }), /subject_mismatch/u)
  await assert.rejects(client.saveContact({ subjectDid: foreignSubject, resource: contact }), /subject_mismatch/u)
  assert.equal(calls.length, 0)
  await assert.rejects(client.saveConsent({ subjectDid, bundle: consent }), /gateway_denied/u)
  assert.equal(calls.length, 2)
})

test('disables one exact contact and returns the selected-subject readback', async () => {
  const readback = [{ type: 'RelatedPerson-search-response-v1.0', resource: { ...contact, meta: { ...contact.meta, status: 'inactive' } } }]
  const { client, calls, messages } = setup([[{ ...writeReceipt[0], resource: contact }], readback])

  const outcome = await client.disableContact({ subjectDid, resource: contact })

  assert.deepEqual(outcome.body.data, readback)
  assert.deepEqual(calls.map(path => path.split('/').slice(-2).join('/')), [
    'RelatedPerson/_batch', 'RelatedPerson/_batch-response', 'RelatedPerson/_search', 'RelatedPerson/_search-response',
  ])
  const [entry] = messages[0].body.entry
  assert.equal(entry.resource.id, contact.id)
  assert.equal(entry.resource.meta.status, 'inactive')
  assert.equal(entry.resource.meta.claims[RelatedPersonClaim.Patient], subjectDid)
  assert.equal(entry.resource.meta.claims[RelatedPersonClaim.Active], 'false')
  assert.deepEqual(messages[2].body.parameter, [{ name: 'patient', valueString: subjectDid }])
})

test('rejects wildcard and foreign-subject mutations before reaching the Gateway', async () => {
  const { client, calls } = setup([])
  await assert.rejects(client.disableContact({ subjectDid, resource: { ...contact, id: '*' } }), /contact_id_invalid/u)
  await assert.rejects(client.purgeContact({ subjectDid, resource: { ...contact, id: '..' } }), /contact_id_invalid/u)
  await assert.rejects(client.purgeContact({ subjectDid: foreignSubject, resource: contact }), /subject_mismatch/u)
  assert.deepEqual(calls, [])
})

test('does not search after the Gateway rejects purge of an active contact', async () => {
  const { client, calls, messages } = setup([[{ response: { status: '409' } }]])
  await assert.rejects(client.purgeContact({ subjectDid, resource: contact }), /gateway_denied/u)
  assert.deepEqual(calls.map(path => path.split('/').slice(-2).join('/')), [
    'RelatedPerson/_purge', 'RelatedPerson/_purge-response',
  ])
  const [entry] = messages[0].body.entry
  assert.equal(entry.type, 'RelatedPerson-purge-request-v1.0')
  assert.equal(entry.resource.id, contact.id)
  assert.equal(entry.resource.meta.status, 'purged')
})

test('requires the verified receipt to name the changed RelatedPerson', async () => {
  const { client, calls } = setup([[{ ...writeReceipt[0], resource: { ...contact, id: 'another-contact' } }]])
  await assert.rejects(client.disableContact({ subjectDid, resource: contact }), /receipt_invalid/u)
  assert.equal(calls.length, 2)
})

test('returns the verified search after purging one inactive contact', async () => {
  const readback = [{ type: 'RelatedPerson-search-response-v1.0', resource: { total: 0, data: [] } }]
  const { client, calls } = setup([[{ ...writeReceipt[0], resource: contact }], readback])
  const outcome = await client.purgeContact({ subjectDid, resource: contact })
  assert.deepEqual(outcome.body.data, readback)
  assert.ok(calls[0].endsWith('/individual/org.hl7.fhir.api/RelatedPerson/_purge'))
  assert.ok(calls[2].endsWith('/RelatedPerson/_search'))
})
