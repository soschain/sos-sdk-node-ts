// Flow contract: the Gateway binds draft commands and consents to the controller's registered transport. An assigned responder reads only the actively approved card and panel through a signed organization response.
import assert from 'node:assert/strict'
import test from 'node:test'
import { ClaimConsent, CommunicationClaim, ConsentDecisions, ConsentStatuses } from 'fhir-data-utils-ts'
import { encodeEmergencySupportAnswers } from 'sos-data-utils-ts/emergency-questionnaire'
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy'
import * as sdk from '../dist/index.js'

const providerDid = example.didWeb
const senderDid = `${providerDid}:controller`
const subject = `${providerDid}:individual:multibase:z1234`
const route = { tenantId: example.tenantId, jurisdiction: 'ES', sector: 'health-care' }
const id = example.resourceUuid

function prepare({ status = 202, revision = 0, claims = {}, resourceType = 'QuestionnaireResponse', empty = false, responder = false } = {}) {
  const requests = []
  let gatewayEnvelope
  const fetchImpl = async (url, init) => {
    const request = JSON.parse(new URLSearchParams(init.body).get('request'))
    requests.push({ path: new URL(url).pathname, request })
    if (requests.length === 1) {
      gatewayEnvelope = request
      return new Response(null, { status })
    }
    assert.equal(request.thid, gatewayEnvelope.thid)
    assert.equal(request.client_id, id)
    return new Response('response=verified', { status: 200 })
  }
  const adapter = {
    gatewayDid: providerDid,
    pack: async message => JSON.stringify(message),
    unpackVerified: async packed => {
      assert.equal(packed, 'verified')
      return { iss: providerDid, aud: senderDid, thid: gatewayEnvelope.thid, body: { data: empty ? [] : [{
        type: resourceType, response: { status: '200', etag: `W/"${revision}"` },
        resource: { resourceType, id, meta: { claims } },
      }] } }
    },
  }
  const factory = responder ? sdk.createRegisteredGatewayResponderEmergencyPanelTransport : sdk.createRegisteredGatewayEmergencyPanelTransport
  const transport = factory({
    baseUrl: example.httpsBaseUrl, route, bearerToken: 'fixture-bearer', providerDid, senderDid, clientId: id, adapter, fetchImpl,
  })
  return { transport, requests }
}

test('only accepts the empty draft from the exact registered provider and original thread', async () => {
  const { transport, requests } = prepare()
  const draft = await transport({ subject, panelCode: '93165-9', operation: { kind: 'read' } })
  assert.equal(draft.revision, 0)
  assert.equal(draft.resource.id, id)
  assert.equal(requests.length, 2)
  assert.match(requests[0].path, /\/individual\/org\.hl7\.fhir\.api\/Communication\/_batch$/u)
  assert.equal(requests[1].path, `${requests[0].path}-response`)
})

test('does not poll a denied submission or expose an unbound readback', async () => {
  const denied = prepare({ status: 403 })
  await assert.rejects(denied.transport({ subject, panelCode: '93165-9', operation: { kind: 'read' } }), { status: 403 })
  assert.equal(denied.requests.length, 1)

  const bad = prepare({ revision: 1, claims: { 'QuestionnaireResponse.subject.reference': ['Patient/another-card'] } })
  await assert.rejects(bad.transport({ subject, panelCode: '93165-9', operation: { kind: 'read' } }), /subject/u)
})

test('confirms an approved panel revision only for the selected responder audience', async () => {
  const audience = { organizationDid: providerDid, roleClaim: 'ISCO-08|5412', jurisdiction: 'ES-MD' }
  const input = { subject, panelCode: '93165-9', operation: { kind: 'approve', audience, revision: 3 } }
  const claims = {
    [ClaimConsent.subject]: [subject],
    [ClaimConsent.action]: ['http://loinc.org|93165-9'],
    [ClaimConsent.actorIdentifier]: [audience.organizationDid, 'urn:iso:3166-2:ES-MD'],
    [ClaimConsent.actorRole]: [audience.roleClaim],
    [ClaimConsent.decision]: [ConsentDecisions.Permit],
    [ClaimConsent.status]: [ConsentStatuses.Active],
    'Consent.provision.data[0].meaning': ['instance'],
    'Consent.provision.data[0].reference.reference': [`QuestionnaireResponse/${id}/_history/3`],
  }
  const settings = { resourceType: 'Consent', revision: 1, claims }
  const approved = prepare(settings)
  assert.deepEqual(await approved.transport.changeConsent(input), { state: 'shared', panelRevision: 3 })
  const wrongAudience = prepare({ ...settings, claims: { ...claims, [ClaimConsent.actorRole]: ['ISCO-08|5419'] } })
  await assert.rejects(wrongAudience.transport.changeConsent(input), /consent_receipt_invalid/u)
})

test('reads only a shared nonempty panel for the requested incident, card and definition', async () => {
  const panelCode = '93165-9'
  const answers = { '95744-9': 'http://loinc.org|LA10944-9' }
  const input = { subject, panelCode, incidentId: id }
  const claimsFor = subjectDid => Object.fromEntries(Object.entries(encodeEmergencySupportAnswers(panelCode, subjectDid, answers))
    .map(([name, value]) => [name, [value]]))
  const { requests, transport } = prepare({ responder: true, revision: 1, claims: claimsFor(subject) })
  assert.deepEqual(await transport(input), { code: panelCode, answers })
  assert.match(requests[0].path, /\/organization\/org\.hl7\.fhir\.api\/Communication\/_batch$/u)
  assert.equal(requests[0].request.body.data[0].resource.meta.claims[CommunicationClaim.About], `Task/${id}`)
  assert.equal(await prepare({ responder: true, empty: true }).transport(input), undefined)
  const cardLookup = prepare({ responder: true, revision: 1, claims: claimsFor(subject) })
  assert.deepEqual(await cardLookup.transport({ subject, panelCode }), { code: panelCode, answers })
  assert.equal(cardLookup.requests[0].request.body.data[0].resource.meta.claims[CommunicationClaim.About], undefined)
  await assert.rejects(cardLookup.transport({ subject, panelCode, incidentId: 123 }), /incident_invalid/u)
  const changedSubject = prepare({ responder: true, revision: 1, claims: claimsFor(`${subject}-other`) })
  await assert.rejects(changedSubject.transport(input), /subject/u)
})
