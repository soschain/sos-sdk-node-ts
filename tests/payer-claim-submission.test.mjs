// Flow contract: submit the authorized billing Claim for a completed encounter to its enrolled payer.
// Repeat the exact approved Claim after an uncertain network result and recover the same payer resource.
// Reject foreign encounters, altered retries and withdrawn authority. Read adjudication separately.
import assert from 'node:assert/strict'
import {once} from 'node:events'
import {createServer} from 'node:http'
import test from 'node:test'
import * as sdk from '../dist/index.js'

const identifier = {system: 'https://clinic.example.test/claim-ids', value: 'billing-synthetic-001'}
const selection = {
  identifier, patient: 'Patient/synthetic', provider: 'Organization/clinic',
  coverage: 'Coverage/approved', encounter: 'Encounter/emergency-closed',
}
const insurer = 'Organization/enrolled-payer'
const secondIdentifier = {...identifier, value: 'billing-synthetic-002'}
const claim = {
  resourceType: 'Claim', status: 'active', use: 'claim', identifier: [identifier],
  type: {coding: [{system: 'http://terminology.hl7.org/CodeSystem/claim-type', code: 'professional'}]},
  patient: {reference: selection.patient}, provider: {reference: selection.provider}, insurer: {reference: insurer},
  created: '2026-12-29', priority: {coding: [{system: 'http://terminology.hl7.org/CodeSystem/processpriority', code: 'normal'}]},
  insurance: [{sequence: 1, focal: true, coverage: {reference: selection.coverage}}],
  item: [{sequence: 1, productOrService: {text: 'Synthetic emergency service'},
    encounter: [{reference: selection.encounter}], net: {currency: 'USD', value: 100}}],
  total: {currency: 'USD', value: 100},
}

test('recovers one enrolled payer Claim and reads its separate final adjudication', async t => {
  const requests = []
  const stored = new Map()
  let current = true
  let adjudicated = false
  let condition = 'drop-after-create'
  const server = createServer(async (request, reply) => {
    requests.push(request.method + ' ' + request.url)
    const send = (code, body) => reply.writeHead(code, {'content-type': 'application/fhir+json'}).end(JSON.stringify(body))
    assert.equal(request.headers.authorization, 'Bearer synthetic-payer-token')
    if (request.method === 'GET') {
      assert.equal(request.url, '/fhir/ClaimResponse/outcome/_history/2')
      if (!adjudicated) return send(404, {resourceType: 'OperationOutcome'})
      return send(200, {resourceType: 'ClaimResponse', id: 'outcome', meta: {versionId: '2'},
        status: 'active', use: 'claim', outcome: 'complete', request: {reference: 'Claim/payer-claim'},
        patient: claim.patient, insurer: claim.insurer})
    }
    assert.equal(request.method, 'POST')
    assert.equal(request.url, '/fhir/Claim')
    assert.equal(request.headers.prefer, 'return=representation')
    if (condition === 'multiple') return send(412, {resourceType: 'OperationOutcome'})
    const chunks = []
    for await (const chunk of request) chunks.push(chunk)
    const submitted = JSON.parse(Buffer.concat(chunks).toString())
    const approvedId = condition === 'fresh' ? secondIdentifier : identifier
    assert.deepEqual(submitted.identifier, [approvedId])
    assert.equal(request.headers['if-none-exist'],
      new URLSearchParams({identifier: approvedId.system + '|' + approvedId.value}).toString())
    if (condition === 'withdrawn-in-flight') current = false
    const existing = stored.get(approvedId.value)
    if (existing) return send(200, existing)
    const created = {...submitted, id: condition === 'fresh' ? 'payer-claim-2' : 'payer-claim', meta: {versionId: '1'}}
    stored.set(approvedId.value, created)
    if (condition === 'drop-after-create') return reply.destroy()
    return send(201, created)
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => {server.closeAllConnections(); server.close()})
  const options = {baseUrl: 'http://127.0.0.1:' + server.address().port + '/fhir',
    insurerReference: insurer, allowLoopbackHttp: true}
  const submitter = sdk.createPayerClaimSubmissionClient(options)
  const authority = {selection, bearerToken: 'synthetic-payer-token', isCurrent: async () => current}
  const submit = (body = claim) => submitter.submit({...authority, claim: body})

  await assert.rejects(submitter.submit({...authority, selection: {...selection, identifier: {}},
    claim: {...claim, identifier: [{}]}}), /claim/i)
  await assert.rejects(submit({...claim, use: 'preauthorization'}), /claim/i)
  await assert.rejects(submit({...claim, item: [{...claim.item[0], encounter: [{reference: 'Encounter/foreign'}]}]}), /encounter/i)
  await assert.rejects(submit({...claim, insurer: {reference: 'Organization/foreign'}}), /claim/i)
  assert.deepEqual(requests, [])
  current = false
  assert.deepEqual(await submit(), {status: 'unavailable'})
  assert.deepEqual(requests, [])
  current = true
  assert.deepEqual(await submit(), {status: 'unavailable'})
  assert.deepEqual(stored.get(identifier.value).item, claim.item)
  condition = 'ready'
  const observed = {status: 'received', claimReference: 'Claim/payer-claim', versionId: '1'}
  assert.deepEqual(await submit(), observed)
  assert.deepEqual(await submit(), observed)
  assert.deepEqual(await submit({...claim, total: {currency: 'USD', value: 200}}), {status: 'unavailable'})
  assert.deepEqual(await submit({...claim, meta: {security: [{code: 'R'}]}}), {status: 'unavailable'})
  condition = 'multiple'
  assert.deepEqual(await submit(), {status: 'unavailable'})
  condition = 'withdrawn-in-flight'
  assert.deepEqual(await submit(), {status: 'unavailable'})
  current = true

  const reader = sdk.createPayerClaimAdjudicationClient({...options, projectAdjudication: () => ({final: true})})
  const read = () => reader.read({responseId: 'outcome', versionId: '2', bearerToken: authority.bearerToken,
    expected: {claim: observed.claimReference, patient: selection.patient, insurer}, isCurrent: authority.isCurrent})
  assert.deepEqual(await read(), {status: 'unavailable'})
  adjudicated = true
  assert.deepEqual(await read(), {status: 'adjudicated', responseId: 'outcome', versionId: '2', adjudication: {final: true}})
  assert.equal(requests.filter(request => request === 'POST /fhir/Claim').length, 7)
  assert.equal(stored.size, 1)
  condition = 'fresh'
  const secondEncounter = 'Encounter/another-closed-encounter'
  const secondResult = await submitter.submit({...authority,
    selection: {...selection, identifier: secondIdentifier, encounter: secondEncounter},
    claim: {...claim, identifier: [secondIdentifier],
      item: [{...claim.item[0], encounter: [{reference: secondEncounter}]}]},
  })
  assert.deepEqual(secondResult, {status: 'received', claimReference: 'Claim/payer-claim-2', versionId: '1'})
  assert.equal(stored.size, 2)
})
