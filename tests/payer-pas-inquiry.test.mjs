// Flow contract: a current server-side grant permits one manual PAS inquiry for the selected patient, insurer, provider, coverage and claim item. Only the matched preauthorization review crosses the trusted boundary. Duplicate, revoked, unrelated and unavailable results never supply invoice adjudication or control care.
import assert from 'node:assert/strict'
import {once} from 'node:events'
import {createServer} from 'node:http'
import test from 'node:test'
import * as sdk from '../dist/index.js'

const patient = 'Patient/member'
const insurer = 'Organization/payer'
const provider = 'Organization/clinic'
const coverage = 'Coverage/member-plan'
const originalClaim = 'Claim/authorization'
const baseProfile = 'http://hl7.org/fhir/us/davinci-pas/StructureDefinition/'
const reviewSystem = 'https://codesystem.x12.org/005010/306'
const timestamp = '2026-12-29T12:00:00Z'
const reference = value => ({reference: value})
const insurance = [{sequence: 1, focal: true, coverage: reference(coverage)}]
const wrap = resource => ({fullUrl: `https://payer.example.test/fhir/${resource.resourceType}/${resource.id}`, resource})
const subjectResources = [
  {resourceType: 'Patient', id: 'member', identifier: [{system: 'https://payer.example.test/members', value: 'member-one',
    type: {coding: [{system: 'http://terminology.hl7.org/CodeSystem/v2-0203', code: 'MB'}]}}]},
  {resourceType: 'Organization', id: 'clinic', name: 'Synthetic clinic'},
  {resourceType: 'Organization', id: 'payer', name: 'Synthetic payer'},
  {resourceType: 'Coverage', id: 'member-plan', status: 'active', beneficiary: reference(patient), payor: [reference(insurer)]},
].map(wrap)
const claimType = {coding: [{system: 'http://terminology.hl7.org/CodeSystem/claim-type', code: 'professional'}]}
const query = {
  resourceType: 'Bundle', type: 'collection', timestamp,
  identifier: {system: 'https://clinic.example.test/inquiries', value: 'inquiry-one'},
  entry: [wrap({resourceType: 'Claim', id: 'inquiry-one', status: 'active', use: 'preauthorization', created: timestamp,
    type: claimType, priority: {coding: [{system: 'http://terminology.hl7.org/CodeSystem/processpriority', code: 'normal'}]},
    patient: reference(patient), insurer: reference(insurer), provider: reference(provider), insurance}), ...subjectResources],
}
const decision = {
  resourceType: 'ClaimResponse', id: 'review-response', use: 'preauthorization', status: 'active',
  type: claimType, created: timestamp, outcome: 'complete', patient: reference(patient), insurer: reference(insurer),
  request: reference(originalClaim), insurance,
  item: [{itemSequence: 2, adjudication: [{
    category: {coding: [{system: 'http://terminology.hl7.org/CodeSystem/adjudication', code: 'submitted'}]},
    extension: [{url: baseProfile + 'extension-reviewAction', extension: [
      {url: 'number', valueString: 'AUTH-SYNTHETIC'},
      {url: baseProfile + 'extension-reviewActionCode', valueCodeableConcept: {coding: [{system: reviewSystem, code: 'A1'}]}},
    ]}],
  }]}],
}
const result = (...responses) => ({resourceType: 'Parameters', parameter: responses.map(resource => ({name: 'return',
  resource: {resourceType: 'Bundle', type: 'collection', timestamp, entry: [wrap(resource), ...subjectResources]},
}))})

test('queries the enrolled PAS endpoint and returns only the exact authorized service review', async t => {
  const requests = []
  let active = true
  let mode = 'valid'
  const server = createServer(async (req, res) => {
    const chunks = []
    for await (const chunk of req) chunks.push(chunk)
    requests.push({path: req.url, method: req.method, token: req.headers.authorization,
      body: JSON.parse(Buffer.concat(chunks))})
    if (mode === 'outage') return res.writeHead(503).end()
    if (mode === 'redirect') return res.writeHead(307, {location: '/other'}).end()
    if (mode === 'revoked') active = false
    const selected = structuredClone(decision)
    if (mode === 'invoice') selected.use = 'claim'
    if (mode === 'foreign-patient') selected.patient.reference = 'Patient/other'
    if (mode === 'foreign-payer') selected.insurer.reference = 'Organization/other'
    if (mode === 'wrong-claim') selected.request.reference = 'Claim/other'
    if (mode === 'wrong-coverage') selected.insurance[0].coverage.reference = 'Coverage/other'
    if (mode === 'wrong-item') selected.item[0].itemSequence = 3
    if (mode === 'complete-without-review') delete selected.item[0].adjudication[0].extension
    if (mode === 'pended') {
      selected.item[0].adjudication[0].extension[0].extension = [{url: baseProfile + 'extension-reviewActionCode',
        valueCodeableConcept: {coding: [{system: reviewSystem, code: 'A4'}]}}]
    }
    const output = mode === 'empty' ? result() : mode === 'ambiguous' ? result(selected, selected)
      : mode === 'multiple' ? result({...selected, request: reference('Claim/other')}, selected) : result(selected)
    return res.writeHead(200, {'content-type': 'application/fhir+json'}).end(JSON.stringify(output))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => {server.closeAllConnections(); server.close()})
  const baseUrl = 'http://127.0.0.1:' + server.address().port + '/fhir'
  const options = {baseUrl, insurerReference: insurer}
  assert.throws(() => sdk.createPayerPriorAuthorizationInquiryClient(options), /https/i)
  const client = sdk.createPayerPriorAuthorizationInquiryClient({...options, allowLoopbackHttp: true})
  const command = {bundle: query, selection: {patient, provider, coverage, claim: originalClaim, itemSequence: 2},
    bearerToken: 'synthetic-pas-token', isCurrent: async () => active}
  const otherProvider = structuredClone(query)
  otherProvider.entry[0].resource.provider.reference = 'Organization/other'
  await assert.rejects(client.inquire({...command, bundle: otherProvider}), /inquiry/i)
  const duplicateClaim = {...query, entry: [query.entry[0], query.entry[0]]}
  await assert.rejects(client.inquire({...command, bundle: duplicateClaim}), /inquiry/i)
  await assert.rejects(client.inquire({...command, bundle: {...query, entry: [null, ...query.entry]}}), /inquiry/i)
  active = false
  assert.deepEqual(await client.inquire(command), {status: 'unavailable'})
  assert.equal(requests.length, 0)
  active = true
  const match = {status: 'matched', responseId: 'review-response', itemSequence: 2, reviewActionCode: 'A1',
    authorizationReference: 'AUTH-SYNTHETIC'}
  assert.deepEqual(await client.inquire(command), match)
  assert.deepEqual(requests[0], {path: '/fhir/Claim/$inquire', method: 'POST', token: 'Bearer synthetic-pas-token', body: query})
  mode = 'multiple'
  assert.deepEqual(await client.inquire(command), match)
  mode = 'pended'
  assert.deepEqual(await client.inquire(command), {status: 'matched', responseId: 'review-response', itemSequence: 2,
    reviewActionCode: 'A4'})
  for (mode of ['invoice', 'foreign-patient', 'foreign-payer', 'wrong-claim', 'wrong-coverage', 'wrong-item',
    'complete-without-review', 'ambiguous', 'empty', 'outage', 'redirect', 'revoked']) {
    assert.deepEqual(await client.inquire(command), {status: 'unavailable'}, mode)
  }
  assert.ok(requests.every(value => value.path === '/fhir/Claim/$inquire'))
})
