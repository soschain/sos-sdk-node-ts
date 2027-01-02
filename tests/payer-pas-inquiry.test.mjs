// Flow contract: a current server-side grant permits one manual PAS inquiry for the selected patient, insurer, provider, coverage and claim item. Only the matched preauthorization review crosses the trusted boundary. Duplicate, revoked, unrelated and unavailable results never supply invoice adjudication or control care.
// The authorized submission sends the exact PAS bundle and completed EHR response for the same order once. The payer response carries the selected item only. Pending or revoked authorization never gates care or supplies invoice settlement.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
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


test('submits the exact reviewed DTR attachment once and recovers only the matched PAS review', async t => {
  const order = 'ServiceRequest/emergency-order'
  const encounter = 'Encounter/emergency-visit'
  const questionnaireResponse = 'QuestionnaireResponse/approved-docs'
  const questionnaire = 'https://payer.example.test/forms/service|1.0'
  const dtr = 'http://hl7.org/fhir/us/davinci-dtr/StructureDefinition/'
  const documentation = {resourceType: 'QuestionnaireResponse', id: 'approved-docs', meta: {versionId: '2'},
    status: 'completed', subject: reference(patient), questionnaire, encounter: reference(encounter),
    extension: [
      {url: dtr + 'qr-context', valueReference: reference(order)},
      {url: dtr + 'qr-coverage', valueReference: reference(coverage)},
      {url: dtr + 'intendedUse', valueCodeableConcept: {coding: [{
        system: 'http://hl7.org/fhir/us/davinci-crd/CodeSystem/coverage-information-codes', code: 'withpa',
      }]}},
    ], item: [{linkId: 'reason', answer: [{valueString: 'synthetic clinical answer'}]}]}
  const transaction = {system: 'https://clinic.example.test/pas-transactions', value: 'request-one'}
  const bundle = {...query, identifier: transaction, entry: [
    wrap({...query.entry[0].resource, id: 'authorization', supportingInfo: [{sequence: 1,
      category: {coding: [{system: 'http://terminology.hl7.org/CodeSystem/claiminformationcategory', code: 'info'}]},
      valueReference: reference(questionnaireResponse)}],
      item: [{sequence: 2, encounter: [reference(encounter)], informationSequence: [1],
        productOrService: {coding: [{system: 'http://snomed.info/sct', code: '363680008'}]}}]}),
    ...subjectResources, wrap({resourceType: 'Encounter', id: 'emergency-visit', subject: reference(patient), status: 'in-progress',
      class: {system: 'http://terminology.hl7.org/CodeSystem/v3-ActCode', code: 'EMER'}}),
    wrap({resourceType: 'ServiceRequest', id: 'emergency-order', status: 'active', intent: 'order',
      subject: reference(patient), encounter: reference(encounter)}), wrap(documentation),
  ]}
  const selection = {patient, provider, coverage, claim: originalClaim, itemSequence: 2, encounter, order,
    questionnaire, questionnaireResponse, questionnaireResponseVersion: '2', transaction}
  const reservations = new Map()
  const requests = []
  let active = true
  let mode = 'pended'
  const server = createServer(async (req, res) => {
    const chunks = []
    for await (const chunk of req) chunks.push(chunk)
    requests.push({method: req.method, path: req.url, token: req.headers.authorization, body: Buffer.concat(chunks).toString()})
    if (mode === 'lost-response') return req.socket.destroy()
    if (mode === 'withdrawn-after-send') active = false
    const selected = structuredClone(decision)
    if (mode === 'foreign-response') selected.request = reference('Claim/another-request')
    if (mode === 'pended') selected.item[0].adjudication[0].extension[0].extension = [{
      url: baseProfile + 'extension-reviewActionCode',
      valueCodeableConcept: {coding: [{system: reviewSystem, code: 'A4'}]},
    }]
    res.writeHead(200, {'content-type': 'application/fhir+json'}).end(JSON.stringify({
      resourceType: 'Bundle', type: 'collection', identifier: {system: 'https://payer.example.test/reviews', value: 'reply'},
      timestamp, entry: [wrap(selected), ...subjectResources],
    }))
  }).listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => {server.closeAllConnections(); server.close()})
  const options = {baseUrl: 'http://127.0.0.1:' + server.address().port + '/fhir', insurerReference: insurer}
  assert.throws(() => sdk.createPayerPriorAuthorizationSubmissionClient(options), /https/i)
  const client = sdk.createPayerPriorAuthorizationSubmissionClient({...options, allowLoopbackHttp: true})

  const command = {bundle, selection, bearerToken: 'synthetic-pas-token', isCurrent: async () => active,
    async reserveSubmission({transaction: identifier, bundleSha256}) {
      const key = identifier.system + '|' + identifier.value
      if (reservations.has(key)) return false
      reservations.set(key, bundleSha256)
      return true
    }}
  for (const mutate of [
    doc => {doc.status = 'in-progress'},
    doc => {doc.meta.versionId = '1'},
    doc => {doc.subject.reference = 'Patient/other'},
    doc => {doc.extension[0].valueReference.reference = 'ServiceRequest/other'},
    doc => {doc.extension[1].valueReference.reference = 'Coverage/other'},
    doc => {doc.extension[2].valueCodeableConcept.coding[0].code = 'retain-doc'},
  ]) {
    const changed = structuredClone(bundle)
    mutate(changed.entry.at(-1).resource)
    await assert.rejects(client.submit({...command, bundle: changed}), TypeError)
  }
  const unrelated = structuredClone(bundle)
  unrelated.entry[0].resource.supportingInfo[0].valueReference.reference = 'QuestionnaireResponse/other'
  await assert.rejects(client.submit({...command, bundle: unrelated}), TypeError)
  const open = structuredClone(bundle)
  open.entry[0].resource.use = 'claim'
  await assert.rejects(client.submit({...command, bundle: open}), TypeError)
  assert.equal(requests.length, 0)
  assert.equal(reservations.size, 0)
  active = false
  assert.deepEqual(await client.submit(command), {status: 'unavailable'})
  assert.equal(reservations.size, 0)
  active = true
  const outcomes = await Promise.all([client.submit(command), client.submit(command)])
  assert.deepEqual(outcomes.filter(r => r.status === 'matched'), [
    {status: 'matched', responseId: 'review-response', itemSequence: 2, reviewActionCode: 'A4'},
  ])
  assert.deepEqual(outcomes.filter(r => r.status !== 'matched'), [{status: 'unavailable'}])
  assert.deepEqual(requests, [{method: 'POST', path: '/fhir/Claim/$submit', token: 'Bearer synthetic-pas-token',
    body: JSON.stringify(bundle)}])
  assert.equal(reservations.get(transaction.system + '|' + transaction.value), createHash('sha256').update(requests[0].body).digest('hex'))
  for (mode of ['foreign-response', 'lost-response', 'withdrawn-after-send']) {
    const attempt = {...transaction, value: mode}
    const input = {...command, bundle: {...bundle, identifier: attempt}, selection: {...selection, transaction: attempt}}
    const before = requests.length
    assert.deepEqual(await client.submit(input), {status: 'unavailable'})
    active = true
    assert.deepEqual(await client.submit(input), {status: 'unavailable'})
    assert.equal(requests.length, before + 1, mode)
  }
})
