// Flow contract: send one current draft ServiceRequest and matching primary Coverage to an enrolled order-sign hook; accept only an unchanged order with the payer's matching coverage assertion. Never follow links, apply order changes or return results after authority is withdrawn.
import assert from 'node:assert/strict'
import {once} from 'node:events'
import {createServer} from 'node:http'
import test from 'node:test'
import * as sdk from '../dist/index.js'

const fhirBase = 'https://ehr.example.test/fhir'
const insurer = 'Organization/payer'
const reference = reference => ({reference})
const extensionUrl = 'http://hl7.org/fhir/us/davinci-crd/StructureDefinition/ext-coverage-information'
const order = {
  resourceType: 'ServiceRequest', id: 'order-one', status: 'draft', intent: 'order',
  subject: reference('Patient/member'), encounter: reference('Encounter/emergency'),
  requester: reference('PractitionerRole/responder'), code: {text: 'Synthetic clinical service'},
}
const coverage = {
  resourceType: 'Coverage', id: 'plan-one', status: 'active',
  beneficiary: reference('Patient/member'), payor: [reference(insurer)],
}
const coverageInfo = {
  url: extensionUrl, extension: [
    {url: 'coverage', valueReference: reference(fhirBase + '/Coverage/plan-one')},
    {url: 'covered', valueCode: 'covered'},
    {url: 'pa-needed', valueCode: 'auth-needed'},
    {url: 'doc-needed', valueCode: 'clinical'},
    {url: 'date', valueDate: '2026-12-29'},
    {url: 'coverage-assertion-id', valueString: 'assertion-one'},
  ],
}

test('uses the configured CRD order-sign hook and returns only the scoped coverage requirements', async t => {
  const requests = []
  let live = true
  let mode = 'normal'
  const server = createServer(async (req, res) => {
    const chunks = []
    for await (const chunk of req) chunks.push(chunk)
    requests.push({path: req.url, method: req.method, authorization: req.headers.authorization,
      contentType: req.headers['content-type'], body: JSON.parse(Buffer.concat(chunks))})
    if (mode === 'outage') return res.writeHead(503).end()
    if (mode === 'redirect') return res.writeHead(307, {location: '/other'}).end()
    if (mode === 'revoked') live = false
    const resource = {...structuredClone(order), extension: [structuredClone(coverageInfo)]}
    if (mode === 'foreign-order') resource.id = 'other'
    if (mode === 'changed-order') resource.code.text = 'Different service'
    if (mode === 'foreign-coverage') resource.extension[0].extension[0].valueReference.reference = 'Coverage/other'
    if (mode === 'foreign-resource') resource.resourceType = 'ClaimResponse'
    if (mode === 'unknown-code') resource.extension[0].extension[2].valueCode = 'approved-claim'
    if (mode === 'missing-date') resource.extension[0].extension.splice(4, 1)
    if (mode === 'invalid-date') resource.extension[0].extension[4].valueDate = '2026-02-30'
    if (mode === 'conditional') {
      resource.extension[0].extension[2].valueCode = 'conditional'
      resource.extension[0].extension.push({url: 'info-needed', valueCode: 'ITT'})
    }
    if (mode === 'uncovered') {
      resource.extension[0].extension[1].valueCode = 'not-covered'
      resource.extension[0].extension.splice(2, 2, {url: 'reason', valueCodeableConcept: {text: 'Plan exclusion'}})
    }
    const action = {type: 'update', resource}
    return res.writeHead(200, {'content-type': 'application/json'}).end(JSON.stringify({
      cards: [{summary: 'A payer link', links: [{url: 'https://other.example.test/'}]}],
      systemActions: mode === 'ambiguous' ? [action, action] : [action],
    }))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => {server.closeAllConnections(); server.close()})
  const endpoint = 'http://127.0.0.1:' + server.address().port + '/cds-services/order-sign-enrolled'
  const options = {endpoint, fhirBase, insurerReference: insurer, coveragePrefetchKey: 'coverage'}
  assert.throws(() => sdk.createPayerCoverageRequirementsClient(options), /HTTPS/)
  const client = sdk.createPayerCoverageRequirementsClient({...options, allowLoopbackHttp: true})
  const selection = {patientId: 'member', encounterId: 'emergency', orderId: order.id, coverageId: coverage.id,
    userId: 'PractitionerRole/responder'}
  const command = {order, coverage, selection, bearerToken: 'payer-token', async isCurrent() {return live}}
  assert.deepEqual(await client.discover(command), {
    status: 'matched', coverage: 'covered', priorAuthorization: 'auth-needed', documentation: 'clinical', assertionId: 'assertion-one', assertedOn: '2026-12-29',
  })
  const [{path, method, authorization, contentType, body}] = requests
  assert.deepEqual({path, method, authorization, contentType}, {
    path: '/cds-services/order-sign-enrolled', method: 'POST', authorization: 'Bearer payer-token', contentType: 'application/json',
  })
  assert.equal(body.hook, 'order-sign')
  assert.match(body.hookInstance, /^[a-f0-9-]{36}$/u)
  assert.deepEqual(body.context, {userId: selection.userId, patientId: 'member', encounterId: 'emergency',
    draftOrders: {resourceType: 'Bundle', type: 'collection',
      entry: [{fullUrl: fhirBase + '/ServiceRequest/order-one', resource: order}]} })
  assert.deepEqual(body.prefetch, {coverage})
  assert.equal(body.fhirServer, fhirBase)
  assert.equal(body.fhirAuthorization, undefined)
  assert.equal(order.extension, undefined)
  for (const next of ['foreign-order', 'changed-order', 'foreign-coverage', 'foreign-resource',
    'unknown-code', 'missing-date', 'invalid-date', 'ambiguous', 'outage', 'redirect', 'revoked']) {
    mode = next
    const count = requests.length
    assert.deepEqual(await client.discover(command), {status: 'unavailable'}, next)
    assert.equal(requests.length, count + 1)
  }
  const count = requests.length
  assert.deepEqual(await client.discover(command), {status: 'unavailable'})
  assert.equal(requests.length, count)
  live = true
  mode = 'uncovered'
  assert.deepEqual(await client.discover(command), {status: 'matched', coverage: 'not-covered', assertionId: 'assertion-one', assertedOn: '2026-12-29'})

  mode = 'conditional'
  assert.deepEqual(await client.discover(command), {status: 'matched', coverage: 'covered',
    priorAuthorization: 'conditional', documentation: 'clinical', assertionId: 'assertion-one', assertedOn: '2026-12-29'})

  const before = requests.length
  for (const changes of [
    {selection: {...selection, encounterId: 'different'}},
    {coverage: {...coverage, payor: [reference('Organization/other')]}},
    {coverage: {...coverage, beneficiary: reference('Patient/other')}},
    {order: {...order, status: 'active'}},
  ]) {
    await assert.rejects(() => client.discover({...command, ...changes}), /authorized CRD/)
  }
  assert.equal(requests.length, before)
})
