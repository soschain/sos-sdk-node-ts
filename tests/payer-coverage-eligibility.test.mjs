// Flow contract: an enrolled payer receives a scoped FHIR R4 eligibility request over HTTP in local tests. Only a complete answer matching the exact request, patient, payer, coverage, and service exposes benefits. Unavailable or ambiguous replies leave eligibility unknown and redirects never receive credentials. A configured benefit projection runs only on correlated answers and can be unavailable independently of eligibility.
import assert from 'node:assert/strict'
import {once} from 'node:events'
import {createServer} from 'node:http'
import test from 'node:test'
import {
  CoverageEligibilityRequestClaim as Q, CoverageEligibilityResponseClaim as A, coverageEligibilityResponseFlatToFhir,
} from 'fhir-data-utils-ts'
import * as sdk from '../dist/index.js'

const payer = 'Organization/payer'
const patient = 'Patient/synthetic'
const coverage = 'Coverage/synthetic'
const service = 'http://snomed.info/sct|80146002'
const date = '2026-12-28T09:00:00Z'
const requestId = 'synthetic-eligibility'
const token = 'synthetic-payer-token'
const claims = {
  [Q.Status]: 'active', [Q.Purpose]: 'validation,benefits', [Q.Patient]: patient, [Q.Insurer]: payer,
  [Q.Created]: date, [Q.Coverage]: coverage, [Q.ProductOrService]: service,
}
const benefit = JSON.stringify([{
  type: 'http://terminology.hl7.org/CodeSystem/benefit-type|deductible',
  allowed: {value: 500, currency: 'USD'}, used: {value: 250, currency: 'USD'},
}])
const responseClaims = {
  [A.Status]: 'active', [A.Purpose]: 'benefits,validation', [A.Patient]: patient, [A.Insurer]: payer,
  [A.Created]: date, [A.Coverage]: coverage, [A.ProductOrService]: service,
  [A.Outcome]: 'complete', [A.Request]: 'CoverageEligibilityRequest/' + requestId,
  [A.Inforce]: 'true', [A.Benefit]: benefit,
}

test('queries the enrolled payer and returns only correlated eligibility claims', async t => {
  let mode = 'complete'
  const received = []
  const server = createServer(async (request, response) => {
    const chunks = []
    for await (const chunk of request) chunks.push(chunk)
    received.push({method: request.method, path: request.url, headers: request.headers, body: JSON.parse(Buffer.concat(chunks))})
    if (mode === 'redirect') {
      response.writeHead(307, {location: '/unapproved'})
      response.end()
      return
    }
    if (mode === 'offline') {
      response.writeHead(503)
      response.end('unavailable')
      return
    }
    const answer = {...responseClaims}
    if (mode === 'wrong-patient') answer[A.Patient] = 'Patient/other'
    if (mode === 'wrong-request') answer[A.Request] = 'CoverageEligibilityRequest/previous'
    if (mode === 'pending') answer[A.Outcome] = 'partial'
    if (mode === 'inactive-coverage') answer[A.Inforce] = 'false'
    response.writeHead(200, {'content-type': 'application/fhir+json; charset=utf-8'})
    response.end(mode === 'oversized' ? ' '.repeat(70_000) : JSON.stringify(coverageEligibilityResponseFlatToFhir(answer)))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => { server.closeAllConnections(); server.close() })
  const endpoint = 'http://127.0.0.1:' + server.address().port + '/eligibility'
  assert.throws(() => sdk.createPayerCoverageEligibilityClient({endpoint, insurerReference: payer}), /https/i)
  const client = sdk.createPayerCoverageEligibilityClient({endpoint, insurerReference: payer, allowLoopbackHttp: true})
  const request = {requestId, claims, bearerToken: token}
  await assert.rejects(client.query({...request, claims: {...claims, [Q.Insurer]: 'Organization/other'}}), /payer/i)
  assert.equal(received.length, 0)
  const result = await client.query(request)
  assert.equal(result.status, 'answered')
  assert.equal(result.claims[A.Inforce], 'true')
  assert.deepEqual(JSON.parse(result.claims[A.Benefit]), JSON.parse(benefit))
  assert.equal(received[0].method, 'POST')
  assert.equal(received[0].path, '/eligibility')
  assert.equal(received[0].headers.authorization, 'Bearer ' + token)
  assert.equal(received[0].headers['content-type'], 'application/fhir+json')
  assert.equal(received[0].body.resourceType, 'CoverageEligibilityRequest')
  assert.equal(received[0].body.id, requestId)
  assert.equal(received[0].body.patient.reference, patient)
  for (const failure of ['wrong-patient', 'wrong-request', 'pending', 'oversized', 'offline', 'redirect']) {
    mode = failure
    assert.deepEqual(await client.query(request), {status: 'unavailable'}, failure)
  }
  mode = 'inactive-coverage'
  const inactive = await client.query(request)
  assert.equal(inactive.status, 'answered')
  assert.equal(inactive.claims[A.Inforce], 'false')
  assert.equal(received.length, 8)
  let projections = 0
  const projecting = sdk.createPayerCoverageEligibilityClient({endpoint, insurerReference: payer, allowLoopbackHttp: true,
    projectBenefits(submitted, reference, native) {
      projections++
      assert.deepEqual(submitted, claims)
      assert.equal(reference, 'CoverageEligibilityRequest/' + requestId)
      assert.equal(native.patient.reference, patient)
      if (mode === 'inactive-coverage') throw new Error('No configured balance for this reply')
      return {deductibleRemainingMinor: 25_000}
    },
  })
  assert.deepEqual((await projecting.query(request)).benefits, {status: 'unavailable'})
  mode = 'complete'
  assert.deepEqual((await projecting.query(request)).benefits,
    {status: 'available', value: {deductibleRemainingMinor: 25_000}})
  mode = 'wrong-patient'
  assert.deepEqual(await projecting.query(request), {status: 'unavailable'})
  assert.equal(projections, 2)
  assert.ok(received.every(entry => entry.path === '/eligibility'))
})
