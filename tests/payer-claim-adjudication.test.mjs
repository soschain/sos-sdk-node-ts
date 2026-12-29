// Flow contract: an authorized billing worker reads a completed ClaimResponse from its enrolled payer. Only the matching claim, patient, issuer and requested resource version reach the trusted projection. Unknown, stale, redirected and unavailable responses do not expose financial results. Revocation during retrieval also withholds the result.
import assert from 'node:assert/strict'
import {once} from 'node:events'
import {createServer} from 'node:http'
import test from 'node:test'
import * as sdk from '../dist/index.js'

const expected = {claim: 'Claim/charge', patient: 'Patient/member', insurer: 'Organization/payer'}
const responseId = 'final-adjudication'
const versionId = 'revision-2'
const token = 'synthetic-adjudication-token'
const response = {
  resourceType: 'ClaimResponse', id: responseId, meta: {versionId},
  status: 'active', use: 'claim', outcome: 'complete',
  request: {reference: expected.claim}, patient: {reference: expected.patient}, insurer: {reference: expected.insurer},
  total: [{category: {coding: [{system: 'https://payer.example.test/adjudication', code: 'responsibility'}]},
    amount: {value: 50.25, currency: 'USD'}}],
}

test('reads one exact final adjudication from the enrolled FHIR endpoint', async t => {
  const requests = []
  const projected = []
  let active = true
  let mode = 'valid'
  const server = createServer((request, reply) => {
    requests.push({url: request.url, method: request.method, authorization: request.headers.authorization})
    if (mode === 'redirect') return reply.writeHead(302, {location: '/outside'}).end()
    if (mode === 'unavailable') return reply.writeHead(503).end()
    const current = structuredClone(response)
    if (mode === 'wrong-id') current.id = 'other'
    if (mode === 'wrong-version') current.meta.versionId = 'other'
    if (mode === 'wrong-claim') current.request.reference = 'Claim/previous'
    if (mode === 'other-member') current.patient.reference = 'Patient/other'
    if (mode === 'other-payer') current.insurer.reference = 'Organization/other'
    if (mode === 'prior-authorization') current.use = 'preauthorization'
    if (mode === 'pending') current.outcome = 'queued'
    if (mode === 'revoked') active = false
    return reply.writeHead(200, {'content-type': 'application/fhir+json; charset=utf-8'})
      .end(mode === 'oversized' ? ' '.repeat(70_000) : JSON.stringify(current))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => {server.closeAllConnections(); server.close()})
  const baseUrl = 'http://127.0.0.1:' + server.address().port + '/fhir'
  const options = {baseUrl, insurerReference: expected.insurer, projectAdjudication(correlation, answer) {
    projected.push({correlation, answer})
    return {patientResponsibility: answer.total[0].amount}
  }}
  assert.throws(() => sdk.createPayerClaimAdjudicationClient(options), /https/i)
  const client = sdk.createPayerClaimAdjudicationClient({...options, allowLoopbackHttp: true})
  const command = {responseId, versionId, expected, bearerToken: token, isCurrent: async () => active}
  await assert.rejects(client.read({...command, responseId: '../other'}), /response/i)
  await assert.rejects(client.read({...command, expected: {...expected, insurer: 'Organization/other'}}), /payer/i)
  await assert.rejects(client.read({...command, expected: {...expected, patient: undefined}}), /response/i)
  active = false
  assert.deepEqual(await client.read(command), {status: 'unavailable'})
  assert.equal(requests.length, 0)
  active = true
  assert.deepEqual(await client.read(command), {status: 'adjudicated', responseId, versionId,
    adjudication: {patientResponsibility: response.total[0].amount}})
  assert.deepEqual(requests[0], {url: '/fhir/ClaimResponse/' + responseId + '/_history/' + versionId,
    method: 'GET', authorization: 'Bearer ' + token})
  assert.deepEqual(projected[0], {correlation: expected, answer: response})
  for (mode of ['wrong-id', 'wrong-version', 'wrong-claim', 'other-member', 'other-payer', 'prior-authorization', 'pending', 'oversized', 'unavailable', 'redirect', 'revoked']) {
    assert.deepEqual(await client.read(command), {status: 'unavailable'}, mode)
  }
  assert.equal(projected.length, 1)
  assert.ok(requests.every(entry => entry.url === requests[0].url))
})
