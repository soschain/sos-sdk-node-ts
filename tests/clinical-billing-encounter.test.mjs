// Flow contract: read the exact current Encounter from the enrolled EHR using
// a scoped credential. A redirect, another resource, stale authority or
// unavailable EHR cannot supply clinical evidence to billing.
import assert from 'node:assert/strict'
import {once} from 'node:events'
import {createServer} from 'node:http'
import test from 'node:test'
import * as sdk from '../dist/index.js'

test('reads the current exact encounter from the enrolled EHR without redirecting the credential', async t => {
  const encounter = {resourceType: 'Encounter', id: 'emergency-1', meta: {versionId: '3'}, status: 'finished'}
  let allowed = true
  let scenario = 'current'
  const requests = []
  const server = createServer((request, response) => {
    requests.push([request.method, request.url, request.headers.authorization])
    if (scenario === 'revoked') allowed = false
    if (scenario === 'redirect') return response.writeHead(302, {location: '/redirected'}).end()
    if (scenario === 'unavailable') return response.writeHead(503).end()
    if (scenario === 'oversized') return response.writeHead(200, {'content-type': 'application/fhir+json'}).end(' '.repeat(65_537))
    return response.writeHead(200, {'content-type': 'application/fhir+json; charset=utf-8'}).end(
      JSON.stringify(scenario === 'foreign' ? {...encounter, id: 'foreign'} : encounter),
    )
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => {server.closeAllConnections(); server.close()})
  const baseUrl = 'http://127.0.0.1:' + server.address().port + '/ehr/'
  const client = sdk.createClinicalBillingEncounterClient({baseUrl, allowLoopbackHttp: true})
  const input = {encounterId: 'emergency-1', bearerToken: 'synthetic-ehr-token', isCurrent: async () => allowed}
  assert.throws(() => sdk.createClinicalBillingEncounterClient({baseUrl}), /HTTPS/)
  await assert.rejects(client.read({...input, encounterId: '../other'}), /Encounter/)
  await assert.rejects(client.read({...input, bearerToken: 'not a token'}), /Encounter/)
  assert.equal(requests.length, 0)
  assert.deepEqual(await client.read(input), encounter)
  assert.deepEqual(requests, [['GET', '/ehr/Encounter/emergency-1', 'Bearer synthetic-ehr-token']])

  for (scenario of ['foreign', 'unavailable', 'oversized', 'redirect', 'revoked']) {
    assert.equal(await client.read(input), undefined)
  }
  assert.equal(await client.read(input), undefined)
  assert.equal(requests.length, 6)
  assert.ok(requests.every(([, path]) => path === '/ehr/Encounter/emergency-1'))
})
