// Flow contract: the configured FHIR custodian receives a fresh read request for one observation.
// Results must match the requested ID, patient and linked device. Revocation and redirects disclose nothing.
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { test } from 'node:test'
import { LinkedDeviceObservationSource } from '../dist/index.js'

test('reads one bound Observation and rechecks access with the custodian', async t => {
  const requestLog = []
  const access = { accessToken: 'synthetic-grant', observationId: 'measurement-1', patientId: 'synthetic-patient', deviceId: 'synthetic-device' }
  const observation = {
    resourceType: 'Observation', id: access.observationId, status: 'final',
    subject: { reference: 'Patient/synthetic-patient' }, device: { reference: 'Device/synthetic-device' },
    valueQuantity: { value: 4 },
  }
  let payload = observation
  let status = 200
  const server = createServer((request, response) => {
    requestLog.push([request.url, request.headers.authorization])
    if (status === 302) return response.writeHead(status, { location: '/another-origin' }).end()
    return response.writeHead(status, { 'content-type': 'application/fhir+json' }).end(JSON.stringify(payload))
  })
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise(resolve => server.close(resolve)))
  const fhirBaseUrl = `http://127.0.0.1:${server.address().port}/manufacturer/fhir`
  const source = new LinkedDeviceObservationSource({ fhirBaseUrl })

  assert.deepEqual(await source.read(access), observation)
  assert.deepEqual(requestLog[0], ['/manufacturer/fhir/Observation/measurement-1', 'Bearer synthetic-grant'])
  for (const change of [
    { resourceType: 'Bundle' }, { id: 'other-record' },
    { subject: { reference: 'Patient/other-patient' } },
    { device: { reference: 'Device/other-device' } },
    { device: { reference: 'https://other.invalid/manufacturer/fhir/Device/synthetic-device' } },
  ]) {
    payload = { ...observation, ...change }
    await assert.rejects(source.read(access), /linked_device_observation_response_invalid/u)
  }
  payload = observation
  status = 403
  await assert.rejects(source.read(access), /linked_device_observation_http_403/u)
  status = 302
  const attempts = requestLog.length
  await assert.rejects(source.read(access))
  assert.equal(requestLog.length, attempts + 1)
  await assert.rejects(source.read({ ...access, observationId: '../measurement-1' }), /linked_device_observation_reference_invalid/u)
  assert.equal(requestLog.length, attempts + 1)
})
