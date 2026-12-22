// Flow contract: the configured FHIR custodian receives a fresh read request for one observation.
// Results must match the requested ID, patient and linked device. Revocation and redirects disclose nothing.
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { test } from 'node:test'
import { LinkedDeviceObservationSource } from '../dist/index.js'

test('searches by date and coded type and verifies the returned searchset', async t => {
  const coding = [{ system: 'http://loinc.org', code: '8867-4' }]
  const observation = {
    resourceType: 'Observation', id: 'measurement-1', status: 'final', code: { coding },
    subject: { reference: 'Patient/synthetic-patient' }, device: { reference: 'Device/synthetic-device' },
    effectiveDateTime: '2026-12-19T13:03:00Z',
  }
  let payload = { resourceType: 'Bundle', type: 'searchset', total: 1, entry: [{ resource: observation, search: { mode: 'match' } }] }
  let query
  const server = createServer((request, response) => {
    query = new URL(request.url, 'http://127.0.0.1')
    assert.equal(request.headers.authorization, 'Bearer synthetic-grant')
    response.writeHead(200, { 'content-type': 'application/fhir+json' }).end(JSON.stringify(payload))
  })
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise(resolve => server.close(resolve)))
  const source = new LinkedDeviceObservationSource({ fhirBaseUrl: `http://127.0.0.1:${server.address().port}/fhir` })
  const access = { accessToken: 'synthetic-grant', patientId: 'synthetic-patient', deviceId: 'synthetic-device',
    from: '2026-12-19T13:00:00Z', until: '2026-12-19T14:00:00Z',
    codes: [...coding, { system: 'http://loinc.org', code: '8310-5' }] }
  assert.deepEqual(await source.search(access), payload)
  assert.equal(query.pathname, '/fhir/Observation')
  assert.equal(query.searchParams.get('patient'), 'Patient/synthetic-patient')
  assert.equal(query.searchParams.get('device'), 'Device/synthetic-device')
  assert.deepEqual(query.searchParams.getAll('date'), ['ge2026-12-19T13:00:00Z', 'lt2026-12-19T14:00:00Z'])
  assert.equal(query.searchParams.get('code'), 'http://loinc.org|8867-4,http://loinc.org|8310-5')
  for (const change of [
    { effectiveDateTime: access.until }, { code: { coding: [{ ...coding[0], code: 'wrong' }] } },
    { subject: { reference: 'Patient/other-patient' } }, { device: { reference: 'Device/other-device' } },
  ]) {
    payload = { ...payload, entry: [{ resource: { ...observation, ...change } }] }
    await assert.rejects(source.search(access), /linked_device_observation_response_invalid/u)
  }
  payload = { resourceType: 'Bundle', type: 'collection', total: 0 }
  await assert.rejects(source.search(access), /linked_device_observation_response_invalid/u)
  payload = { ...payload, type: 'searchset' }
  assert.deepEqual(await source.search(access), payload)
})

test('opens a protected index reference through the exact discovered FHIR service', async () => {
  const subjectDid = 'did:web:index.example:individual:example'
  const fhirBaseUrl = 'https://measurement.example/fhir/r4'
  const url = fhirBaseUrl + '/Observation?patient=Patient%2Flocal-animal&device=Device%2Flocal-collar'
  const document = {
    resourceType: 'DocumentReference', status: 'current', subject: { reference: subjectDid },
    content: [{ attachment: { contentType: 'application/fhir+json', url } }],
  }
  const access = { accessToken: 'synthetic-grant', subjectDid, document, from: '2026-12-19T13:00:00Z',
    until: '2026-12-19T14:00:00Z', codes: [{ system: 'http://loinc.org', code: '8867-4' }] }
  const requests = []
  const source = new LinkedDeviceObservationSource({ fhirBaseUrl, fetch: async (target, options) => {
    requests.push({ target, options })
    return Response.json({ resourceType: 'Bundle', type: 'searchset', total: 0 })
  } })
  assert.equal((await source.searchFromIndexReference(access)).total, 0)
  assert.equal(requests[0].target.pathname, '/fhir/r4/Observation')
  assert.equal(requests[0].target.searchParams.get('patient'), 'Patient/local-animal')
  assert.equal(requests[0].target.searchParams.get('device'), 'Device/local-collar')
  assert.equal(requests[0].options.headers.authorization, 'Bearer synthetic-grant')
  const invalidHref = [
    url.replace('measurement.example', 'foreign.example'),
    url.replace('/fhir/r4/Observation', '/different/Observation'),
    url + '&patient=Patient/another',
    url + '&code=not-approved',
    url + '#fragment',
    url.replace('Device%2Flocal-collar', 'Device%2F..'),
  ]
  for (const bad of [
    { ...document, status: 'superseded' },
    { ...document, subject: { reference: subjectDid + ':foreign' } },
    ...invalidHref.map(href => ({ ...document, content: [{ attachment: { contentType: 'application/fhir+json', url: href } }] })),
  ]) {
    await assert.rejects(source.searchFromIndexReference({ ...access, document: bad }), /linked_device_observation_index_reference_invalid/u)
  }
  assert.equal(requests.length, 1)
})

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
