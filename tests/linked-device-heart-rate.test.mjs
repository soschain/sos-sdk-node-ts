// Flow contract: a configured FHIR custodian serves only the authorized subject and
// device. Empty searches, invalid measurements and denied upstream reads expose no sample.
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { test } from 'node:test'
import { ObservationClaim, VitalSignsCodes, VitalSignsUnits } from 'fhir-data-utils-ts/vital-sign-observations'
import { REPOSITORY_SAFE_EXAMPLES as safe } from 'sos-data-utils-ts/repository-privacy'
import { LinkedDeviceHeartRateSource } from '../dist/linked-device-heart-rate.js'

const subject = 'Patient/' + safe.resourceUuid
const device = 'Device/example-monitor'
const measuredAt = '2026-12-02T15:26:15Z'
const token = 'local-test-device-token'
const access = { accessToken: token, patientId: safe.resourceUuid, deviceId: 'example-monitor',
  measuredSince: '2026-12-02T15:00:00Z' }

function observation(overrides = {}) {
  return {
    resourceType: 'Observation', id: 'sample-1', status: 'final', subject: { reference: subject },
    device: { reference: device }, effectiveDateTime: measuredAt,
    code: { coding: [VitalSignsCodes.HeartRate] },
    valueQuantity: { value: 78, system: VitalSignsUnits.BeatsPerMinute.system, code: VitalSignsUnits.BeatsPerMinute.code },
    ...overrides,
  }
}

async function server(t) {
  const requests = []
  let result = observation()
  let responseCode = 200
  const service = createServer((request, response) => {
    requests.push({ url: new URL(request.url, 'http://127.0.0.1'), authorization: request.headers.authorization })
    if (responseCode === 302) return response.writeHead(302, { location: '/foreign' }).end()
    response.writeHead(responseCode, { 'content-type': 'application/fhir+json' })
    const body = { resourceType: 'Bundle', type: 'searchset', entry: result ? [{ resource: result }] : [] }
    response.end(JSON.stringify(body))
  })
  await new Promise(resolve => service.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise(resolve => service.close(resolve)))
  const base = `http://127.0.0.1:${service.address().port}/fhir/r4`
  return { base, requests, send: (value, status = 200) => { result = value; responseCode = status } }
}

test('reads the latest linked sample and projects exact FHIR claims', async t => {
  const fixture = await server(t)
  const source = new LinkedDeviceHeartRateSource({ fhirBaseUrl: fixture.base })
  const sample = await source.readLatest(access)
  const [request] = fixture.requests
  assert.equal(request.authorization, 'Bearer ' + token)
  assert.equal(request.url.pathname, '/fhir/r4/Observation')
  assert.deepEqual(Object.fromEntries(request.url.searchParams), {
    subject, device, code: VitalSignsCodes.HeartRate.claim, date: 'ge' + access.measuredSince,
    _sort: '-date', _count: '1',
  })
  assert.equal(sample.primary.claims[ObservationClaim.Subject], subject)
  assert.equal(sample.primary.claims[ObservationClaim.Device], device)
  assert.equal(sample.primary.claims[ObservationClaim.EffectiveDateTime], new Date(measuredAt).toISOString())
  assert.equal(sample.primary.claims[ObservationClaim.ValueQuantityNumber], '78')
  fixture.send(observation({ id: 'sample-2', subject: { reference: fixture.base + '/' + subject },
    device: { reference: fixture.base + '/' + device }, valueQuantity: {
      value: 82, system: VitalSignsUnits.BeatsPerMinute.system, code: VitalSignsUnits.BeatsPerMinute.code,
    } }))
  const next = await source.readLatest(access)
  assert.equal(next.primary.claims[ObservationClaim.ValueQuantityNumber], '82')
  fixture.send(undefined)
  assert.equal(await source.readLatest(access), undefined)
})

test('refuses substituted measurements and stops at denied or redirected upstream reads', async t => {
  const fixture = await server(t)
  const source = new LinkedDeviceHeartRateSource({ fhirBaseUrl: fixture.base })
  for (const wrong of [
    { subject: { reference: 'Patient/other-person' } },
    { device: { reference: 'Device/other-monitor' } },
    { device: { reference: 'https://foreign.invalid/fhir/' + device } },
    { status: 'entered-in-error' },
    { effectiveDateTime: '2026-12-02T14:00:00Z' },
    { valueQuantity: { value: 0, system: VitalSignsUnits.BeatsPerMinute.system, code: VitalSignsUnits.BeatsPerMinute.code } },
    { valueQuantity: { value: 80, system: VitalSignsUnits.BeatsPerMinute.system, code: 'mm[Hg]' } },
  ]) {
    fixture.send(observation(wrong))
    await assert.rejects(source.readLatest(access), /linked_device_heart_rate_observation_invalid/u)
  }
  fixture.send(observation({ valueQuantity: undefined, dataAbsentReason: { text: 'Device did not report' } }))
  assert.equal(await source.readLatest(access), undefined)
  fixture.send(undefined, 403)
  await assert.rejects(source.readLatest(access), /linked_device_heart_rate_http_403/u)
  const before = fixture.requests.length
  fixture.send(undefined, 302)
  await assert.rejects(source.readLatest(access))
  assert.equal(fixture.requests.length, before + 1)
  await assert.rejects(source.readLatest({ ...access, deviceId: '../other' }), /linked_device_heart_rate_reference_invalid/u)
  await assert.rejects(source.readLatest({ ...access, accessToken: undefined }), /linked_device_heart_rate_authorization_invalid/u)
  assert.equal(fixture.requests.length, before + 1)
})
