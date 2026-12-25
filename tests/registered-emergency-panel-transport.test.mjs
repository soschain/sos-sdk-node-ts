// Flow contract: the registered controller transport submits one encrypted panel request, polls its original thread, and validates the bound Gateway receipt.
import assert from 'node:assert/strict'
import test from 'node:test'
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy'
import * as sdk from '../dist/index.js'

const providerDid = example.didWeb
const senderDid = `${providerDid}:controller`
const subject = `${providerDid}:individual:multibase:z1234`
const route = { tenantId: example.tenantId, jurisdiction: 'ES', sector: 'health-care' }
const id = example.resourceUuid

function prepare({ status = 202, revision = 0, claims = {} } = {}) {
  const requests = []
  let gatewayEnvelope
  const fetchImpl = async (url, init) => {
    const request = JSON.parse(new URLSearchParams(init.body).get('request'))
    requests.push({ path: new URL(url).pathname, request })
    if (requests.length === 1) {
      gatewayEnvelope = request
      return new Response(null, { status })
    }
    assert.equal(request.thid, gatewayEnvelope.thid)
    assert.equal(request.client_id, id)
    return new Response('response=verified', { status: 200 })
  }
  const adapter = {
    gatewayDid: providerDid,
    pack: async message => JSON.stringify(message),
    unpackVerified: async packed => {
      assert.equal(packed, 'verified')
      return { iss: providerDid, aud: senderDid, thid: gatewayEnvelope.thid, body: { data: [{
        type: 'QuestionnaireResponse', response: { status: '200', etag: `W/"${revision}"` },
        resource: { resourceType: 'QuestionnaireResponse', id, meta: { claims } },
      }] } }
    },
  }
  const transport = sdk.createRegisteredGatewayEmergencyPanelTransport({
    baseUrl: example.httpsBaseUrl, route, bearerToken: 'fixture-bearer', providerDid, senderDid, clientId: id, adapter, fetchImpl,
  })
  return { transport, requests }
}

test('only accepts the empty draft from the exact registered provider and original thread', async () => {
  const { transport, requests } = prepare()
  const draft = await transport({ subject, panelCode: '93165-9', operation: { kind: 'read' } })
  assert.equal(draft.revision, 0)
  assert.equal(draft.resource.id, id)
  assert.equal(requests.length, 2)
  assert.match(requests[0].path, /\/individual\/org\.hl7\.fhir\.api\/Communication\/_batch$/u)
  assert.equal(requests[1].path, `${requests[0].path}-response`)
})

test('does not poll a denied submission or expose an unbound readback', async () => {
  const denied = prepare({ status: 403 })
  await assert.rejects(denied.transport({ subject, panelCode: '93165-9', operation: { kind: 'read' } }), { status: 403 })
  assert.equal(denied.requests.length, 1)

  const bad = prepare({ revision: 1, claims: { 'QuestionnaireResponse.subject.reference': ['Patient/another-card'] } })
  await assert.rejects(bad.transport({ subject, panelCode: '93165-9', operation: { kind: 'read' } }), /subject/u)
})
