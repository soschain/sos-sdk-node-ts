// Flow contract: submit Patient/$match to the provisioned provider route over the selected transport and reject foreign or incomplete replies.
import test from 'node:test'
import assert from 'node:assert/strict'
import { createGatewayPatientMatchTransport } from 'sos-sdk-node-ts'

const providerDid = 'did:web:provider.example'
const senderDid = 'did:web:professional.example'
const provider = {
  baseUrl: 'https://provider.example',
  route: { tenantId: 'synthetic', jurisdiction: 'CA-BC', sector: 'health-care' },
  bearerToken: 'synthetic-provider-token',
}
const endpoint = 'https://provider.example/synthetic/cds-CA-BC/v1/health-care/individual/org.hl7.fhir.api/Patient/$match'
const request = {
  path: 'Patient/$match',
  body: {
    resourceType: 'Parameters',
    parameter: [
      { name: 'resource', resource: { resourceType: 'Patient', identifier: [{ system: 'urn:example:health-id:ca-bc', value: '0012' }] } },
      { name: 'onlyCertainMatches', valueBoolean: true },
    ],
  },
}
const result = { resourceType: 'Bundle', type: 'searchset', total: 0 }

test('posts native FHIR R4 to the selected tenant without a private BFF path', async () => {
  const transport = createGatewayPatientMatchTransport({
    ...provider,
    profile: { type: 'fhir' },
    fetchImpl: async (url, init) => {
      assert.equal(url, endpoint)
      assert.equal(init.headers['Content-Type'], 'application/fhir+json')
      assert.equal(init.headers.Authorization, 'Bearer synthetic-provider-token')
      assert.equal(init.redirect, 'error')
      assert.deepEqual(JSON.parse(init.body), request.body)
      return Response.json(result, { headers: { 'Content-Type': 'application/fhir+json' } })
    },
  })
  assert.deepEqual(await transport(request), result)
})

test('sends the same operation in DIDComm plaintext and checks the reply binding', async () => {
  let replyIssuer = providerDid
  const transport = createGatewayPatientMatchTransport({
    ...provider,
    profile: { type: 'didcomm-plain', providerDid, senderDid },
    fetchImpl: async (url, init) => {
      assert.equal(url, endpoint)
      assert.equal(init.headers['Content-Type'], 'application/didcomm-plain+json')
      const message = JSON.parse(init.body)
      assert.deepEqual(message.body.data[0], {
        type: 'Parameters', request: { method: 'POST', url: request.path }, resource: request.body,
      })
      assert.equal(message.from, senderDid)
      assert.deepEqual(message.to, [providerDid])
      assert.equal(message.iss, senderDid)
      assert.equal(message.aud, providerDid)
      return Response.json({ iss: replyIssuer, aud: senderDid, thid: message.thid, body: result })
    },
  })
  assert.deepEqual(await transport(request), result)
  replyIssuer = 'did:web:foreign.example'
  await assert.rejects(transport(request), /patient_match_response_binding_invalid/)
})

test('uses the registered encrypted exchange without falling back to plaintext', async () => {
  let thread
  let verified = false
  let deny = false
  const ehrLaunch = {
    launch: { clientId: 'synthetic-ehr-client', purpose: 'ETREAT' },
    identity: { issuer: 'https://ehr.example', subject: 'synthetic-clinician' },
  }
  const transport = createGatewayPatientMatchTransport({
    ...provider,
    profile: {
      type: 'didcomm-encrypted', providerDid, senderDid, clientId: 'synthetic-registration', ehrLaunch,
      adapter: {
        gatewayDid: providerDid,
        pack: async message => {
          assert.equal(message.client_id, 'synthetic-registration')
          assert.equal(message.iss, senderDid)
          assert.equal(message.aud, providerDid)
          assert.deepEqual(message.ehrLaunch, ehrLaunch)
          assert.deepEqual(message.body.data[0].resource, request.body)
          thread = message.thid
          return 'synthetic-request-jwe'
        },
        unpackVerified: async value => {
          assert.equal(value, 'synthetic-response-jwe')
          verified = true
          return { iss: providerDid, aud: senderDid, thid: thread,
            body: deny ? { data: [{ response: { status: '403' } }] } : result }
        },
      },
    },
    fetchImpl: async (url, init) => {
      assert.equal(url, endpoint)
      assert.equal(init.headers['Content-Type'], 'application/x-www-form-urlencoded')
      assert.equal(new URLSearchParams(init.body).get('request'), 'synthetic-request-jwe')
      return new Response('response=synthetic-response-jwe')
    },
  })
  assert.deepEqual(await transport(request), result)
  assert.equal(verified, true)
  deny = true
  await assert.rejects(transport(request), { status: 403 })
})

test('refuses EHR launch evidence on a plaintext profile', () => {
  assert.throws(() => createGatewayPatientMatchTransport({
    ...provider, profile: { type: 'fhir', ehrLaunch: { identity: { subject: 'synthetic' } } },
  }), /ehr_launch_requires_encryption/)
})

test('does not treat a pending response or consent denial as an empty searchset', async () => {
  for (const status of [202, 403]) {
    const transport = createGatewayPatientMatchTransport({
      ...provider, profile: { type: 'fhir' },
      fetchImpl: async () => Response.json(result, { status }),
    })
    await assert.rejects(transport(request), { status })
  }
})
