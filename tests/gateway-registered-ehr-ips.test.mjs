// Flow contract: submit the canonical encrypted Communication summary request, poll the same thread and expose only the provider-signed FHIR document.
import test from 'node:test'
import assert from 'node:assert/strict'
import { createRegisteredGatewayIpsTransport } from 'sos-sdk-node-ts'

test('binds the IPS request to the selected chart and keeps launch evidence out of FHIR Parameters', async () => {
  const providerDid = 'did:web:provider.example'
  const senderDid = 'did:web:professional.example'
  const subject = `${providerDid}:individual:multibase:zSynthetic`
  const identifier = { system: 'urn:example:issuer', value: '0012' }
  const document = { resourceType: 'Bundle', type: 'document', entry: [] }
  let first
  let sent = 0
  const expectedIpsPath = '/synthetic/cds-CA-BC/v1/health-care/individual/org.hl7.fhir.api/Communication/_batch'
  const request = createRegisteredGatewayIpsTransport({
    baseUrl: 'https://provider.example', bearerToken: 'synthetic-token',
    route: { tenantId: 'synthetic', jurisdiction: 'CA-BC', sector: 'health-care' },
    providerDid, senderDid, clientId: 'registered-bff',
    ehrLaunch: { launch: { clientId: 'synthetic-smart' } },
    adapter: {
      gatewayDid: providerDid,
      pack: async message => {
        if (!first) {
          first = message
          assert.deepEqual(message.ehrLaunch, { launch: { clientId: 'synthetic-smart' }, identifier })
          const entry = message.body.data[0]
          assert.equal(entry.type, 'Communication-request-search-with-reference-url-v1.0')
          assert.equal(entry.resource.subject.reference, subject)
          assert.match(JSON.stringify(entry.resource), /Subject\/\$summary/)
          assert.doesNotMatch(JSON.stringify(entry.resource), /synthetic-smart|urn:example:issuer/)
        } else {
          assert.equal(message.thid, first.thid)
          assert.equal(message.ehrLaunch, undefined)
        }
        return 'synthetic-request'
      },
      unpackVerified: async () => ({
        iss: providerDid, aud: senderDid, thid: first.thid,
        body: { data: [{ type: 'Bundle-summary-response-v1.0', response: { status: '200' }, resource: document }] },
      }),
    },
    fetchImpl: async (url, init) => {
      sent++
      assert.equal(new URL(url).pathname, sent === 1 ? expectedIpsPath : `${expectedIpsPath}-response`)
      assert.equal(new Headers(init.headers).get('authorization'), 'Bearer synthetic-token')
      return sent === 1 ? new Response(null, { status: 202 }) : new Response('response=synthetic-result')
    },
  })
  assert.deepEqual(await request({ subject, identifier }), document)
  assert.equal(sent, 2)
})
