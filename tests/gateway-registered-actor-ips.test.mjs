// Flow contract: read the selected subject's IPS through the verified registered actor without EHR launch evidence.
import assert from 'node:assert/strict'
import test from 'node:test'
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy'
import { createRegisteredActorIpsTransport } from 'sos-sdk-node-ts'

const providerDid = example.subjectCardProviders.humanIndexDid
const senderDid = example.didWeb
const subject = providerDid + ':individual:record'
const clientId = example.resourceUuid
const document = { resourceType: 'Bundle', type: 'document', entry: [] }
const receipt = { type: 'Bundle-summary-response-v1.0', response: { status: '200' }, resource: document }

function setup(data = [receipt], reply = {}) {
  let request
  const calls = []
  const messages = []
  const read = createRegisteredActorIpsTransport({
    baseUrl: example.httpsBaseUrl,
    route: { tenantId: example.tenantId, jurisdiction: 'CA-BC', sector: 'health-care' },
    bearerToken: 'selected-subject-access-grant',
    providerDid,
    senderDid,
    clientId,
    adapter: {
      gatewayDid: providerDid,
      async pack(message) {
        request ??= message
        messages.push(message)
        return 'fixture-encrypted-request'
      },
      async unpackVerified() {
        return { iss: providerDid, aud: senderDid, thid: request.thid, body: { data }, ...reply }
      },
    },
    async fetchImpl(url, init) {
      calls.push(new URL(url))
      assert.equal(new Headers(init.headers).get('authorization'), 'Bearer selected-subject-access-grant')
      assert.equal(new Headers(init.headers).get('content-type'), 'application/x-www-form-urlencoded')
      return calls.length === 1 ? new Response(null, { status: 202 }) : new Response('response=verified-fixture')
    },
  })
  return { read, calls, messages }
}

test('submits and polls the protected Communication summary for the selected subject', async () => {
  const { read, calls, messages } = setup()
  assert.deepEqual(await read({ subject }), document)
  assert.deepEqual(calls.map(url => url.pathname.split('/').slice(-2).join('/')), [
    'Communication/_batch', 'Communication/_batch-response',
  ])
  const [submit, poll] = messages
  assert.equal(submit.body.data[0].resource.subject.reference, subject)
  assert.equal(submit.iss, senderDid)
  assert.equal(submit.aud, providerDid)
  assert.equal(submit.client_id, clientId)
  assert.equal(submit.ehrLaunch, undefined)
  assert.equal(poll.thid, submit.thid)
})

test('rejects an unbound provider reply or incomplete authoritative clinical result', async () => {
  await assert.rejects(setup([receipt], { aud: providerDid }).read({ subject }), /response_binding_invalid/u)
  await assert.rejects(setup([{ ...receipt, response: { status: '204' } }]).read({ subject }), /invalid_document/u)
  await assert.rejects(setup([receipt, null]).read({ subject }), /invalid_document/u)
  const invalidSubject = setup()
  await assert.rejects(invalidSubject.read({ subject: 'https://invalid.example/subject' }), /invalid_request/u)
  assert.equal(invalidSubject.calls.length, 0)
})
