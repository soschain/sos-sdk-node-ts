// Flow contract: the signed existing provider exchange commits claims-first R5 batches by exact resource type and confirms each persistence result before continuing.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy'
import { createOrganizationCareBatchWriter } from '../dist/organization-care-batch-writer.js'

const route = { tenantId: example.tenantId, jurisdiction: 'CA-BC', sector: 'health-care' }
const task = operation('Task', example.resourceUuid)
const encounter = operation('Encounter', example.wearableUuid)

function operation(resourceType, entryId) {
  return { resourceType, entryId, reference: `${resourceType}/${entryId}`, claims: { [`${resourceType}.identifier`]: entryId } }
}

function fixture(receipt = requestEntry => ({ response: { status: '200' }, resource: requestEntry.resource })) {
  const calls = []
  const writer = createOrganizationCareBatchWriter({
    route,
    async submitAndPoll(path, poll, message) {
      calls.push({ path, poll, message })
      return { poll: { status: 200, body: { body: { resourceType: 'Bundle', type: 'batch-response',
        data: message.body.data.flatMap(entry => {
          const returned = receipt(entry)
          return returned ? [returned] : []
        }),
      } } } }
    },
  })
  return { writer, calls }
}

test('binds each ordered operation to its R5 batch and retains the verified Task revision', async () => {
  const { writer, calls } = fixture()
  await writer.persist([task, encounter], { method: 'PUT', ifMatchByReference: { [task.reference]: 'W/"4"' } })
  assert.deepEqual(calls.map(({ path, poll }) => [path.split('/').slice(-3).join('/'), poll.split('/').at(-1)]), [
    ['org.hl7.fhir.r5/Task/_batch', '_batch-response'], ['org.hl7.fhir.r5/Encounter/_batch', '_batch-response'],
  ])
  assert.deepEqual(calls[0].message.body.data[0], {
    type: 'Task-v5.0.0', id: task.entryId,
    resource: { resourceType: 'Task', id: task.entryId, meta: { claims: task.claims } },
    request: { method: 'PUT', url: task.reference, ifMatch: 'W/"4"' },
  })
  assert.deepEqual(calls[1].message.body.data[0].request, { method: 'PUT', url: encounter.reference })
})

test('rejects missing and unrelated readback before sending a dependent batch', async () => {
  for (const returned of [undefined, { response: { status: '200' }, resource: { resourceType: 'Task', id: encounter.entryId } }]) {
    const { writer, calls } = fixture(() => returned)
    await assert.rejects(writer.persist([task, encounter]), /organization_care_batch_receipt_invalid/u)
    assert.equal(calls.length, 1)
  }
})

test('rejects an unsupported resource or an invalid reference before any request', async () => {
  const { writer, calls } = fixture()
  await assert.rejects(writer.persist([task, operation('Patient', example.wearableUuid)]), /resource_type_unsupported/u)
  await assert.rejects(writer.persist([task, { ...encounter, reference: task.reference }]), /reference_invalid/u)
  assert.deepEqual(calls, [])
})

test('rejects unsafe route selectors before accepting any resource write', () => {
  for (const changes of [{ tenantId: 'clinic/other' }, { sector: '..' }, { jurisdiction: 'CA-BC#ignored' }]) {
    assert.throws(() => createOrganizationCareBatchWriter({
      route: { ...route, ...changes },
      async submitAndPoll() { throw new Error('transport must not open') },
    }), /registered_gateway_route_invalid/u)
  }
})

test('accepts a verified thread-correlated Communication receipt when Gateway allocates its response UUID', async () => {
  const communication = { ...operation('Communication', 'patient-message-stable'),
    claims: { 'Communication.identifier': 'urn:uuid:legacy-non-rfc-identity' } }
  function writerWithThread(sameThread) {
    return createOrganizationCareBatchWriter({
      route,
      async submitAndPoll(_path, _poll, message) {
        return { poll: { body: { data: [{
          id: example.resourceUuid, response: { status: '200' },
          resource: { thid: sameThread ? message.thid : 'another-batch', type: 'https://didcomm.org/v2/communication' },
        }] } } }
      },
    })
  }
  await writerWithThread(true).persist([communication])
  await assert.rejects(writerWithThread(false).persist([communication]), /organization_care_batch_receipt_invalid/u)
})
