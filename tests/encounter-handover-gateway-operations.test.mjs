// Flow contract: one verified, provider-bound transport reads an exact active source Encounter and confirms the handover Communication before marking the outbox projected.
import assert from 'node:assert/strict'
import test from 'node:test'
import { CommunicationClaim, EncounterClaim, EncounterStatusR5 } from 'fhir-data-utils-ts'
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy'
import { createEncounterHandoverGatewayOperations } from 'sos-sdk-node-ts/encounter-transfer-audience-service'

const route = { tenantId: example.tenantId, jurisdiction: 'CA-BC', sector: 'health-care' }
const encounterId = 'encounter-' + example.resourceUuid
const encounterReference = 'Encounter/' + encounterId
const source = {
  resourceType: 'Encounter',
  id: encounterId,
  meta: { claims: { [EncounterClaim.Status]: [EncounterStatusR5.InProgress] } },
}
const idempotencyKey = 'urn:uuid:' + example.resourceUuid
const projection = { resourceType: 'Bundle', type: 'batch', entry: [{ resource: {
  resourceType: 'Communication',
  id: idempotencyKey,
  meta: { claims: { [CommunicationClaim.Identifier]: idempotencyKey } },
} }] }
const receipt = (...entries) => ({ submit: { status: 202 }, poll: { status: 200, body: { data: entries } } })

function setup(replies) {
  const calls = []
  const operations = createEncounterHandoverGatewayOperations({
    route,
    transport: {
      async submitAndPoll(submit, poll, message) {
        calls.push({ submit, poll, message })
        return replies.shift()
      },
    },
  })
  return { calls, operations }
}

test('loads the bound source and preserves a stable projection thread on retries', async () => {
  const projected = receipt({ id: example.resourceUuid, response: { status: '200' } })
  const { calls, operations } = setup([receipt({ resource: source }), projected, projected])

  assert.deepEqual(await operations.readActiveSource(encounterReference), source)
  await operations.projectAccepted(projection, idempotencyKey)
  await operations.projectAccepted(projection, idempotencyKey)

  assert.match(calls[0].submit, /organization\/org\.hl7\.fhir\.r5\/Encounter\/_search$/u)
  assert.equal(calls[0].poll, calls[0].submit + '-response')
  assert.equal(calls[0].message.body.data[0].resource.meta.claims[EncounterClaim.Identifier], idempotencyKey)
  assert.match(calls[1].submit, /organization\/org\.hl7\.fhir\.api\/Communication\/_batch$/u)
  assert.equal(calls[1].poll, calls[1].submit + '-response')
  assert.deepEqual(calls[1].message.body, projection)
  assert.equal(calls[1].message.thid, calls[2].message.thid)
})

test('requires the exact handover Communication receipt', async () => {
  const { calls, operations } = setup([
    receipt({ id: example.wearableUuid, response: { status: '200' } }),
    receipt({ id: example.resourceUuid, response: { status: '200' } }, { id: example.wearableUuid, response: { status: '200' } }),
  ])
  await assert.rejects(operations.projectAccepted(projection, idempotencyKey), /projection_failed/u)
  await assert.rejects(operations.projectAccepted(projection, idempotencyKey), /projection_failed/u)
  assert.equal(calls.length, 2)
})

test('rejects a wrong source, inactive source and incomplete projection result', async () => {
  const { calls, operations } = setup([
    receipt({ resource: { ...source, id: example.wearableUuid } }),
    receipt({ resource: { ...source, meta: { claims: { [EncounterClaim.Status]: EncounterStatusR5.Completed } } } }),
    receipt(),
    { submit: { status: 202 }, poll: { status: 202, body: { data: [{ response: { status: '200' } }] } } },
  ])
  await assert.rejects(operations.readActiveSource('Encounter/../foreign'), /resource_reference_invalid/u)
  await assert.rejects(operations.projectAccepted(projection, 'urn:uuid:' + example.wearableUuid), /projection_invalid/u)
  assert.equal(calls.length, 0)
  await assert.rejects(operations.readActiveSource(encounterReference), { message: 'source_encounter_not_found', status: 404 })
  await assert.rejects(operations.readActiveSource(encounterReference), { message: 'source_encounter_not_active', status: 409 })
  await assert.rejects(operations.projectAccepted(projection, idempotencyKey), { message: 'encounter_handover_projection_failed', status: 502 })
  await assert.rejects(operations.projectAccepted(projection, idempotencyKey), { message: 'encounter_handover_projection_failed', status: 502 })
})
