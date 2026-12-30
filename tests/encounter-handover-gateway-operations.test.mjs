// Flow contract: one verified, provider-bound transport reads an active source Encounter and projects the accepted Communication. The Gateway must confirm both Encounter writes and both EncounterHistory writes for the exact submitted resources before the outbox can be marked projected.
import assert from 'node:assert/strict'
import test from 'node:test'
import { CommunicationClaim, EncounterClaim, EncounterStatusR5, FHIR_ENCOUNTER_TRANSFER_TEST_DATA as transfer } from 'fhir-data-utils-ts'
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy'
import { CommunicationBundleReader } from 'sos-sdk-core-ts/communication-bundle'
import { prepareEncounterTransferProjectionCommunication } from 'sos-sdk-core-ts/encounter-transfer-communication'
import { createEncounterHandoverGatewayOperations } from 'sos-sdk-node-ts/encounter-transfer-audience-service'

const route = { tenantId: example.tenantId, jurisdiction: 'CA-BC', sector: 'health-care' }
const encounterId = 'encounter-' + example.resourceUuid
const encounterReference = 'Encounter/' + encounterId
const source = {
  resourceType: 'Encounter',
  id: encounterId,
  meta: { claims: { [EncounterClaim.Status]: [EncounterStatusR5.InProgress] } },
}
const receipt = (...entries) => ({ submit: { status: 202 }, poll: { status: 200, body: { data: entries } } })

function encounterForTransfer(stage, status) {
  return {
    resourceType: 'Encounter', id: stage.id, meta: { claims: {
      [EncounterClaim.Identifier]: stage.identifier,
      [EncounterClaim.Status]: status,
      [EncounterClaim.Subject]: transfer.subjectReference,
      [EncounterClaim.ServiceType]: stage.serviceReference,
      [EncounterClaim.ServiceProvider]: transfer.senderReference,
      [EncounterClaim.Location]: stage.locationReference,
      [EncounterClaim.ActualPeriodStart]: transfer.occurredAt,
    } },
  }
}

const acceptedProjection = prepareEncounterTransferProjectionCommunication({
  communicationIdentifier: transfer.communicationIdentifier,
  subjectReference: transfer.subjectReference,
  departmentSenderReference: transfer.senderReference,
  indexRecipientReferences: [transfer.indexRecipientReference],
  occurredAt: transfer.occurredAt,
  sourceDisposition: 'not-returning',
  sourceEncounter: encounterForTransfer(transfer.source, EncounterStatusR5.InProgress),
  destinationEncounter: encounterForTransfer(transfer.destination, EncounterStatusR5.Planned),
  sourceHistoryIdentifier: transfer.sourceHistory.identifier,
  destinationHistoryIdentifier: transfer.destinationHistory.identifier,
  encounterClass: transfer.class,
})

function acceptedProjectionReceipts() {
  const entries = new CommunicationBundleReader(acceptedProjection).openCommunication(0).getEntries()
  assert.deepEqual(entries.map(({ resource, request }) => [resource.resourceType, resource.id, request.method, request.url]), [
    ['Encounter', transfer.source.id, 'POST', 'Encounter'],
    ['EncounterHistory', transfer.sourceHistory.id, 'POST', 'EncounterHistory'],
    ['Encounter', transfer.destination.id, 'POST', 'Encounter'],
    ['EncounterHistory', transfer.destinationHistory.id, 'POST', 'EncounterHistory'],
  ])
  return entries.map(({ resource, type }, index) => ({
    id: resource.id, type,
    resource: { resourceType: resource.resourceType, id: resource.id },
    response: { status: index === 0 ? '200' : '201', etag: 'W/"fixture-clinical-version"' },
  }))
}

function projectionReceipt(data, type = '_batch-response') {
  return {
    submit: { status: 202 },
    poll: { status: 200, body: { body: { resourceType: 'Bundle', type, data } } },
  }
}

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
  const projected = projectionReceipt(acceptedProjectionReceipts())
  const { calls, operations } = setup([receipt({ resource: source }), projected, projected])

  assert.deepEqual(await operations.readActiveSource(encounterReference), source)
  await operations.projectAccepted(acceptedProjection, transfer.communicationIdentifier)
  await operations.projectAccepted(acceptedProjection, transfer.communicationIdentifier)

  assert.match(calls[0].submit, /organization\/org\.hl7\.fhir\.r5\/Encounter\/_search$/u)
  assert.equal(calls[0].poll, calls[0].submit + '-response')
  assert.equal(calls[0].message.body.data[0].resource.meta.claims[EncounterClaim.Identifier], 'urn:uuid:' + example.resourceUuid)
  assert.match(calls[1].submit, /organization\/org\.hl7\.fhir\.api\/Communication\/_batch$/u)
  assert.equal(calls[1].poll, calls[1].submit + '-response')
  assert.deepEqual(calls[1].message.body, acceptedProjection)
  assert.equal(calls[1].message.thid, calls[2].message.thid)
})

test('rejects a wrong source, inactive source and incomplete projection result', async () => {
  const { calls, operations } = setup([
    receipt({ resource: { ...source, id: example.wearableUuid } }),
    receipt({ resource: { ...source, meta: { claims: { [EncounterClaim.Status]: EncounterStatusR5.Completed } } } }),
    receipt(),
    { submit: { status: 202 }, poll: { status: 202, body: { data: [{ response: { status: '200' } }] } } },
  ])
  await assert.rejects(operations.readActiveSource('Encounter/../foreign'), /resource_reference_invalid/u)
  await assert.rejects(operations.projectAccepted(acceptedProjection, 'urn:uuid:' + example.wearableUuid), /projection_invalid/u)
  assert.equal(calls.length, 0)
  await assert.rejects(operations.readActiveSource(encounterReference), { message: 'source_encounter_not_found', status: 404 })
  await assert.rejects(operations.readActiveSource(encounterReference), { message: 'source_encounter_not_active', status: 409 })
  await assert.rejects(operations.projectAccepted(acceptedProjection, transfer.communicationIdentifier), { message: 'encounter_handover_projection_failed', status: 502 })
  await assert.rejects(operations.projectAccepted(acceptedProjection, transfer.communicationIdentifier), { message: 'encounter_handover_projection_failed', status: 502 })
})

test('accepts the exact four Gateway write receipts for the completed handover projection', async () => {
  const completed = acceptedProjectionReceipts()
  const { calls, operations } = setup([projectionReceipt(completed)])
  await operations.projectAccepted(acceptedProjection, transfer.communicationIdentifier)
  assert.equal(calls.length, 1)
  assert.equal(calls[0].poll, calls[0].submit + '-response')
  assert.deepEqual(calls[0].message.body, acceptedProjection)
})

test('refuses to mark projection complete when any submitted write lacks its exact successful receipt', async t => {
  const [source, sourceHistory, destination, destinationHistory] = acceptedProjectionReceipts()
  const completed = [source, sourceHistory, destination, destinationHistory]
  const scenarios = [
    ['outer Communication only', [{
      id: transfer.communicationIdentifier.replace(/^urn:uuid:/u, ''), response: { status: '200' },
    }]],
    ['a missing write', completed.slice(0, -1)],
    ['an extra write', [...completed, { ...source, id: example.wearableUuid }]],
    ['a duplicate write replacing a missing write', [source, sourceHistory, destination, destination]],
    ['a mismatched inner resource ID', [source, sourceHistory, destination, {
      ...destinationHistory, resource: { ...destinationHistory.resource, id: example.wearableUuid },
    }]],
    ['a mismatched inner resource type', [source, sourceHistory, destination, {
      ...destinationHistory, resource: { ...destinationHistory.resource, resourceType: 'Encounter' },
    }]],
    ['a failed write', [source, sourceHistory, destination, {
      ...destinationHistory, response: { status: '403' },
    }]],
    ['a non-terminal write', [source, sourceHistory, destination, {
      ...destinationHistory, response: { status: '202' },
    }]],
    ['a successful status with an error outcome', [source, sourceHistory, destination, {
      ...destinationHistory, response: { status: '200', outcome: { issue: [{ severity: 'error', code: 'processing' }] } },
    }]],
  ]
  for (const [name, data] of scenarios) {
    await t.test(name, async () => {
      const { operations } = setup([projectionReceipt(data)])
      await assert.rejects(operations.projectAccepted(acceptedProjection, transfer.communicationIdentifier), {
        message: 'encounter_handover_projection_failed', status: 502,
      })
    })
  }
})

test('requires a terminal write batch response rather than a search result with matching resource IDs', async () => {
  const { operations } = setup([projectionReceipt(acceptedProjectionReceipts(), 'searchset')])
  await assert.rejects(operations.projectAccepted(acceptedProjection, transfer.communicationIdentifier), {
    message: 'encounter_handover_projection_failed', status: 502,
  })
})

test('does not submit an attachment-free Communication as an accepted handover', async () => {
  const { calls, operations } = setup([])
  await assert.rejects(operations.projectAccepted({
    resourceType: 'Bundle', type: 'batch', data: [{ resource: {
      resourceType: 'Communication',
      meta: { claims: { [CommunicationClaim.Identifier]: transfer.communicationIdentifier } },
    } }],
  }, transfer.communicationIdentifier), TypeError)
  assert.equal(calls.length, 0)
})
