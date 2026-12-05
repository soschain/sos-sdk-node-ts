// Flow contract: an authorized Portal withdrawal persists an encrypted audit and hides the chosen observation from a fresh read of the same patient.
import assert from 'node:assert/strict'
import test from 'node:test'
import { ObservationStatuses } from 'fhir-data-utils-ts'
import { REPOSITORY_SAFE_EXAMPLES as examples } from 'sos-data-utils-ts/repository-privacy'
import { createPortalPatientDeviceObservationVault } from '../dist/portal-patient-device-observation-vault.js'
import { createAesGcmProfileSealer } from '../dist/profile-sealer.js'
import { TransactionalMemoryVaultRepository } from '../dist/transactional-vault.js'

const subject = examples.subjectCardProviders.animalIndexDid
const device = `urn:uuid:${examples.wearableUuid}`
const sample = { id: examples.resourceUuid, subjectReference: subject, deviceReference: device, revision: 0, status: ObservationStatuses.Final, measuredAt: '2026-12-04T18:00:00Z' }
const intent = { operationId: examples.organizationScopedResources.placeUuid, subjectReference: subject, deviceReference: device, reason: 'incorrect-patient', observations: [{ id: sample.id, revision: 0 }] }

test('shares the withdrawal with a second authorized presenter while keeping the original source immutable', async () => {
  const vault = new TransactionalMemoryVaultRepository()
  const sealer = createAesGcmProfileSealer(Buffer.alloc(32, 19))
  const fixture = { vault, sealer, scopeKey: 'synthetic-device-observation-scope', readSource: async (_transaction, _subject, id) => id === sample.id ? sample : undefined }
  const personal = createPortalPatientDeviceObservationVault({ ...fixture, authorize: async () => examples.didWeb })
  const professional = createPortalPatientDeviceObservationVault({ ...fixture, authorize: async (_transaction, operation, target) =>
    operation === 'read' && target === subject ? 'Practitioner/example' : undefined })
  assert.deepEqual(await professional.readWithdrawn(subject, [sample.id]), [])
  const receipt = await personal.withdraw(intent)
  assert.deepEqual(await professional.readWithdrawn(subject, [sample.id]), [sample.id])
  assert.deepEqual(await personal.withdraw(intent), receipt)
  assert.equal(sample.status, ObservationStatuses.Final)
  await assert.rejects(professional.withdraw(intent), { status: '403' })
  await assert.rejects(professional.readWithdrawn(examples.subjectCardProviders.humanIndexDid, [sample.id]), { status: '403' })
  const rows = await vault.query(personal.collectionName, {})
  assert.equal(rows.length, 2)
  assert.ok(rows.some(row => typeof row.sealedReceipt === 'string'))
  for (const value of [subject, device, sample.id, examples.didWeb, intent.reason]) {
    assert.equal(JSON.stringify(rows).includes(value), false)
  }
})
