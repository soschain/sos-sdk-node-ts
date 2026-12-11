import { createHash } from 'node:crypto'
import { IssueType, ObservationStatuses } from 'fhir-data-utils-ts'
import { ManagerError } from 'sos-sdk-core-ts/manager-error'
import {
  createPatientDeviceObservationWithdrawal, type PatientDeviceObservationState,
  type PatientDeviceObservationWithdrawalReceipt, type PatientDeviceObservationWithdrawalRequest,
  type PatientDeviceObservationWithdrawalTransaction,
} from 'sos-sdk-core-ts/patient-device-observation-withdrawal'
import type { ServerProfileSealer } from 'sos-sdk-core-ts/profile-sealer'
import type { IVaultRepository } from 'sos-sdk-core-ts/vault-repository'
import type { TransactionalVaultRepository } from './transactional-vault.js'

type Options = Readonly<{
  vault: TransactionalVaultRepository;
  sealer: ServerProfileSealer;
  scopeKey: string;
  readSource(transaction: IVaultRepository, subjectReference: string, id: string): Promise<PatientDeviceObservationState | undefined>;
  authorize(transaction: IVaultRepository, operation: 'read' | 'withdraw', subjectReference: string, deviceReference?: string): Promise<string | undefined>;
  now?: () => Date;
}>;

const key = (...parts: string[]) => createHash('sha256').update(JSON.stringify(parts)).digest('hex')
type Marker = Readonly<{ id: string; revision: number }>;
type AuditRow = Readonly<{ id: string; sealedReceipt: string }>;

/** Preserve source data and store the provider's withdrawal decision separately. */
export function createPortalPatientDeviceObservationVault({ vault, sealer, scopeKey, readSource, authorize, now }: Options) {
  if (!scopeKey || scopeKey !== scopeKey.trim()) throw new TypeError('A device observation vault scope is required.')
  const collectionName = `portal_device_observation_${key(scopeKey)}`
  const auditKey = (id: string) => key(scopeKey, 'audit', id)
  const markerKey = (subject: string, id: string) => key(scopeKey, 'withdrawn', subject, id)
  const auditContext = (id: string) => `${collectionName}:${id}:withdrawal`
  const readMarker = (transaction: IVaultRepository, subject: string, id: string) =>
    transaction.get<Marker>(collectionName, markerKey(subject, id))

  function adapter(transaction: IVaultRepository, subject: string): PatientDeviceObservationWithdrawalTransaction {
    return {
      async read(id) {
        const source = await readSource(transaction, subject, id)
        if (!source) return undefined
        const marker = await readMarker(transaction, subject, id)
        return marker ? { ...source, status: ObservationStatuses.EnteredInError, revision: marker.revision } : source
      },
      async readReceipt(operationId) {
        const id = auditKey(operationId)
        const row = await transaction.get<AuditRow>(collectionName, id)
        if (!row) return undefined
        return JSON.parse(await sealer.unseal(row.sealedReceipt, auditContext(id))) as PatientDeviceObservationWithdrawalReceipt
      },
      async commit(receipt) {
        const id = auditKey(receipt.operationId)
        const audit = { id, sealedReceipt: await sealer.seal(JSON.stringify(receipt), auditContext(id)) }
        const rows = receipt.observations.map(({ id, previousRevision }) => ({
          id: markerKey(subject, id), revision: previousRevision + 1,
        }))
        if (!await transaction.put<AuditRow | Marker>(collectionName, [audit, ...rows])) {
          throw new Error('Could not save the device observation withdrawal.')
        }
      },
    }
  }

  return {
    collectionName,
    readWithdrawn(subject: string, observationIds: readonly string[]) {
      return vault.runTransaction(async transaction => {
        if (!await authorize(transaction, 'read', subject)) {
          throw new ManagerError('Permission to read these observations is required.', IssueType.Forbidden)
        }
        const markers = await Promise.all(observationIds.map(id => readMarker(transaction, subject, id)))
        return observationIds.filter((_, index) => Boolean(markers[index]))
      })
    },
    withdraw(input: PatientDeviceObservationWithdrawalRequest) {
      return vault.runTransaction(transaction => {
        const port = adapter(transaction, input.subjectReference)
        return createPatientDeviceObservationWithdrawal({
          transact: operation => operation(port),
          authorize: (_port, scope) => authorize(transaction, 'withdraw', scope.subjectReference, scope.deviceReference),
          now,
        }).withdraw(input)
      })
    },
  }
}
