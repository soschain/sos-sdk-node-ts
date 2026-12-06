import { createHash } from 'node:crypto'
import { IssueType } from 'fhir-data-utils-ts'
import { ManagerError } from 'sos-sdk-core-ts/manager-error'
import {
  PatientDeviceAssociationDirectory, isPatientDeviceAssociationId, isPatientDeviceReference,
  type PatientDeviceAssociation, type PatientDeviceAssociationStore, type PatientDeviceAssociationTarget,
} from 'sos-sdk-core-ts/patient-device-association-directory'
import type {
  PatientDeviceAssociationRecord, PatientDeviceCatalogueRecord,
} from 'sos-sdk-core-ts/patient-device-association-client'
import type { ServerProfileSealer } from 'sos-sdk-core-ts/profile-sealer'
import type { IVaultRepository } from 'sos-sdk-core-ts/vault-repository'
import type { TransactionalVaultRepository } from './transactional-vault.js'

type Change = Readonly<{ kind: 'associate' | 'disassociate'; associationId: string; deviceReference: string }>
export type PortalPatientDeviceCommand = Change | Readonly<{ kind: 'list' | 'available' | 'can-disassociate' }>
export type PortalPatientDeviceResult =
  | Readonly<{ associated: readonly PatientDeviceAssociationRecord[] }>
  | Readonly<{ available: readonly PatientDeviceCatalogueRecord[] }>
  | Readonly<{ permitted: true }>
  | Readonly<{ association: PatientDeviceAssociationRecord }>
type Authority = Readonly<{ subjectDid: string; kind: PatientDeviceAssociationTarget['kind']; expiresAt: number; organizationEquipmentDid?: string }>
type RegisteredDevice = PatientDeviceCatalogueRecord & Readonly<{ ownerOrganizationDid?: string }>
type Action = Change['kind'] | 'list'
type VaultRow = Readonly<{ id: string; sealedHistory: string; activePatient?: string }>
type Options = Readonly<{
  vault: TransactionalVaultRepository
  sealer: ServerProfileSealer
  /** Set by the owning host and shared by the authorized presenters. */
  scopeKey: string
  authorize(transaction: IVaultRepository, action: Action): Promise<Authority | undefined>
  listDevices(authority: Authority): Promise<readonly RegisteredDevice[]>
  clock?: () => Date
}>

const hash = (...values: string[]) => createHash('sha256').update(JSON.stringify(values)).digest('hex')

function commandFrom(input: unknown): PortalPatientDeviceCommand {
  if (input && typeof input === 'object' && !Array.isArray(input)) {
    const { kind, associationId, deviceReference } = input as Record<string, unknown>
    if ((kind === 'list' || kind === 'available' || kind === 'can-disassociate') && Object.keys(input).length === 1) return { kind }
    if ((kind === 'associate' || kind === 'disassociate') && Object.keys(input).length === 3
      && isPatientDeviceAssociationId(associationId) && isPatientDeviceReference(deviceReference)) {
      return { kind, associationId, deviceReference }
    }
  }
  throw new ManagerError('The patient device request is invalid.', IssueType.Invalid)
}

function associationRecord(link: PatientDeviceAssociation): PatientDeviceAssociationRecord {
  return {
    associationId: link.id, deviceReference: link.deviceReference, subjectDid: link.target.reference,
    status: link.effectiveUntil === undefined ? 'active' : 'stopped', effectiveFrom: link.effectiveFrom,
  }
}

/** Demo's BFF vault adapter for the shared lifecycle. Authority and state transition share one transaction. */
export function createPortalPatientDeviceVault({
  vault, sealer, scopeKey, authorize, listDevices, clock = () => new Date(),
}: Options) {
  if (!scopeKey || scopeKey.trim() !== scopeKey) throw new TypeError('A patient device vault scope is required.')
  const collectionName = `portal_patient_device_${hash(scopeKey)}`
  const deviceKey = (device: string) => hash(scopeKey, 'device', device)
  const patientKey = (subject: string) => hash(scopeKey, 'patient', subject)
  const context = (id: string) => `${collectionName}:${id}:history`

  async function open(row: VaultRow | undefined, reference?: string): Promise<readonly PatientDeviceAssociation[]> {
    if (!row) return []
    const state: unknown = JSON.parse(await sealer.unseal(row.sealedHistory, context(row.id)))
    if (!Array.isArray(state) || !state.length) throw new Error('Invalid stored patient device history.')
    const deviceReference = reference ?? state[0]?.deviceReference
    if (!isPatientDeviceReference(deviceReference) || deviceKey(deviceReference) !== row.id
      || state.some(link => !link || link.deviceReference !== deviceReference)) {
      throw new Error('Invalid stored patient device reference.')
    }
    return state
  }

  function adapter(transaction: IVaultRepository): PatientDeviceAssociationStore {
    return {
      async read(reference) {
        return open(await transaction.get<VaultRow>(collectionName, deviceKey(reference)), reference)
      },
      async findActive(subject) {
        const rows = await transaction.query<VaultRow>(collectionName, {
          where: [{ attribute: 'activePatient', equals: patientKey(subject) }],
        })
        const latest = await Promise.all(rows.map(async row => (await open(row)).at(-1)))
        return latest.filter((link): link is PatientDeviceAssociation =>
          link?.target.reference === subject && link.effectiveUntil === undefined)
      },
      async transact(reference, apply) {
        const id = deviceKey(reference)
        const previous = await open(await transaction.get<VaultRow>(collectionName, id), reference)
        const { state, result } = apply(previous)
        if (state !== previous) {
          const latest = state.at(-1)
          const activePatient = latest && latest.effectiveUntil === undefined ? patientKey(latest.target.reference) : undefined
          const sealedHistory = await sealer.seal(JSON.stringify(state), context(id))
          if (!await transaction.put<VaultRow>(collectionName, { id, sealedHistory, ...(activePatient && { activePatient }) })) {
            throw new Error('Could not save the patient device history.')
          }
        }
        return result
      },
    }
  }

  return {
    collectionName,
    /** Internal provider read after checking emergency authority in this transaction. */
    async readPatientHistory(transaction: IVaultRepository, target: PatientDeviceAssociationTarget) {
      const rows = await transaction.query<VaultRow>(collectionName, {})
      const histories = await Promise.all(rows.map(row => open(row)))
      return histories.flat().filter(link => link.target.reference === target.reference && link.target.kind === target.kind)
    },
    async execute(input: unknown): Promise<PortalPatientDeviceResult> {
      const command = commandFrom(input)
      const action = command.kind === 'available' ? 'associate'
        : command.kind === 'can-disassociate' ? 'disassociate' : command.kind
      return vault.runTransaction(async transaction => {
        const authority = await authorize(transaction, action)
        if (!authority?.subjectDid || !Number.isFinite(authority.expiresAt) || authority.expiresAt <= clock().getTime()
          || (authority.kind !== 'person' && authority.kind !== 'animal')) {
          throw new ManagerError('The device operation is not authorized for this patient.', IssueType.Forbidden)
        }
        if (command.kind === 'can-disassociate') return { permitted: true }
        const directory = new PatientDeviceAssociationDirectory(adapter(transaction), clock)
        const target = { kind: authority.kind, reference: authority.subjectDid }
        if (command.kind === 'list') {
          const active = await directory.listActive(target)
          return { associated: active.filter(link => !authority.organizationEquipmentDid
            || link.ownerOrganizationDid === authority.organizationEquipmentDid).map(associationRecord) }
        }
        const catalogue = (await listDevices(authority)).filter(device => device.ownerOrganizationDid === authority.organizationEquipmentDid)
        if (command.kind === 'available') {
          const assigned = await Promise.all(catalogue.map(device => directory.isAssigned(device.deviceReference)))
          return { available: catalogue.filter((_, index) => !assigned[index]) }
        }
        if (!('associationId' in command)) throw new ManagerError('The patient device request is invalid.', IssueType.Invalid)
        const device = catalogue.find(choice => choice.deviceReference === command.deviceReference)
        if (!device) {
          throw new ManagerError('The device is outside the authorized equipment catalogue.', IssueType.Forbidden)
        }
        const intent = { target, id: command.associationId, deviceReference: command.deviceReference, ownerOrganizationDid: device.ownerOrganizationDid ?? null }
        if (command.kind === 'disassociate') return { association: associationRecord(await directory.disassociateOwned(intent)) }
        return { association: associationRecord(await directory.associate(intent)) }
      })
    },
  }
}
