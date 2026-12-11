// Flow contract: Personal and Professional use one encrypted, transactional Demo directory for the same patient and device.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy'
import { TransactionalMemoryVaultRepository } from '../dist/transactional-vault.js'
import { createAesGcmProfileSealer } from '../dist/profile-sealer.js'
import { createPortalPatientDeviceVault } from '../dist/portal-patient-device-vault.js'
import { PortalDemoExchange, PortalDemoExchangeClient, createPortalDemoExchangeHandler } from '../dist/portal-demo-exchange.js'
import { buildDemoWorkspaceScope } from 'sos-data-utils-ts/demo-workspace-scope'

test('persists both presenters’ operations, denies revoked writes and protects identifiers at rest', async () => {
  const vault = new TransactionalMemoryVaultRepository()
  const sealer = createAesGcmProfileSealer(Buffer.alloc(32, 39))
  const authority = { subjectDid: example.subjectCardProviders.animalIndexDid, kind: 'animal', expiresAt: Date.now() + 60_000 }
  const deviceReference = `urn:uuid:${example.wearableUuid}`
  const associationId = example.resourceUuid
  const listDevices = async () => [{ deviceReference, name: 'Care monitor' }]
  let professionalCanWrite = true
  const actions = []
  const options = { vault, sealer, scopeKey: example.tenantId, listDevices }
  const personal = () => createPortalPatientDeviceVault({ ...options, authorize: async () => authority })
  const professional = createPortalPatientDeviceVault({ ...options, authorize: async (_transaction, action) => {
    actions.push(action)
    return professionalCanWrite || action === 'list' ? authority : undefined
  } })
  const allocate = { kind: 'associate', associationId, deviceReference }
  const release = { kind: 'disassociate', associationId, deviceReference }
  assert.deepEqual(await personal().execute({ kind: 'available' }), { available: await listDevices() })
  const { association } = await personal().execute(allocate)
  assert.deepEqual(await professional.execute({ kind: 'list' }), { associated: [association] })
  assert.deepEqual(await professional.execute({ kind: 'available' }), { available: [] })
  professionalCanWrite = false
  await assert.rejects(professional.execute(release), { code: 'forbidden' })
  assert.deepEqual(await personal().execute({ kind: 'list' }), { associated: [association] })
  professionalCanWrite = true
  await professional.execute(release)
  assert.deepEqual(await personal().execute({ kind: 'list' }), { associated: [] })
  assert.deepEqual(await personal().execute({ kind: 'available' }), { available: await listDevices() })
  const replacement = { ...allocate, associationId: example.organizationScopedResources.scheduleUuid }
  await professional.execute(replacement)
  assert.equal((await personal().execute({ kind: 'list' })).associated[0].associationId, replacement.associationId)
  await personal().execute({ ...release, associationId: replacement.associationId })
  assert.deepEqual(await professional.execute({ kind: 'list' }), { associated: [] })
  assert.deepEqual(actions, ['list', 'associate', 'disassociate', 'disassociate', 'associate', 'list'])
  const records = await vault.query(professional.collectionName, {})
  assert.equal(records.length, 1)
  assert.ok(records[0].sealedHistory)
  assert.equal(JSON.stringify(records).includes(authority.subjectDid), false)
  assert.equal(JSON.stringify(records).includes(deviceReference), false)
})

test('Professional uses the authenticated Demo peer to read and close the Personal assignment', async () => {
  const vault = new TransactionalMemoryVaultRepository()
  const sealer = createAesGcmProfileSealer(Buffer.alloc(32, 40))
  const scope = buildDemoWorkspaceScope({ deployment: 'test', network: 'demo', portalFamily: 'soschain', tenantId: 'demo-soschain' })
  const subjectDid = example.subjectCardProviders.humanIndexDid
  const authority = { subjectDid, kind: 'person', expiresAt: Date.now() + 60_000 }
  const deviceReference = `urn:uuid:${example.wearableUuid}`
  const associationId = example.resourceUuid
  const participant = { actorIdentifier: `${example.didWeb}:professional` }
  const options = { vault, sealer, scopeKey: scope.key, listDevices: async () => [{ deviceReference }] }
  const personal = createPortalPatientDeviceVault({ ...options, authorize: async () => authority })
  const bearer = 'fixture-service-token-at-least-32-characters'
  let authorized = true
  const handler = createPortalDemoExchangeHandler({
    exchange: new PortalDemoExchange({ store: vault }), scope, bearer,
    patientDeviceProviderFactory: async input => {
      assert.equal(input.subjectIdentifier, subjectDid)
      return createPortalPatientDeviceVault({ ...options,
        authorize: async () => authorized && input.participant.actorIdentifier === participant.actorIdentifier ? authority : undefined,
      })
    },
  })
  const client = new PortalDemoExchangeClient({ baseUrl: example.httpsBaseUrl, bearer,
    fetchImpl: async (url, init) => handler(new Request(url, init)),
  })
  const { association } = await personal.execute({ kind: 'associate', associationId, deviceReference })
  assert.deepEqual(await client.patientDevices(scope, subjectDid, participant, { kind: 'list' }), { associated: [association] })
  authorized = false
  await assert.rejects(client.patientDevices(scope, subjectDid, participant, { kind: 'disassociate', associationId, deviceReference }), { status: 403 })
  authorized = true
  await client.patientDevices(scope, subjectDid, participant, { kind: 'disassociate', associationId, deviceReference })
  assert.deepEqual(await personal.execute({ kind: 'list' }), { associated: [] })
})

test('separates the registered organization catalogue from personal equipment and retains the assignment owner', async () => {
  const vault = new TransactionalMemoryVaultRepository()
  const sealer = createAesGcmProfileSealer(Buffer.alloc(32, 41))
  const authority = { subjectDid: example.subjectCardProviders.humanIndexDid, kind: 'person', expiresAt: Date.now() + 60_000 }
  const organizationEquipmentDid = `${example.didWeb}:clinic`
  const clinicDevice = `urn:uuid:${example.wearableUuid}`
  const personalDevice = `urn:uuid:${example.organizationScopedResources.placeUuid}`
  let ownerOrganizationDid = organizationEquipmentDid
  const listDevices = async () => [{ deviceReference: personalDevice }, { deviceReference: clinicDevice, ownerOrganizationDid }]
  const open = (professional) => createPortalPatientDeviceVault({ vault, sealer, scopeKey: example.tenantId, listDevices,
    authorize: async () => ({ ...authority, ...(professional && { organizationEquipmentDid }) }),
  })
  const clinicIntent = { associationId: example.resourceUuid, deviceReference: clinicDevice }
  const available = { kind: 'available' }
  assert.deepEqual((await open(false).execute(available)).available.map(device => device.deviceReference), [personalDevice])
  assert.deepEqual((await open(true).execute(available)).available.map(device => device.deviceReference), [clinicDevice])
  await assert.rejects(open(false).execute({ kind: 'associate', ...clinicIntent }), { code: 'forbidden' })
  const { association } = await open(true).execute({ kind: 'associate', ...clinicIntent })
  assert.deepEqual(await open(false).execute({ kind: 'list' }), { associated: [association] })
  ownerOrganizationDid = undefined
  await assert.rejects(open(false).execute({ kind: 'disassociate', ...clinicIntent }), { code: 'forbidden' })
  ownerOrganizationDid = organizationEquipmentDid
  assert.equal((await open(true).execute({ kind: 'disassociate', ...clinicIntent })).association.status, 'stopped')
  const directory = open(false)
  const history = await vault.runTransaction(tx => directory.readPatientHistory(tx, {kind:'person',reference:authority.subjectDid}))
  assert.equal(history.length, 1)
  assert.equal(history[0].ownerOrganizationDid, organizationEquipmentDid)
  assert.ok(history[0].effectiveUntil)
  assert.deepEqual(await vault.runTransaction(tx=>directory.readPatientHistory(tx, {
    kind:'person',reference:example.subjectCardProviders.animalIndexDid,
  })), [])
})
