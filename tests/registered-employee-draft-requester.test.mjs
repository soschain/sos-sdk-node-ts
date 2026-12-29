// Flow contract: completed registered enrollment and current PIN custody bind the employee, provider, route and installation. Encrypted publication writes and reads keep the verified organization, actor and exact revision bound through the whole exchange.
import assert from 'node:assert/strict'
import {test} from 'node:test'
import {createHash} from 'node:crypto'
import {readFileSync} from 'node:fs'
import {decodeJwt} from 'jose'
import {OrganizationRegistrationWallet} from '../dist/organization-registration-wallet.js'
import * as api from '../dist/index.js'
import { CommunicationRequestClaim } from 'fhir-data-utils-ts/claims'
import { humanDonationNotificationTopics, PublicAlertOperationalClaim } from 'sos-data-utils-ts/public-notifications'
import { createHostedDidWeb } from 'sos-data-utils-ts/hosted-did'
import { getHealthcareRoleByClaim } from 'sos-data-utils-ts/healthcare-roles'
import {ActorKinds} from 'antifraud-data-utils-ts/actor-kinds'
import {buildInstitutionalPublication} from 'antifraud-data-utils-ts/institutional-publication'
import {buildAuthorityDidWeb,buildOrganizationEmployeeDidWeb} from 'antifraud-data-utils-ts/organization-identity'
import {REPOSITORY_SAFE_EXAMPLES as safe} from 'sos-data-utils-ts/repository-privacy'
import {SOSCHAIN_PERSONAL_DEMO_HOUSEHOLD} from 'sos-data-utils-ts/portal-demo-fixtures'
const collections={profiles:'synthetic-draft-profiles',walletSessions:'synthetic-draft-wallet-sessions',enrollmentGrants:'synthetic-draft-enrollment-grants'}
const seed=Buffer.alloc(32,23).toString('base64url'),token=Buffer.alloc(32,37).toString('base64url'),sessionId=createHash('sha256').update(token).digest('hex')
const now=()=>new Date('2026-01-01T00:00:00Z'),hostAuthorityDid=buildAuthorityDidWeb({authority:safe.httpsBaseUrl}),routeContext={tenantId:safe.tenantId,jurisdiction:'CA',sector:safe.sector},role='ISCO-08|2250'
// Pure synthetic wire captured outside SOS; source/module hash stays in the
// ignored oracle receipt. No frozen dependency is loaded by this test.
const providerDid=JSON.parse(readFileSync(new URL('./fixtures/employee-draft-provider-oracle.json',import.meta.url),'utf8')).providerDid
const need=()=>{assert.equal(typeof api.resolveRegisteredEmployeeDraftRequester,'function','missing owned employee draft-requester operation');return api.resolveRegisteredEmployeeDraftRequester}
async function setup(kind='phone'){
 const vault=new api.TransactionalMemoryVaultRepository(),sealer=api.createAesGcmProfileSealer(Buffer.alloc(32,7)),contact={contactKind:kind,contact:kind==='phone'?safe.phoneE164:safe.individualEmail}
 const actorDid=buildOrganizationEmployeeDidWeb({...contact,organizationDidWeb:providerDid,role}),profileId=safe.resourceUuid,ownerId='synthetic-employee-owner',clientInstanceId='synthetic-employee-installation',tenantIssuer=`urn:uuid:${safe.demoOrganizationUuids.animalCare}`
 const keys=await api.openServerProfileCustodyKeys({walletKeyDerivationId:'synthetic-draft-employee-keys',unlockedWalletSeed:seed,binding:{kind:'enrollment'}})
 const profile={id:profileId,profileId,ownerId,actorDid,profileDid:actorDid,providerDid,routeContext,actorKind:ActorKinds.OrganizationEmployee,actorMode:'member',clientId:'synthetic-employee-client',clientInstanceId,deviceDid:'synthetic-employee-client',tenantIssuer,allowedSubjectDids:[actorDid],walletKeyDerivationId:'synthetic-draft-employee-keys',publicJwks:keys.publicJwks.map(key=>({...key})),storagePublicJwk:{...keys.storagePublicJwk},confidentialStorageProfile:'confidential-pqc-v1',protectedWalletSeed:await api.protectServerProfileSecret(seed,'fixture-742619',`${profileId}:wallet-seed`,sealer),failedUnlocks:2,createdAt:'2020-01-01T00:00:00Z',updatedAt:'2020-01-01T00:00:00Z'}
 const session={id:sessionId,ownerId,profileId,sealedWalletSeed:await sealer.seal(seed,`${ownerId}:${profileId}:${sessionId}:wallet-session-seed`),expiresAt:'2099-01-01T00:00:00Z'}
 const grant={...api.createEmployeeActivationGrant({...contact,employeeDid:actorDid,employeeRoleCode:role,providerDid,routeContext,createdAt:new Date('2020-01-01T00:00:00Z'),expiresAt:new Date('2020-01-02T00:00:00Z')}),id:'synthetic-consumed-grant',tenantIssuer,accessPath:'test-network',consumedEnrollments:[{ownerId,profileId,clientInstanceId}]}
 await vault.put(collections.profiles,profile);await vault.put(collections.walletSessions,session);await vault.put(collections.enrollmentGrants,grant)
 return {vault,sealer,profile,session,grant,options:{vault,sealer,collections,hostAuthorityDid,gatewayBaseUrl:safe.httpsBaseUrl,now},input:{ownerId,profileId,profileSessionToken:token,verifiedContact:contact}}
}
test('retains the owned historical PIN envelope and public key fixture control',async()=>{
 const s=await setup();assert.equal(await api.openServerProfileSecret(s.profile.protectedWalletSeed,'fixture-742619',`${s.profile.profileId}:wallet-seed`,s.sealer),seed)
 assert.equal(s.profile.publicJwks.length,5)
})
test('projects an actual consumed phone enrollment even after its invitation expired',async()=>{
 const s=await setup(),resolve=need(),result=await resolve(s.options,s.input)
 assert.deepEqual(result,{ownerId:s.profile.ownerId,profileId:s.profile.profileId,actorDid:s.profile.actorDid,providerDid,routeContext,clientId:s.profile.clientId,clientInstanceId:s.profile.clientInstanceId,recordedRole:role})
 for(const secret of[seed,token,s.session.sealedWalletSeed])assert.equal(JSON.stringify(result).includes(secret),false)
 assert.deepEqual(await s.vault.get(collections.profiles,s.profile.id),s.profile)
 assert.deepEqual(await s.vault.get(collections.walletSessions,sessionId),s.session)
 assert.deepEqual(await s.vault.get(collections.enrollmentGrants,s.grant.id),s.grant)
})
test('retains verified-email enrollment compatibility without a synthetic phone/email conversion',async()=>{
 const s=await setup('email'),resolve=need(),result=await resolve(s.options,s.input)
 assert.equal(result.actorDid,s.profile.actorDid);assert.equal(result.recordedRole,role)
})
test('opens study custody for a completed phone enrollment and denies a revoked session before contacting the gateway',async()=>{
 const s=await setup()
 await s.vault.put(collections.profiles,{...s.profile,clinicalCreatorBinding:{kind:'professional',role,
  authorIdentifier:`urn:uuid:${safe.resourceUuid}`,actorDids:[s.profile.actorDid],dcrClientIds:[s.profile.clientId]}})
 let fetches=0
 const options={...s.options,resolveGateway:()=>({
  resolveRecipientJwk:async()=>{throw new Error('revoked_session_must_not_resolve_keys')},
  resolveGatewaySigningJwk:async()=>{throw new Error('revoked_session_must_not_resolve_keys')},
  smartTokenVerification:{algorithm:'ES384',resolveSigningJwk:async()=>{throw new Error('no_token_expected')}},
 }),fetchImpl:async()=>{fetches++;throw new Error('revoked_session_must_not_contact_gateway')}}
 const opened=await api.openRegisteredEmployeeResearchStudy(options,{...s.input,idToken:'synthetic-firebase-token'})
 const responder=await api.openRegisteredEmployeeIncidentDevice(options,{...s.input,idToken:'synthetic-firebase-token'})
 const targetContext={tenantId:`${safe.tenantId}-patient-index`,jurisdiction:'CA-BC',sector:'animal-index'}
 const patientProvider=`${hostAuthorityDid}:${targetContext.tenantId}:cds-${targetContext.jurisdiction}:v1:${targetContext.sector}`
 const patientDid=`${patientProvider}:individual:multibase:synthetic-animal-patient`
 const employee={...s.input,idToken:'synthetic-firebase-token'}
 const patientAccess=await api.openRegisteredEmployeePatientDeviceAccess({...options,resolveGateway:(did,route)=>{
  assert.equal(did,patientProvider)
  assert.deepEqual(route,targetContext)
  return options.resolveGateway()
 }},employee,patientDid)
 assert.deepEqual(patientAccess.routeContext,targetContext)
 await assert.rejects(api.openRegisteredEmployeePatientDeviceAccess(options,employee,
  'did:web:unconfigured.example:tenant:cds-CA-BC:v1:animal-index:individual:multibase:synthetic'))
 assert.deepEqual(opened.profile,{actorDid:s.profile.actorDid,routeContext})
 assert.equal(opened.invitationRecipient(),`PractitionerRole/${safe.resourceUuid}`)
 assert.equal(JSON.stringify(opened).includes(seed),false)
 await s.vault.delete(collections.walletSessions,s.session.id)
 await assert.rejects(opened.requestStudyAccess(safe.resourceUuid),api.RegisteredEmployeeDraftRequesterDeniedError)
 await assert.rejects(opened.readStudyInvitationCommunications(),api.RegisteredEmployeeDraftRequesterDeniedError)
 await assert.rejects(responder.readIncidentHeartRate({
  subjectDid:`${safe.didWeb}:individual:sample-patient`,incidentId:'synthetic-incident',
 }),api.RegisteredEmployeeDraftRequesterDeniedError)
 await assert.rejects(patientAccess.requestAccess('associate'),api.RegisteredEmployeeDraftRequesterDeniedError)
 assert.equal(fetches,0)
})
test('binds public notification writes to the registered employee and refuses a changed PIN session', async () => {
 const s = await setup()
 const occupation = getHealthcareRoleByClaim(role)
 assert.ok(occupation)
 const clinicalRole = `${occupation.codingSystem}|${occupation.code}`
 const practitionerRole = `PractitionerRole/${safe.resourceUuid}`
 await s.vault.put(collections.profiles, { ...s.profile, clinicalCreatorBinding: {
  kind: 'professional', role: clinicalRole, authorIdentifier: `urn:uuid:${safe.resourceUuid}`,
  actorDids: [s.profile.actorDid], dcrClientIds: [s.profile.clientId],
 } })
 const context = { profile: { profileId: 'synthetic-publisher-gateway' }, runtime: { runtimeId: 'synthetic-publisher-gateway', runtimeType: 'backend-service' } }
 const gateway = new OrganizationRegistrationWallet({ resolveRecipientJwk: async () => { throw new Error('unexpected reply') } })
 await gateway.provisionCommunicationKeys(context, seed)
 const keys = gateway.getPublicJwks(context)
 const seen = []
 const opened = await api.openRegisteredEmployeePublicNotifications({
  ...s.options,
  resolveGateway: () => ({
   resolveRecipientJwk: async () => keys.encryption,
   resolveGatewaySigningJwk: async () => keys.signing,
   smartTokenVerification: { algorithm: 'ES384', resolveSigningJwk: async () => { throw new Error('unexpected SMART grant') } },
  }),
  fetchImpl: async (url, init) => {
   seen.push({ url, message: (await gateway.unpackWithContext(new URLSearchParams(init.body).get('request'), { context })).content })
   return new Response(null, { status: 403 })
  },
 }, { ...s.input, idToken: 'synthetic-firebase-token' })
 assert.deepEqual(opened.profile, { providerDid, routeContext })
 assert.equal(opened.practitionerRoleReference, practitionerRole)
 const entry = {
  id: safe.resourceUuid,
  claims: { 'DocumentReference.author': practitionerRole },
 }
 await assert.rejects(opened.writeDocument({ ...entry, claims: { 'DocumentReference.author': `PractitionerRole/${safe.wearableUuid}` } }),
  api.RegisteredEmployeeDraftRequesterDeniedError)
 assert.equal(seen.length, 0)
 await assert.rejects(opened.writeDocument(entry), { status: 403 })
 assert.equal(new URL(seen[0].url).pathname, `/${routeContext.tenantId}/cds-${routeContext.jurisdiction}/v1/${routeContext.sector}/organization/org.hl7.fhir.r5/DocumentReference/_batch`)
 assert.equal(seen[0].message.iss, s.profile.actorDid)
 assert.equal(seen[0].message.aud, providerDid)
 assert.equal(seen[0].message.client_id, s.profile.clientId)
 assert.deepEqual(seen[0].message.body.data[0].resource.meta.claims, entry.claims)
 await s.vault.delete(collections.walletSessions, s.session.id)
 await assert.rejects(opened.writeDocument(entry), api.RegisteredEmployeeDraftRequesterDeniedError)
 assert.equal(seen.length, 1)
})

test('withdraws the exact registered notice from its signed current claims and weak ETag', async () => {
 const s = await setup()
 const route = {...routeContext, jurisdiction: 'CA-BC', sector: 'health-care'}
 const tenantDid = createHostedDidWeb(hostAuthorityDid, route.tenantId, {...route, version: 'v1'})
 const actorDid = buildOrganizationEmployeeDidWeb({...s.input.verifiedContact, organizationDidWeb: tenantDid, role})
 const practitionerRole = `PractitionerRole/${safe.resourceUuid}`
 const custodyBinding = {kind: 'professional', role, authorIdentifier: `urn:uuid:${safe.resourceUuid}`,
  actorDids: [actorDid], dcrClientIds: [s.profile.clientId]}
 await s.vault.put(collections.profiles, {...s.profile, actorDid, profileDid: actorDid, providerDid: tenantDid,
  routeContext: route, clinicalCreatorBinding: custodyBinding})
 await s.vault.put(collections.enrollmentGrants, {...s.grant, employeeDid: actorDid, providerDid: tenantDid, routeContext: route})

 const context = {profile: {profileId: 'synthetic-gateway'}, runtime: {runtimeId: 'synthetic-gateway', runtimeType: 'backend-service'}}
 const recipientKey = s.profile.publicJwks.find(key => key.kty === 'OKP' && key.crv === 'ML-KEM-768')
 assert.ok(recipientKey)
 const gateway = new OrganizationRegistrationWallet({resolveRecipientJwk: async () => recipientKey})
 await gateway.provisionCommunicationKeys(context, seed)
 const keys = gateway.getPublicJwks(context)
 const datasetName = humanDonationNotificationTopics(route.jurisdiction).find(topic => topic.label === 'Plasma').datasetName
 const original = {
  [PublicAlertOperationalClaim.DatasetName]: [datasetName],
  [CommunicationRequestClaim.Identifier]: [`urn:uuid:${safe.wearableUuid}`],
  [CommunicationRequestClaim.Requester]: [practitionerRole],
  [CommunicationRequestClaim.InformationProvider]: [`Organization/${route.tenantId}`],
  [CommunicationRequestClaim.Status]: ['active'],
  [CommunicationRequestClaim.Note]: ['Plasma appointments available'],
  [CommunicationRequestClaim.AuthoredOn]: ['2030-01-01T00:00:00.000Z'],
  [CommunicationRequestClaim.OccurrencePeriodEnd]: ['2030-01-02T00:00:00.000Z'],
  'CommunicationRequest.meta.versionId': ['zActiveNoticeRevision'],
 }
 const resource = {resourceType: 'CommunicationRequest', id: safe.wearableUuid, meta: {claims: original}}
 const seen = []
 let pending
 let substituteHistory = false
 const opened = await api.openRegisteredEmployeePublicNotifications({
  ...s.options,
  resolveGateway: () => ({
   resolveRecipientJwk: async () => keys.encryption,
   resolveGatewaySigningJwk: async () => keys.signing,
   smartTokenVerification: {algorithm: 'ES384', resolveSigningJwk: async () => {throw new Error('unexpected SMART grant')}},
  }),
  fetchImpl: async (url, init) => {
   const path = new URL(url).pathname
   const {content: message} = await gateway.unpackWithContext(new URLSearchParams(init.body).get('request'), {context})
   assert.equal(message.iss, actorDid)
   assert.equal(message.client_id, s.profile.clientId)
   if (!path.endsWith('-response')) {
    pending = {path, message}
    seen.push(pending)
    return Response.json({}, {status: 202})
   }
   assert.equal(message.thid, pending.message.thid)
   const searchStatus = pending.message.body.data[0].resource.meta.claims[CommunicationRequestClaim.Status]
   const next = pending.path.endsWith('_search') && searchStatus !== 'revoked' ? resource : {...resource, meta: {claims: {
    ...original, [CommunicationRequestClaim.Status]: ['revoked'], 'CommunicationRequest.meta.versionId': ['zWithdrawnNoticeRevision'],
   }}}
   const archive = pending.message.body.publicNoticeHistory
   const historyBody = archive ? {
    publicNoticeHistory: {hasUnarchivedHistory: false},
    data: [{
     resource: {...resource, meta: {claims: {...original,
      [CommunicationRequestClaim.Requester]: [substituteHistory ? `PractitionerRole/${safe.wearableUuid}` : practitionerRole],
      [CommunicationRequestClaim.Status]: ['revoked'], 'CommunicationRequest.meta.versionId': ['zWithdrawnNoticeRevision'],
     }}},
     meta: {publicNoticeRevision: {sequence: 1, recordedAt: '2030-01-01T00:02:00.000Z', publicationSecond: 1893456000}},
     response: {status: '200'},
    }],
   } : undefined
   const response = await gateway.packForRecipientWithContext({
    iss: tenantDid, aud: actorDid, thid: message.thid, body: historyBody ?? {data: [{resource: next, response: {status: '200'}}]},
   }, actorDid, {context})
   return Response.json({response})
  },
 }, {...s.input, idToken: 'synthetic-firebase-token'})
 assert.deepEqual(await opened.listPublicNotifications(datasetName), [{
  id: safe.wearableUuid, datasetName, subject: 'Plasma appointments available', status: 'active',
  publishedAt: '2030-01-01T00:00:00.000Z', validUntil: '2030-01-02T00:00:00.000Z',
 }])
 assert.deepEqual(await opened.withdrawPublicNotification({id: safe.wearableUuid, datasetName}), {
  id: safe.wearableUuid, status: 'revoked',
 })
 assert.equal(seen.length, 3)
 const query = seen[1].message.body.data[0].resource.meta.claims
 assert.deepEqual(query, {
  [PublicAlertOperationalClaim.DatasetName]: datasetName, [CommunicationRequestClaim.Requester]: practitionerRole,
  [CommunicationRequestClaim.Identifier]: `urn:uuid:${safe.wearableUuid}`,
 })
 const submitted = seen[2].message.body.data[0]
 assert.deepEqual(submitted.request, {method: 'PUT', url: `CommunicationRequest/${safe.wearableUuid}`, ifMatch: 'W/"zActiveNoticeRevision"'})
 assert.deepEqual(submitted.resource.meta.claims, {...original, [CommunicationRequestClaim.Status]: ['revoked']})
 const history = await opened.listPublicNotificationHistory({id: safe.wearableUuid, datasetName, beforeSequence: 2})
 assert.deepEqual(history, {
  revisions: [{
   id: safe.wearableUuid, datasetName, subject: 'Plasma appointments available', status: 'revoked',
   publishedAt: '2030-01-01T00:00:00.000Z', validUntil: '2030-01-02T00:00:00.000Z',
   sequence: 1, recordedAt: '2030-01-01T00:02:00.000Z', publicationSecond: 1893456000,
   versionId: 'zWithdrawnNoticeRevision', requester: practitionerRole,
  }],
  hasUnarchivedHistory: false,
 })
 const historyQuery = seen[3].message.body
 assert.deepEqual(historyQuery.publicNoticeHistory, {beforeSequence: 2})
 assert.equal(historyQuery.data[0].resource.id, safe.wearableUuid)
 assert.deepEqual(historyQuery.data[0].resource.meta.claims, {
  [PublicAlertOperationalClaim.DatasetName]: datasetName, [CommunicationRequestClaim.Requester]: practitionerRole,
 })
 await assert.rejects(opened.listPublicNotificationHistory({id: safe.wearableUuid, datasetName, beforeSequence: '2'}), {status: 403})
 assert.equal(seen.length, 4)
 substituteHistory = true
 await assert.rejects(opened.listPublicNotificationHistory({id: safe.wearableUuid, datasetName}), {status: 502})
 const [archived] = await opened.listPublicNotifications(datasetName, 'revoked')
 assert.equal(archived.status, 'revoked')
 assert.equal(seen.at(-1).message.body.data[0].resource.meta.claims[CommunicationRequestClaim.Status], 'revoked')

})

test('moves private organization revisions through signed custody and checks returned scope and exact identity', async () => {
 const s = await setup()
 const actor = `PractitionerRole/${s.profile.id}`
 await s.vault.put(collections.profiles, {...s.profile, clinicalCreatorBinding:{
  kind:'professional', role, authorIdentifier:`urn:uuid:${s.profile.id}`,
  actorDids:[s.profile.actorDid], dcrClientIds:[s.profile.clientId],
 }})
 const context = {profile:{profileId:'synthetic-private-gateway'}, runtime:{runtimeId:'synthetic-private-gateway', runtimeType:'backend-service'}}
 const recipientKey = s.profile.publicJwks.find(key => key.kty === 'OKP' && key.crv === 'ML-KEM-768')
 assert.ok(recipientKey)
 const peer = new OrganizationRegistrationWallet({resolveRecipientJwk:async () => recipientKey})
 await peer.provisionCommunicationKeys(context, seed)
 const keys = peer.getPublicJwks(context)
 const scope = {
  publisher:providerDid, organization:`urn:org:tax:${safe.organizationBusinessNumber}`,
  jurisdiction:routeContext.jurisdiction, sector:routeContext.sector,
 }
 const draft = {
  id:safe.wearableUuid, version:'private-revision-one', action:'publish', topic:'office-notices',
  title:'Staff rota', text:'Review the schedule.', publishedAt:now().toISOString(), changedAt:now().toISOString(),
  recipients:[actor],
 }
 const {recipients, ...notice} = draft
 const normalized = {...notice, ...scope, actor, audience:{type:'organization', recipients}}
 const seen = []
 let pending
 let substitute
 const opened = await api.openRegisteredEmployeePublicNotifications({...s.options,
  resolveGateway:()=>({
   resolveRecipientJwk:async()=>keys.encryption, resolveGatewaySigningJwk:async()=>keys.signing,
   smartTokenVerification:{algorithm:'ES384', resolveSigningJwk:async()=>{throw new Error('unexpected SMART grant')}},
  }),
  fetchImpl:async(url, init)=>{
   const path = new URL(url).pathname
   const {content:message} = await peer.unpackWithContext(new URLSearchParams(init.body).get('request'), {context})
   if (!path.endsWith('-response')) {
    assert.equal(message.iss, s.profile.actorDid)
    assert.equal(message.client_id, s.profile.clientId)
    assert.deepEqual(Object.keys(message.body), ['organizationPublication'])
    pending = {path, message}
    seen.push(pending)
    return new Response(null, {status:202})
   }
   assert.equal(message.thid, pending.message.thid)
   const operation = pending.message.body.organizationPublication
   const outcome = operation.scope ? {scope:substitute === 'coverage' ? {...scope, jurisdiction:'ES-MD'} : scope}
    : operation.document ? {id:draft.id, version:substitute === 'receipt' ? 'wrong-version' : draft.version, status:'created'}
    : {document:buildInstitutionalPublication({...normalized, ...(substitute === 'organization'
     ? {organization:'urn:org:tax:another'} : substitute === 'version' ? {version:'wrong-version'} : {})})}
   const response = await peer.packForRecipientWithContext({
    iss:providerDid, aud:s.profile.actorDid, thid:message.thid, body:{organizationPublication:outcome},
   }, s.profile.actorDid, {context})
   return Response.json({response})
  },
 }, {...s.input, idToken:'synthetic-firebase-token'})
 assert.deepEqual(await opened.writeOrganizationPublication(draft), {id:draft.id, version:draft.version, status:'created'})
 assert.ok(seen[0].path.endsWith('/CommunicationRequest/_search'))
 assert.ok(seen[1].path.endsWith('/CommunicationRequest/_batch'))
 assert.deepEqual(seen[1].message.body.organizationPublication.document, buildInstitutionalPublication(normalized))
 const selected = {id:draft.id, version:draft.version}
 assert.deepEqual(await opened.readOrganizationPublication(selected), normalized)
 assert.deepEqual(seen.at(-1).message.body.organizationPublication, selected)
 for (const category of ['organization', 'version', 'coverage']) {
  substitute = category
  await assert.rejects(opened.readOrganizationPublication(selected), {status:502})
 }
 substitute = 'receipt'
 await assert.rejects(opened.writeOrganizationPublication(draft), {status:502})
 await s.vault.delete(collections.walletSessions, s.session.id)
 const requests = seen.length
 await assert.rejects(opened.readOrganizationPublication(selected), api.RegisteredEmployeeDraftRequesterDeniedError)
 assert.equal(seen.length, requests)
})

test('admits the completed organization under its configured enrollment host without a lookup-directory tenant entry',async()=>{
 const s=await setup(),resolve=need()
 const result=await resolve({vault:s.vault,sealer:s.sealer,collections,hostAuthorityDid,gatewayBaseUrl:safe.httpsBaseUrl,now},s.input)
 assert.equal(result.recordedRole,role);assert.equal(result.profileId,s.profile.profileId)
})
test('routes a patient device grant only to the exact configured foreign index and keeps workforce custody local', async () => {
 const { options, input, vault, profile } = await setup()
 const remoteOrigin = 'https://index.' + new URL(safe.httpsBaseUrl).hostname
 const remoteAuthority = buildAuthorityDidWeb({ authority: remoteOrigin })
 const route = { tenantId: safe.tenantId, jurisdiction: 'CA-BC', sector: 'animal-care' }
 const remoteProvider = `${remoteAuthority}:${route.tenantId}:cds-${route.jurisdiction}:v1:${route.sector}`
 const patient = remoteProvider + ':individual:multibase:synthetic-animal-patient'
 const employee = { ...input, idToken: 'synthetic-firebase-token' }
 const contact = []
 const gatewayContext = { profile: { profileId: 'synthetic-index' }, runtime: { runtimeId: 'synthetic-index-service', runtimeType: 'backend-service' } }
 const gateway = new OrganizationRegistrationWallet({ resolveRecipientJwk: async () => { throw new Error('unexpected_reply') } })
 await gateway.provisionCommunicationKeys(gatewayContext, seed)
 const gatewayKeys = gateway.getPublicJwks(gatewayContext)
 const requests = []
 const trusted = {
  ...options,
  patientIndexGateways: [{ baseUrl: remoteOrigin, ...route }],
  resolveGateway(did, context, baseUrl) {
   contact.push({ did, context, baseUrl })
   return {
    resolveRecipientJwk: async () => gatewayKeys.encryption,
    resolveGatewaySigningJwk: async () => gatewayKeys.signing,
    smartTokenVerification: { algorithm: 'ES384', resolveSigningJwk: async () => { throw new Error('stop_before_network') } },
   }
  },
  fetchImpl: async (url, init) => {
   const message = (await gateway.unpackWithContext(new URLSearchParams(init.body).get('request'), { context: gatewayContext })).content
   requests.push({ url: String(url), message, redirect: init.redirect })
   return new Response(null, { status: 403 })
  },
 }
 const opened = await api.openRegisteredEmployeePatientDeviceAccess(trusted, employee, patient)
 assert.equal(opened.gatewayBaseUrl, remoteOrigin)
 assert.deepEqual(contact, [{ did: remoteProvider, context: route, baseUrl: remoteOrigin }])
 await assert.rejects(api.openRegisteredEmployeePatientDeviceAccess(trusted, employee,
  patient.replace(':cds-CA-BC:', ':cds-CA-ON:')), api.RegisteredEmployeeDraftRequesterDeniedError)
 await assert.rejects(api.openRegisteredEmployeePatientDeviceAccess({
  ...trusted, patientIndexGateways: [{ baseUrl: remoteOrigin + '/gateway', ...route }],
 }, employee, patient), api.RegisteredEmployeeDraftRequesterDeniedError)
 assert.equal(contact.length, 1)
 await assert.rejects(opened.requestClinicalAssignment('associate'), { status: 403 })
 const [request] = requests
 assert.equal(new URL(request.url).origin, remoteOrigin)
 assert.equal(request.redirect, 'error')
 assert.equal(decodeJwt(request.message.body.client_assertion).aud, request.url)
 assert.equal(decodeJwt(request.message.body.vp_token).aud, remoteProvider)
 assert.equal(request.message.body.sub, profile.actorDid)
 const printedCard = SOSCHAIN_PERSONAL_DEMO_HOUSEHOLD.find(card => card.subjectKind === 'animal').uhcId
 await assert.rejects(api.openRegisteredEmployeePatientDeviceAccess(trusted, employee, printedCard), api.RegisteredEmployeeDraftRequesterDeniedError)
 await assert.rejects(api.openRegisteredEmployeePatientDeviceAccess(trusted, employee, printedCard,
  remoteProvider.replace(':cds-CA-BC:', ':cds-CA-ON:')), api.RegisteredEmployeeDraftRequesterDeniedError)
 const scanned = await api.openRegisteredEmployeePatientDeviceAccess(trusted, employee, printedCard, remoteProvider)
 assert.equal(scanned.gatewayBaseUrl, remoteOrigin)
 await assert.rejects(scanned.requestClinicalAssignment('associate'), { status: 403 })
 assert.equal(new URL(requests[1].url).origin, remoteOrigin)
 assert.equal(new URLSearchParams(requests[1].message.body.scope.split('?')[1]).get('subject'), printedCard)
 await vault.delete(collections.profiles, profile.id)
 await assert.rejects(opened.requestClinicalAssignment('associate'), api.RegisteredEmployeeDraftRequesterDeniedError)
 assert.equal(requests.length, 2)
})
test('does not turn an unconsumed invitation into employee authority',async()=>{
 const s=await setup(),resolve=need(),{consumedEnrollments:_consumed,...pending}=s.grant
 await s.vault.put(collections.enrollmentGrants,pending);await assert.rejects(resolve(s.options,s.input))
})
test('rejects wrong owner/contact/host and controller substitution before unsealing',async()=>{
 const s=await setup(),resolve=need();let unseals=0
 const options={...s.options,sealer:{seal:s.sealer.seal,unseal:async(...args)=>{unseals++;return s.sealer.unseal(...args)}}}
 await assert.rejects(resolve(options,{...s.input,ownerId:'synthetic-other-owner'}))
 await assert.rejects(resolve(options,{...s.input,verifiedContact:{contactKind:'phone',contact:safe.firstContactPhoneE164}}))
 await assert.rejects(resolve({...options,hostAuthorityDid:safe.subjectCardProviders.humanIndexDid},s.input))
 await s.vault.put(collections.profiles,{...s.profile,actorKind:ActorKinds.OrganizationController,actorMode:'controller'})
 await assert.rejects(resolve(options,s.input));assert.equal(unseals,0)
})
test('rejects current session expiry, revision mismatch and profile lock independently of invitation dates',async()=>{
 const s=await setup(),resolve=need()
 for(const patch of[{expiresAt:'2025-01-01T00:00:00Z'},{credentialRevision:1}]){await s.vault.put(collections.walletSessions,{...s.session,...patch});await assert.rejects(resolve(s.options,s.input))}
 await s.vault.put(collections.walletSessions,s.session);await s.vault.put(collections.profiles,{...s.profile,lockedUntil:'2099-01-01T00:00:00Z'})
 await assert.rejects(resolve(s.options,s.input))
})
test('requires one exact consumed owner/profile/installation tuple and refuses ambiguous grants',async()=>{
 const s=await setup(),resolve=need()
 for(const field of['ownerId','profileId','clientInstanceId']){await s.vault.put(collections.enrollmentGrants,{...s.grant,consumedEnrollments:[{...s.grant.consumedEnrollments[0],[field]:'synthetic-other'}]});await assert.rejects(resolve(s.options,s.input))}
 await s.vault.put(collections.enrollmentGrants,s.grant);await s.vault.put(collections.enrollmentGrants,{...s.grant,id:'synthetic-duplicate-consumed-grant'})
 await assert.rejects(resolve(s.options,s.input))
})
test('binds recorded role, provider, route and tenant issuer to the actual registered actor',async()=>{
 const s=await setup(),resolve=need()
 for(const patch of[{employeeRoleCode:'ISCO-08|5412'},{providerDid:safe.didWeb},{routeContext:{...routeContext,sector:'public-safety'}},{tenantIssuer:'synthetic-other-issuer'}]){
  await s.vault.put(collections.enrollmentGrants,{...s.grant,...patch});await assert.rejects(resolve(s.options,s.input))
 }
})
test('requires nonempty persisted issuer strings even when both records omit or empty them',async()=>{
 const s=await setup(),resolve=need();let unseals=0
 const options={...s.options,sealer:{seal:s.sealer.seal,unseal:async(...args)=>{unseals++;return s.sealer.unseal(...args)}}}
 const {tenantIssuer:_profileIssuer,...profile}=s.profile,{tenantIssuer:_grantIssuer,...grant}=s.grant
 for(const issuer of[undefined,'',' ',null,0,false]){
  await s.vault.put(collections.profiles,issuer===undefined?profile:{...profile,tenantIssuer:issuer})
  await s.vault.put(collections.enrollmentGrants,issuer===undefined?grant:{...grant,tenantIssuer:issuer})
  await assert.rejects(resolve(options,s.input),api.RegisteredEmployeeDraftRequesterDeniedError)
 }
 assert.equal(unseals,0)
})

test('verifies full registered custody rather than matching only one public kid',async()=>{
 const s=await setup(),resolve=need()
 await s.vault.put(collections.profiles,{...s.profile,publicJwks:s.profile.publicJwks.map(key=>key.alg==='ES384'?{...key,x:'synthetic-changed-public-material'}:key)})
 await assert.rejects(resolve(s.options,s.input))
})
test('rejects profile, session and consumed-evidence races across the real host unseal',async()=>{
 const s=await setup(),resolve=need()
 for(const target of['profile','session','grant']){
  await s.vault.put(collections.profiles,s.profile);await s.vault.put(collections.walletSessions,s.session);await s.vault.put(collections.enrollmentGrants,s.grant)
  const sealer={seal:s.sealer.seal,unseal:async(...args)=>{const clear=await s.sealer.unseal(...args);if(target==='profile')await s.vault.put(collections.profiles,{...s.profile,credentialRevision:1});else if(target==='session')await s.vault.delete(collections.walletSessions,sessionId);else await s.vault.put(collections.enrollmentGrants,{...s.grant,consumedEnrollments:[]});return clear}}
  await assert.rejects(resolve({...s.options,sealer},s.input))
 }
})
test('does not mask a host key outage as a credential denial or reset PIN counters',async()=>{
 const s=await setup(),resolve=need(),outage=new Error('synthetic_host_key_unavailable')
 await assert.rejects(resolve({...s.options,sealer:{seal:s.sealer.seal,unseal:async()=>{throw outage}}},s.input),error=>error===outage)
 assert.equal((await s.vault.get(collections.profiles,s.profile.id)).failedUnlocks,2)
})
test('concurrent identity projections preserve the same durable rows and public result',async()=>{
 const s=await setup(),resolve=need(),results=await Promise.all([resolve(s.options,s.input),resolve(s.options,s.input)])
 assert.deepEqual(results[0],results[1]);assert.deepEqual(await s.vault.get(collections.enrollmentGrants,s.grant.id),s.grant)
})
