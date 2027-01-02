// Flow contract: a registered member's current PIN/DCR identity and independent active Encounter Consent admit only fixed Task triage reads/transitions. Real AES/full-PQC custody and signed/encrypted GW peers bind issuer/audience/thread; GW licence denials and rejected or absent conditional-write receipts remain denials. A separate payer query works only for the current clinical assignee and an authorized coverage binding. Veterinary eligibility additionally requires the insured animal and current responsible-person authorization. Human CRD uses the authenticated Task and current draft-order authority. A payer outage never mutates triage. No generic transport, controller opener, browser role, native-FHIR payload or arbitrary route grants authority.
// A manually authorized PAS submission consumes the exact EHR-completed DTR revision after care starts. The current assignee and payer grant stay independent of care and the submission is reserved once.
import assert from 'node:assert/strict'
import {test} from 'node:test'
import {once} from 'node:events'
import {createServer} from 'node:http'
import {createHash,randomBytes,randomUUID} from 'node:crypto'
import {readFileSync} from 'node:fs'
import * as api from '../dist/index.js'
import {OrganizationRegistrationWallet} from '../dist/organization-registration-wallet.js'
import {ActorKinds} from 'antifraud-data-utils-ts/actor-kinds'
import {CryptographyService} from 'antifraud-data-utils-ts/cryptography'
import {buildAuthorityDidWeb,buildOrganizationEmployeeDidWeb} from 'antifraud-data-utils-ts/organization-identity'
import {REPOSITORY_SAFE_EXAMPLES as safe} from 'sos-data-utils-ts/repository-privacy'
import {OrganizationWorkflowCapabilities as Cap,OrganizationWorkflowGroupKinds as Kind} from 'sos-data-utils-ts/organization-workflow-access'
import {CommunicationClaim as C,TaskClaim as T, CoverageEligibilityRequestClaim as Q, CoverageEligibilityResponseClaim as A} from 'fhir-data-utils-ts/claims'
import {coverageEligibilityResponseFlatToFhir} from 'fhir-data-utils-ts'
import {HealthcareActorRoles} from 'sos-data-utils-ts/healthcare-roles'
import {DataspaceSectors} from 'sos-data-utils-ts/dataspace-sectors'
import {buildIndividualDidWeb,buildOrganizationDidWeb} from 'sos-data-utils-ts/hosted-did'
import {PORTAL_RTC_CALL_CONTENT_TYPE} from 'sos-data-utils-ts/portal-rtc-call'

const collections={profiles:'synthetic-clinical-profiles',walletSessions:'synthetic-clinical-sessions',enrollmentGrants:'synthetic-clinical-enrollments',workflowAuthorizations:'synthetic-clinical-workflow-consents'}
const seed=Buffer.alloc(32,23).toString('base64url'),token=Buffer.alloc(32,37).toString('base64url'),sessionId=createHash('sha256').update(token).digest('hex')
const clock=new Date('2026-01-01T00:00:00Z'),defaultRoute={tenantId:safe.tenantId,jurisdiction:'CA',sector:safe.sector},role='ISCO-08|2250'
// Existing governed synthetic provider wire; no frozen SDK is imported or executed.
const defaultProviderDid=JSON.parse(readFileSync(new URL('./fixtures/employee-draft-provider-oracle.json',import.meta.url),'utf8')).providerDid
const baseUrl=safe.httpsBaseUrl,hostAuthorityDid=buildAuthorityDidWeb({authority:baseUrl})
const prefix = taskRoute(defaultRoute)
const providerDid = defaultProviderDid

function taskRoute(route) {
 return `/${route.tenantId}/cds-${route.jurisdiction}/v1/${route.sector}/organization/org.hl7.fhir.r5/Task`
}
const clinicalId=safe.demoOrganizationUuids.healthCare,taskId=safe.resourceUuid,groupReference=`Group/${safe.demoOrganizationUuids.publicHealth}`
const need=()=>{assert.equal(typeof api.RegisteredEmployeeClinicalCareClient,'function','missing purpose-fixed registered employee clinical-care port');return api.RegisteredEmployeeClinicalCareClient}
const crypto=new CryptographyService({getRandomBytes:async n=>randomBytes(n),digestString:async(v,a)=>createHash(a.replaceAll('-','').toLowerCase()).update(v).digest('hex'),randomUUID})

async function fixture(contactKind='phone', occupation=role, sector=defaultRoute.sector){
 const role=occupation
 const route={...defaultRoute,sector}
 const prefix=taskRoute(route)
 const providerDid=sector===defaultRoute.sector
  ? defaultProviderDid : buildOrganizationDidWeb({hostDidWeb:hostAuthorityDid,...route})
 const vault=new api.TransactionalMemoryVaultRepository(),sealer=api.createAesGcmProfileSealer(Buffer.alloc(32,7)),contact={contactKind,contact:contactKind==='phone'?safe.phoneE164:safe.individualEmail}
 const actorDid=buildOrganizationEmployeeDidWeb({...contact,organizationDidWeb:providerDid,role}),profileId=safe.resourceUuid,ownerId='synthetic-clinical-owner',clientInstanceId='synthetic-clinical-installation',tenantIssuer=`urn:uuid:${safe.demoOrganizationUuids.animalCare}`
 const keys=await api.openServerProfileCustodyKeys({walletKeyDerivationId:'synthetic-clinical-keys',unlockedWalletSeed:seed,binding:{kind:'enrollment'}})
 const profile={id:profileId,profileId,ownerId,actorDid,profileDid:actorDid,providerDid,routeContext:route,actorKind:ActorKinds.OrganizationEmployee,actorMode:'member',status:'active',clientId:'synthetic-clinical-client',clientInstanceId,deviceDid:'synthetic-clinical-device',tenantIssuer,allowedSubjectDids:[actorDid],walletKeyDerivationId:'synthetic-clinical-keys',publicJwks:keys.publicJwks.map(key=>({...key})),storagePublicJwk:{...keys.storagePublicJwk},confidentialStorageProfile:'confidential-pqc-v1',clinicalCreatorBinding:{authorIdentifier:`urn:uuid:${clinicalId}`,role},protectedWalletSeed:await api.protectServerProfileSecret(seed,'fixture-742619',`${profileId}:wallet-seed`,sealer),failedUnlocks:0,credentialRevision:0,createdAt:'2020-01-01T00:00:00Z',updatedAt:'2020-01-01T00:00:00Z'}
 const session={id:sessionId,ownerId,profileId,credentialRevision:0,sealedWalletSeed:await sealer.seal(seed,`${ownerId}:${profileId}:${sessionId}:wallet-session-seed`),expiresAt:'2027-01-01T00:00:00Z'}
 const enrollment={...api.createEmployeeActivationGrant({...contact,employeeDid:actorDid,employeeRoleCode:role,providerDid,routeContext:route,createdAt:new Date('2020-01-01T00:00:00Z'),expiresAt:new Date('2020-01-02T00:00:00Z')}),id:'synthetic-clinical-consumed-grant',tenantIssuer,accessPath:'test-network',consumedEnrollments:[{ownerId,profileId,clientInstanceId}]}
 const authorization={id:createHash('sha256').update(profileId).update('\0').update(Kind.EncounterOperations).digest('base64url'),profileId,providerDid,status:'active',groupKind:Kind.EncounterOperations,groupReference,organizationReference:`Organization/${route.tenantId}`,memberPractitionerRoleReference:`PractitionerRole/${clinicalId}`,capabilities:[Cap.EncounterCruds,Cap.EncounterHistoryCruds],consentId:'synthetic-active-encounter-consent',assignedByProfileId:'synthetic-controller',assignedAt:'2020-01-01T00:00:00Z',assignmentMode:'controller-assigned'}
 await vault.put(collections.profiles,profile);await vault.put(collections.walletSessions,session);await vault.put(collections.enrollmentGrants,enrollment);await vault.put(collections.workflowAuthorizations,authorization)
 const clientSigning=keys.publicJwks.find(key=>key.kty==='AKP'&&key.alg==='ML-DSA-44'),clientEncryption=keys.publicJwks.find(key=>key.kty==='OKP'&&key.crv==='ML-KEM-768')
 assert.ok(clientSigning);assert.ok(clientEncryption)
 const peer=new OrganizationRegistrationWallet({resolveRecipientJwk:async did=>{assert.equal(did,actorDid);return clientEncryption}}),peerContext={runtime:{runtimeId:'synthetic-clinical-gateway',runtimeType:'backend-service'}}
 await peer.provisionCommunicationKeys(peerContext,Buffer.alloc(32,17).toString('base64url'));const peerKeys=peer.getPublicJwks(peerContext)
 const client=await api.openRegisteredCommunicationWallet({walletKeyDerivationId:profile.walletKeyDerivationId,unlockedWalletSeed:seed,registeredPublicJwks:profile.publicJwks,resolveRecipientJwk:async did=>{assert.equal(did,providerDid);return peerKeys.encryption}})
 const task={resourceType:'Task',id:taskId,meta:{claims:{[T.Status]:'requested',[T.Intent]:'order',[T.Code]:'triage',[T.Focus]:`ServiceRequest/${taskId}`,[T.For]:`Patient/${sector===DataspaceSectors.HealthCare?safe.demoOrganizationUuids.healthCare:safe.demoOrganizationUuids.animalCare}`,[T.Requester]:`RelatedPerson/${safe.demoOrganizationUuids.publicSafety}`,[T.Owner]:groupReference,[T.AuthoredOn]:'2025-12-31T12:00:00Z','Task.meta.versionId':'7'}}}
 const state={fault:'',allowCallback:false,communications:[],requests:[],mutations:[],afterReceive:undefined,afterDecrypt:undefined},jobs=new Map()
 async function fetchImpl(url,init){
  assert.equal(init.method,'POST');assert.equal(init.redirect,'error');assert.equal(init.headers.Authorization,'Bearer synthetic-host-verified-token');assert.equal(init.headers['Content-Type'],'application/x-www-form-urlencoded')
  const path=new URL(url).pathname
  const allowed=[prefix+'/_search',prefix+'/_search-response',prefix+'/_batch',prefix+'/_batch-response']
  if(state.allowCallback) {
   const area = `/${route.tenantId}/cds-${route.jurisdiction}/v1/${route.sector}`
   allowed.push(...['_batch','_batch-response'].map(action=>`${area}/organization/org.hl7.fhir.api/Communication/${action}`))
   allowed.push(...['_search','_search-response'].map(action=>`${area}/individual/org.hl7.fhir.api/Communication/${action}`))
  }
  assert.ok(allowed.includes(path),'only fixed triage and callback Communication routes')
  const packed=new URLSearchParams(init.body).get('request');assert.ok(packed)
  const opened=await peer.unpackWithContext(packed,{context:peerContext}),message=opened.content
  assert.equal(await crypto.verifyJws(opened.meta.jws.compact,clientSigning),true);assert.equal(message.iss,actorDid);assert.equal(message.aud,providerDid);assert.equal(message.client_id,profile.clientId)
  state.requests.push({path,message});await state.afterReceive?.({path,message})
  if(state.fault==='licence')return new Response(JSON.stringify({error:'employee_licence_inactive'}),{status:403})
  if(state.fault==='conflict'&&path.endsWith('/_batch'))return new Response(JSON.stringify({error:'version_conflict'}),{status:409})
  if(!path.endsWith('-response')){
   jobs.set(message.thid,{path,message})
   if(path.endsWith('/_batch'))state.mutations.push(message)
   return new Response('{}',{status:202})
  }
  const job=jobs.get(message.thid);assert.ok(job)
  let body
  if(job.path.endsWith('/Communication/_search')){
   body={data:state.communications.map(resource=>({resource,response:{status:'200'}}))}
  }else if(job.path.endsWith('/_search')){
   const row=structuredClone(task)
   if(state.fault==='native')row.status='requested'
   if(state.fault==='nested')row.meta.claims[T.For]={reference:'Patient/forged'}
   if(state.fault==='version')delete row.meta.claims['Task.meta.versionId']
   if(state.fault==='owner')row.meta.claims[T.Owner]='Group/foreign'
   body={data:[{resource:row,response:{status:'200'}}]}
  }else if(state.fault==='batch_conflict'){
   body={data:[{response:{status:'412'}}]}
  }else{
   if(state.persistTaskTransition&&job.path===prefix+'/_batch'&&state.fault!=='missing_receipt'){
    const [{resource,request}]=job.message.body.data
    assert.equal(resource.id,task.id)
    assert.equal(request.ifMatch,`W/"${task.meta.claims['Task.meta.versionId']}"`)
    const nextVersion=String(Number(task.meta.claims['Task.meta.versionId'])+1)
    Object.assign(task.meta.claims,resource.meta.claims,{'Task.meta.versionId':nextVersion})
   }
   body={data:state.fault==='missing_receipt'?[]:[{response:{status:'200'}}]}
  }
  const response={iss:state.fault==='issuer'?`${providerDid}:foreign`:providerDid,aud:state.fault==='audience'?`${actorDid}:foreign`:actorDid,thid:state.fault==='thread'?'unrelated-thread':job.message.thid,body}
  const responsePacked=await peer.packForRecipientWithContext(response,actorDid,{context:peerContext});await state.afterDecrypt?.()
  return new Response(new URLSearchParams({response:responsePacked}).toString(),{status:200})
 }
 const options={vault,sealer,collections,gateway:{baseUrl,hostAuthorityDid,providerDid,responseIssuer:providerDid,resolveRecipientJwk:async did=>{assert.equal(did,providerDid);return peerKeys.encryption},resolveGatewaySigningJwk:async did=>{assert.equal(did,providerDid);return state.fault==='key'?{...peerKeys.signing,kid:'wrong-gateway-key'}:peerKeys.signing}},encounterAuthorization:{groupReference},triageRouting:{professionalGroupReference:groupReference,escalationGroupReference:`Group/${safe.demoOrganizationUuids.animalCare}`},fetchImpl,pollOptions:{intervalMs:0,timeoutMs:1000},now:()=>new Date(clock)}
 const input={ownerId,profileId,profileSessionToken:token,verifiedContact:contact,idToken:'synthetic-host-verified-token'}
 return {vault,sealer,profile,session,enrollment,authorization,task,state,options,input,client,peer,peerContext,clientSigning}
}

test('retains real AES PIN protection and actual signed/encrypted registered communication custody',async()=>{
 const s=await fixture();assert.equal(await api.openServerProfileSecret(s.profile.protectedWalletSeed,'fixture-742619',`${s.profile.profileId}:wallet-seed`,s.sealer),seed)
 const packed=await s.client.wallet.packForRecipientWithContext({iss:s.profile.actorDid,aud:providerDid,thid:'synthetic-control',body:{}},providerDid,{context:s.client.context}),opened=await s.peer.unpackWithContext(packed,{context:s.peerContext})
 assert.equal(await crypto.verifyJws(opened.meta.jws.compact,s.clientSigning),true)
})
test('lists fixed claims-first Task triage through real phone and email member custody without exposing secrets',async()=>{
 const Client=need()
 for(const kind of ['phone','email']){const s=await fixture(kind),client=new Client(s.options),rows=await client.listEmergencyTriageTasks(s.input)
  assert.equal(rows.length,1);assert.equal(rows[0].entry.reference,`Task/${taskId}`);assert.equal(rows[0].versionId,'7');assert.equal(rows[0].entry.claims[T.Owner],groupReference)
  assert.equal(s.state.requests[0].message.body.data[0].resource.meta.claims[T.Code],'triage')
  for(const secret of [seed,token,s.session.sealedWalletSeed])assert.equal(JSON.stringify(rows).includes(secret),false)
  assert.equal('submitAndPoll'in client,false);assert.equal('transport'in client,false)
 }
})
test('re-reads authoritative Task and applies one conditional claims-only transition with server-derived responder',async()=>{
 const Client=need(),s=await fixture(),result=await new Client(s.options).transitionEmergencyTriageTask(s.input,{taskReference:`Task/${taskId}`,action:'acknowledge'})
 assert.equal(result.entry.claims[T.Status],'accepted');assert.equal(result.entry.claims[T.Owner],`PractitionerRole/${clinicalId}`);assert.equal(result.previousVersionId,'7')
 assert.equal(s.state.mutations.length,1);const entry=s.state.mutations[0].body.data[0]
 assert.equal(entry.request.method,'PUT');assert.equal(entry.request.ifMatch,'W/"7"');assert.equal(entry.request.url,`Task/${taskId}`)
 assert.deepEqual(Object.keys(entry.resource).sort(),['id','meta','resourceType'])
})
test('rejects wrong owner, phone, PIN handle, expired session and stale credential revision before fetch',async()=>{
 const Client=need()
 for(const fault of ['owner','contact','token','expired','revision']){const s=await fixture(),input={...s.input}
  if(fault==='owner')input.ownerId='foreign-owner';if(fault==='contact')input.verifiedContact={contactKind:'phone',contact:safe.firstContactPhoneE164};if(fault==='token')input.profileSessionToken='not-a-current-session'
  if(fault==='expired')await s.vault.put(collections.walletSessions,{...s.session,expiresAt:'2020-01-01T00:00:00Z'})
  if(fault==='revision')await s.vault.put(collections.profiles,{...s.profile,credentialRevision:1})
  await assert.rejects(()=>new Client(s.options).listEmergencyTriageTasks(input));assert.equal(s.state.requests.length,0)
 }
})
test('requires current independent Encounter Consent, exact group/member/provider and both capabilities before fetch',async()=>{
 const Client=need()
 for(const patch of [{status:'inactive'},{providerDid:`${providerDid}:foreign`},{groupKind:Kind.SchedulingOperations},{groupReference:'Group/foreign'},{organizationReference:'Organization/foreign'},{memberPractitionerRoleReference:'PractitionerRole/foreign'},{capabilities:[Cap.EncounterCruds]}]){
  const s=await fixture();await s.vault.put(collections.workflowAuthorizations,{...s.authorization,...patch});await assert.rejects(()=>new Client(s.options).listEmergencyTriageTasks(s.input));assert.equal(s.state.requests.length,0)
 }
})
test('rejects controller mode, inactive employee, wrong clinical role and public-key tampering before fetch',async()=>{
 const Client=need()
 for(const fault of ['controller','inactive','role','key']){const s=await fixture(),p=structuredClone(s.profile)
  if(fault==='controller'){p.actorKind=ActorKinds.OrganizationController;p.actorMode='controller'}if(fault==='inactive')p.status='inactive';if(fault==='role')p.clinicalCreatorBinding.role='ISCO-08|2261';if(fault==='key'){const key=p.publicJwks.find(k=>k.alg==='ML-DSA-44');key.pub=Buffer.alloc(Buffer.from(key.pub,'base64url').length,9).toString('base64url')}
  await s.vault.put(collections.profiles,p);await assert.rejects(()=>new Client(s.options).listEmergencyTriageTasks(s.input));assert.equal(s.state.requests.length,0)
 }
})
test('fails closed on wrong signed GW key, issuer, audience or correlation thread',async()=>{
 const Client=need()
 for(const fault of ['key','issuer','audience','thread']){const s=await fixture();s.state.fault=fault;await assert.rejects(()=>new Client(s.options).listEmergencyTriageTasks(s.input));assert.equal(s.state.mutations.length,0)}
})
test('rejects native FHIR siblings, non-scalar Task claims and missing Task version before update',async()=>{
 const Client=need()
 for(const fault of ['native','nested','version','owner']){const s=await fixture();s.state.fault=fault;await assert.rejects(()=>new Client(s.options).transitionEmergencyTriageTask(s.input,{taskReference:`Task/${taskId}`,action:'acknowledge'}));assert.equal(s.state.mutations.length,0)}
})
test('never claims a mutation after GW-owned licence denial or a conditional version conflict',async()=>{
 const Client=need()
 for(const fault of ['licence','conflict']){const s=await fixture();s.state.fault=fault;await assert.rejects(()=>new Client(s.options).transitionEmergencyTriageTask(s.input,{taskReference:`Task/${taskId}`,action:'acknowledge'}));assert.equal(s.state.mutations.length,0)}
})
test('requires a successful signed batch receipt before reporting triage completion',async()=>{
 const Client=need()
 for(const fault of ['batch_conflict','missing_receipt']){
  const s=await fixture()
  s.task.meta.claims[T.Status]='in-progress'
  s.task.meta.claims[T.Owner]=s.authorization.memberPractitionerRoleReference
  s.state.fault=fault
  await assert.rejects(
   ()=>new Client(s.options).transitionEmergencyTriageTask(s.input,{taskReference:`Task/${taskId}`,action:'complete'}),
   fault==='batch_conflict' ? {reason:'gateway_denied',status:412} : {reason:'triage_transition_failed',status:502},
  )
  assert.equal(s.state.mutations.length,1)
 }
})
test('rechecks current profile/PIN and Consent after asynchronous request/response work before releasing results',async()=>{
 const Client=need()
 for(const fault of ['profile','consent']){const s=await fixture();s.state.afterReceive=async()=>{if(fault==='profile')await s.vault.put(collections.profiles,{...s.profile,credentialRevision:1});else await s.vault.put(collections.workflowAuthorizations,{...s.authorization,status:'inactive'})};await assert.rejects(()=>new Client(s.options).listEmergencyTriageTasks(s.input));assert.equal(s.state.mutations.length,0)}
})
test('does not admit arbitrary route/resource/action fields or _delete under the fixed triage command',async()=>{
 const Client=need()
 for(const command of [{taskReference:`Task/${taskId}`,action:'_delete'},{taskReference:`Task/${taskId}`,action:'acknowledge',path:'/arbitrary',resourceType:'Group'},{taskReference:'Task/../Group/foreign',action:'acknowledge'}]){const s=await fixture();await assert.rejects(()=>new Client(s.options).transitionEmergencyTriageTask(s.input,command));assert.equal(s.state.requests.length,0)}
})

test('admits the operational Encounter Consent independently of the distinct department triage queue',async()=>{
 const Client=need(),s=await fixture(),workflowGroupReference=`Group/${Kind.EncounterOperations}-synthetic-operational-group`
 assert.notEqual(workflowGroupReference,groupReference)
 await s.vault.put(collections.workflowAuthorizations,{...s.authorization,groupReference:workflowGroupReference})
 const options={...s.options,encounterAuthorization:{groupReference:workflowGroupReference}},client=new Client(options)
 const rows=await client.listEmergencyTriageTasks(s.input)
 assert.equal(rows[0].entry.claims[T.Owner],groupReference)
 const result=await client.transitionEmergencyTriageTask(s.input,{taskReference:`Task/${taskId}`,action:'acknowledge'})
 assert.equal(result.entry.claims[T.Owner],`PractitionerRole/${clinicalId}`)
 assert.equal(s.state.mutations.length,1)
})

test('does not substitute the department queue for the separately configured operational Consent group',async()=>{
 const Client=need(),s=await fixture(),workflowGroupReference=`Group/${Kind.EncounterOperations}-synthetic-operational-group`
 const client=new Client({...s.options,encounterAuthorization:{groupReference:workflowGroupReference}})
 // The stored record still names the queue group, not the admitted operational group.
 await assert.rejects(()=>client.listEmergencyTriageTasks(s.input))
 assert.equal(s.state.requests.length,0)
 assert.equal(s.state.mutations.length,0)
})

test('does not treat the operational Consent group as a department Task owner after valid independent admission',async()=>{
 const Client=need(),s=await fixture(),workflowGroupReference=`Group/${Kind.EncounterOperations}-synthetic-operational-group`
 await s.vault.put(collections.workflowAuthorizations,{...s.authorization,groupReference:workflowGroupReference})
 s.task.meta.claims[T.Owner]=workflowGroupReference
 const client=new Client({...s.options,encounterAuthorization:{groupReference:workflowGroupReference}})
 await assert.rejects(()=>client.transitionEmergencyTriageTask(s.input,{taskReference:`Task/${taskId}`,action:'acknowledge'}))
 assert.ok(s.state.requests.some(row=>row.path===prefix+'/_search'),'valid operational admission must reach the authoritative Task read')
 assert.equal(s.state.mutations.length,0)
})

for(const [fault,expectedStatus] of [['foreign-profile',403],['empty-pin',401],['missing-creator',403],['foreign-grant-profile',403],['deleted-grant',403],['malformed-profile',400]]){
 test(`owned denial boundary: ${fault} is classified without any GW request`,async()=>{
  const Client=need(),s=await fixture(),input={...s.input}
  if(fault==='foreign-profile')input.profileId=safe.demoOrganizationUuids.publicHealth
  if(fault==='malformed-profile')input.profileId=42
  if(fault==='empty-pin')input.profileSessionToken=''
  if(fault==='missing-creator'){const profile={...s.profile};delete profile.clinicalCreatorBinding;await s.vault.put(collections.profiles,profile)}
  if(fault==='foreign-grant-profile')await s.vault.put(collections.workflowAuthorizations,{...s.authorization,profileId:safe.demoOrganizationUuids.publicHealth})
  if(fault==='deleted-grant')await s.vault.delete(collections.workflowAuthorizations,s.authorization.id)
  await assert.rejects(()=>new Client(s.options).listEmergencyTriageTasks(input),error=>error instanceof api.RegisteredEmployeeClinicalCareDeniedError&&error.status===expectedStatus)
  assert.equal(s.state.requests.length,0)
  assert.equal(s.state.mutations.length,0)
 })
}

test('retains an operational host key outage rather than misclassifying it as local authority denial',async()=>{
 const Client=need(),s=await fixture(),outage=new Error('synthetic_host_key_service_unavailable')
 const client=new Client({...s.options,sealer:{seal:s.sealer.seal.bind(s.sealer),unseal:async()=>{throw outage}}})
 await assert.rejects(()=>client.listEmergencyTriageTasks(s.input),error=>error===outage)
 assert.equal(s.state.requests.length,0)
})

function callbackFixture(s) {
 const claims = s.task.meta.claims
 claims[T.Status] = 'accepted'
 claims[T.Owner] = `PractitionerRole/${clinicalId}`
 claims[T.GroupIdentifier] = safe.resourceUuid
 s.state.allowCallback = true
 const command = { taskReference: `Task/${taskId}`, media: 'audio' }
 const recipient = {
  requesterReference: claims[T.Requester], subjectReference: claims[T.For],
  subjectIdentifier: buildIndividualDidWeb({
   providerDidWeb: s.profile.providerDid, individualId: safe.demoOrganizationUuids.healthCare,
  }),
  recipientActorIdentifier: safe.didWeb,
 }
 return { command, recipient }
}

test('starts a registered healthcare callback for the accepted Task of the exact assignee', async () => {
 const s = await fixture('phone', HealthcareActorRoles.GeneralistMedicalPractitioner, DataspaceSectors.HealthCare)
 assert.equal(s.profile.routeContext.sector, DataspaceSectors.HealthCare)
 const { command, recipient } = callbackFixture(s)
 const client = new (need())(s.options)
 const event = await client.startEmergencyCallback(s.input, command, async binding => {
  assert.deepEqual(binding, {
   taskReference: command.taskReference, subjectReference: recipient.subjectReference,
   requesterReference: recipient.requesterReference, providerDid: s.profile.providerDid, professionalGroupReference: groupReference,
  })
  return recipient
 })
 assert.equal(event.callerActorIdentifier, s.profile.actorDid)
 assert.equal(event.recipientActorIdentifier, recipient.recipientActorIdentifier)
 assert.equal(event.subjectIdentifier, recipient.subjectIdentifier)
 assert.equal(event.threadId, safe.resourceUuid)
 assert.equal(event.state, 'ringing')
 assert.equal(s.state.mutations.length, 1)
 const mutation = s.state.mutations[0].body.data[0]
 assert.equal(mutation.request.method, 'POST')
 assert.equal(mutation.resource.resourceType, 'Communication')
 const claims = mutation.resource.meta.claims
 assert.equal(claims[C.Sender], s.profile.actorDid)
 assert.equal(claims[C.Subject], recipient.subjectIdentifier)
 assert.equal(claims[C.ContentAttachmentType], PORTAL_RTC_CALL_CONTENT_TYPE)
 assert.deepEqual(JSON.parse(Buffer.from(claims[C.ContentAttachmentData], 'base64').toString('utf8')), event)
})

test('declines callback writes for a different assignee, mismatched requester or Task changed during resolution', async () => {
 const s = await fixture('email', HealthcareActorRoles.GeneralistMedicalPractitioner, DataspaceSectors.HealthCare)
 const { command, recipient } = callbackFixture(s)
 const client = new (need())(s.options)
 const claims = s.task.meta.claims
 claims[T.Owner] = groupReference
 await assert.rejects(() => client.startEmergencyCallback(s.input, command, async () => { assert.fail('group ownership is insufficient') }), error => error.reason === 'callback_task_owner_required')
 claims[T.Owner] = `PractitionerRole/${clinicalId}`
 await assert.rejects(() => client.startEmergencyCallback(s.input, command, async () => ({
  ...recipient, requesterReference: `RelatedPerson/${safe.demoOrganizationUuids.healthCare}`,
 })), error => error.reason === 'callback_recipient_binding_invalid')
 await assert.rejects(() => client.startEmergencyCallback(s.input, command, async () => {
  claims[T.Status] = 'completed'
  claims['Task.meta.versionId'] = '8'
  return recipient
 }), error => error.reason === 'callback_task_changed')
 assert.deepEqual(s.state.mutations, [])
})

test('does not acknowledge a callback without a successful Communication receipt', async () => {
 const s = await fixture('email', HealthcareActorRoles.GeneralistMedicalPractitioner, DataspaceSectors.HealthCare)
 const { command, recipient } = callbackFixture(s)
 s.state.fault = 'missing_receipt'
 await assert.rejects(() => new (need())(s.options).startEmergencyCallback(s.input, command, async () => recipient),
  error => error.reason === 'callback_publication_failed' && error.status === 502)
 assert.equal(s.state.mutations.length, 1)
})

test('does not publish when Encounter permission is revoked during recipient resolution', async () => {
 const s = await fixture('phone', HealthcareActorRoles.GeneralistMedicalPractitioner, DataspaceSectors.HealthCare)
 const { command, recipient } = callbackFixture(s)
 await assert.rejects(() => new (need())(s.options).startEmergencyCallback(s.input, command, async () => {
  await s.vault.put(collections.workflowAuthorizations, { ...s.authorization, status: 'inactive' })
  return recipient
 }), error => error.reason === 'current_encounter_consent_required')
 assert.equal(s.state.requests.length, 2)
 assert.deepEqual(s.state.mutations, [])
})

function callbackCommunication(event) {
 const id = `${event.callId}-${event.state}`
 return { resourceType: 'Communication', id, meta: { claims: {
  [C.Identifier]: id, [C.Subject]: event.subjectIdentifier, [C.PartOf]: event.threadId,
  [C.ContentAttachmentType]: PORTAL_RTC_CALL_CONTENT_TYPE,
  [C.ContentAttachmentData]: Buffer.from(JSON.stringify(event)).toString('base64'),
 } } }
}

test('closes the received callback on the exact Task thread and reuses the terminal receipt on retry', async () => {
 const s = await fixture('phone', HealthcareActorRoles.GeneralistMedicalPractitioner, DataspaceSectors.HealthCare)
 const { command, recipient } = callbackFixture(s)
 const client = new (need())(s.options)
 const ringing = await client.startEmergencyCallback(s.input, command, async () => recipient)
 const received = { ...ringing, state: 'received' }
 s.state.communications = [callbackCommunication(ringing), callbackCommunication(received)]
 s.task.meta.claims[T.Status] = 'completed'
 s.task.meta.claims['Task.meta.versionId'] = '8'
 const end = { taskReference: command.taskReference, callId: ringing.callId, outcome: 'cancelled' }
 const completed = await client.endEmergencyCallback(s.input, end, async () => recipient)
 assert.equal(completed.state, 'completed')
 assert.equal(completed.threadId, ringing.threadId)
 assert.equal(completed.recipientActorIdentifier, ringing.recipientActorIdentifier)
 assert.ok(Date.parse(completed.occurredAt) > Date.parse(received.occurredAt))
 assert.equal(s.state.mutations.length, 2)
 const lookup = s.state.requests.find(({path}) => path.endsWith('/Communication/_search'))
 assert.ok(lookup.path.includes('/individual/'))
 const parameters = lookup.message.body.entry[0].resource.parameter
 assert.ok(parameters.some(parameter => parameter.name === 'subject' && parameter.valueString === recipient.subjectIdentifier))
 s.state.communications.push(callbackCommunication(completed))
 assert.deepEqual(await client.endEmergencyCallback(s.input, end, async () => recipient), completed)
 assert.equal(s.state.mutations.length, 2)
})

test('does not close a callback belonging to another thread or another caller', async () => {
 const s = await fixture('email', HealthcareActorRoles.GeneralistMedicalPractitioner, DataspaceSectors.HealthCare)
 const { command, recipient } = callbackFixture(s)
 const client = new (need())(s.options)
 const ringing = await client.startEmergencyCallback(s.input, command, async () => recipient)
 const end = { taskReference: command.taskReference, callId: ringing.callId, outcome: 'missed' }
 for (const substitution of [
  { threadId: safe.demoOrganizationUuids.publicSafety },
  { callerActorIdentifier: safe.didWeb },
 ]) {
  s.state.communications = [callbackCommunication({ ...ringing, ...substitution })]
  await assert.rejects(() => client.endEmergencyCallback(s.input, end, async () => recipient),
   error => error.reason === 'callback_call_not_found' && error.status === 404)
 }
 assert.equal(s.state.mutations.length, 1)
})

test('queries coverage over HTTP only for a currently assigned human triage task and preserves care on outage', async t => {
 const s = await fixture('phone', HealthcareActorRoles.GeneralistMedicalPractitioner, DataspaceSectors.HealthCare)
 const { command } = callbackFixture(s)
 const client = new (need())(s.options)
 const task = s.task.meta.claims
 const subjectReference = task[T.For]
 const insurerReference = 'Organization/sandbox-payer'
 const payerPatient = 'Patient/payer-member'
 const coverageReference = 'Coverage/synthetic'
 const service = 'http://snomed.info/sct|80146002'
 const purpose = 'validation,benefits'
 const requests = []
 let mode = 'answered'
 let coverageActive = true
 const server = createServer(async (req, res) => {
  const chunks = []
  for await (const chunk of req) chunks.push(chunk)
  const body = JSON.parse(Buffer.concat(chunks))
  requests.push(body)
  if (mode === 'unavailable') {
   res.writeHead(503).end()
   return
  }
  if (mode === 'revoked') coverageActive = false
  if (mode === 'changed-task') task['Task.meta.versionId'] = '8'
  res.writeHead(200, {'content-type': 'application/fhir+json'}).end(JSON.stringify(coverageEligibilityResponseFlatToFhir({
   [A.Status]: 'active', [A.Purpose]: purpose, [A.Patient]: payerPatient, [A.Insurer]: insurerReference,
   [A.Created]: clock.toISOString(), [A.Request]: 'CoverageEligibilityRequest/' + body.id, [A.Outcome]: 'complete',
   [A.Coverage]: coverageReference, [A.ProductOrService]: service, [A.Inforce]: 'true',
  })))
 })
 server.listen(0, '127.0.0.1')
 await once(server, 'listening')
 t.after(() => { server.closeAllConnections(); server.close() })
 const payer = api.createPayerCoverageEligibilityClient({
  endpoint: 'http://127.0.0.1:' + server.address().port + '/eligibility', insurerReference, allowLoopbackHttp: true,
 })
 const checkCoverage = {
  subjectReference, payer, bearerToken: 'synthetic-payer-authorization',
  claims: {
   [Q.Status]: 'active', [Q.Purpose]: purpose, [Q.Patient]: payerPatient,
   [Q.Insurer]: insurerReference, [Q.Created]: clock.toISOString(), [Q.Coverage]: coverageReference, [Q.ProductOrService]: service,
  },
  async isCurrent() { return coverageActive },
 }
 const query = (resolve) => client.queryEmergencyCoverageEligibility(s.input, {taskReference: command.taskReference}, resolve)
 const resolve = async binding => {
  assert.deepEqual(binding, {
   taskReference: command.taskReference, subjectReference, serviceRequestReference: task[T.Focus],
   providerDid: s.profile.providerDid, organizationReference: s.authorization.organizationReference,
   responderReference: s.authorization.memberPractitionerRoleReference, sector: DataspaceSectors.HealthCare,
  })
  return checkCoverage
 }
 task[T.Owner] = groupReference
 await assert.rejects(() => query(() => assert.fail('unassigned task cannot resolve coverage')), /coverage_task_owner_required/)
 task[T.Owner] = s.authorization.memberPractitionerRoleReference
 await assert.rejects(() => query(async () => ({...checkCoverage, subjectReference: 'Patient/foreign'})), /coverage_subject_mismatch/)
 assert.equal(requests.length, 0)
 assert.deepEqual(await query(async () => undefined), {status: 'unavailable'})
 assert.equal(requests.length, 0)
 const result = await query(resolve)
 assert.equal(result.status, 'answered')
 assert.equal(result.claims[A.Inforce], 'true')
 assert.equal(requests[0].patient.reference, payerPatient)
 assert.equal(requests[0].insurance[0].coverage.reference, coverageReference)
 mode = 'unavailable'
 assert.deepEqual(await query(resolve), {status: 'unavailable'})
 assert.deepEqual((await client.listEmergencyTriageTasks(s.input)).map(row => row.entry.claims[T.Status]), ['accepted'])
 assert.deepEqual(s.state.mutations, [])
 mode = 'revoked'
 await assert.rejects(() => query(resolve), /coverage_authorization_revoked/)
 await assert.rejects(() => query(resolve), /coverage_authorization_revoked/)
 assert.equal(requests.length, 3)
 mode = 'changed-task'
 coverageActive = true
 await assert.rejects(() => query(resolve), /coverage_task_changed/)
 assert.equal(requests.length, 4)
 assert.deepEqual(s.state.mutations, [])

 mode = 'unavailable'
 assert.deepEqual(await query(resolve), {status: 'unavailable'})
 const started = await client.transitionEmergencyTriageTask(s.input, {taskReference: command.taskReference, action: 'start'})
 assert.equal(started.entry.claims[T.Status], 'in-progress')
 assert.equal(s.state.mutations.length, 1)
 assert.equal(s.state.mutations[0].body.data[0].request.ifMatch, 'W/"8"')
 assert.equal(requests.length, 5)
})

test('binds a manual PAS lookup to the assigned human Task and starts care during a payer outage', async t => {
 const fixtureState = await fixture('phone', HealthcareActorRoles.GeneralistMedicalPractitioner, DataspaceSectors.HealthCare)
 const {command} = callbackFixture(fixtureState)
 const client = new (need())(fixtureState.options)
 const task = fixtureState.task.meta.claims
 const patient = 'Patient/payer-member'
 const insurer = 'Organization/payer'
 const provider = 'Organization/clinic'
 const coverage = 'Coverage/member-plan'
 const claim = 'Claim/selected-prior-authorization'
 const insurance = [{sequence: 1, focal: true, coverage: {reference: coverage}}]
 const pas = 'http://hl7.org/fhir/us/davinci-pas/StructureDefinition/'
 const requestBundle = {resourceType: 'Bundle', type: 'collection', entry: [{resource: {
  resourceType: 'Claim', status: 'active', use: 'preauthorization', patient: {reference: patient},
  insurer: {reference: insurer}, provider: {reference: provider}, insurance,
 }}]}
 let permission = true
 let mode = 'answer'
 const payerRequests = []
 const server = createServer(async (request, response) => {
  const chunks = []
  for await (const chunk of request) chunks.push(chunk)
  payerRequests.push({path: request.url, body: JSON.parse(Buffer.concat(chunks))})
  if (mode === 'offline') return response.writeHead(503).end()
  if (mode === 'revoked') permission = false
  if (mode === 'reassigned') task[T.Owner] = groupReference
  const review = {resourceType: 'ClaimResponse', id: 'payer-review', status: 'active', use: 'preauthorization',
   outcome: 'complete', patient: {reference: patient}, insurer: {reference: insurer}, request: {reference: claim}, insurance,
   item: [{itemSequence: 1, adjudication: [{extension: [{url: pas + 'extension-reviewAction', extension: [{
    url: pas + 'extension-reviewActionCode', valueCodeableConcept: {coding: [{system: 'https://codesystem.x12.org/005010/306', code: 'A4'}]},
   }]}]}]}],
  }
  response.writeHead(200, {'content-type': 'application/fhir+json'}).end(JSON.stringify({resourceType: 'Parameters',
   parameter: [{name: 'return', resource: {resourceType: 'Bundle', type: 'collection', entry: [{resource: review}]}}],
  }))
 })
 server.listen(0, '127.0.0.1')
 await once(server, 'listening')
 t.after(() => {server.closeAllConnections(); server.close()})
 const payer = api.createPayerPriorAuthorizationInquiryClient({baseUrl: 'http://127.0.0.1:' + server.address().port + '/fhir',
  insurerReference: insurer, allowLoopbackHttp: true})
 const selected = {subjectReference: task[T.For], serviceRequestReference: task[T.Focus], payer,
  inquiry: {bundle: requestBundle, selection: {patient, provider, coverage, claim, itemSequence: 1}, bearerToken: 'synthetic-pas-token'},
  async isCurrent() {return permission},
 }
 const resolve = async binding => {
  assert.deepEqual(binding, {taskReference: command.taskReference, subjectReference: task[T.For],
   serviceRequestReference: task[T.Focus], providerDid: fixtureState.profile.providerDid,
   organizationReference: fixtureState.authorization.organizationReference,
   responderReference: fixtureState.authorization.memberPractitionerRoleReference, sector: DataspaceSectors.HealthCare})
  return selected
 }
 const query = (resolver = resolve, commandInput = {taskReference: command.taskReference}) =>
  client.queryEmergencyPriorAuthorization(fixtureState.input, commandInput, resolver)
 task[T.Owner] = groupReference
 await assert.rejects(async () => query(() => assert.fail('unassigned Task cannot resolve an authorization')), /prior_authorization_task_owner_required/)
 task[T.Owner] = fixtureState.authorization.memberPractitionerRoleReference
 await assert.rejects(() => query(resolve, {taskReference: command.taskReference, patient}), /binding_denied/)
 await assert.rejects(() => query(async () => ({...selected, subjectReference: 'Patient/foreign'})), /prior_authorization_encounter_mismatch/)
 await assert.rejects(() => query(async () => ({...selected, serviceRequestReference: 'ServiceRequest/foreign'})), /prior_authorization_encounter_mismatch/)
 assert.deepEqual(await query(async () => undefined), {status: 'unavailable'})
 assert.equal(payerRequests.length, 0)
 assert.deepEqual(await query(), {status: 'matched', reviewActionCode: 'A4', responseId: 'payer-review', itemSequence: 1})
 assert.deepEqual(payerRequests[0], {path: '/fhir/Claim/$inquire', body: requestBundle})
 mode = 'revoked'
 await assert.rejects(() => query(), /prior_authorization_revoked/)
 await assert.rejects(() => query(), /prior_authorization_revoked/)
 assert.equal(payerRequests.length, 2)
 mode = 'reassigned'
 permission = true
 await assert.rejects(() => query(), /prior_authorization_task_changed/)
 task[T.Owner] = fixtureState.authorization.memberPractitionerRoleReference
 mode = 'offline'
 assert.deepEqual(await query(), {status: 'unavailable'})
 assert.deepEqual(fixtureState.state.mutations, [])
 const started = await client.transitionEmergencyTriageTask(fixtureState.input, {taskReference: command.taskReference, action: 'start'})
 assert.equal(started.entry.claims[T.Status], 'in-progress')
 assert.equal(fixtureState.state.mutations.length, 1)
 assert.equal(payerRequests.length, 4)
})

test('checks CRD and DTR and submits reviewed documentation from the assigned human Task without blocking care', async t => {
 const s = await fixture('phone', HealthcareActorRoles.GeneralistMedicalPractitioner, DataspaceSectors.HealthCare)
 const {command} = callbackFixture(s)
 const client = new (need())(s.options)
 const task = s.task.meta.claims
 const payerRequests = []
 let permission = true
 let mode = 'answer'
 const profile = 'http://hl7.org/fhir/us/davinci-dtr/StructureDefinition/'
 const packageUrl = 'https://payer.example.test/forms/emergency'
 const packageBundle = {resourceType: 'Bundle', type: 'collection', entry: [
  {resource: {resourceType: 'Questionnaire', url: packageUrl, version: '1', status: 'active'}},
  {resource: {resourceType: 'QuestionnaireResponse', status: 'in-progress', questionnaire: packageUrl + '|1',
   subject: {reference: 'Patient/ehr-member'}, extension: [
    {url: profile + 'qr-context', valueReference: {reference: 'ServiceRequest/draft'}},
    {url: profile + 'qr-coverage', valueReference: {reference: 'Coverage/primary'}},
    {url: profile + 'intendedUse', valueCodeableConcept: {coding: [{
     system: 'http://hl7.org/fhir/us/davinci-crd/CodeSystem/coverage-information-codes', code: 'withpa',
    }]}},
   ]}},
 ]}
 const server = createServer(async (request, response) => {
  const chunks = []
  for await (const chunk of request) chunks.push(chunk)
  const body = JSON.parse(Buffer.concat(chunks))
  payerRequests.push({path: request.url, body})
  if (mode === 'offline') return response.writeHead(503).end()
  if (mode === 'revoked') permission = false
  if (mode === 'reassigned') task[T.Owner] = groupReference
  if (request.url === '/fhir/Questionnaire/$questionnaire-package') {
   if (mode === 'dtr-revoked') permission = false
   if (mode === 'dtr-reassigned') task[T.Owner] = groupReference
   return response.writeHead(200, {'content-type': 'application/fhir+json'}).end(JSON.stringify({
    resourceType: 'Parameters', parameter: [{name: 'packagebundle', resource: packageBundle}],
   }))
  }
  if (request.url === '/fhir/Claim/$submit') {
   const claim = body.entry[0].resource
   const pas = 'http://hl7.org/fhir/us/davinci-pas/StructureDefinition/'
   const review = {resourceType: 'ClaimResponse', id: 'pended-review', status: 'active', use: 'preauthorization',
    outcome: 'complete', patient: claim.patient, insurer: claim.insurer, request: {reference: 'Claim/' + claim.id},
    insurance: claim.insurance, item: [{itemSequence: 1, adjudication: [{extension: [{
     url: pas + 'extension-reviewAction', extension: [{url: pas + 'extension-reviewActionCode',
      valueCodeableConcept: {coding: [{system: 'https://codesystem.x12.org/005010/306', code: 'A4'}]}}],
    }]}]}]}
   return response.writeHead(200, {'content-type': 'application/fhir+json'}).end(JSON.stringify({
    resourceType: 'Bundle', type: 'collection', entry: [{resource: review}],
   }))
  }
  const order = body.context.draftOrders.entry[0].resource
  const resource = {...order, extension: [{
   url: 'http://hl7.org/fhir/us/davinci-crd/StructureDefinition/ext-coverage-information',
   extension: [
    {url: 'coverage', valueReference: {reference: 'Coverage/primary'}},
    {url: 'covered', valueCode: 'covered'},
    {url: 'pa-needed', valueCode: 'auth-needed'},
    {url: 'doc-needed', valueCode: mode === 'conditional' ? 'conditional' : 'clinical'},
    {url: 'date', valueDate: '2026-01-01'},
    {url: 'coverage-assertion-id', valueString: 'synthetic-assertion'},
   ],
  }]}
  response.writeHead(200, {'content-type': 'application/json'}).end(JSON.stringify({
   cards: [], systemActions: [{type: 'update', resource}],
  }))
 })
 server.listen(0, '127.0.0.1')
 await once(server, 'listening')
 t.after(() => {server.closeAllConnections(); server.close()})
 const payer = api.createPayerCoverageRequirementsClient({
  endpoint: 'http://127.0.0.1:' + server.address().port + '/cds-services/emergency-order-sign',
  fhirBase: 'https://ehr.example.test/fhir', insurerReference: 'Organization/payer',
  coveragePrefetchKey: 'coverage', allowLoopbackHttp: true,
 })
 const discovery = {
  order: {resourceType: 'ServiceRequest', id: 'draft', status: 'draft', intent: 'order',
   subject: {reference: 'Patient/ehr-member'}, encounter: {reference: 'Encounter/ehr-encounter'}},
  coverage: {resourceType: 'Coverage', id: 'primary', status: 'active',
   beneficiary: {reference: 'Patient/ehr-member'}, payor: [{reference: 'Organization/payer'}]},
  selection: {patientId: 'ehr-member', encounterId: 'ehr-encounter', orderId: 'draft',
   coverageId: 'primary', userId: 'PractitionerRole/ehr-responder'},
  bearerToken: 'synthetic-crd-token',
 }
 const selected = {subjectReference: task[T.For], serviceRequestReference: task[T.Focus], payer, discovery,
  async isCurrent() {return permission},
 }
 const resolve = async binding => {
  assert.deepEqual(binding, {taskReference: command.taskReference, subjectReference: task[T.For],
   serviceRequestReference: task[T.Focus], providerDid: s.profile.providerDid,
   organizationReference: s.authorization.organizationReference,
   responderReference: s.authorization.memberPractitionerRoleReference, sector: DataspaceSectors.HealthCare})
  return selected
 }
 const query = (resolver = resolve, input = {taskReference: command.taskReference}) =>
  client.queryEmergencyCoverageRequirements(s.input, input, resolver)
 task[T.Owner] = groupReference
 await assert.rejects(async () => query(() => assert.fail('Unassigned Task cannot resolve a draft order')), /coverage_requirements_task_owner_required/)
 task[T.Owner] = s.authorization.memberPractitionerRoleReference
 await assert.rejects(() => query(resolve, {taskReference: command.taskReference, encounterId: 'other'}), /binding_denied/)
 await assert.rejects(() => query(async () => ({...selected, serviceRequestReference: 'ServiceRequest/other'})),
  /coverage_requirements_encounter_mismatch/)
 assert.deepEqual(await query(async () => undefined), {status: 'unavailable'})
 assert.equal(payerRequests.length, 0)
 assert.deepEqual(await query(), {status: 'matched', coverage: 'covered', priorAuthorization: 'auth-needed',
  documentation: 'clinical', assertedOn: '2026-01-01', assertionId: 'synthetic-assertion'})
 assert.equal(payerRequests[0].path, '/cds-services/emergency-order-sign')
 assert.deepEqual(payerRequests[0].body.context.draftOrders.entry[0].resource, discovery.order)
 mode = 'revoked'
 await assert.rejects(() => query(), /coverage_requirements_revoked/)
 await assert.rejects(() => query(), /coverage_requirements_revoked/)
 assert.equal(payerRequests.length, 2)
 mode = 'reassigned'
 permission = true
 await assert.rejects(() => query(), /coverage_requirements_task_changed/)
 task[T.Owner] = s.authorization.memberPractitionerRoleReference
 const dtrPayer = api.createPayerDtrQuestionnairePackageClient({
  baseUrl: 'http://127.0.0.1:' + server.address().port + '/fhir',
  fhirBase: 'https://ehr.example.test/fhir', insurerReference: 'Organization/payer', allowLoopbackHttp: true,
 })
 const retrieve = (input = {taskReference: command.taskReference}) =>
  client.retrieveEmergencyDocumentationPackages(s.input, input, async binding => ({
   ...await resolve(binding), documentation: {payer: dtrPayer, bearerToken: 'synthetic-dtr-token'},
  }))
 task[T.Owner] = groupReference
 await assert.rejects(async () => retrieve(), /documentation_task_owner_required/)
 task[T.Owner] = s.authorization.memberPractitionerRoleReference
 await assert.rejects(async () => retrieve({taskReference: command.taskReference, assertionId: 'forged'}), /binding_denied/)
 mode = 'answer'
 let requestIndex = payerRequests.length
 const received = await retrieve()
 assert.deepEqual(received, {status: 'matched', packages: [packageBundle]})
 assert.equal(payerRequests[requestIndex].path, '/cds-services/emergency-order-sign')
 assert.deepEqual(payerRequests[requestIndex + 1], {path: '/fhir/Questionnaire/$questionnaire-package', body: {
  resourceType: 'Parameters', parameter: [
   {name: 'coverage', resource: discovery.coverage}, {name: 'order', resource: discovery.order},
   {name: 'context', valueString: 'synthetic-assertion'},
  ],
 }})
 mode = 'conditional'
 requestIndex = payerRequests.length
 assert.deepEqual(await retrieve(), {status: 'not-requested'})
 assert.deepEqual(payerRequests.slice(requestIndex).map(request => request.path), ['/cds-services/emergency-order-sign'])
 mode = 'dtr-revoked'
 await assert.rejects(() => retrieve(), /documentation_revoked/)
 permission = true
 mode = 'dtr-reassigned'
 await assert.rejects(() => retrieve(), /documentation_task_changed/)
 task[T.Owner] = s.authorization.memberPractitionerRoleReference
 mode = 'offline'
 assert.deepEqual(await retrieve(), {status: 'unavailable'})
 assert.deepEqual(await query(), {status: 'unavailable'})
 assert.deepEqual(s.state.mutations, [])
 s.state.persistTaskTransition = true
 const started = await client.transitionEmergencyTriageTask(s.input, {taskReference: command.taskReference, action: 'start'})
 assert.equal(started.entry.claims[T.Status], 'in-progress')
 assert.equal(s.state.mutations.length, 1)
 assert.equal(payerRequests.length, 12)

 const completed = {...received.packages[0].entry[1].resource, id: 'clinical-response', meta: {versionId: '2'},
  status: 'completed', item: [{linkId: 'question-one', answer: [{valueString: 'synthetic reviewed answer'}]}]}
 const ref = reference => ({reference})
 const patient = 'Patient/ehr-member', encounter = 'Encounter/ehr-encounter', coverage = 'Coverage/primary'
 const provider = 'Organization/ehr-clinic', insurer = 'Organization/payer', claim = 'Claim/reviewed-request'
 const transaction = {system: 'https://ehr.example.test/pas', value: 'reviewed-transaction'}
 const timestamp = '2026-01-01T00:00:00Z'
 const bundle = {resourceType: 'Bundle', type: 'collection', identifier: transaction, timestamp, entry: [
  {resourceType: 'Claim', id: 'reviewed-request', status: 'active', use: 'preauthorization', created: timestamp,
   type: {coding: [{system: 'http://terminology.hl7.org/CodeSystem/claim-type', code: 'professional'}]},
   priority: {coding: [{system: 'http://terminology.hl7.org/CodeSystem/processpriority', code: 'normal'}]},
   provider: ref(provider), patient: ref(patient), insurer: ref(insurer),
   insurance: [{sequence: 1, focal: true, coverage: ref(coverage)}],
   supportingInfo: [{sequence: 1, category: {coding: [{system: 'http://terminology.hl7.org/CodeSystem/claiminformationcategory',
    code: 'info'}]}, valueReference: ref('QuestionnaireResponse/clinical-response')}],
   item: [{sequence: 1, informationSequence: [1], encounter: [ref(encounter)],
    productOrService: {coding: [{system: 'http://snomed.info/sct', code: '363680008'}]}}]},
  {resourceType: 'Patient', id: 'ehr-member'},
  {resourceType: 'Organization', id: 'ehr-clinic', name: 'Synthetic clinic'},
  {resourceType: 'Organization', id: 'payer', name: 'Synthetic payer'},
  {resourceType: 'Encounter', id: 'ehr-encounter', subject: ref(patient), status: 'in-progress',
   class: {system: 'http://terminology.hl7.org/CodeSystem/v3-ActCode', code: 'EMER'}},
  discovery.coverage, {...discovery.order, status: 'active'}, completed,
 ].map(resource => ({fullUrl: 'https://ehr.example.test/fhir/' + resource.resourceType + '/' + resource.id, resource}))}
 const pasSubmission = api.createPayerPriorAuthorizationSubmissionClient({
  baseUrl: 'http://127.0.0.1:' + server.address().port + '/fhir', insurerReference: insurer, allowLoopbackHttp: true,
 })
 const reviewedDigest = createHash('sha256').update(JSON.stringify(bundle)).digest('hex')
 const selection = {patient, provider, coverage, claim, itemSequence: 1, encounter, order: 'ServiceRequest/draft',
  questionnaire: completed.questionnaire, questionnaireResponse: 'QuestionnaireResponse/clinical-response',
  questionnaireResponseVersion: '2', transaction}
 let ehrRevision = '2'
 const resolveSubmission = async binding => ({
  ...await resolve(binding), payer: pasSubmission, submission: {
   bundle, selection, bearerToken: 'synthetic-pas-token',
   async isCurrent(approved) {return ehrRevision === '2' && approved.bundleSha256 === reviewedDigest},
   reserveSubmission: approved => s.vault.runTransaction(async vault => {
    const section = 'synthetic-pas-reservations'
    if (await vault.get(section, approved.transaction.value)) return false
    return vault.put(section, {id: approved.transaction.value, digest: approved.bundleSha256})
   }),
  },
 })
 const submit = (params = {taskReference: command.taskReference}) =>
  client.submitEmergencyPriorAuthorization(s.input, params, resolveSubmission)
 mode = 'answer'
 await assert.rejects(() => submit({taskReference: command.taskReference, bundle}), /binding_denied/)
 ehrRevision = '3'
 assert.deepEqual(await submit(), {status: 'unavailable'})
 ehrRevision = '2'
 assert.deepEqual(await submit(), {status: 'matched', responseId: 'pended-review', itemSequence: 1, reviewActionCode: 'A4'})
 assert.deepEqual(await submit(), {status: 'unavailable'})
 assert.deepEqual(payerRequests.slice(12), [{path: '/fhir/Claim/$submit', body: bundle}])
 assert.deepEqual(await s.vault.get('synthetic-pas-reservations', transaction.value),
  {id: transaction.value, digest: reviewedDigest})
 const tasks = await client.listEmergencyTriageTasks(s.input)
 const authoritative = tasks.find(({entry}) => entry.reference === command.taskReference)
 assert.equal(authoritative.entry.claims[T.Status], 'in-progress')
 assert.equal(s.state.mutations.length, 1)
})

test('checks the enrolled animal and responsible-person authority before and after a veterinary payer lookup', async t => {
 const s = await fixture('phone', HealthcareActorRoles.Veterinarian, DataspaceSectors.AnimalCare)
 const client = new (need())(s.options)
 const task = s.task.meta.claims
 task[T.Owner] = s.authorization.memberPractitionerRoleReference
 task[T.Status] = 'accepted'
 const taskReference = 'Task/' + s.task.id
 const subjectReference = task[T.For]
 const payerPatientReference = 'Patient/insured-animal'
 const insurerReference = 'Organization/pet-insurer'
 const coverageReference = 'Coverage/synthetic-pet-plan'
 const purpose = 'benefits'
 const service = 'http://snomed.info/sct|390906007'
 const calls = []
 let responsiblePersonAuthorized = true
 let mode = 'answer'
 const server = createServer(async (request, reply) => {
  const chunks = []
  for await (const chunk of request) chunks.push(chunk)
  const submitted = JSON.parse(Buffer.concat(chunks))
  calls.push(submitted)
  if (mode === 'offline') return reply.writeHead(503).end()
  if (mode === 'revoke') responsiblePersonAuthorized = false
  return reply.writeHead(200, {'content-type': 'application/fhir+json'}).end(JSON.stringify(
   coverageEligibilityResponseFlatToFhir({
    [A.Status]: 'active', [A.Purpose]: purpose, [A.Patient]: payerPatientReference, [A.Insurer]: insurerReference,
    [A.Created]: clock.toISOString(), [A.Request]: 'CoverageEligibilityRequest/' + submitted.id, [A.Outcome]: 'complete',
    [A.Coverage]: coverageReference, [A.ProductOrService]: service, [A.Inforce]: 'true',
   }),
  ))
 })
 server.listen(0, '127.0.0.1')
 await once(server, 'listening')
 t.after(() => {server.closeAllConnections(); server.close()})
 const payer = api.createPayerCoverageEligibilityClient({
  endpoint: 'http://127.0.0.1:' + server.address().port + '/eligibility',
  insurerReference, allowLoopbackHttp: true,
 })
 const coverage = {subjectReference, payer, bearerToken: 'fixture-pet-payer',
  claims: {[Q.Status]: 'active', [Q.Purpose]: purpose, [Q.Patient]: payerPatientReference,
   [Q.Insurer]: insurerReference, [Q.Created]: clock.toISOString(), [Q.Coverage]: coverageReference, [Q.ProductOrService]: service},
  async isCurrent() {return true}}
 const animalAuthority = {animalSubjectReference: subjectReference, payerPatientReference,
  async isResponsiblePersonAuthorizationCurrent(scope) {
   assert.equal(scope.taskReference, taskReference)
   assert.equal(scope.subjectReference, subjectReference)
   assert.equal(scope.payerPatientReference, payerPatientReference)
   assert.equal(scope.coverageReference, coverageReference)
   assert.equal(scope.insurerReference, insurerReference)
   assert.equal(scope.productOrService, service)
   return responsiblePersonAuthorized
  }}
 const query = selected => client.queryEmergencyCoverageEligibility(s.input, {taskReference}, async binding => {
  assert.equal(binding.sector, DataspaceSectors.AnimalCare)
  assert.equal(binding.subjectReference, subjectReference)
  return selected
 })
 await assert.rejects(() => query(coverage), /coverage_animal_binding_required/)
 await assert.rejects(() => query({...coverage, animalAuthority: {...animalAuthority, animalSubjectReference: 'Patient/another-animal'}}),
  /coverage_animal_binding_invalid/)
 await assert.rejects(() => query({...coverage, animalAuthority: {...animalAuthority, payerPatientReference: 'Patient/policyholder'}}),
  /coverage_animal_binding_invalid/)
 responsiblePersonAuthorized = false
 await assert.rejects(() => query({...coverage, animalAuthority}), /coverage_responsible_person_authorization_revoked/)
 assert.equal(calls.length, 0)

 responsiblePersonAuthorized = true
 const result = await query({...coverage, animalAuthority})
 assert.equal(result.status, 'answered')
 assert.equal(result.claims[A.Inforce], 'true')
 assert.equal(calls[0].patient.reference, payerPatientReference)
 mode = 'revoke'
 await assert.rejects(() => query({...coverage, animalAuthority}), /coverage_responsible_person_authorization_revoked/)
 assert.equal(calls.length, 2)

 responsiblePersonAuthorized = true
 mode = 'offline'
 assert.deepEqual(await query({...coverage, animalAuthority}), {status: 'unavailable'})
 const started = await client.transitionEmergencyTriageTask(s.input, {taskReference, action: 'start'})
 assert.equal(started.entry.claims[T.Status], 'in-progress')
 assert.equal(s.state.mutations.length, 1)
})
