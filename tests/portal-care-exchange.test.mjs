// Flow contract: real loopback HTTP transports the same care operations between authorized BFF clients and the owning vault; an absent provider, bad service credential or another subject cannot grant access. Appointment offers convey only the service, location and slot identity to the authorized host.
import test from 'node:test'
import assert from 'node:assert/strict'
import {createServer} from 'node:http'
import {randomBytes} from 'node:crypto'
import {PortalDemoExchange,PortalDemoExchangeClient,createPortalDemoExchangeHandler} from '../dist/portal-demo-exchange.js'
import {PortalConsentVaultProvider} from '../dist/portal-consent-vault.js'
import {buildConsentClaimsSimple} from 'sos-data-utils-ts/consent-coverage'
import {HealthcareActorRoles} from 'sos-data-utils-ts/healthcare-roles'
import {HealthcareConsentPurposes} from 'fhir-data-utils-ts'
import {IndividualLogicalSections} from 'sos-data-utils-ts/individual-sections'
import {ClaimConsent as C} from 'fhir-data-utils-ts'
import {PortalCareVaultProvider} from '../dist/portal-care-vault.js'
import {createAesGcmProfileSealer} from '../dist/profile-sealer.js'
import {TransactionalMemoryVaultRepository} from '../dist/transactional-vault.js'
import {buildDemoWorkspaceScope,demoWorkspaceStorageNamespace} from 'sos-data-utils-ts/demo-workspace-scope'
import {createPortalDemoCareEntries} from 'sos-data-utils-ts/portal-demo-care-fixtures'
import {REPOSITORY_SAFE_EXAMPLES as examples} from 'sos-data-utils-ts/repository-privacy'
import {EncounterClaim as E,EncounterStatusR5 as S} from 'fhir-data-utils-ts/claims'
import {buildFlatClaimResourceEntry} from 'fhir-data-utils-ts/flat-claim-resource-graph'
import {FHIR_ENCOUNTER_TRANSFER_TEST_DATA as encounterFixture} from 'fhir-data-utils-ts/data'
import {TaskClaim} from 'sos-data-utils-ts/task-artifact-schema'
import {SOSCHAIN_DEMO_ORGANIZATIONS,SOSCHAIN_PROFESSIONAL_DEMO_PROFILES} from 'sos-data-utils-ts/portal-access-profiles'
import {SOSCHAIN_PERSONAL_DEMO_HOUSEHOLD} from 'sos-data-utils-ts/portal-demo-fixtures'
import {buildSubjectCommunicationGroupReference} from 'sos-data-utils-ts/subject-communication-group'
import {CommunicationClaim} from 'fhir-data-utils-ts'

async function fixture(t,withCare=true,threadAccess,appointmentOffers){
  const store=new TransactionalMemoryVaultRepository(),bearer=randomBytes(32).toString('base64url')
  const scope=buildDemoWorkspaceScope({deployment:'test',network:'demo',portalFamily:examples.tenantId,tenantId:`demo-${examples.tenantId}`})
  const provider=new PortalCareVaultProvider({store,scopeKey:scope.key,subjectIdentifier:examples.didWeb,generationId:examples.resourceUuid,
    actorIdentifier:examples.didWeb,recipientActorIdentifier:examples.didWeb,expiresAt:Date.now()+60_000,
    communicationsCollection:`${demoWorkspaceStorageNamespace(scope)}__demo-communications`,assertAccess:async()=>{},threadAccess,appointmentOffers})
  await provider.seed(createPortalDemoCareEntries({subjectReference:examples.didWeb,idPrefix:examples.resourceUuid,now:Date.now()}))
  const consents=new PortalConsentVaultProvider({store,scopeKey:scope.key,subjectIdentifier:examples.didWeb,generationId:examples.resourceUuid,expiresAt:Date.now()+60_000,assertAccess:async()=>{}})
  let factoryCalls=0
  const exchange=new PortalDemoExchange({store})
  await exchange.registerCard(scope,{cardNumber:SOSCHAIN_PERSONAL_DEMO_HOUSEHOLD[0].cardNumber21,generationId:examples.resourceUuid,
    subjectIdentifier:examples.didWeb,displayName:examples.individualGivenName,controllerActorIdentifier:examples.didWeb,
    subjectKind:'person',sourceSector:'onehealth-research',expiresAt:Date.now()+60_000})
  const handler=createPortalDemoExchangeHandler({scope,bearer,exchange,consentProviderFactory:async input=>{
    if(input.subjectIdentifier!==examples.didWeb||input.participant.actorIdentifier!==examples.didWeb)throw new Error('consent_subject_forbidden')
    return {provider:consents,actor:{actorKind:'professional',email:examples.firstContactEmail},actorRole:HealthcareActorRoles.MedicalDoctors}
  },...(withCare?{careInboxProvider:async input=>{
    if(input.participant.actorIdentifier!==examples.didWeb)throw new Error('care_inbox_forbidden')
    return [examples.didWeb]
  },careProviderFactory:async input=>{
    factoryCalls++
    if(input.subjectIdentifier!==examples.didWeb||input.participant.actorIdentifier!==examples.didWeb)throw new Error('care_subject_forbidden')
    return provider
  }}:{})})
  const server=createServer(async(req,res)=>{
    try{
      const chunks=[];for await(const chunk of req)chunks.push(chunk)
      const response=await handler(new Request('http://localhost'+req.url,{method:req.method,headers:req.headers,body:Buffer.concat(chunks)}))
      res.writeHead(response.status,Object.fromEntries(response.headers));res.end(Buffer.from(await response.arrayBuffer()))
    }catch{res.writeHead(500);res.end()}
  })
  // This loopback address is an OS-assigned test listener, never an operational endpoint.
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve))
  t.after(async()=>{server.closeAllConnections();await new Promise(resolve=>server.close(resolve))})
  const baseUrl=`http://127.0.0.1:${server.address().port}`
  return {scope,store,provider,consents,bearer,baseUrl,exchange,client:new PortalDemoExchangeClient({baseUrl,bearer}),factoryCalls:()=>factoryCalls,
    participant:{actorIdentifier:examples.didWeb}}
}

test('accepts host-validated permission audit context for a private organization',async t=>{
 const f=await fixture(t)
 const claims={...buildConsentClaimsSimple({subjectDid:examples.didWeb,actor:examples.firstContactEmail,actorRole:HealthcareActorRoles.MedicalDoctors,purpose:HealthcareConsentPurposes.Treatment,actions:[IndividualLogicalSections.Encounters.attributeValue],consentIdentifier:examples.resourceUuid}).consentClaims,[C.status]:'draft'}
 const participant={...f.participant,profileId:'doctor',organizationReference:`Organization/${examples.resourceUuid}`}
 const requestContext={organizationLabel:'Private Demo organization',organizationDid:examples.didWeb,roleLabel:'Doctor'}
 await f.store.runTransaction(transaction=>f.exchange.recordPermissionRequest(f.scope,examples.didWeb,participant,claims,transaction,false,requestContext))
 const requests=await f.exchange.listPermissionRequests(f.scope,examples.didWeb,examples.didWeb)
 assert.equal(requests[0].organizationLabel,requestContext.organizationLabel)
 assert.equal(requests[0].organizationDid,requestContext.organizationDid)
})

test('recipient inbox discovery crosses real HTTP without a caller-supplied subject',async t=>{
  const f=await fixture(t)
  assert.deepEqual(await f.client.careInboxSubjects(f.scope,f.participant),[examples.didWeb])
  await assert.rejects(f.client.careInboxSubjects(f.scope,{actorIdentifier:examples.firstContactIdentifier}),/care_inbox_forbidden/u)
  const other=new PortalDemoExchangeClient({baseUrl:f.baseUrl,bearer:'fixture-wrong-token-at-least-32-characters'})
  await assert.rejects(other.careInboxSubjects(f.scope,f.participant),/demo_exchange_unauthorized/u)
})

test('an authenticated peer reads and updates the same persisted care resource over HTTP',async t=>{
  const f=await fixture(t)
  const first=await f.client.care(f.scope,examples.didWeb,f.participant,{kind:'search',resourceType:'Task'})
  assert.equal(first.kind,'resources');assert.equal(first.resources.length,1)
  const entry=first.resources[0].entry
  const result=await f.client.care(f.scope,examples.didWeb,f.participant,{kind:'save',entry:{...entry,claims:{...entry.claims,[TaskClaim.Description]:'Updated through the peer BFF'}},mode:'update',options:{expectedRevision:1}})
  assert.equal(result.resources[0].revision,2)
  assert.deepEqual(result.resources,await f.provider.search('Task'))
  const notices=await f.client.care(f.scope,examples.didWeb,f.participant,{kind:'notifications'})
  assert.equal(notices.notifications.length,1)
})

test('conflicting reuse of a sent encounter message preserves HTTP 409', async t => {
  const party={author:examples.didWeb,recipient:examples.firstContactIdentifier,senderName:'Care service',canSend:true}
  const sealer=createAesGcmProfileSealer(randomBytes(32))
  const f=await fixture(t,true,{sealer:async()=>sealer,authorize:async()=>party})
  const encounter=(await f.provider.search('Encounter'))[0].entry
  await f.provider.save({...encounter,claims:{...encounter.claims,[E.Status]:S.InProgress,[E.ActualPeriodStart]:new Date().toISOString()}},'update')
  const input={kind:'send-thread-message',encounterReference:encounter.reference,operationId:examples.resourceUuid,text:'Message for the care team.'}
  const sent=await f.client.care(f.scope,examples.didWeb,f.participant,input)
  assert.equal(sent.message.text,input.text)
  await assert.rejects(f.client.care(f.scope,examples.didWeb,f.participant,{...input,text:'Different text.'}),
    {message:'care_thread_message_conflict',status:409})
})

test('a permission request atomically records one Communication carrying its draft Consent Bundle and retries without duplication',async t=>{
 const f=await fixture(t)
 const claims={...buildConsentClaimsSimple({subjectDid:examples.didWeb,actor:examples.firstContactEmail,actorRole:HealthcareActorRoles.MedicalDoctors,purpose:HealthcareConsentPurposes.Treatment,actions:[IndividualLogicalSections.Encounters.attributeValue],consentIdentifier:examples.resourceUuid}).consentClaims,[C.status]:'draft'}
 await f.client.consent(f.scope,examples.didWeb,f.participant,{kind:'request',claims})
 await f.client.consent(f.scope,examples.didWeb,f.participant,{kind:'request',claims})
 const notices=await f.store.query(`${demoWorkspaceStorageNamespace(f.scope)}__demo-communications`,{})
 assert.equal(notices.length,1)
 const communication=notices[0].communication.body.data[0].resource.meta.claims
 assert.equal(communication[CommunicationClaim.Sender],f.participant.actorIdentifier)
 assert.equal(communication[CommunicationClaim.Recipient],examples.didWeb)
 const bundle=JSON.parse(Buffer.from(communication[CommunicationClaim.ContentAttachmentData],'base64').toString('utf8'))
 assert.equal(bundle.resourceType,'Bundle');assert.equal(bundle.data.length,1)
 assert.equal(bundle.data[0].resource.resourceType,'Consent')
 assert.deepEqual(bundle.data[0].resource.meta.claims,claims)
 assert.equal((await f.consents.read()).revision,1)
 await assert.rejects(f.store.runTransaction(transaction=>f.exchange.recordPermissionRequest(f.scope,examples.didWeb,{actorIdentifier:examples.didWeb+':other'},claims,transaction,true)),/consent_request_conflict/)
 assert.deepEqual(await f.exchange.listRecipientEvents(f.scope,f.participant),[])
})

test('a failed permission-request Communication write rolls back its draft Consent',async t=>{
 const f=await fixture(t)
 const run=f.store.runTransaction.bind(f.store)
 f.store.runTransaction=callback=>run(transaction=>callback(new Proxy(transaction,{get(target,key){
  if(key==='put')return async(collection,record)=>{if(record.communication)throw new Error('injected_permission_audit_failure');return target.put(collection,record)}
  const value=Reflect.get(target,key);return typeof value==='function'?value.bind(target):value
 }})))
 const claims={...buildConsentClaimsSimple({subjectDid:examples.didWeb,actor:examples.firstContactEmail,actorRole:HealthcareActorRoles.MedicalDoctors,purpose:HealthcareConsentPurposes.Treatment,actions:[IndividualLogicalSections.Encounters.attributeValue],consentIdentifier:examples.resourceUuid}).consentClaims,[C.status]:'draft'}
 await assert.rejects(f.client.consent(f.scope,examples.didWeb,f.participant,{kind:'request',claims}))
 assert.deepEqual(await f.consents.read(),{revision:0,claims:[]})
 assert.deepEqual(await f.store.query(`${demoWorkspaceStorageNamespace(f.scope)}__demo-communications`,{}),[])
})

test('care notices and call Communications coexist without breaking the call timeline',async t=>{
  const f=await fixture(t),caller=examples.didWeb+':professional',group=buildSubjectCommunicationGroupReference(caller)
  await f.exchange.registerCard(f.scope,{cardNumber:SOSCHAIN_PERSONAL_DEMO_HOUSEHOLD[0].cardNumber21,generationId:examples.resourceUuid,
    subjectIdentifier:examples.didWeb,displayName:examples.individualGivenName,controllerActorIdentifier:examples.didWeb,
    subjectKind:'person',sourceSector:'onehealth-research',expiresAt:Date.now()+60_000})
  const task=(await f.provider.search('Task'))[0]
  await f.provider.save({...task.entry,claims:{...task.entry.claims,[TaskClaim.Description]:'Updated task'}},'update')
  const event={version:1,callId:examples.resourceUuid,threadId:buildSubjectCommunicationGroupReference(examples.didWeb),subjectIdentifier:examples.didWeb,
    professionalGroupReference:group,callerActorIdentifier:caller,recipientActorIdentifier:examples.didWeb,media:['audio'],state:'ringing',occurredAt:new Date().toISOString()}
  await f.exchange.submitEvent(f.scope,event,{actorIdentifier:caller,professionalGroupReference:group})
  const calls=await f.exchange.listEvents(f.scope,examples.didWeb,{actorIdentifier:examples.didWeb})
  assert.equal(calls.length,1)
  assert.equal(calls[0].callId,event.callId)
  assert.equal((await f.provider.notifications()).length,1)
})

test('invalid service credentials, missing provider and forged subject fail closed',async t=>{
  const f=await fixture(t)
  const bad=new PortalDemoExchangeClient({baseUrl:f.baseUrl,bearer:randomBytes(32).toString('base64url')})
  await assert.rejects(bad.care(f.scope,examples.didWeb,f.participant,{kind:'search',resourceType:'Encounter'}))
  assert.equal(f.factoryCalls(),0)
  await assert.rejects(f.client.care(f.scope,examples.didWeb+':other',f.participant,{kind:'search',resourceType:'Encounter'}),/forbidden/)
  const disabled=await fixture(t,false)
  await assert.rejects(disabled.client.care(disabled.scope,examples.didWeb,disabled.participant,{kind:'search',resourceType:'Task'}),/unavailable/)
})

test('atomic encounter commands cross the real peer HTTP boundary and read back immutable history',async t=>{
  const f=await fixture(t),item=encounterFixture.source
  const create=buildFlatClaimResourceEntry({resourceType:'Encounter',entryId:item.id,claims:{[E.Subject]:examples.didWeb,[E.Status]:S.Planned,[E.Class]:`${encounterFixture.class.system}|${encounterFixture.class.code}`,[E.ServiceProvider]:encounterFixture.senderReference,[E.ServiceType]:item.serviceReference}})
  const mutation={operationId:item.id,encounterReference:create.reference,create}
  await f.client.care(f.scope,examples.didWeb,f.participant,{kind:'encounter',mutation})
  const start={operationId:encounterFixture.sourceHistory.id,encounterReference:create.reference,expectedRevision:1,status:S.InProgress}
  await f.client.care(f.scope,examples.didWeb,f.participant,{kind:'encounter',mutation:start})
  await f.client.care(f.scope,examples.didWeb,f.participant,{kind:'encounter',mutation:start})
  const history=await f.client.care(f.scope,examples.didWeb,f.participant,{kind:'search',resourceType:'EncounterHistory'})
  assert.equal(history.resources.length,1)
  assert.deepEqual(history.resources,await f.provider.search('EncounterHistory'))
  const records=await f.client.care(f.scope,examples.didWeb,f.participant,{kind:'search',resourceType:'Encounter'})
  assert.equal(records.resources.find(row=>row.entry.reference===create.reference).revision,2)
})

test('encounter conflicts retain their public error category and HTTP status',async t=>{
 const f=await fixture(t),item=encounterFixture.source
 const create=buildFlatClaimResourceEntry({resourceType:'Encounter',entryId:item.id,claims:{[E.Subject]:examples.didWeb,[E.Status]:S.Planned,[E.Class]:`${encounterFixture.class.system}|${encounterFixture.class.code}`}})
 const mutation={operationId:item.id,encounterReference:create.reference,create}
 await f.client.care(f.scope,examples.didWeb,f.participant,{kind:'encounter',mutation})
 const response=await fetch(f.baseUrl+'/api/internal/demo/exchange',{method:'POST',headers:{authorization:`Bearer ${f.bearer}`,'content-type':'application/json'},body:JSON.stringify({operation:'care',scope:f.scope,subjectIdentifier:examples.didWeb,participant:f.participant,care:{kind:'encounter',mutation:{...mutation,create:{...create,claims:{...create.claims,[E.ServiceType]:encounterFixture.destination.serviceReference}}}}})})
 assert.equal(response.status,409)
 assert.deepEqual(await response.json(),{error:'encounter_idempotency_conflict'})
})

test('the authenticated peer can request a draft and inspect its exact effective permissions, but cannot approve itself',async t=>{
 const f=await fixture(t),section=IndividualLogicalSections.Encounters.attributeValue
 const claims=buildConsentClaimsSimple({subjectDid:examples.didWeb,actor:examples.firstContactEmail,actorRole:HealthcareActorRoles.MedicalDoctors,purpose:HealthcareConsentPurposes.Treatment,actions:[section],consentIdentifier:examples.resourceUuid}).consentClaims
 const inspect={kind:'inspect',purpose:HealthcareConsentPurposes.Treatment,sections:[section]}
 assert.equal((await f.client.consent(f.scope,examples.didWeb,f.participant,inspect)).evaluation.allowed,false)
 await assert.rejects(f.client.consent(f.scope,examples.didWeb,f.participant,{kind:'request',claims}),/draft/)
 const draft={...claims,[C.status]:'draft'}
 await assert.rejects(f.client.consent(f.scope,examples.didWeb,f.participant,{kind:'request',claims:{...draft,[C.actorIdentifier]:examples.individualEmail}}),error=>error.message.includes('forbidden')&&error.status===403)
 const requested=await f.client.consent(f.scope,examples.didWeb,f.participant,{kind:'request',claims:draft})
 assert.equal(requested.kind,'request');assert.equal(requested.claims[C.status],'draft')
 assert.equal((await f.client.consent(f.scope,examples.didWeb,f.participant,inspect)).evaluation.allowed,false)
 await f.consents.replace([{...claims,[C.actorIdentifier]:examples.firstContactEmail+','+examples.individualEmail}],1)
 const effective=await f.client.consent(f.scope,examples.didWeb,f.participant,inspect)
 assert.equal(effective.evaluation.allowed,true)
 assert.equal(JSON.stringify(effective).includes(examples.individualEmail),false)
 await assert.rejects(f.client.consent(f.scope,examples.didWeb+':other',f.participant,inspect))
})

test('permission audit exposes the verified requesting organization to the controller, including country requests',async t=>{
 const f=await fixture(t),profile=SOSCHAIN_PROFESSIONAL_DEMO_PROFILES.find(item=>item.id==='doctor'),organization=SOSCHAIN_DEMO_ORGANIZATIONS.find(item=>item.sector===profile.sector)
 const claims={...buildConsentClaimsSimple({subjectDid:examples.didWeb,actor:examples.countryIso2,actorRole:profile.roleClaim,purpose:HealthcareConsentPurposes.Treatment,actions:[IndividualLogicalSections.Encounters.attributeValue],consentIdentifier:examples.resourceUuid}).consentClaims,[C.status]:'draft'}
 const participant={...f.participant,profileId:profile.id,organizationReference:organization.organizationUrn.replace('urn:uuid:','Organization/')}
 await f.store.runTransaction(transaction=>f.exchange.recordPermissionRequest(f.scope,examples.didWeb,participant,claims,transaction,false))
 assert.equal(typeof f.exchange.listPermissionRequests,'function')
 const requests=await f.exchange.listPermissionRequests(f.scope,examples.didWeb,examples.didWeb)
 assert.equal(requests.length,1);assert.equal(requests[0].consentIdentifier,examples.resourceUuid)
 assert.equal(requests[0].organizationLabel,organization.titleEn);assert.equal(requests[0].organizationDid,organization.organizationDid)
 await assert.rejects(f.exchange.listPermissionRequests(f.scope,examples.didWeb,examples.didWeb+':other'),/forbidden/)
})

test('appointment offers cross the authenticated peer and reject browser-supplied authority and times',async t=>{
  const serviceReference='HealthcareService/donation',locationReference='Location/centre'
  const slot={reference:'Slot/plasma',start:'2030-01-02T13:00:00.000Z',end:'2030-01-02T14:00:00.000Z'}
  const selection={serviceReference,locationReference}
  const request={...selection,slotReference:slot.reference,operationId:'plasma-invitation'}
  const calls=[]
  const f=await fixture(t,true,undefined,{
    slots:async input=>{calls.push(input);return [slot]},
    propose:async input=>{calls.push(input);return {id:'offered-plasma',status:'pending'}},
  })
  assert.deepEqual(await f.client.care(f.scope,examples.didWeb,f.participant,{kind:'appointment-offer-slots',selection}),
    {kind:'appointment-offer-slots',slots:[slot]})
  assert.deepEqual(await f.client.care(f.scope,examples.didWeb,f.participant,{kind:'propose-appointment-offer',request}),
    {kind:'appointment-offer',appointment:{id:'offered-plasma',status:'pending'}})
  await assert.rejects(f.client.care(f.scope,examples.didWeb,f.participant,{kind:'propose-appointment-offer',request:{...request,start:slot.start}}),/care_appointment_offer_invalid/u)
  await assert.rejects(f.client.care(f.scope,examples.firstContactIdentifier,f.participant,{kind:'propose-appointment-offer',request}),/care_subject_forbidden/u)
  await assert.rejects(f.client.care(f.scope,examples.didWeb,f.participant,{kind:'appointment-offer-slots',selection:{...selection,locationReference:'Place/centre'}}),/care_appointment_offer_invalid/u)
  const replacement={appointmentReference:'Appointment/offered-plasma',expectedRevision:2}
  assert.deepEqual(await f.client.care(f.scope,examples.didWeb,f.participant,{kind:'propose-appointment-offer',
    request:{...request,operationId:'centre-change',replacement}}),{kind:'appointment-offer',appointment:{id:'offered-plasma',status:'pending'}})
  await assert.rejects(f.client.care(f.scope,examples.didWeb,f.participant,{kind:'propose-appointment-offer',
    request:{...request,replacement:{...replacement,expectedRevision:'2'}}}),/care_appointment_offer_invalid/u)
  await assert.rejects(f.client.care(f.scope,examples.didWeb,f.participant,{kind:'propose-appointment-offer',
    request:{...request,replacement:{...replacement,actorIdentifier:examples.didWeb}}}),/care_appointment_offer_invalid/u)
  assert.deepEqual(calls,[selection,request,{...request,operationId:'centre-change',replacement}])
})
