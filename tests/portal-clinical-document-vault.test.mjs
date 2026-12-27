// Flow contract: one canonical transactional vault retains the original immutable R4 document and revision, while every save/read/replay rechecks current subject/organization/assignment authority; authenticated Demo peers share that same store without granting authority from submitted Bundle fields or caller role codes.
import assert from 'node:assert/strict'
import test from 'node:test'
import {FhirCodeSystems} from 'fhir-data-utils-ts'
import {HealthcareCoreSections} from 'sos-data-utils-ts/healthcare-sections'
import * as sdk from '../dist/index.js'
import {TransactionalMemoryVaultRepository} from '../dist/transactional-vault.js'
import {buildDemoWorkspaceScope} from 'sos-data-utils-ts/demo-workspace-scope'
import {REPOSITORY_SAFE_EXAMPLES as safe} from 'sos-data-utils-ts/repository-privacy'
import {FhirIpsCreatorKinds} from 'sos-data-utils-ts/clinical-creator-contract'
import {HealthcareActorRoles} from 'sos-data-utils-ts/healthcare-roles'
const scope=buildDemoWorkspaceScope({deployment:'test',network:'demo',portalFamily:'soschain',tenantId:'demo-soschain'})
const organization=`Organization/${safe.demoOrganizationUuids.healthCare}`,subject=`Patient/${safe.resourceUuid}`,assignment=`urn:uuid:${safe.demoOrganizationUuids.animalCare}`,person=`urn:uuid:${safe.demoOrganizationUuids.publicSafety}`,documentReference=`Composition/${safe.resourceUuid}`
function nativeBundle(){return{resourceType:'Bundle',type:'document',identifier:{system:safe.httpsBaseUrl,value:'original-business-identity'},entry:[
 {fullUrl:documentReference,resource:{resourceType:'Composition',id:safe.resourceUuid,status:'final',date:'2026-11-18T08:00:00Z',type:{text:'Synthetic source document'},subject:{reference:subject},author:[{reference:organization}],attester:[{mode:'professional',party:{reference:assignment}}],title:'Original caf? ?',section:[{title:'Recorded care',entry:[{reference:`Procedure/${safe.resourceUuid}`}]}]}},
 {fullUrl:subject,resource:{resourceType:'Patient',id:safe.resourceUuid,name:[{text:'Synthetic individual'}]}},
 {fullUrl:`Procedure/${safe.resourceUuid}`,resource:{resourceType:'Procedure',id:safe.resourceUuid,status:'completed',subject:{reference:subject},code:{coding:[{system:'urn:synthetic:codes',code:'original-code'}]},performedDateTime:'2026-11-18T07:00:00Z',extension:[{url:'urn:synthetic:extension',valueString:'retain exact native data'}]}},
 {fullUrl:assignment,resource:{resourceType:'PractitionerRole',id:safe.demoOrganizationUuids.animalCare,practitioner:{reference:person},organization:{reference:organization}}},
 {fullUrl:person,resource:{resourceType:'Practitioner',id:safe.demoOrganizationUuids.publicSafety}},
 {fullUrl:organization,resource:{resourceType:'Organization',id:safe.demoOrganizationUuids.healthCare}},
]}}
function providerType(){assert.equal(typeof sdk.PortalClinicalDocumentVaultProvider,'function','owned original-document provider required');return sdk.PortalClinicalDocumentVaultProvider}
function fixture(){const state={allowed:true,authorizationRevision:'grant-1',calls:[],now:1_800_000_000_000},store=new TransactionalMemoryVaultRepository();const options={store,scopeKey:scope.key,subjectIdentifier:`urn:uuid:${safe.resourceUuid}`,generationId:'generation-one',expiresAt:state.now+60_000,organizationReference:organization,authorIdentifier:assignment,now:()=>state.now,authorize:async(tx,action,reference)=>{state.calls.push({tx,action,reference});if(!state.allowed)throw new Error('clinical_document_authority_forbidden');return{authorizationRevision:state.authorizationRevision,organizationReference:organization,subjectReference:subject,licensedClinicalAuthor:true,permittedResourceTypes:['Composition','Patient','Procedure','PractitionerRole','Practitioner','Organization'],fhirVersion:'4.0.1',clinicalCreatorBinding:{kind:FhirIpsCreatorKinds.Professional,actorIdentifier:person,authorIdentifier:assignment,ownerIdentifier:organization,role:HealthcareActorRoles.Dentist}}}};return{state,store,options,command:{operationId:'original-document-one',documentReference,bundle:nativeBundle()}}}
test('retained control: the real memory vault rolls back the original row on transaction failure',async()=>{const store=new TransactionalMemoryVaultRepository();await store.put('synthetic-original-documents',{id:'one',revision:'1'});await assert.rejects(store.runTransaction(async tx=>{await tx.put('synthetic-original-documents',{id:'one',revision:'2'});throw Error('rollback-control')}),/rollback-control/);assert.equal((await store.get('synthetic-original-documents','one')).revision,'1')})
test('stores exact native Bundle and immutable revision through restart instead of materializing an IPS substitute',async()=>{const Provider=providerType(),f=fixture(),before=structuredClone(f.command.bundle),provider=new Provider(f.options),saved=await provider.saveDocument(f.command);assert.equal(saved.revision,'1');assert.equal(saved.documentReference,documentReference);assert.deepEqual(saved.bundle,before);f.command.bundle.entry[0].resource.title='Caller later changed its object';const reopened=await new Provider(f.options).readAuthorizedDocument({documentReference});assert.deepEqual(reopened.bundle,before);assert.equal(reopened.authorizationRevision,'grant-1');reopened.bundle.entry[0].resource.title='Returned object mutation';assert.deepEqual((await provider.readAuthorizedDocument({documentReference})).bundle,before);assert.ok(f.state.calls.every(call=>call.tx&&call.reference===documentReference))})
test('serializes same-operation concurrent saves and binds body identity on replay',async()=>{const Provider=providerType(),f=fixture(),provider=new Provider(f.options);const[first,second]=await Promise.all([provider.saveDocument(f.command),provider.saveDocument(f.command)]);assert.deepEqual(second,first);const changed=structuredClone(f.command);changed.bundle.entry[0].resource.title='Different clinical intent';await assert.rejects(provider.saveDocument(changed),/idempotency_conflict/);assert.deepEqual(await provider.readAuthorizedDocument({documentReference}),first)})
test('updates only the expected stored revision and leaves the original intact on stale update',async()=>{const Provider=providerType(),f=fixture(),provider=new Provider(f.options);await provider.saveDocument(f.command);const next=structuredClone(f.command);next.operationId='revision-two';next.expectedRevision='1';next.bundle.entry[0].resource.title='Second original';const changed=await provider.saveDocument(next);assert.equal(changed.revision,'2');await assert.rejects(provider.saveDocument({...next,operationId:'stale-revision'}),/revision_conflict/);assert.deepEqual((await provider.readAuthorizedDocument({documentReference})).bundle,next.bundle)})
test('rechecks current permission for reads and operation replays rather than storing an authority flag',async()=>{const Provider=providerType(),f=fixture(),provider=new Provider(f.options);await provider.saveDocument(f.command);f.state.authorizationRevision='grant-2';assert.equal((await provider.readAuthorizedDocument({documentReference})).authorizationRevision,'grant-2');f.state.allowed=false;await assert.rejects(provider.readAuthorizedDocument({documentReference}),/forbidden/);await assert.rejects(provider.saveDocument(f.command),/forbidden/)})
test('denies subject, organization and assignment substitutions from native data or current authority',async()=>{const Provider=providerType();for(const change of ['subject','author','organization','assignment','unlicensed']){const f=fixture(),options={...f.options},command=structuredClone(f.command);if(change==='subject')command.bundle.entry[0].resource.subject.reference='Patient/foreign';if(change==='author')command.bundle.entry[0].resource.author=[{reference:'PractitionerRole/foreign'}];if(['organization','assignment','unlicensed'].includes(change)){const original=options.authorize;options.authorize=async(...args)=>{const value=await original(...args);return change==='organization'?{...value,organizationReference:'Organization/foreign'}:change==='assignment'?{...value,clinicalCreatorBinding:{...value.clinicalCreatorBinding,authorIdentifier:'PractitionerRole/foreign'}}:{...value,licensedClinicalAuthor:false}}}await assert.rejects(new Provider(options).saveDocument(command),/forbidden|binding|invalid/);assert.equal(await new Provider(f.options).readAuthorizedDocument({documentReference}),undefined)}})
test('isolates foreign scope/generation and rejects expired document contexts',async()=>{const Provider=providerType(),f=fixture();await new Provider(f.options).saveDocument(f.command);assert.equal(await new Provider({...f.options,scopeKey:scope.key+'-foreign'}).readAuthorizedDocument({documentReference}),undefined);assert.equal(await new Provider({...f.options,generationId:'foreign-generation'}).readAuthorizedDocument({documentReference}),undefined);f.state.now=f.options.expiresAt+1;await assert.rejects(new Provider(f.options).readAuthorizedDocument({documentReference}),/expired/)})
test('rolls back native document plus receipt and performs every authorization/state read before writes',async()=>{const Provider=providerType(),f=fixture(),run=f.store.runTransaction.bind(f.store);let inject=true;f.store.runTransaction=callback=>run(async tx=>{let writes=0;return callback({...tx,get:async(...args)=>{assert.equal(writes,0,'read after write');return tx.get(...args)},query:async(...args)=>{assert.equal(writes,0,'query after write');return tx.query(...args)},put:async(...args)=>{writes++;const result=await tx.put(...args);if(inject&&writes===2)throw Error('injected-document-receipt-write');return result}})});const provider=new Provider(f.options);await assert.rejects(provider.saveDocument(f.command),/injected-document-receipt-write/);assert.equal(await provider.readAuthorizedDocument({documentReference}),undefined);inject=false;assert.equal((await provider.saveDocument(f.command)).revision,'1')})
test('shares the original document through authenticated peer save/read and preserves phone, scope and bearer checks',async()=>{const Provider=providerType(),f=fixture(),provider=new Provider(f.options),bearer='synthetic-peer-clinical-document-token-32-characters',participant={actorIdentifier:person,profileId:'dentist',organizationReference:organization,verifiedPhone:safe.phoneE164};let factoryCalls=0;const handler=sdk.createPortalDemoExchangeHandler({exchange:new sdk.PortalDemoExchange({store:f.store}),scope,bearer,clinicalDocumentProviderFactory:async input=>{factoryCalls++;assert.equal(input.subjectIdentifier,f.options.subjectIdentifier);assert.equal(input.participant.verifiedPhone,safe.phoneE164);return provider}});const client=new sdk.PortalDemoExchangeClient({baseUrl:'http://localhost:4317',bearer,fetchImpl:async(url,init)=>handler(new Request(url,init))});assert.equal(typeof client.clinicalDocument,'function','owned peer clinicalDocument operation required');const saved=await client.clinicalDocument(scope,f.options.subjectIdentifier,participant,{kind:'save',command:f.command});const read=await client.clinicalDocument(scope,f.options.subjectIdentifier,participant,{kind:'read',documentReference});assert.deepEqual(read.document,saved.document);assert.deepEqual(read.document.bundle,f.command.bundle);const before=factoryCalls;const raw=body=>new Request('http://localhost/api/internal/demo/exchange',{method:'POST',headers:{authorization:'Bearer '+bearer},body:JSON.stringify(body)});assert.equal((await handler(new Request('http://localhost/api/internal/demo/exchange',{method:'POST',body:'{}'}))).status,401);assert.equal((await handler(raw({operation:'clinicalDocument',scope:buildDemoWorkspaceScope({...scope,deployment:'staging'}),subjectIdentifier:f.options.subjectIdentifier,participant,clinicalDocument:{kind:'read',documentReference}}))).status,403);assert.equal((await handler(raw({operation:'clinicalDocument',scope,subjectIdentifier:f.options.subjectIdentifier,participant:{...participant,verifiedPhone:'not-a-phone'},clinicalDocument:{kind:'read',documentReference}}))).status,400);assert.equal((await handler(raw({operation:'clinicalDocument',scope:{...scope,key:'foreign'},subjectIdentifier:f.options.subjectIdentifier,participant,clinicalDocument:{kind:'read',documentReference}}))).status,400);assert.equal(factoryCalls,before)})

// Separate purpose: selected-owner original read is not a licensed author/signing capability.
function originalReaderOptions(f){const readerActorIdentifier=`urn:uuid:${safe.demoOrganizationUuids.publicHealth}`;return{...f.options,readerActorIdentifier,authorizeOriginalRead:async(transaction,reference)=>{assert.ok(transaction);assert.equal(reference,documentReference);return{authorizationRevision:'selected-owner-grant-1',subjectReference:subject,readerActorIdentifier}}}}
test('selected owner reads the exact original without a fabricated clinical-author authority flag',async()=>{const Provider=providerType(),f=fixture();await new Provider(f.options).saveDocument(f.command);f.state.allowed=false;const provider=new Provider(originalReaderOptions(f));assert.equal(typeof provider.readOriginalDocument,'function','separate owner-original reader required');const original=await provider.readOriginalDocument({documentReference});assert.deepEqual(original,{documentReference,revision:'1',bundle:f.command.bundle});assert.equal('licensedClinicalAuthor'in original,false);assert.equal('clinicalCreatorBinding'in original,false);await assert.rejects(provider.readAuthorizedDocument({documentReference}),/forbidden/)})
test('original-reader permission is explicit and rechecked without falling back to clinician authority',async()=>{const Provider=providerType(),f=fixture();await new Provider(f.options).saveDocument(f.command);const provider=new Provider(f.options);assert.equal(typeof provider.readOriginalDocument,'function');await assert.rejects(provider.readOriginalDocument({documentReference}),/forbidden|required/);let allowed=true;const options=originalReaderOptions(f),check=options.authorizeOriginalRead;options.authorizeOriginalRead=async(...args)=>{if(!allowed)throw Error('selected_owner_permission_forbidden');return check(...args)};const reader=new Provider(options);assert.ok(await reader.readOriginalDocument({documentReference}));allowed=false;await assert.rejects(reader.readOriginalDocument({documentReference}),/forbidden/)})
test('original-reader denies substituted selected subject or authenticated reader identity',async()=>{const Provider=providerType();for(const field of ['subjectReference','readerActorIdentifier']){const f=fixture();await new Provider(f.options).saveDocument(f.command);const options=originalReaderOptions(f),check=options.authorizeOriginalRead;options.authorizeOriginalRead=async(...args)=>({...await check(...args),[field]:'urn:uuid:foreign'});const reader=new Provider(options);assert.equal(typeof reader.readOriginalDocument,'function');await assert.rejects(reader.readOriginalDocument({documentReference}),/forbidden|binding/)}})
test('original-reader preserves generation and expiry boundaries independently of licensed-author access',async()=>{const Provider=providerType(),f=fixture();await new Provider(f.options).saveDocument(f.command);const reader=new Provider({...originalReaderOptions(f),generationId:'foreign-generation'});assert.equal(typeof reader.readOriginalDocument,'function');assert.equal(await reader.readOriginalDocument({documentReference}),undefined);f.state.now=f.options.expiresAt+1;await assert.rejects(new Provider(originalReaderOptions(f)).readOriginalDocument({documentReference}),/expired/)})

test('independent original-reader factory requires only selected-owner context and denies ambiguous source matches',async()=>{
 const Provider=providerType(),f=fixture();await new Provider(f.options).saveDocument(f.command)
 assert.equal(typeof sdk.createPortalClinicalDocumentOriginalReader,'function','independent subject-owner reader factory required')
 const bound=originalReaderOptions(f),options={store:f.store,scopeKey:f.options.scopeKey,subjectIdentifier:f.options.subjectIdentifier,generationId:f.options.generationId,expiresAt:f.options.expiresAt,readerActorIdentifier:bound.readerActorIdentifier,authorizeOriginalRead:bound.authorizeOriginalRead,now:f.options.now}
 assert.equal('organizationReference'in options,false);assert.equal('authorIdentifier'in options,false);assert.equal('authorize'in options,false)
 const reader=sdk.createPortalClinicalDocumentOriginalReader(options)
 assert.deepEqual(await reader.readOriginalDocument({documentReference}),{documentReference,revision:'1',bundle:f.command.bundle})
 const secondOrganization=`Organization/${safe.demoOrganizationUuids.animalCare}`,other=structuredClone(f.command),authorize=f.options.authorize
 other.bundle.entry[0].resource.author=[{reference:secondOrganization}]
 other.bundle.entry.find(entry=>entry.resource.resourceType==='PractitionerRole').resource.organization.reference=secondOrganization
 const organizationEntry=other.bundle.entry.find(entry=>entry.resource.resourceType==='Organization');organizationEntry.fullUrl=secondOrganization;organizationEntry.resource.id=safe.demoOrganizationUuids.animalCare
 await new Provider({...f.options,organizationReference:secondOrganization,authorize:async(...args)=>{const current=await authorize(...args);return {...current,organizationReference:secondOrganization,clinicalCreatorBinding:{...current.clinicalCreatorBinding,ownerIdentifier:secondOrganization}}}}).saveDocument(other)
 await assert.rejects(reader.readOriginalDocument({documentReference}),/identity_mismatch|ambiguous/)
})

test('owner-original lifetime follows the card generation rather than a short clinician admission lease',async()=>{const Provider=providerType(),f=fixture();await new Provider(f.options).saveDocument(f.command);f.state.now+=31_000;f.state.allowed=false;const options=originalReaderOptions(f),reader=sdk.createPortalClinicalDocumentOriginalReader({store:f.store,scopeKey:options.scopeKey,subjectIdentifier:options.subjectIdentifier,generationId:options.generationId,expiresAt:options.expiresAt,readerActorIdentifier:options.readerActorIdentifier,authorizeOriginalRead:options.authorizeOriginalRead,now:options.now});assert.deepEqual((await reader.readOriginalDocument({documentReference})).bundle,f.command.bundle);await assert.rejects(new Provider(f.options).readAuthorizedDocument({documentReference}),/forbidden/);f.state.now=f.options.expiresAt+1;await assert.rejects(reader.readOriginalDocument({documentReference}),/expired/)})


test('projects only granted IPS coordinates while leaving original document custody independent',async()=>{
 const Provider=providerType(),f=fixture()
 const allowedSection=HealthcareCoreSections.VitalSigns.code
 const deniedSection='30954-2'
 const procedureSection='47519-4'
 const code=value=>({coding:[{system:FhirCodeSystems.Loinc,code:value}]})
 let licensed=true,granted=true
 f.command.bundle.entry[0].resource.section[0].code=code(procedureSection)
 const provider=new Provider({...f.options,authorize:async (...args)=>{
  const authority=await f.options.authorize(...args)
  return {...authority,licensedClinicalAuthor:licensed,permittedResourceTypes:[...authority.permittedResourceTypes,'Observation']}
 },summaryAccess:async transaction=>{
  assert.ok(transaction)
  if(!granted)return {coordinates:[],bundles:[]}
  const visible=`Observation/${safe.demoOrganizationUuids.publicHealth}`
  const hidden=`Observation/${safe.demoOrganizationUuids.publicSafety}`
  return {coordinates:[{resourceType:'Procedure',sectionCode:procedureSection},{resourceType:'Observation',sectionCode:allowedSection}],bundles:[{
   resourceType:'Bundle',type:'document',entry:[
    {resource:{resourceType:'Composition',subject:{reference:subject},section:[
     {title:'Visible readings',code:code(allowedSection),text:{div:'section narrative must stay private'},entry:[{reference:visible}]},
     {title:'Private laboratory results',code:code(deniedSection),entry:[{reference:hidden}]},
    ]}},
    {fullUrl:visible,resource:{resourceType:'Observation',id:safe.demoOrganizationUuids.publicHealth,status:'final',subject:{reference:subject},code:{text:'Visible reading'}}},
    {fullUrl:hidden,resource:{resourceType:'Observation',id:safe.demoOrganizationUuids.publicSafety,status:'final',subject:{reference:subject},code:{text:'Private result'}}},
   ],
  }]}
 }})
 const original=await provider.saveDocument(f.command)
 const bearer='synthetic-peer-clinical-document-token-32-characters',participant={actorIdentifier:person,profileId:'dentist',organizationReference:organization,verifiedPhone:safe.phoneE164}
 const handler=sdk.createPortalDemoExchangeHandler({exchange:new sdk.PortalDemoExchange({store:f.store}),scope,bearer,clinicalDocumentProviderFactory:async()=>provider})
 const client=new sdk.PortalDemoExchangeClient({baseUrl:'http://localhost:4317',bearer,fetchImpl:async(url,init)=>handler(new Request(url,init))})
 const readSummary=()=>client.clinicalDocument(scope,f.options.subjectIdentifier,participant,{kind:'read-summary'})
 const result=await readSummary()
 assert.equal(result.kind,'summary')
 assert.equal(result.bundle.type,'collection')
 assert.deepEqual(result.bundle.entry.map(entry=>entry.resource.resourceType),['Composition','Observation','Procedure'])
 const serialized=JSON.stringify(result)
 assert.match(serialized,/Visible reading/)
 assert.doesNotMatch(serialized,/Private result|Private laboratory|section narrative|authorizationRevision|clinicalCreatorBinding|original-business-identity/)
 assert.deepEqual((await provider.readAuthorizedDocument({documentReference})).bundle,original.bundle)
 granted=false
 await assert.rejects(readSummary(),{message:'care_document_summary_forbidden',status:403})
 licensed=false
 await assert.rejects(readSummary(),{message:'care_document_authority_forbidden',status:403})
})

test('emergency diagnosis projection selects only current, professionally attested codes in the exact card generation', async () => {
 const f = fixture()
 const conditionId = safe.demoOrganizationUuids.publicHealth
 const conditionReference = `Condition/${conditionId}`
 const conditionStatus = (type, code) => ({
  coding: [{system: `http://terminology.hl7.org/CodeSystem/condition-${type}`, code}],
 })
 f.command.bundle.entry[0].resource.section[0].entry.push({reference: conditionReference})
 f.command.bundle.entry.push({
  fullUrl: conditionReference,
  resource: {
   id: conditionId, resourceType: 'Condition', subject: {reference: subject},
   clinicalStatus: conditionStatus('clinical', 'active'),
   verificationStatus: conditionStatus('ver-status', 'confirmed'),
   code: {coding: [{system: FhirCodeSystems.SnomedCt, code: '35919005'}], text: 'Private source text'},
  },
 })
 const provider = new (providerType())({...f.options, authorize: async (...args) => {
  const authority = await f.options.authorize(...args)
  return {...authority, permittedResourceTypes: [...authority.permittedResourceTypes, 'Condition']}
 }})
 await provider.saveDocument(f.command)
 const context = {
  store: f.store, scopeKey: f.options.scopeKey, subjectIdentifier: f.options.subjectIdentifier,
  generationId: f.options.generationId, now: f.options.now,
  authorize: async transaction => {
   assert.ok(transaction)
   if (!f.state.allowed) throw new Error('emergency_diagnoses_forbidden')
  },
 }
 const read = (overrides = {}) => sdk.readPortalEmergencyConditionCodes({...context, ...overrides})
 const [diagnosis] = await read()
 assert.match(diagnosis.reference, /^Condition\/[0-9a-f]{64}$/u)
 assert.deepEqual(diagnosis, {reference: diagnosis.reference, code: `${FhirCodeSystems.SnomedCt}|35919005`})
 assert.deepEqual(await read({generationId: 'another-generation'}), [])
 f.state.allowed = false
 await assert.rejects(read(), /emergency_diagnoses_forbidden/u)
 f.state.allowed = true
 const projected = structuredClone(f.command)
 projected.operationId = 'canonical-claims-to-fhir-projection'
 projected.expectedRevision = '1'
 projected.bundle.entry.at(-1).resource.clinicalStatus = {coding: [{code: 'active'}]}
 projected.bundle.entry.at(-1).resource.verificationStatus = {coding: [{code: 'confirmed'}]}
 await provider.saveDocument(projected)
 assert.deepEqual(await read(), [diagnosis])
 const revised = structuredClone(f.command)
 revised.operationId = 'remove-professional-attestation'
 revised.expectedRevision = '2'
 revised.bundle.entry[0].resource.attester = []
 await provider.saveDocument(revised)
 assert.deepEqual(await read(), [])
 const inactive = structuredClone(f.command)
 inactive.operationId = 'inactive-diagnosis'
 inactive.expectedRevision = '3'
 inactive.bundle.entry.at(-1).resource.clinicalStatus = conditionStatus('clinical', 'inactive')
 await provider.saveDocument(inactive)
 assert.deepEqual(await read(), [])
})
