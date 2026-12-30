import {createHash,randomUUID} from 'node:crypto'
import {ActorKinds} from 'antifraud-data-utils-ts/actor-kinds'
import type {ActorContactInput} from 'antifraud-data-utils-ts/organization-identity'
import type {PublicJwk} from 'antifraud-data-utils-ts/cryptography'
import type {FlatClaimResourceEntry} from 'fhir-data-utils-ts/flat-claim-resource-graph'
import {CommunicationClaim,CoverageEligibilityRequestClaim,TaskClaim} from 'fhir-data-utils-ts/claims'
import {CommunicationCategoryCodes,EncounterClaim,canonicalClinicalSubjectReference} from 'fhir-data-utils-ts'
import {buildCommunicationParticipantSearchParameters} from 'fhir-data-utils-ts/communication-participant-search'
import {buildSubjectCommunicationGroupReference} from 'sos-data-utils-ts/subject-communication-group'
import {
 PORTAL_RTC_CALL_CONTENT_TYPE,PortalRtcCallState,normalizePortalRtcCallEvent,resolvePortalRtcCallTerminalState,
 type PortalRtcCallEvent,type PortalRtcCallMedia,
} from 'sos-data-utils-ts/portal-rtc-call'
import {createCommMsgExtendedDraft} from 'sos-sdk-core-ts/communication-message-draft'
import {OrganizationWorkflowCapabilities as Cap,OrganizationWorkflowGroupKinds as Kind} from 'sos-data-utils-ts/organization-workflow-access'
import {buildPractitionerRoleReferenceFromAssignmentIdentifier} from 'sos-data-utils-ts/provenance'
import {DataspaceSectors} from 'sos-data-utils-ts/dataspace-sectors'
import type {createPayerCoverageEligibilityClient} from './payer-coverage-eligibility.js'
import type {createPayerPriorAuthorizationInquiryClient} from './payer-pas-inquiry.js'
import type {createPayerCoverageRequirementsClient} from './payer-coverage-requirements.js'
import type {createPayerDtrQuestionnairePackageClient} from './payer-dtr-questionnaire-package.js'
import {getHealthcareRoleByClaim} from 'sos-data-utils-ts/healthcare-roles'
import type {PollOptions} from 'sos-data-utils-ts/gateway-transport-contract'
import type {ServerProfileSealer} from 'sos-sdk-core-ts/profile-sealer'
import {buildTenantResourceActionPath} from 'sos-sdk-core-ts/gateway-routing'
import {extractBundleSearchResources,summarizeBundleResponse} from 'sos-sdk-core-ts/gateway-response-reader'
import {orchestrateFulfilledAppointment,prepareEmergencyResponderCallback,readEmergencyTriageTask,transitionEmergencyTriageTask,type EmergencyTriageAction} from 'sos-sdk-core-ts/care-emergency-alert-orchestration'
import type {TransactionalVaultRepository} from './transactional-vault.js'
import type {IVaultRepository} from 'sos-sdk-core-ts/vault-repository'
import {resolveRegisteredEmployeeDraftRequester,RegisteredEmployeeDraftRequesterDeniedError} from './registered-employee-draft-requester.js'
import {openRegisteredCommunicationWallet} from './registered-communication-wallet.js'
import {RegisteredGatewayTransport,createVerifiedGatewaySecureAdapter} from './registered-gateway-transport.js'
import {createEncounterHandoverGatewayOperations,encounterHandoverUuid} from './encounter-transfer-audience-service.js'
import {createOrganizationAppointmentFulfilmentReader} from './organization-appointment-fulfilment-reader.js'
import {createOrganizationCareBatchWriter} from './organization-care-batch-writer.js'
import {own,text,pick,json,fingerprint,profileFields,sessionFields,StoredProfileStateInvalidError} from './stored-profile-state.js'

type Row=Record<string,unknown>
export type RegisteredEmployeeClinicalCareInput=Readonly<{
 ownerId:string;profileId:string;profileSessionToken:string;verifiedContact:ActorContactInput;idToken:string
}>
export type RegisteredEmployeeClinicalCareOptions=Readonly<{
 vault:TransactionalVaultRepository;sealer:ServerProfileSealer
 collections:Readonly<{profiles:string;walletSessions:string;enrollmentGrants:string;workflowAuthorizations:string}>
 gateway:Readonly<{
  baseUrl:string;hostAuthorityDid:string;providerDid:string;responseIssuer:string
  resolveRecipientJwk:(did:string)=>Promise<Readonly<Record<string,unknown>>>
  resolveGatewaySigningJwk:(did:string)=>Promise<PublicJwk>
 }>
 /** Expected operational workflow group from trusted host policy, separate from Task routing. */
 encounterAuthorization:Readonly<{groupReference:string}>
 /** Trusted host routing; no browser-provided group or escalation target. */
 triageRouting:Readonly<{professionalGroupReference:string;escalationGroupReference?:string}>
 fetchImpl?:typeof fetch;pollOptions?:PollOptions;now?:()=>Date
}>
export type RegisteredEmployeeClinicalTask=Readonly<{entry:FlatClaimResourceEntry;versionId:string}>
export type RegisteredEmployeeTriageCommand=Readonly<{taskReference:string;action:EmergencyTriageAction}>
export type RegisteredEmergencyCallbackCommand = Readonly<{ taskReference: string; media: PortalRtcCallMedia }>
export type RegisteredEmergencyCallbackEndCommand = Readonly<{
 taskReference: string; callId: string; outcome?: 'cancelled' | 'missed';
}>
/** Trusted BFF lookup of the recorded subject and the Task requester's delivery actor. */
export type RegisteredEmergencyCallbackRecipientResolver = (
 binding: Readonly<{
  taskReference: string; subjectReference: string; requesterReference: string;
  providerDid: string; professionalGroupReference: string;
 }>,
) => Promise<Readonly<{
 subjectReference: string; subjectIdentifier: string; requesterReference: string; recipientActorIdentifier: string;
}>>
type PayerEligibilityClient<Benefits extends object = object> = ReturnType<typeof createPayerCoverageEligibilityClient<Benefits>>
type PayerEligibilityQuery = Parameters<PayerEligibilityClient['query']>[0]

type EmergencyPayerBinding = Readonly<{
 taskReference: string; subjectReference: string; serviceRequestReference: string;
 providerDid: string; organizationReference: string; responderReference: string;
 sector: typeof DataspaceSectors.HealthCare | typeof DataspaceSectors.AnimalCare;
}>
type AnimalCoverageAuthority = Readonly<{
 animalSubjectReference: string
 payerPatientReference: string
 /** Verify the responsible person's current grant to disclose this animal and service to the enrolled payer. */
 isResponsiblePersonAuthorizationCurrent(binding: EmergencyPayerBinding & Readonly<{
  payerPatientReference: string; coverageReference: string; insurerReference: string; productOrService: string
 }>): Promise<boolean>
}>

/** The owning BFF resolves current coverage and payer authority for the signed Task and subject. */
export type RegisteredEmergencyCoverageResolver<Benefits extends object = object> = (binding: EmergencyPayerBinding) => Promise<Readonly<{
 subjectReference: string;
 payer: PayerEligibilityClient<Benefits>;
 claims: PayerEligibilityQuery['claims'];
 bearerToken: PayerEligibilityQuery['bearerToken'];
 animalAuthority?: AnimalCoverageAuthority;
 /** Read current coverage and permission for the exact scoped request, including recipient authority. */
 isCurrent(): Promise<boolean>;
}> | undefined>
type PayerPriorAuthorizationClient = ReturnType<typeof createPayerPriorAuthorizationInquiryClient>
type PriorAuthorizationInquiry = Parameters<PayerPriorAuthorizationClient['inquire']>[0]

type HumanPayerAuthority = Readonly<{
 subjectReference: string
 serviceRequestReference: string
 isCurrent(): Promise<boolean>
}>
type HumanPayerResolver<T extends HumanPayerAuthority> = (binding: EmergencyPayerBinding) => Promise<T | undefined>

/** The trusted host resolves the exact existing authorization for the signed human Task and service. */
export type RegisteredEmergencyPriorAuthorizationResolver = HumanPayerResolver<HumanPayerAuthority & Readonly<{
 payer: PayerPriorAuthorizationClient
 inquiry: Omit<PriorAuthorizationInquiry, 'isCurrent'>
}>>
type PayerCoverageRequirementsClient = ReturnType<typeof createPayerCoverageRequirementsClient>
type CoverageRequirementsDiscovery = Parameters<PayerCoverageRequirementsClient['discover']>[0]
/** The owning EHR integration binds the selected draft order and primary coverage to the signed human Task. */
export type RegisteredEmergencyCoverageRequirementsResolver = HumanPayerResolver<HumanPayerAuthority & Readonly<{
 payer: PayerCoverageRequirementsClient
 discovery: Omit<CoverageRequirementsDiscovery, 'isCurrent'>
}>>

type PayerDtrClient = ReturnType<typeof createPayerDtrQuestionnairePackageClient>
type CoverageRequirementsAuthority = NonNullable<Awaited<ReturnType<RegisteredEmergencyCoverageRequirementsResolver>>>
/** Enrolled payer integration for the same Task, order and Coverage used by CRD. */
export type RegisteredEmergencyDocumentationResolver = HumanPayerResolver<CoverageRequirementsAuthority & Readonly<{
 documentation: Readonly<{payer: PayerDtrClient; bearerToken: string}>
}>>

export class RegisteredEmployeeClinicalCareDeniedError extends Error{
 constructor(readonly reason:string='binding_denied',readonly status=403){super(`registered_employee_clinical_care_${reason}`)}
}
const denied=(reason='binding_denied',status=403)=>new RegisteredEmployeeClinicalCareDeniedError(reason,status)
const same=(a:unknown,b:unknown)=>fingerprint(a)===fingerprint(b)
function fields(value:unknown,allowed:readonly string[]):Row{const data=own(value);if(Object.keys(data).some(key=>!allowed.includes(key)))throw denied();return data}
function reference(value:unknown,kind:string):string{const v=text(value);if(!new RegExp(`^${kind}/[A-Za-z0-9][A-Za-z0-9.-]{0,63}$`,'u').test(v))throw denied('reference_invalid');return v}
function segment(value:unknown):string{const v=text(value,512);if(!/^[A-Za-z0-9][A-Za-z0-9._-]*$/u.test(v))throw denied('route_invalid');return v}
const profileSnapshotFields=[...profileFields,'status']
type Snapshot={profile:Row;session:Row;enrollments:Row[];authorization:Row;responder:string;route:{tenantId:string;jurisdiction:string;sector:string}}
type IntakeResource = 'ServiceRequest' | 'Task' | 'Communication'
type OpenedClinicalCare={before:Snapshot;exchange:(action:'_search'|'_batch',body:Row,resourceType?:IntakeResource)=>Promise<unknown>;guard:()=>Promise<void>;handover:ReturnType<typeof createEncounterHandoverGatewayOperations>;
 fulfilment:ReturnType<typeof createOrganizationAppointmentFulfilmentReader>;careWriter:ReturnType<typeof createOrganizationCareBatchWriter>}

/**
 * Fixed emergency intake, Task triage, payer inquiries and assignee callback publication for a registered employee. Recorded DCR identity is only
 * a custody prerequisite; current local Encounter Consent is separate, and
 * GW remains authoritative for clinical permissions and active licences.
 * No path/resource/action transport escape hatch, controller admission,
 * patient discovery, scheduling, campaigns or RTC issuance exists.
 * The HTTP peer may be injected for protocol tests; this is not online GW proof.
 */
export class RegisteredEmployeeClinicalCareClient{
 readonly #options:RegisteredEmployeeClinicalCareOptions
 constructor(options:RegisteredEmployeeClinicalCareOptions){
  const names=Object.values(options.collections).map(v=>text(v));if(new Set(names).size!==4)throw denied('collections_invalid')
  const gateway={...options.gateway},url=new URL(text(gateway.baseUrl))
  if(url.username||url.password||url.search||url.hash||url.pathname!=='/'||(url.protocol!=='https:'&&!(url.protocol==='http:'&&['localhost','127.0.0.1','[::1]'].includes(url.hostname))))throw denied('gateway_invalid')
  if(!text(gateway.providerDid).startsWith('did:web:')||gateway.responseIssuer!==gateway.providerDid)throw denied('gateway_binding_invalid')
  if(typeof gateway.resolveRecipientJwk!=='function'||typeof gateway.resolveGatewaySigningJwk!=='function')throw denied('gateway_binding_invalid')
  reference(options.triageRouting.professionalGroupReference,'Group')
  const encounterGroupReference=reference(options.encounterAuthorization?.groupReference,'Group')
  if(options.triageRouting.escalationGroupReference!==undefined)reference(options.triageRouting.escalationGroupReference,'Group')
  this.#options=Object.freeze({...options,collections:Object.freeze({...options.collections}),gateway:Object.freeze({...gateway,baseUrl:url.href.replace(/\/+$/u,'')}),encounterAuthorization:Object.freeze({groupReference:encounterGroupReference}),triageRouting:Object.freeze({...options.triageRouting}),pollOptions:Object.freeze({...options.pollOptions})})
 }
 #now(){const date=this.#options.now?.()??new Date();if(!(date instanceof Date)||!Number.isFinite(date.getTime()))throw denied('clock_invalid');return date}
 #input(value:RegisteredEmployeeClinicalCareInput){
  try{
  const raw=fields(value,['ownerId','profileId','profileSessionToken','verifiedContact','idToken'])
  if(typeof raw.profileSessionToken!=='string'||!raw.profileSessionToken.trim())throw denied('wallet_session_required',401)
  const ownerId=text(raw.ownerId),profileId=text(raw.profileId),profileSessionToken=text(raw.profileSessionToken),idToken=text(raw.idToken,65536)
  if(/[\/\\]/u.test(profileId)||!/^[A-Za-z0-9_-]{43}$/u.test(profileSessionToken)||Buffer.from(profileSessionToken,'base64url').toString('base64url')!==profileSessionToken)throw denied()
  const contact=fields(raw.verifiedContact,['contactKind','contact']);if(contact.contactKind!=='phone'&&contact.contactKind!=='email')throw denied()
  return {ownerId,profileId,profileSessionToken,idToken,verifiedContact:{contactKind:contact.contactKind,contact:text(contact.contact)} as ActorContactInput}
  }catch(error){
   if(error instanceof StoredProfileStateInvalidError)throw denied('input_invalid',400)
   throw error
  }
 }
 async #open(value:RegisteredEmployeeClinicalCareInput):Promise<OpenedClinicalCare>{
  try{
  const input=this.#input(value),options=this.#options,names=options.collections,sessionId=createHash('sha256').update(input.profileSessionToken).digest('hex')
  const capture=async(port:IVaultRepository):Promise<Snapshot>=>{
   const rawProfile=await port.get<Row&{id:string}>(names.profiles,input.profileId)
   const profile=pick(own(rawProfile),profileSnapshotFields)
   const rawSession=await port.get<Row&{id:string}>(names.walletSessions,sessionId),session=pick(own(rawSession),sessionFields)
   if(profile.id!==input.profileId||profile.profileId!==input.profileId||profile.ownerId!==input.ownerId||profile.actorKind!==ActorKinds.OrganizationEmployee||profile.actorMode!=='member'||profile.status!==undefined&&profile.status!=='active')throw denied()
   if(profile.providerDid!==options.gateway.providerDid||session.id!==sessionId||session.ownerId!==input.ownerId||session.profileId!==input.profileId)throw denied()
   const expiry=Date.parse(text(session.expiresAt));if(!Number.isFinite(expiry)||expiry<=this.#now().getTime())throw denied('session_expired')
   const routeRaw=fields(profile.routeContext,['tenantId','jurisdiction','sector']),route={tenantId:segment(routeRaw.tenantId),jurisdiction:segment(routeRaw.jurisdiction),sector:segment(routeRaw.sector)}
   const creator = own(profile.clinicalCreatorBinding)
   if ((creator.kind !== undefined && creator.kind !== 'professional')
     || (creator.actorDids !== undefined && (!Array.isArray(creator.actorDids) || !creator.actorDids.includes(profile.actorDid)))
     || (creator.dcrClientIds !== undefined && (!Array.isArray(creator.dcrClientIds) || !creator.dcrClientIds.includes(profile.clientId)))) {
    throw denied('clinical_creator_invalid')
   }
   let responder: string
   try { responder = buildPractitionerRoleReferenceFromAssignmentIdentifier(text(creator.authorIdentifier)) }
   catch { throw denied('clinical_creator_invalid') }
   text(creator.role)
   const grantId=(identity:string)=>createHash('sha256').update(identity).update('\0').update(Kind.EncounterOperations).digest('base64url')
   const rawAuthorization=await port.get<Row&{id:string}>(names.workflowAuthorizations,grantId(input.profileId))??await port.get<Row&{id:string}>(names.workflowAuthorizations,grantId(responder))
   const authorization=own(json(rawAuthorization))
   if(authorization.providerDid!==profile.providerDid||authorization.profileId!==undefined&&authorization.profileId!==input.profileId||authorization.status!=='active'||authorization.groupKind!==Kind.EncounterOperations||authorization.organizationReference!==`Organization/${route.tenantId}`||authorization.memberPractitionerRoleReference!==responder||authorization.groupReference!==options.encounterAuthorization.groupReference||!Array.isArray(authorization.capabilities)||!authorization.capabilities.includes(Cap.EncounterCruds)||!authorization.capabilities.includes(Cap.EncounterHistoryCruds))throw denied('current_encounter_consent_required')
   text(authorization.consentId);reference(authorization.groupReference,'Group')
   const enrollments=(await port.query<Row&{id:string}>(names.enrollmentGrants,{where:[{attribute:'employeeDid',equals:text(profile.actorDid)}]})).map(value=>own(json(value))).sort((a,b)=>text(a.id).localeCompare(text(b.id)))
   return {profile,session,enrollments,authorization,responder,route}
  }
  const before=await options.vault.runTransaction(capture)
  const identity=await resolveRegisteredEmployeeDraftRequester({vault:options.vault,sealer:options.sealer,collections:{profiles:names.profiles,walletSessions:names.walletSessions,enrollmentGrants:names.enrollmentGrants},gatewayBaseUrl:options.gateway.baseUrl,hostAuthorityDid:options.gateway.hostAuthorityDid,now:()=>this.#now()},{ownerId:input.ownerId,profileId:input.profileId,profileSessionToken:input.profileSessionToken,verifiedContact:input.verifiedContact})
  const creator=own(before.profile.clinicalCreatorBinding)
  const recordedOccupation = getHealthcareRoleByClaim(identity.recordedRole)
  const creatorOccupation = getHealthcareRoleByClaim(text(creator.role))
  if (!recordedOccupation || recordedOccupation.claim !== creatorOccupation?.claim
    || identity.actorDid !== before.profile.actorDid || identity.clientId !== before.profile.clientId
    || !same(identity.routeContext, before.route)) throw denied('clinical_creator_invalid')
  const guard=async()=>{await options.vault.runTransaction(async port=>{const current=await capture(port);if(!same(current,before))throw denied('changed_or_revoked')})}
  await guard()
  const seed=await options.sealer.unseal(text(before.session.sealedWalletSeed),`${input.ownerId}:${input.profileId}:${sessionId}:wallet-session-seed`)
  const communication=await openRegisteredCommunicationWallet({walletKeyDerivationId:text(before.profile.walletKeyDerivationId??input.profileId),unlockedWalletSeed:seed,registeredPublicJwks:before.profile.publicJwks as readonly Readonly<Record<string,unknown>>[],resolveRecipientJwk:options.gateway.resolveRecipientJwk})
  await guard()
  const adapter=createVerifiedGatewaySecureAdapter({gatewayDid:options.gateway.providerDid,pack:message=>communication.wallet.packForRecipientWithContext(message,options.gateway.providerDid,{context:communication.context}),decrypt:packed=>communication.wallet.unpackWithContext(packed,{context:communication.context}),resolveGatewaySigningJwk:options.gateway.resolveGatewaySigningJwk,errorPrefix:'registered_employee_clinical_care'})
  const secure=Object.freeze({gatewayDid:adapter.gatewayDid,pack:async(message:Row)=>{await guard();const result=await adapter.pack(message);await guard();return result},unpackVerified:async(packed:string)=>{await guard();const result=await adapter.unpackVerified(packed);await guard();return result}})
  const transport=new RegisteredGatewayTransport({baseUrl:options.gateway.baseUrl,bearerToken:input.idToken,fetchImpl:options.fetchImpl,secureTransportAdapter:secure,errorPrefix:'registered_employee_clinical_care',submitError:status=>denied('gateway_denied',status)})
  const exchange=async(action:'_search'|'_batch',body:Row,resourceType:IntakeResource='Task')=>{
   await guard();const thid=`clinical-triage-${randomUUID()}`,payload={thid,jti:thid,iss:identity.actorDid,aud:options.gateway.providerDid,client_id:identity.clientId,body}
   const format = resourceType === 'Communication' ? 'org.hl7.fhir.api' : 'org.hl7.fhir.r5'
   const section=resourceType==='Communication'&&action==='_search'?'individual':'organization'
   const path=buildTenantResourceActionPath({...before.route,version:'v1',section,format,resourceType,action})
   const result=await transport.exchange(path,payload,options.gateway.responseIssuer,options.pollOptions);await guard();return result.poll.body
  }
  const submitAndPoll = async (path:string,_pollPath:string,body:Row) => {
   await guard()
   const payload = {...body,iss:identity.actorDid,aud:options.gateway.providerDid,client_id:identity.clientId,jti:randomUUID()}
   const result=await transport.exchange(path,payload,options.gateway.responseIssuer,options.pollOptions)
   await guard()
   return result
  }
  const handover = createEncounterHandoverGatewayOperations({route:before.route,transport:{submitAndPoll}})
  const fulfilment = createOrganizationAppointmentFulfilmentReader({route:before.route,submitAndPoll})
  const careWriter = createOrganizationCareBatchWriter({route:before.route,submitAndPoll})
  return {before,exchange,guard,handover,fulfilment,careWriter}
  }catch(error){
   if(error instanceof StoredProfileStateInvalidError||error instanceof RegisteredEmployeeDraftRequesterDeniedError)throw denied()
   throw error
  }
 }
 #tasks(body:unknown):readonly RegisteredEmployeeClinicalTask[]{
  const rows=extractBundleSearchResources(body),result:RegisteredEmployeeClinicalTask[]=[],seen=new Set<string>()
  for(const candidate of rows){
   const resource=own(candidate);if(resource.resourceType!=='Task')throw denied('task_resource_required',502)
   fields(resource,['resourceType','id','meta']);const id=text(resource.id),ref=reference(`Task/${id}`,'Task');if(seen.has(ref))throw denied('task_ambiguous',502);seen.add(ref)
   const meta=fields(resource.meta,['claims']),raw=own(meta.claims),claims:Record<string,string>={}
   for(const [name,value]of Object.entries(raw)){
    if(!name.startsWith('Task.'))throw denied('task_claims_required',502)
    const scalar=Array.isArray(value)&&value.length===1?value[0]:value
    if(typeof scalar!=='string'||!scalar)throw denied('task_scalar_claim_required',502)
    claims[name]=scalar
   }
   if(claims[TaskClaim.Code]!=='triage')throw denied('triage_task_required',502)
   const entry:FlatClaimResourceEntry=Object.freeze({entryId:id,reference:ref,resourceType:'Task',claims:Object.freeze(claims)})
   readEmergencyTriageTask(entry)
   const versionId=text(claims['Task.meta.versionId']);if(!/^[A-Za-z0-9.-]{1,128}$/u.test(versionId))throw denied('task_version_required',502)
   result.push(Object.freeze({entry,versionId}))
  }
  return Object.freeze(result)
 }
 async #read(opened:OpenedClinicalCare):Promise<readonly RegisteredEmployeeClinicalTask[]>{
  const body=await opened.exchange('_search',{resourceType:'Bundle',type:'batch',data:[{resource:{resourceType:'Task',id:'search',meta:{claims:{[TaskClaim.Code]:'triage'}}}}]})
  return this.#tasks(body).filter(({entry})=>[this.#options.triageRouting.professionalGroupReference,opened.before.responder].includes(readEmergencyTriageTask(entry).ownerReference))
 }
 async listEmergencyTriageTasks(input:RegisteredEmployeeClinicalCareInput):Promise<readonly RegisteredEmployeeClinicalTask[]>{
  const opened=await this.#open(input),rows=await this.#read(opened);await opened.guard();return rows
 }
 async #openAssignedPayerTask(
  input: RegisteredEmployeeClinicalCareInput,
  command: Readonly<{taskReference: string}>,
  operation: 'coverage' | 'prior_authorization' | 'coverage_requirements' | 'documentation',
 ) {
  const taskReference = reference(fields(command, ['taskReference']).taskReference, 'Task')
  const opened = await this.#open(input)
  const {sector, tenantId} = opened.before.route
  const animal = sector === DataspaceSectors.AnimalCare
  if (sector !== DataspaceSectors.HealthCare && !(operation === 'coverage' && animal)) {
   throw denied(operation === 'coverage' ? 'coverage_clinical_sector_required' : `${operation}_human_sector_required`)
  }
  const row = (await this.#read(opened)).find(candidate => candidate.entry.reference === taskReference)
  if (!row) throw denied(`${operation}_task_not_found`, 404)
  const task = readEmergencyTriageTask(row.entry)
  if (task.ownerReference !== opened.before.responder) throw denied(`${operation}_task_owner_required`)
  if (task.status !== 'accepted' && task.status !== 'in-progress') throw denied(`${operation}_task_inactive`, 409)

  const binding: EmergencyPayerBinding = Object.freeze({
   taskReference, subjectReference: task.subjectReference, serviceRequestReference: task.focusReference,
   providerDid: this.#options.gateway.providerDid, organizationReference: `Organization/${tenantId}`,
   responderReference: opened.before.responder, sector,
  })
  return {opened, row, binding, animal}
 }

 /** Queries an enrolled payer separately from clinical Task transitions. */
 async queryEmergencyCoverageEligibility<Benefits extends object>(
  input: RegisteredEmployeeClinicalCareInput,
  command: Readonly<{taskReference: string}>,
  resolveCoverage: RegisteredEmergencyCoverageResolver<Benefits>,
 ): Promise<Awaited<ReturnType<PayerEligibilityClient<Benefits>['query']>>> {
  const {opened, row, binding, animal} = await this.#openAssignedPayerTask(input, command, 'coverage')
  const coverage = await resolveCoverage(binding)
  if (!coverage) {
   await opened.guard()
   return {status: 'unavailable'}
  }
  if (coverage.subjectReference !== binding.subjectReference) throw denied('coverage_subject_mismatch')

  const claims = {...coverage.claims}
  const {payer, bearerToken} = coverage
  const authority = coverage.animalAuthority
  const payerPatientReference = claims[CoverageEligibilityRequestClaim.Patient]
  const coverageReference = claims[CoverageEligibilityRequestClaim.Coverage]
  const insurerReference = claims[CoverageEligibilityRequestClaim.Insurer]
  const productOrService = claims[CoverageEligibilityRequestClaim.ProductOrService]
  let verifyAnimalPermission: (() => Promise<boolean>) | undefined
  if (animal) {
   if (!authority || typeof authority.isResponsiblePersonAuthorizationCurrent !== 'function') {
    throw denied('coverage_animal_binding_required')
   }
   if (authority.animalSubjectReference !== binding.subjectReference || !payerPatientReference
    || authority.payerPatientReference !== payerPatientReference || !coverageReference || !insurerReference || !productOrService) {
    throw denied('coverage_animal_binding_invalid')
   }
   const scope = Object.freeze({...binding, payerPatientReference, coverageReference, insurerReference, productOrService})
   verifyAnimalPermission = authority.isResponsiblePersonAuthorizationCurrent.bind(authority, scope)
  }
  const requireCurrent = async () => {
   await this.#assertCurrentTask(opened, row, 'coverage_task_changed')
   if (await coverage.isCurrent() !== true) throw denied('coverage_authorization_revoked')
   if (verifyAnimalPermission && await verifyAnimalPermission() !== true) {
    throw denied('coverage_responsible_person_authorization_revoked')
   }
   await opened.guard()
  }
  await requireCurrent()
  const result = await payer.query({requestId: randomUUID(), claims, bearerToken})
  await requireCurrent()
  return result
 }

 /** Looks up an existing preauthorization under current human care and disclosure authority. */
 async queryEmergencyPriorAuthorization(
  input: RegisteredEmployeeClinicalCareInput,
  command: Readonly<{taskReference: string}>,
  resolveAuthorization: RegisteredEmergencyPriorAuthorizationResolver,
 ): Promise<Awaited<ReturnType<PayerPriorAuthorizationClient['inquire']>>> {
  const current = await this.#openHumanPayerAuthority(input, command, 'prior_authorization', resolveAuthorization)
  if (!current) return {status: 'unavailable'}
  const {selected, requireCurrent} = current
  const inquiry = structuredClone(selected.inquiry)
  await requireCurrent()
  const result = await selected.payer.inquire({...inquiry, isCurrent: requireCurrent})
  await requireCurrent()
  return result
 }

 /** Queries a payer about the approved draft order without changing clinical Task state. */
 async queryEmergencyCoverageRequirements(
  input: RegisteredEmployeeClinicalCareInput,
  command: Readonly<{taskReference: string}>,
  resolveOrder: RegisteredEmergencyCoverageRequirementsResolver,
 ): Promise<Awaited<ReturnType<PayerCoverageRequirementsClient['discover']>>> {
  const current = await this.#openHumanPayerAuthority(input, command, 'coverage_requirements', resolveOrder)
  if (!current) return {status: 'unavailable'}
  const {selected, requireCurrent} = current
  const discovery = structuredClone(selected.discovery)
  await requireCurrent()
  const result = await selected.payer.discover({...discovery, isCurrent: requireCurrent})
  await requireCurrent()
  return result
 }

 /** Retrieves initially requested clinical forms for the authorized Task. Keep the package on the server. */
 async retrieveEmergencyDocumentationPackages(
  input: RegisteredEmployeeClinicalCareInput,
  command: Readonly<{taskReference: string}>,
  resolveDocumentation: RegisteredEmergencyDocumentationResolver,
 ): Promise<Awaited<ReturnType<PayerDtrClient['retrieve']>> | Readonly<{status: 'not-requested'}>> {
  const current = await this.#openHumanPayerAuthority(input, command, 'documentation', resolveDocumentation)
  if (!current) return {status: 'unavailable'}
  const {selected, requireCurrent} = current
  const discovery = structuredClone(selected.discovery)
  const {payer, bearerToken} = selected.documentation
  await requireCurrent()
  const requirements = await selected.payer.discover({...discovery, isCurrent: requireCurrent})
  await requireCurrent()
  if (requirements.status !== 'matched') return {status: 'unavailable'}
  if (requirements.documentation !== 'clinical') return {status: 'not-requested'}
  const result = await payer.retrieve({
   order: discovery.order, coverage: discovery.coverage, bearerToken,
   selection: {...discovery.selection, assertionId: requirements.assertionId},
   isCurrent: requireCurrent,
  })
  await requireCurrent()
  return result
 }

 async #openHumanPayerAuthority<T extends HumanPayerAuthority>(
  input: RegisteredEmployeeClinicalCareInput,
  command: Readonly<{taskReference: string}>,
  operation: 'prior_authorization' | 'coverage_requirements' | 'documentation',
  resolve: HumanPayerResolver<T>,
 ) {
  const {opened, row, binding} = await this.#openAssignedPayerTask(input, command, operation)
  const selected = await resolve(binding)
  if (!selected) {
   await opened.guard()
   return undefined
  }
  if (selected.subjectReference !== binding.subjectReference || selected.serviceRequestReference !== binding.serviceRequestReference) {
   throw denied(`${operation}_encounter_mismatch`)
  }
  const requireCurrent = async () => {
   await this.#assertCurrentTask(opened, row, `${operation}_task_changed`)
   if (await selected.isCurrent() !== true) throw denied(`${operation}_revoked`)
   await opened.guard()
   return true
  }
  return {selected, requireCurrent}
 }

 /** Check current owned Encounter custody before reading the provider's local handover outbox. */
 async assertEncounterHandoverAccess(input: RegisteredEmployeeClinicalCareInput): Promise<void> {
  await (await this.#open(input)).guard()
 }
 /** Read only the exact active Encounter and preserve its persisted service. */
 async readEncounterHandoverSource(input: RegisteredEmployeeClinicalCareInput, command: Readonly<{
  sourceEncounterReference: string; healthcareServiceReference?: string
 }>) {
  const raw = fields(command,['sourceEncounterReference','healthcareServiceReference'])
  const requested = reference(raw.sourceEncounterReference,'Encounter')
  const expected = raw.healthcareServiceReference === undefined ? undefined : reference(raw.healthcareServiceReference,'HealthcareService')
  const opened = await this.#open(input)
  const source = await opened.handover.readActiveSource(requested)
  const serviceClaim = own(source.meta?.claims)[EncounterClaim.ServiceType]
  const sourceService = Array.isArray(serviceClaim) && serviceClaim.length === 1 ? serviceClaim[0] : serviceClaim
  if (typeof sourceService !== 'string' || !/^HealthcareService\/[A-Za-z0-9][A-Za-z0-9.-]{0,63}$/u.test(sourceService)
   || (expected !== undefined && sourceService !== expected)) throw denied('source_healthcare_service_mismatch',409)
  await opened.guard()
  return source
 }
 /** Project the server-composed accepted handover through the same active Encounter grant. */
 async publishAcceptedEncounterHandover(
  input: RegisteredEmployeeClinicalCareInput, projection: Readonly<Row>, idempotencyKey: string,
 ): Promise<void> {
  const opened = await this.#open(input)
  await opened.handover.projectAccepted(projection,idempotencyKey)
  await opened.guard()
 }
 /** Start one Encounter from the exact imported fulfilled Appointment and the stored service schedule. */
 async startImportedAppointmentEncounter(input:RegisteredEmployeeClinicalCareInput,appointmentReference:string) {
  const appointment = reference(appointmentReference,'Appointment')
  const appointmentId = appointment.slice('Appointment/'.length)
  const opened = await this.#open(input)
  const coordinates = await opened.fulfilment.readImportedCoordinates(appointmentId)
  const existing = await opened.fulfilment.readExistingEncounterReference(appointmentId)
  if (existing) return { created:false as const,encounterReference:existing }
  const identifier = encounterHandoverUuid('appointment-encounter',`${String(opened.before.profile.providerDid)}\0${appointment}`)
  const plan = orchestrateFulfilledAppointment({
   transition:{...coordinates,idempotencyKey:appointment,appointmentReference:appointment,
    encounterEntryId:`encounter-${identifier}`,occurredAt:this.#now().toISOString()},
   encounterIdentifier:`urn:uuid:${identifier}`,
  })
  if (!plan.created) throw denied('encounter_plan_required',502)
  await opened.careWriter.persist([{...plan.encounterEntry,claims:{
   ...plan.encounterEntry.claims,[EncounterClaim.ServiceType]:coordinates.healthcareServiceReference,
  }}])
  const readback=await opened.handover.readActiveSource(plan.encounterReference)
  const actualService=own(readback.meta?.claims)[EncounterClaim.ServiceType]
  if ((Array.isArray(actualService)?actualService.join():actualService)!==coordinates.healthcareServiceReference) {
   throw denied('source_healthcare_service_mismatch',502)
  }
  await opened.guard()
  return {created:true as const,encounterReference:plan.encounterReference}
 }
 /** Publishes one trusted intake graph under the current responder's scoped clinical custody. */
 async projectEmergencyIntake(input: RegisteredEmployeeClinicalCareInput, entries: readonly FlatClaimResourceEntry[]): Promise<void> {
  const serviceRequest = entries.find(entry => entry.resourceType === 'ServiceRequest')
  const task = entries.find(entry => entry.resourceType === 'Task')
  const communication = entries.find(entry => entry.resourceType === 'Communication')
  if (!serviceRequest || !task || entries.length !== (communication ? 3 : 2)) throw denied('intake_graph_invalid', 400)
  const triage = readEmergencyTriageTask(task)
  if (task.claims[TaskClaim.Code] !== 'triage' || triage.status !== 'requested'
    || triage.ownerReference !== this.#options.triageRouting.professionalGroupReference
    || triage.focusReference !== serviceRequest.reference) throw denied('intake_task_invalid', 400)
  const ordered = communication ? [serviceRequest, communication, task] : [serviceRequest, task]
  const batch = ordered.map(entry => {
   const type = entry.resourceType as IntakeResource
   if (reference(entry.reference, type) !== `${type}/${entry.entryId}`) throw denied('intake_reference_invalid', 400)
   return { type, entry: { type: `${type}-v5.0.0`, id: entry.entryId,
    resource: { resourceType: type, id: entry.entryId, meta: { claims: entry.claims } },
    request: { method: 'POST', url: entry.reference } } }
  })
  const opened = await this.#open(input)
  for (const {type, entry} of batch) {
   const response = await opened.exchange('_batch', { resourceType: 'Bundle', type: 'batch', data: [entry] }, type)
   const outcome = summarizeBundleResponse(response)
   if (outcome.totalOperations !== 1 || outcome.successfulOperations !== 1) {
    throw denied('intake_projection_failed', 502)
   }
  }
 }
 /** Publishes one invitation from the current assignee of the authoritative emergency Task. */
 async startEmergencyCallback(
  input: RegisteredEmployeeClinicalCareInput,
  command: RegisteredEmergencyCallbackCommand,
  resolveRecipient: RegisteredEmergencyCallbackRecipientResolver,
 ): Promise<PortalRtcCallEvent> {
  const raw = fields(command, ['taskReference', 'media'])
  const taskReference = reference(raw.taskReference, 'Task')
  const media = raw.media
  if (media !== 'audio' && media !== 'video') throw denied('callback_media_invalid', 400)
  const opened = await this.#open(input)
  const binding = await this.#resolveCallback(opened, taskReference, resolveRecipient, media)
  await this.#assertCurrentTask(opened, binding.row, 'callback_task_changed')
  const event = normalizePortalRtcCallEvent({
   version: 1, callId: randomUUID(), threadId: binding.threadId, subjectIdentifier: binding.subjectIdentifier,
   professionalGroupReference: binding.professionalGroupReference, callerActorIdentifier: binding.callerActorIdentifier,
   recipientActorIdentifier: binding.recipientActorIdentifier, media: [media], state: PortalRtcCallState.Ringing,
   occurredAt: this.#now().toISOString(),
  })
  return this.#publishCallback(opened, event)
 }

 /** Ends the stored call for the exact assigned Task and returns the terminal Communication. */
 async endEmergencyCallback(
  input: RegisteredEmployeeClinicalCareInput,
  command: RegisteredEmergencyCallbackEndCommand,
  resolveRecipient: RegisteredEmergencyCallbackRecipientResolver,
 ): Promise<PortalRtcCallEvent> {
  const raw = fields(command, ['taskReference', 'callId', 'outcome'])
  const taskReference = reference(raw.taskReference, 'Task')
  const callId = text(raw.callId)
  if (!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/iu.test(callId)) throw denied('callback_call_id_invalid', 400)
  const outcome = raw.outcome
  if (outcome !== undefined && outcome !== PortalRtcCallState.Cancelled && outcome !== PortalRtcCallState.Missed) {
   throw denied('callback_outcome_invalid', 400)
  }
  const opened = await this.#open(input)
  const binding = await this.#resolveCallback(opened, taskReference, resolveRecipient)
  const events = await this.#readCallbackEvents(opened, binding, callId)
  if (!events.some(event => event.state === PortalRtcCallState.Ringing)) throw denied('callback_call_not_found', 404)
  const terminal = events.filter(event => event.state !== PortalRtcCallState.Ringing && event.state !== PortalRtcCallState.Received)
  if (new Set(terminal.map(event => event.state)).size > 1) throw denied('callback_terminal_state_ambiguous', 409)
  const current = terminal[0] ?? events.find(event => event.state === PortalRtcCallState.Received) ?? events[0]
  await this.#assertCurrentTask(opened, binding.row, 'callback_task_changed')
  if (current.state === PortalRtcCallState.Ringing && outcome === undefined) throw denied('callback_outcome_required', 400)
  const state = resolvePortalRtcCallTerminalState(current.state, outcome)
  if (state === current.state) return current
  const occurredAt = new Date(Math.max(this.#now().getTime(), Date.parse(current.occurredAt) + 1)).toISOString()
  return this.#publishCallback(opened, normalizePortalRtcCallEvent({ ...current, state, occurredAt }))
 }

 async #resolveCallback(
  opened: OpenedClinicalCare, taskReference: string,
  resolveRecipient: RegisteredEmergencyCallbackRecipientResolver, media?: PortalRtcCallMedia,
 ) {
  const row = (await this.#read(opened)).find(task => task.entry.reference === taskReference)
  if (!row) throw denied('callback_task_not_found', 404)
  const task = readEmergencyTriageTask(row.entry)
  if (task.ownerReference !== opened.before.responder) throw denied('callback_task_owner_required')
  const active = ['accepted', 'in-progress'].includes(task.status)
  if (!active && (media !== undefined || task.status !== 'completed')) throw denied('callback_task_inactive', 409)
  if (!task.communicationThreadId) throw denied('callback_thread_required', 409)
  if (media !== undefined) prepareEmergencyResponderCallback({ taskEntry: row.entry, responderReference: opened.before.responder, media })
  const { professionalGroupReference } = this.#options.triageRouting
  const recipient = await resolveRecipient({
   taskReference, subjectReference: task.subjectReference, requesterReference: task.requesterReference,
   providerDid: this.#options.gateway.providerDid, professionalGroupReference,
  })
  if (recipient.requesterReference !== task.requesterReference
   || canonicalClinicalSubjectReference(recipient.subjectReference) !== canonicalClinicalSubjectReference(task.subjectReference)) {
   throw denied('callback_recipient_binding_invalid')
  }
  const subjectIdentifier = text(recipient.subjectIdentifier)
  const recipientActorIdentifier = text(recipient.recipientActorIdentifier)
  if (!/^(?:did:web:|urn:uuid:)[^\s]+$/u.test(subjectIdentifier)
   || !/^(?:did:web:[^\s]+|Group\/[A-Za-z0-9][A-Za-z0-9.-]{0,63})$/u.test(recipientActorIdentifier)) {
   throw denied('callback_recipient_binding_invalid')
  }
  return {
   row, threadId: task.communicationThreadId, authoredAt: task.authoredAt, subjectIdentifier, professionalGroupReference,
   callerActorIdentifier: text(opened.before.profile.actorDid), recipientActorIdentifier,
  }
 }

 async #assertCurrentTask(opened: OpenedClinicalCare, row: RegisteredEmployeeClinicalTask, reason: string) {
  const latest = (await this.#read(opened)).find(candidate => candidate.entry.reference === row.entry.reference)
  if (!latest || !same(latest, row)) throw denied(reason, 409)
 }

 async #readCallbackEvents(opened: OpenedClinicalCare, binding: Readonly<{
  subjectIdentifier: string; callerActorIdentifier: string; recipientActorIdentifier: string;
  professionalGroupReference: string; threadId: string; authoredAt: string;
 }>, callId: string): Promise<PortalRtcCallEvent[]> {
  const states = new Map<string, PortalRtcCallEvent>()
  const count = 100
  const deadline = Date.now() + (this.#options.pollOptions?.timeoutMs ?? 60_000)
  let page = 1
  for (;;) {
   if (Date.now() >= deadline) throw denied('callback_history_timeout', 504)
   const parameters = buildCommunicationParticipantSearchParameters({
    subject: binding.subjectIdentifier, actorId: binding.callerActorIdentifier, periodStart: binding.authoredAt, count, page,
   })
   const body = await opened.exchange('_search', {
    resourceType: 'Bundle', type: 'search',
    entry: [{ request: { method: 'POST', url: 'Communication/_search' }, resource: parameters }],
   }, 'Communication')
   const rows = extractBundleSearchResources(body)
   for (const resource of rows) {
    if (resource.resourceType !== 'Communication') continue
    const claims = own(own(resource.meta).claims)
    const identifier = claims[CommunicationClaim.Identifier]
    if (typeof identifier !== 'string' || !identifier.startsWith(`${callId}-`)) continue
    if (claims[CommunicationClaim.ContentAttachmentType] !== PORTAL_RTC_CALL_CONTENT_TYPE) continue
    const event = normalizePortalRtcCallEvent(JSON.parse(Buffer.from(text(claims[CommunicationClaim.ContentAttachmentData], 65_536), 'base64').toString('utf8')))
    if (identifier !== `${callId}-${event.state}` || event.callId !== callId
     || event.subjectIdentifier !== binding.subjectIdentifier || event.threadId !== binding.threadId
     || claims[CommunicationClaim.Subject] !== event.subjectIdentifier || claims[CommunicationClaim.PartOf] !== event.threadId
     || event.callerActorIdentifier !== binding.callerActorIdentifier || event.recipientActorIdentifier !== binding.recipientActorIdentifier
     || event.professionalGroupReference !== binding.professionalGroupReference) continue
    const existing = states.get(event.state)
    if (existing && !same(existing, event)) throw denied('callback_history_ambiguous', 409)
    states.set(event.state, event)
   }
   if (rows.length < count) return [...states.values()]
   page += 1
  }
 }

 async #publishCallback(opened: OpenedClinicalCare, event: PortalRtcCallEvent) {
  const messageId = `${event.callId}-${event.state}`
  const { message } = createCommMsgExtendedDraft({
   messageId, thid: `${messageId}-request`, subject: event.subjectIdentifier, sender: event.callerActorIdentifier,
   sent: event.occurredAt, status: 'completed', category: CommunicationCategoryCodes.Notification.claim,
   recipient: [...new Set([buildSubjectCommunicationGroupReference(event.subjectIdentifier), event.professionalGroupReference, event.recipientActorIdentifier])],
   claims: {
    [CommunicationClaim.Identifier]: messageId,
    [CommunicationClaim.PartOf]: event.threadId,
    [CommunicationClaim.ContentAttachmentType]: PORTAL_RTC_CALL_CONTENT_TYPE,
    [CommunicationClaim.ContentAttachmentTitle]: 'portal-rtc-call.json',
    [CommunicationClaim.ContentAttachmentData]: Buffer.from(JSON.stringify(event)).toString('base64'),
    [CommunicationClaim.NoteText]: 'portal-rtc-call',
   },
  })
  const receipt = await opened.exchange('_batch', {
   resourceType: 'Bundle', type: 'batch', data: message.body.data.map(entry => ({
    ...entry, request: { method: 'POST', url: `Communication/${entry.id}` },
   })),
  }, 'Communication')
  const outcome = summarizeBundleResponse(receipt)
  if (outcome.totalOperations !== 1 || outcome.successfulOperations !== 1) throw denied('callback_publication_failed', 502)
  return event
 }

 async transitionEmergencyTriageTask(input:RegisteredEmployeeClinicalCareInput,command:RegisteredEmployeeTriageCommand):Promise<Readonly<{entry:FlatClaimResourceEntry;previousVersionId:string}>>{
  const raw=fields(command,['taskReference','action']),taskReference=reference(raw.taskReference,'Task'),action=text(raw.action)
  if(!['acknowledge','start','escalate','reject','complete'].includes(action))throw denied('triage_action_invalid',400)
  const opened=await this.#open(input),row=(await this.#read(opened)).find(task=>task.entry.reference===taskReference)
  if(!row)throw denied('triage_task_not_found',404)
  const current=readEmergencyTriageTask(row.entry),routing=this.#options.triageRouting
  if(current.ownerReference!==(action==='acknowledge'?routing.professionalGroupReference:opened.before.responder))throw denied('triage_owner_required')
  const entry=transitionEmergencyTriageTask({taskEntry:row.entry,action:action as EmergencyTriageAction,responderReference:opened.before.responder,...(action==='escalate'?{escalationOwnerReference:reference(routing.escalationGroupReference,'Group')}:{}),occurredAt:this.#now().toISOString()})
  const receipt=await opened.exchange('_batch',{resourceType:'Bundle',type:'batch',data:[{type:'Task-v5.0.0',id:entry.entryId,resource:{resourceType:'Task',id:entry.entryId,meta:{claims:entry.claims}},request:{method:'PUT',url:entry.reference,ifMatch:`W/"${row.versionId}"`}}]})
  const outcome = summarizeBundleResponse(receipt)
  if (outcome.totalOperations !== 1 || outcome.successfulOperations !== 1) throw denied('triage_transition_failed', 502)
  await opened.guard()
  return Object.freeze({entry,previousVersionId:row.versionId})
 }
}
