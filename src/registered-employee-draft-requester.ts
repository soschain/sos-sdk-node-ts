import {createHash,randomUUID} from 'node:crypto'
import {ActorKinds} from 'antifraud-data-utils-ts/actor-kinds'
import {buildInstitutionalPublication,readInstitutionalPublication,type InstitutionalPublication} from 'antifraud-data-utils-ts/institutional-publication'
import {buildAuthorityDidWeb,buildOrganizationEmployeeDidWeb,normalizeActorContact,type ActorContactInput} from 'antifraud-data-utils-ts/organization-identity'
import type {RegisteredEmployeeDraftRequester} from 'sos-data-utils-ts/registered-employee-draft-requester-contract'
import {EmployeeActivationGrantVersions} from 'sos-data-utils-ts/employee-routing'
import {PROFILE_SECRET_ENVELOPE_VERSION} from 'sos-data-utils-ts/server-profile-secret-contract'
import {createHostedDidWeb} from 'sos-data-utils-ts/hosted-did'
import {getProviderDidFromSubjectDid} from 'sos-data-utils-ts/individual-did-routing'
import type {IVaultRepository} from 'sos-sdk-core-ts/vault-repository'
import type {ServerProfileSealer} from 'sos-sdk-core-ts/profile-sealer'
import type {AppInfo,PollOptions,RouteContext} from 'sos-data-utils-ts/gateway-transport-contract'
import type {IncidentDeviceRead} from 'sos-data-utils-ts/incident-device-observation'
import type {PublicJwk} from 'antifraud-data-utils-ts/cryptography'
import type {TransactionalVaultRepository} from './transactional-vault.js'
import {employeeActivationGrantMatchesContact} from './employee-activation-grant.js'
import {openServerProfileCustodyKeys} from './server-profile-custody-keys.js'
import {openRegisteredCommunicationWallet} from './registered-communication-wallet.js'
import {createVerifiedGatewaySecureAdapter,gatewayResponseEntries,RegisteredGatewayTransport} from './registered-gateway-transport.js'
import {buildTenantResourceActionPath} from 'sos-sdk-core-ts/gateway-routing'
import {CommunicationRequestClaim,DocumentReferenceClaim} from 'fhir-data-utils-ts/claims'
import {assertPublicNotificationDatasetName,PublicAlertOperationalClaim} from 'sos-data-utils-ts/public-notifications'
import {RegisteredResearchStudyClient,type PatientDeviceAccessOperation,type PatientDeviceEmergencyRequest} from './registered-research-study-client.js'
import {isPrintedPatientCardDid} from './registered-patient-device-scope.js'
import {createRegisteredGatewayEmergencyPanelEditorTransport,createRegisteredGatewayResponderEmergencyPanelTransport} from './registered-emergency-panel-transport.js'
import {emergencyActiveDiagnosesPanel,emergencySupportPanels} from 'sos-data-utils-ts/emergency-questionnaire'
import type {RegisteredSmartTokenAlgorithm} from './registered-did-keys.js'
import type {PortableProfessionalProvider} from './portable-professional-evidence.js'
import {getHealthcareRoleByClaim} from 'sos-data-utils-ts/healthcare-roles'
import {buildPractitionerRoleReferenceFromAssignmentIdentifier} from 'sos-data-utils-ts/provenance'
import {own,text,pick,fingerprint,revision,profileFields,sessionFields,StoredProfileStateInvalidError} from './stored-profile-state.js'

type Row=Record<string,unknown>
/** A fixed admission denial; backend/KMS operational errors remain distinct. */
export class RegisteredEmployeeDraftRequesterDeniedError extends Error{
 constructor(){super('registered_employee_draft_requester_denied')}
}
const denied=()=>new RegisteredEmployeeDraftRequesterDeniedError()
export type RegisteredEmployeeDraftRequesterOptions=Readonly<{
 vault:TransactionalVaultRepository
 sealer:ServerProfileSealer
 collections:Readonly<{profiles:string;walletSessions:string;enrollmentGrants:string}>
 /** Same configured enrollment gateway, never supplied by a request body. */
 gatewayBaseUrl:string
 hostAuthorityDid:string
 now?:()=>Date
}>
export type RegisteredEmployeeDraftRequesterInput=Readonly<{
 ownerId:string
 profileId:string
 profileSessionToken:string
 /** Firebase/contact possession has already been verified by the trusted host. */
 verifiedContact:ActorContactInput
}>
const grantFields=['id','version','employeeDid','employeeRoleCode','employeeActorIdentifier','providerDid','routeContext','createdAt','expiresAt','consumedEnrollments','tenantIssuer','accessPath'] as const
function route(value:unknown){const data=own(value);return {tenantId:text(data.tenantId),jurisdiction:text(data.jurisdiction),sector:text(data.sector)}}
function sameRoute(left:ReturnType<typeof route>,right:ReturnType<typeof route>){return left.tenantId===right.tenantId&&left.jurisdiction===right.jurisdiction&&left.sector===right.sector}
/** Namespace boundary only: full SOS organization-DID profile validation is separate. */
function namespace(providerDid:string,authority:string):void{
 const prefix=`${authority}:`
 if(!providerDid.startsWith(prefix)||/[/?#\\\s]/u.test(providerDid))throw denied()
 for(const part of providerDid.slice(prefix.length).split(':')){
  let decoded:string
  try{decoded=decodeURIComponent(part)}catch{throw denied()}
  if(!decoded||decoded==='.'||decoded==='..'||/[/?#\\\s]/u.test(decoded))throw denied()
 }
}

/**
 * Projects recorded enrollment identity for a pending permission proposal.
 * It does not return current employment, licence, SMART or Consent authority.
 */
export async function resolveRegisteredEmployeeDraftRequester(options:RegisteredEmployeeDraftRequesterOptions,input:RegisteredEmployeeDraftRequesterInput):Promise<RegisteredEmployeeDraftRequester>{
 return (await resolveCustody(options,input)).identity
}

type RegisteredEmployeeGatewayOptions=RegisteredEmployeeDraftRequesterOptions&Readonly<{
 /** Server-enrolled patient index routes. Workforce admission and custody stay on the home host. */
 patientIndexGateways?: readonly PortableProfessionalProvider[]
 resolveGateway(providerDid:string,route:RouteContext,baseUrl:string):Readonly<{
  resolveRecipientJwk(did:string):Promise<Readonly<Record<string,unknown>>>
  resolveGatewaySigningJwk(did:string):Promise<PublicJwk>
  smartTokenVerification:Readonly<{algorithm:RegisteredSmartTokenAlgorithm;resolveSigningJwk(did:string):Promise<PublicJwk>}>
  appInfo?:AppInfo
 }>
 fetchImpl?:typeof fetch
}>

async function openRegisteredEmployeeTransport(
 options:RegisteredEmployeeGatewayOptions,input:RegisteredEmployeeDraftRequesterInput&Readonly<{idToken:string}>,
 target?: Readonly<{providerDid:string;routeContext:RouteContext;baseUrl?:string}>,
 errorPrefix='registered_research_study',
){
 const {idToken,...profileInput}=input
 const {identity,custody,walletKeyDerivationId,seed,publicJwks,check,clinicalCreatorBinding}=await resolveCustody(options,profileInput)
 const {providerDid,routeContext}=target??identity
 const gatewayBaseUrl=target?.baseUrl??options.gatewayBaseUrl
 const gateway=options.resolveGateway(providerDid,routeContext,gatewayBaseUrl)
 const {wallet,context}=await openRegisteredCommunicationWallet({walletKeyDerivationId,unlockedWalletSeed:seed,
  registeredPublicJwks:publicJwks,resolveRecipientJwk:gateway.resolveRecipientJwk})
 const secureTransportAdapter=createVerifiedGatewaySecureAdapter({gatewayDid:providerDid,
  pack:message=>wallet.packForRecipientWithContext(message,providerDid,{context}),decrypt:packed=>wallet.unpackWithContext(packed,{context}),
  resolveGatewaySigningJwk:gateway.resolveGatewaySigningJwk,errorPrefix})
 return {identity,custody,check,clinicalCreatorBinding,providerDid,routeContext,gatewayBaseUrl,gateway,secureTransportAdapter}
}

async function openRegisteredEmployeeGateway(
 options:RegisteredEmployeeGatewayOptions,input:RegisteredEmployeeDraftRequesterInput&Readonly<{idToken:string}>,
 target?: Readonly<{providerDid:string;routeContext:RouteContext;baseUrl?:string}>,
){
 const {identity,custody,check,clinicalCreatorBinding,providerDid,routeContext,gatewayBaseUrl,gateway,secureTransportAdapter}
  =await openRegisteredEmployeeTransport(options,input,target)
 const {actorDid,clientId,recordedRole}=identity
 const client=new RegisteredResearchStudyClient({baseUrl:gatewayBaseUrl,ctx:routeContext,actorDid,providerDid,clientId,
  role:recordedRole,bearerToken:input.idToken,secureTransportAdapter,smartTokenVerification:gateway.smartTokenVerification,appInfo:gateway.appInfo,
  signClientAssertion:custody.signClientAssertion,signIdentityPresentationJws:custody.signIdentityPresentationJws,now:options.now,fetchImpl:options.fetchImpl})
 return {client,actorDid,routeContext,recordedRole,clientId,clinicalCreatorBinding,check,gatewayBaseUrl}
}

/** Reuses the admitted employee's exact PIN-bound custody and rechecks it before returning a study grant. */
export async function openRegisteredEmployeeResearchStudy(options:RegisteredEmployeeGatewayOptions,input:RegisteredEmployeeDraftRequesterInput&Readonly<{idToken:string}>){
 const {client,actorDid,routeContext,recordedRole,clientId,clinicalCreatorBinding,check}=await openRegisteredEmployeeGateway(options,input)
 const recipient=()=>boundPractitionerRole(clinicalCreatorBinding,{actorDid,clientId,recordedRole})
 return Object.freeze({profile:Object.freeze({actorDid,routeContext}),
  invitationRecipient:recipient,
  readStudyInvitationCommunications:()=>check(()=>client.readStudyInvitationCommunications(recipient())),
  readInvitedResearchStudies:()=>check(()=>client.readInvitedResearchStudies(recipient())),
  requestStudyAccess:(studyId:string)=>check(()=>client.requestStudyAccess(studyId)),
 })
}

function boundPractitionerRole(value: unknown, identity: Pick<RegisteredEmployeeDraftRequester,'actorDid'|'clientId'|'recordedRole'>) {
 try {
  const binding=own(value)
  const recordedOccupation=getHealthcareRoleByClaim(identity.recordedRole)
  const boundOccupation=getHealthcareRoleByClaim(text(binding.role))
  if(binding.kind!=='professional'||!recordedOccupation||boundOccupation?.claim!==recordedOccupation.claim
   ||!Array.isArray(binding.actorDids)||!binding.actorDids.includes(identity.actorDid)
   ||!Array.isArray(binding.dcrClientIds)||!binding.dcrClientIds.includes(identity.clientId))throw denied()
  return buildPractitionerRoleReferenceFromAssignmentIdentifier(text(binding.authorIdentifier))
 } catch { throw denied() }
}

export class RegisteredPublicNotificationGatewayError extends Error {
 constructor(readonly status: number) { super(`registered_public_notification_gateway_failed:${status}`) }
}

type PublicNotificationClaims = Readonly<Record<string, string | readonly string[]>>
type PublicNotificationEntry = Readonly<{id:string;claims:PublicNotificationClaims}>
export type OrganizationPublicationDraft = Omit<InstitutionalPublication,'publisher'|'organization'|'jurisdiction'|'sector'|'actor'|'audience'>
 & Readonly<{recipients:readonly string[]}>
const publicationIdPattern = /^[A-Za-z0-9.-]{1,64}$/u
const publicationVersionClaim = 'CommunicationRequest.meta.versionId'

function publicationClaim(claims: PublicNotificationClaims, key: string): string {
 const value = claims[key]
 return typeof value === 'string' ? value : value?.length === 1 ? value[0]! : ''
}

/** Opens the home-organization publication, management search and withdrawal operations. */
export async function openRegisteredEmployeePublicNotifications(
 options:RegisteredEmployeeGatewayOptions,input:RegisteredEmployeeDraftRequesterInput&Readonly<{idToken:string}>,
) {
 const errorPrefix='registered_public_notification'
 const {identity,check,clinicalCreatorBinding,providerDid,routeContext,gatewayBaseUrl,gateway,secureTransportAdapter}
  =await openRegisteredEmployeeTransport(options,input,undefined,errorPrefix)
 const practitionerRoleReference=boundPractitionerRole(clinicalCreatorBinding,identity)
 const {actorDid,clientId}=identity
 const {jurisdiction,sector,tenantId}=routeContext
 const datasetPrefix=`${jurisdiction.toLowerCase()}_${sector}${sector==='public-health'?'_':'_public_'}`
 const organizationReference=`Organization/${tenantId}`
 const transport=new RegisteredGatewayTransport({
  baseUrl:new URL(gatewayBaseUrl).origin,bearerToken:input.idToken,fetchImpl:options.fetchImpl,appInfo:gateway.appInfo,secureTransportAdapter,
  errorPrefix,submitError:status=>new RegisteredPublicNotificationGatewayError(status),
 })

 function requireDataset(value: string) {
  const datasetName = assertPublicNotificationDatasetName(value)
  if (!datasetName.startsWith(datasetPrefix)) throw denied()
  return datasetName
 }

 function exchangeEnvelope(resourceType:'DocumentReference'|'CommunicationRequest',action:'_batch'|'_search',body:Row) {
  const path=buildTenantResourceActionPath({...routeContext,version:'v1',section:'organization',format:'org.hl7.fhir.r5',resourceType,action})
  const thid=randomUUID()
  return check(()=>transport.exchange(path,{thid,jti:thid,iss:actorDid,aud:providerDid,client_id:clientId,body},providerDid))
 }

 function exchange(resourceType:'DocumentReference'|'CommunicationRequest',action:'_batch'|'_search',entry:Row,
  publicNoticeHistory?:Readonly<{beforeSequence?:number}>) {
  return exchangeEnvelope(resourceType,action,{
   resourceType:'Bundle',type:'batch',data:[entry],...(publicNoticeHistory?{publicNoticeHistory}:{}),
  })
 }

 async function exchangeOrganizationPublication(action:'_batch'|'_search',operation:Row) {
  const result = await exchangeEnvelope('CommunicationRequest',action,{organizationPublication:operation})
  try {
   const body = own(own(result.poll.body).body)
   if (Object.keys(body).length === 1) return own(body.organizationPublication)
  } catch (error) {
   if (!(error instanceof StoredProfileStateInvalidError)) throw error
  }
  throw new RegisteredPublicNotificationGatewayError(502)
 }

 async function readOrganizationScope() {
  const outcome = await exchangeOrganizationPublication('_search',{scope:true})
  const raw = outcome.scope
  if (!raw || typeof raw !== 'object' || Array.isArray(raw) || Object.keys(outcome).length !== 1) {
   throw new RegisteredPublicNotificationGatewayError(502)
  }
  const scope = raw as Row
  if (scope.publisher !== providerDid || scope.jurisdiction !== jurisdiction || scope.sector !== sector
   || typeof scope.organization !== 'string' || scope.organization.length > 512
   || !/^urn:[a-z0-9][a-z0-9-]*:[^\s\p{Cc}\p{Bidi_Control}]+$/u.test(scope.organization)) {
   throw new RegisteredPublicNotificationGatewayError(502)
  }
  return {publisher:providerDid,organization:scope.organization,jurisdiction,sector}
 }

 async function write(resourceType:'DocumentReference'|'CommunicationRequest',entry:PublicNotificationEntry,ifMatch?:string) {
  const {id,claims}=entry
  if(!/^[A-Za-z0-9.-]{1,64}$/u.test(id))throw denied()
  const result=await exchange(resourceType,'_batch',{
   type:`${resourceType}-v5.0.0`,id,resource:{resourceType,id,meta:{claims}},
   request:{method:ifMatch?'PUT':'POST',url:`${resourceType}/${id}`,...(ifMatch?{ifMatch}:{})},
  })
  const entries=gatewayResponseEntries(result.poll.body)
  const stored=entries[0]?.resource as Row|undefined
  const response=entries[0]?.response as Row|undefined
  if(entries.length!==1||stored?.id!==id||stored?.resourceType!==resourceType||![200,201].includes(Number(response?.status))){
   throw new RegisteredPublicNotificationGatewayError(502)
  }
  return {result,stored}
 }

 function readNotice(entry: Row, datasetName: string, id?: string) {
  try {
   const resource = own(entry.resource)
   const noticeId = text(resource.id)
   const claims = own(own(resource.meta).claims) as PublicNotificationClaims
   if (resource.resourceType !== 'CommunicationRequest' || !/^[A-Za-z0-9.-]{1,64}$/u.test(noticeId)
     || (id && id !== noticeId)
     || publicationClaim(claims, PublicAlertOperationalClaim.DatasetName) !== datasetName
     || publicationClaim(claims, CommunicationRequestClaim.Requester) !== practitionerRoleReference
     || publicationClaim(claims, CommunicationRequestClaim.InformationProvider) !== organizationReference) {
    throw new RegisteredPublicNotificationGatewayError(502)
   }
   const status = publicationClaim(claims, CommunicationRequestClaim.Status)
   const subject = publicationClaim(claims, CommunicationRequestClaim.Note)
   const publishedAt = publicationClaim(claims, CommunicationRequestClaim.AuthoredOn)
   const validUntil = publicationClaim(claims, CommunicationRequestClaim.OccurrencePeriodEnd)
   if ((status !== 'active' && status !== 'revoked') || !subject
     || !Number.isFinite(Date.parse(publishedAt)) || !(Date.parse(validUntil) > Date.parse(publishedAt))) {
    throw new RegisteredPublicNotificationGatewayError(502)
   }
   return {claims, summary:{id:noticeId,datasetName,subject,status,publishedAt,validUntil}}
  } catch (error) {
   if (error instanceof StoredProfileStateInvalidError) throw new RegisteredPublicNotificationGatewayError(502)
   throw error
  }
 }

 function noticeQuery(id: string, datasetName: string, filters: Record<string, string> = {}) {
  return {resource:{resourceType:'CommunicationRequest',id,meta:{claims:{
   [PublicAlertOperationalClaim.DatasetName]:datasetName,
   [CommunicationRequestClaim.Requester]:practitionerRoleReference,
   ...filters,
  }}}}
 }

 async function readNotices(dataset: string, id?: string, status: 'active' | 'revoked' = 'active') {
  const datasetName = requireDataset(dataset)
  const result = await exchange('CommunicationRequest','_search',noticeQuery('notice-search', datasetName,
   id?{[CommunicationRequestClaim.Identifier]:`urn:uuid:${id}`}:{[CommunicationRequestClaim.Status]:status}))
  const seen = new Set<string>()
  return gatewayResponseEntries(result.poll.body).map(entry => {
   const row = readNotice(entry, datasetName, id)
   if (seen.has(row.summary.id) || (!id && row.summary.status !== status)) throw new RegisteredPublicNotificationGatewayError(502)
   seen.add(row.summary.id)
   return row
  })
 }

 async function readHistory(id: string, datasetName: string, beforeSequence?: number) {
  const result = await exchange('CommunicationRequest', '_search', noticeQuery(id, datasetName),
   beforeSequence === undefined ? {} : {beforeSequence})
  try {
   const body = own(own(result.poll.body).body)
   const history = own(body.publicNoticeHistory)
   const {hasUnarchivedHistory, nextBeforeSequence} = history
   const rows = body.data
   if (!Array.isArray(rows) || rows.length > 20 || typeof hasUnarchivedHistory !== 'boolean') {
    throw new RegisteredPublicNotificationGatewayError(502)
   }
   let previous: number | undefined
   const revisions = rows.map((raw) => {
    const entry = own(raw)
    const {summary, claims} = readNotice(entry, datasetName, id)
    const {sequence, recordedAt, publicationSecond} = own(own(entry.meta).publicNoticeRevision)
    const versionId = publicationClaim(claims, publicationVersionClaim)
    if (typeof sequence !== 'number' || !Number.isSafeInteger(sequence) || sequence < 0
      || (beforeSequence !== undefined && sequence >= beforeSequence)
      || (previous !== undefined && sequence !== previous - 1)
      || !/^[A-Za-z0-9.-]{1,128}$/u.test(versionId)
      || (recordedAt !== undefined && (typeof recordedAt !== 'string' || !Number.isFinite(Date.parse(recordedAt))))
      || (publicationSecond !== undefined && (typeof publicationSecond !== 'number'
        || !Number.isSafeInteger(publicationSecond) || publicationSecond < 1 || publicationSecond > 9_999_999_999))) {
     throw new RegisteredPublicNotificationGatewayError(502)
    }
    previous = sequence
    return {...summary, sequence, versionId, requester:practitionerRoleReference,
     ...(recordedAt === undefined ? {} : {recordedAt}), ...(publicationSecond === undefined ? {} : {publicationSecond})}
   })
   if (nextBeforeSequence !== undefined && (typeof nextBeforeSequence !== 'number' || !Number.isSafeInteger(nextBeforeSequence)
     || nextBeforeSequence < 1 || previous !== nextBeforeSequence || hasUnarchivedHistory)) {
    throw new RegisteredPublicNotificationGatewayError(502)
   }
   return {revisions, hasUnarchivedHistory, ...(nextBeforeSequence === undefined ? {} : {nextBeforeSequence})}
  } catch (error) {
   if (error instanceof StoredProfileStateInvalidError) throw new RegisteredPublicNotificationGatewayError(502)
   throw error
  }
 }

 return Object.freeze({
  profile:Object.freeze({providerDid,routeContext}),practitionerRoleReference,
  async writeDocument(entry:PublicNotificationEntry) {
   if(entry.claims[DocumentReferenceClaim.Author]!==practitionerRoleReference)throw denied()
   return (await write('DocumentReference',entry)).result
  },
  async writeNotification(entry:PublicNotificationEntry) {
   requireDataset(publicationClaim(entry.claims,PublicAlertOperationalClaim.DatasetName))
   if(entry.claims[CommunicationRequestClaim.Requester]!==practitionerRoleReference
    ||entry.claims[CommunicationRequestClaim.InformationProvider]!==organizationReference
    ||entry.claims[CommunicationRequestClaim.Status]!=='active')throw denied()
   return (await write('CommunicationRequest',entry)).result
  },
  async writeOrganizationPublication({recipients,...draft}:OrganizationPublicationDraft) {
   if (typeof draft.id !== 'string' || !publicationIdPattern.test(draft.id)) throw denied()
   const scope = await readOrganizationScope()
   const document = buildInstitutionalPublication({...draft,...scope,actor:practitionerRoleReference,
    audience:{type:'organization',recipients}})
   const receipt = await exchangeOrganizationPublication('_batch',{document})
   const {id,version,status} = receipt
   if (Object.keys(receipt).length !== 3 || id !== draft.id || version !== draft.version
    || (status !== 'created' && status !== 'updated' && status !== 'unchanged')) {
    throw new RegisteredPublicNotificationGatewayError(502)
   }
   return {id,version,status}
  },
  async readOrganizationPublication({id,version}:Readonly<{id:string;version?:string}>) {
   if (typeof id !== 'string' || !publicationIdPattern.test(id)
    || (version !== undefined && (typeof version !== 'string' || !version || version.length > 512
      || /[\s\p{Cc}\p{Bidi_Control}]/u.test(version)))) throw denied()
   const scope = await readOrganizationScope()
   const outcome = await exchangeOrganizationPublication('_search',{id,...(version === undefined ? {} : {version})})
   let notice
   try { notice = readInstitutionalPublication(outcome.document) }
   catch { throw new RegisteredPublicNotificationGatewayError(502) }
   const time = (options.now?.() ?? new Date()).getTime()
   if (Object.keys(outcome).length !== 1 || notice.id !== id || (version !== undefined && notice.version !== version)
    || notice.publisher !== scope.publisher || notice.organization !== scope.organization
    || notice.jurisdiction !== scope.jurisdiction || notice.sector !== scope.sector
    || notice.audience.type !== 'organization' || notice.action === 'withdraw'
    || !Number.isFinite(time) || Date.parse(notice.changedAt) > time
    || (notice.expiresAt && Date.parse(notice.expiresAt) <= time)) {
    throw new RegisteredPublicNotificationGatewayError(502)
   }
   return notice
  },
  async listPublicNotifications(datasetName: string, status: 'active' | 'revoked' = 'active') {
   if (status !== 'active' && status !== 'revoked') throw denied()
   return (await readNotices(datasetName, undefined, status)).map(({summary})=>summary)
  },
  async listPublicNotificationHistory({id,datasetName,beforeSequence}: Readonly<{
   id:string;datasetName:string;beforeSequence?:number
  }>) {
   if (typeof id !== 'string' || !/^[A-Za-z0-9.-]{1,64}$/u.test(id)
     || (beforeSequence !== undefined && (typeof beforeSequence !== 'number'
       || !Number.isSafeInteger(beforeSequence) || beforeSequence < 0))) {
    throw new RegisteredPublicNotificationGatewayError(403)
   }
   return readHistory(id, requireDataset(datasetName), beforeSequence)
  },
  async withdrawPublicNotification({id,datasetName}: Readonly<{id:string;datasetName:string}>) {
   if (!/^[A-Za-z0-9.-]{1,64}$/u.test(id)) throw denied()
   const [notice] = await readNotices(datasetName,id)
   if (!notice) throw new RegisteredPublicNotificationGatewayError(404)
   if (notice.summary.status === 'active') {
    const version = publicationClaim(notice.claims, publicationVersionClaim)
    if (!/^[A-Za-z0-9.-]{1,128}$/u.test(version)) throw new RegisteredPublicNotificationGatewayError(502)
    const {stored} = await write('CommunicationRequest',{
     id,claims:{...notice.claims,[CommunicationRequestClaim.Status]:['revoked']},
    },`W/"${version}"`)
    const claims = own(own(stored!.meta).claims) as PublicNotificationClaims
    if (publicationClaim(claims, CommunicationRequestClaim.Status) !== 'revoked') throw new RegisteredPublicNotificationGatewayError(502)
   }
   return {id,status:'revoked' as const}
  },
 })
}

/** The current registered employee session remains bound before and after each incident read. */
export async function openRegisteredEmployeeIncidentDevice(
 options:RegisteredEmployeeGatewayOptions,input:RegisteredEmployeeDraftRequesterInput&Readonly<{idToken:string}>,
){
 const {client,check}=await openRegisteredEmployeeGateway(options,input)
 return Object.freeze({
  readIncidentHeartRate: (request:IncidentDeviceRead, signal?:AbortSignal) => check(() => client.readIncidentHeartRate(request, signal)),
 })
}

/** Reads only the panels disclosed to the current registered employee for the assigned incident. */
export async function openRegisteredEmployeeEmergencySupport(
 options:RegisteredEmployeeGatewayOptions,input:RegisteredEmployeeDraftRequesterInput&Readonly<{idToken:string}>,
){
 const {identity,check,providerDid,routeContext,gatewayBaseUrl,gateway,secureTransportAdapter} =
  await openRegisteredEmployeeTransport(options,input,undefined,'registered_emergency_support')
 const readPanel = createRegisteredGatewayResponderEmergencyPanelTransport({
  baseUrl:gatewayBaseUrl,route:routeContext,bearerToken:input.idToken,providerDid,
  senderDid:identity.actorDid,clientId:identity.clientId,adapter:secureTransportAdapter,
  appInfo:gateway.appInfo,fetchImpl:options.fetchImpl,
 })
 return Object.freeze({
  jurisdiction:routeContext.jurisdiction,
  readSharedPanels: (subject:string, incidentId?:string) => check(async () => {
   const results = await Promise.all([...emergencySupportPanels, emergencyActiveDiagnosesPanel]
    .map(({code}) => readPanel({subject,panelCode:code,incidentId})))
   return results.filter(panel => panel !== undefined)
  }),
 })
}

/** Opens the organization transport for a clinician's controller-delegated draft operations. */
export async function openRegisteredEmployeeEmergencyPanelEditor(
 options:RegisteredEmployeeGatewayOptions,input:RegisteredEmployeeDraftRequesterInput&Readonly<{idToken:string}>,
){
 const {identity,check,providerDid,routeContext,gatewayBaseUrl,gateway,secureTransportAdapter} =
  await openRegisteredEmployeeTransport(options,input,undefined,'registered_emergency_panel_editor')
 const edit = createRegisteredGatewayEmergencyPanelEditorTransport({
  baseUrl:gatewayBaseUrl,route:routeContext,bearerToken:input.idToken,providerDid,
  senderDid:identity.actorDid,clientId:identity.clientId,adapter:secureTransportAdapter,
  appInfo:gateway.appInfo,fetchImpl:options.fetchImpl,
 })
 return Object.freeze({
  editDraft:(operation:Parameters<typeof edit>[0])=>check(()=>edit(operation)),
  readEditorIdentity:()=>check(async()=>identity.actorDid),
 })
}

/** Selects the exact index on the enrollment host or from a server-owned route. */
export async function openRegisteredEmployeePatientDeviceAccess(
 options: RegisteredEmployeeGatewayOptions,
 input: RegisteredEmployeeDraftRequesterInput & Readonly<{idToken:string}>,
 patientDid: string,
 verifiedCardProviderDid?: string,
) {
 const subjectDid=text(patientDid,1024)
 const printedCard=isPrintedPatientCardDid(subjectDid)
 if (printedCard !== (verifiedCardProviderDid !== undefined)) throw denied()
 const patientProvider=printedCard ? text(verifiedCardProviderDid,1024) : getProviderDidFromSubjectDid(subjectDid)
 let authority=text(options.hostAuthorityDid)
 let baseUrl: string | undefined
 if (printedCard || !patientProvider.startsWith(authority + ':')) {
  for (const candidate of options.patientIndexGateways ?? []) {
   if (!URL.canParse(candidate.baseUrl)) continue
   const url = new URL(candidate.baseUrl)
   const loopback = url.protocol === 'http:' && ['127.0.0.1','localhost','[::1]'].includes(url.hostname)
   if ((!loopback && url.protocol !== 'https:') || url.pathname !== '/' || url.username || url.password || url.search || url.hash) continue
   const candidateAuthority = buildAuthorityDidWeb({authority:url.origin})
   const candidateDid = createHostedDidWeb(candidateAuthority, candidate.tenantId, {
    version:'v1', jurisdiction:candidate.jurisdiction, sector:candidate.sector,
   })
   if (candidateDid === patientProvider) {
    authority = candidateAuthority
    baseUrl = url.origin
    break
   }
  }
  if (!baseUrl) throw denied()
 }
 namespace(patientProvider,authority)
 const [tenantId,coverage,version,sector,extra]=patientProvider.slice(authority.length+1).split(':')
 if(!tenantId||!coverage?.startsWith('cds-')||!sector||version!=='v1'||extra!==undefined)throw denied()
 const routeContext={tenantId,jurisdiction:coverage.slice('cds-'.length),sector}
 const providerDid=createHostedDidWeb(authority,tenantId,{version,jurisdiction:routeContext.jurisdiction,sector})
 if (providerDid !== patientProvider) throw denied()
 if (!printedCard) {
  const subjectPrefix = `${providerDid}:individual:multibase:`
  if (!subjectDid.startsWith(subjectPrefix) || !/^[A-Za-z0-9_-]+$/u.test(subjectDid.slice(subjectPrefix.length))) throw denied()
 }
 const {client,check,gatewayBaseUrl}=await openRegisteredEmployeeGateway(options,input,{providerDid,routeContext,baseUrl})
 return Object.freeze({
  gatewayBaseUrl:new URL(gatewayBaseUrl).origin,
  routeContext:Object.freeze({...routeContext}),
  requestAccess: (operation:PatientDeviceAccessOperation,pollOptions?:PollOptions) =>
   check(()=>client.requestPatientDeviceAccess(subjectDid,operation,pollOptions)),
  requestClinicalAssignment: (operation:PatientDeviceAccessOperation,pollOptions?:PollOptions) =>
   check(()=>client.requestClinicalPatientDeviceAccess(subjectDid,operation,pollOptions)),
  requestEmergencyRead: (request:PatientDeviceEmergencyRequest,pollOptions?:PollOptions) =>
   check(()=>client.requestPatientDeviceEmergencyAccess(subjectDid,request,pollOptions)),
  requestObservationAccess: (deviceReference:string,pollOptions?:PollOptions) =>
   check(()=>client.requestPatientDeviceObservationAccess(subjectDid,deviceReference,pollOptions)),
  requestObservationWithdrawal: (deviceReference:string,pollOptions?:PollOptions) =>
   check(()=>client.requestPatientDeviceObservationWithdrawal(subjectDid,deviceReference,pollOptions)),
 })
}

async function resolveCustody(options:RegisteredEmployeeDraftRequesterOptions,input:RegisteredEmployeeDraftRequesterInput){
 try{return await resolve(options,input)}catch(error){if(error instanceof StoredProfileStateInvalidError)throw denied();throw error}
}
async function resolve(options:RegisteredEmployeeDraftRequesterOptions,input:RegisteredEmployeeDraftRequesterInput){
 const vault=options.vault,sealer=options.sealer,now=options.now,authority=text(options.hostAuthorityDid)
 const values=own(input)
 if(Object.keys(values).some(name=>!['ownerId','profileId','profileSessionToken','verifiedContact'].includes(name)))throw denied()
 const ownerId=text(values.ownerId),profileId=text(values.profileId),token=text(values.profileSessionToken)
 if(/[\/\\]/u.test(profileId))throw denied()
 if(!/^[A-Za-z0-9_-]{43}$/u.test(token)||Buffer.from(token,'base64url').toString('base64url')!==token)throw denied()
 const sessionId=createHash('sha256').update(token,'utf8').digest('hex')
 const contactValue=own(values.verifiedContact)
 if(contactValue.contactKind!=='email'&&contactValue.contactKind!=='phone')throw denied()
 const contact:ActorContactInput=Object.freeze({contactKind:contactValue.contactKind,contact:normalizeActorContact({contactKind:contactValue.contactKind,contact:text(contactValue.contact)})})
 const names=own(options.collections),collections={profiles:text(names.profiles),walletSessions:text(names.walletSessions),enrollmentGrants:text(names.enrollmentGrants)}
 if(new Set(Object.values(collections)).size!==3)throw denied()
 const gateway=new URL(text(options.gatewayBaseUrl))
 if(gateway.username||gateway.password||gateway.search||gateway.hash||(gateway.protocol!=='https:'&&!(gateway.protocol==='http:'&&['localhost','127.0.0.1','[::1]'].includes(gateway.hostname))))throw denied()
 if(buildAuthorityDidWeb({authority:gateway.origin})!==authority)throw denied()
 const clock=()=>{const date=now?.()??new Date();if(!(date instanceof Date)||!Number.isFinite(date.getTime()))throw denied();return date.getTime()}
 async function capture(port:IVaultRepository){
  const [rawProfile,rawSession]=await Promise.all([port.get<Row&{id:string}>(collections.profiles,profileId),port.get<Row&{id:string}>(collections.walletSessions,sessionId)])
  const profile=pick(own(rawProfile),profileFields),session=pick(own(rawSession),sessionFields)
  if(profile.id!==profileId||profile.profileId!==profileId||profile.ownerId!==ownerId||profile.actorKind!==ActorKinds.OrganizationEmployee||profile.actorMode!=='member')throw denied()
  const actorDid=text(profile.actorDid),providerDid=text(profile.providerDid),context=route(profile.routeContext)
  if(profile.profileDid!==actorDid||profile.confidentialStorageProfile!=='confidential-pqc-v1')throw denied()
  namespace(providerDid,authority)
  text(profile.clientId);const installation=text(profile.clientInstanceId);text(profile.deviceDid)
  if(session.id!==sessionId||session.ownerId!==ownerId||session.profileId!==profileId||revision(session.credentialRevision)!==revision(profile.credentialRevision))throw denied()
  const deadline=Date.parse(text(session.expiresAt))
  if(!Number.isFinite(deadline)||deadline<=clock())throw denied()
  if(!Number.isSafeInteger(profile.failedUnlocks)||Number(profile.failedUnlocks)<0)throw denied()
  if(profile.lockedUntil!==undefined){const locked=Date.parse(text(profile.lockedUntil));if(!Number.isFinite(locked)||locked>clock())throw denied()}
  if(own(profile.protectedWalletSeed).version!==PROFILE_SECRET_ENVELOPE_VERSION||!Array.isArray(profile.publicJwks))throw denied()
  const records=await port.query<Row&{id:string}>(collections.enrollmentGrants,{where:[{attribute:'employeeDid',equals:actorDid}]})
  const matches:Row[]=[]
  for(const raw of records){
   const grant=pick(own(raw),grantFields)
   if(grant.consumedEnrollments===undefined)continue
   if(!Array.isArray(grant.consumedEnrollments))throw denied()
   const consumed=grant.consumedEnrollments.map(own).filter(value=>value.ownerId===ownerId&&value.profileId===profileId&&value.clientInstanceId===installation)
   if(consumed.length>1)throw denied()
   if(consumed.length===1)matches.push(grant)
  }
  if(matches.length!==1)throw denied()
  const grant=matches[0]!
  text(grant.id)
  if(grant.version!==EmployeeActivationGrantVersions.V1||grant.employeeDid!==actorDid||grant.providerDid!==providerDid||!sameRoute(route(grant.routeContext),context)||text(grant.tenantIssuer)!==text(profile.tenantIssuer))throw denied()
  if(grant.accessPath!==undefined&&grant.accessPath!=='test-network')throw denied()
  // These dates validate the retained invitation record, not current access.
  // Its completed DCR tuple remains usable after invitation expiry.
  const created=Date.parse(text(grant.createdAt)),expired=Date.parse(text(grant.expiresAt))
  if(!Number.isFinite(created)||!Number.isFinite(expired)||expired<=created)throw denied()
  const recordedRole=text(grant.employeeRoleCode)
  if(!employeeActivationGrantMatchesContact({employeeActorIdentifier:text(grant.employeeActorIdentifier)},contact)||buildOrganizationEmployeeDidWeb({...contact,organizationDidWeb:providerDid,role:recordedRole})!==actorDid)throw denied()
  return {profile,session,grant,context,actorDid,providerDid,recordedRole}
 }
 const before=await vault.runTransaction(capture)
 const seed=await sealer.unseal(text(before.session.sealedWalletSeed),`${ownerId}:${profileId}:${sessionId}:wallet-session-seed`)
 if(typeof seed!=='string'||!/^[A-Za-z0-9_-]{43}$/u.test(seed)||Buffer.from(seed,'base64url').toString('base64url')!==seed)throw denied()
 if(!Array.isArray(before.profile.publicJwks))throw denied()
 const publicJwks=before.profile.publicJwks.map(own),walletKeyDerivationId=text(before.profile.walletKeyDerivationId??profileId,512)
 const custody=await openServerProfileCustodyKeys({walletKeyDerivationId,unlockedWalletSeed:seed,
  binding:{kind:'registered',publicJwks,storagePublicJwk:own(before.profile.storagePublicJwk)}}).catch(error=>{
  if(error instanceof TypeError&&error.message==='server_profile_custody_binding_invalid')throw denied();throw error
 })
 const guard=async()=>{
  try{await vault.runTransaction(async port=>{const current=await capture(port);if(fingerprint(before)!==fingerprint(current))throw denied()})}
  catch(error){if(error instanceof StoredProfileStateInvalidError)throw denied();throw error}
 }
 await guard()
 const identity=Object.freeze({ownerId,profileId,actorDid:before.actorDid,providerDid:before.providerDid,routeContext:Object.freeze({...before.context}),
  clientId:text(before.profile.clientId),clientInstanceId:text(before.profile.clientInstanceId),recordedRole:before.recordedRole})
 const check=async<T>(operation:()=>Promise<T>):Promise<T>=>{
  await guard()
  const result=await operation()
  await guard()
  return result
 }
 return {identity,custody,seed,publicJwks,walletKeyDerivationId,check,clinicalCreatorBinding:before.profile.clinicalCreatorBinding}
}
