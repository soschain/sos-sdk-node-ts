import {randomUUID} from 'node:crypto'
import {DeviceEnrollmentClient,DeviceEnrollmentSubmitError} from './device-enrollment-client.js'
import {buildAuthorityDidWeb,buildOrganizationEmployeeDidWeb,buildStableActorIdentifier,normalizeActorContact,normalizeUuid,type ActorContactInput} from 'antifraud-data-utils-ts/organization-identity'
import {ActorKinds} from 'antifraud-data-utils-ts/actor-kinds'
import {SchemaOrgPersonClaim as Person,SchemaOrgIndividualProductClaim as Product,SchemaOrgOfferClaim as Offer,SchemaOrgOrganizationClaim as Organization,SchemaOrgOrderClaim as Order} from 'antifraud-data-utils-ts/schema-org-claims'
import {LicenseCategories} from 'sos-data-utils-ts/license-commercial-contract'
import {getHealthcareRoleByClaim} from 'sos-data-utils-ts/healthcare-roles'
import {readIsco08Code,findIsco08Occupation} from 'antifraud-data-utils-ts'
import {GatewayRequestEntryTypes,GatewayResponseEntryTypes} from 'sos-data-utils-ts/gateway-response-contract'
import type {AppInfo,PollOptions,RouteContext} from 'sos-data-utils-ts/gateway-transport-contract'
import type {RegisteredProfileRecord} from 'sos-data-utils-ts/registered-profile-contract'
import {openRegisteredCommunicationWallet} from './registered-communication-wallet.js'
import {resolveRegisteredDidWebKeys} from './registered-did-keys.js'
import {buildHostScopedDidDocumentUrl} from './secure-organization-registration.js'
import {isHostCoverageScope} from './organization-registration-client.js'
import type {EmployeeActivationGrant} from 'sos-data-utils-ts/employee-routing'
import {employeeActivationGrantMatchesContact} from './employee-activation-grant.js'
import {RegisteredGatewayTransport,createVerifiedGatewaySecureAdapter,gatewayResponseEntries,type VerifiedGatewaySecureAdapter} from './registered-gateway-transport.js'
import type {ServerProfileKeyDescriptor} from './server-profile-custody-keys.js'
import {IdentityAuthActions,IdentityAuthRequestFields} from 'sos-data-utils-ts/identity-auth-wire-contract'
import {buildTenantIdentityAuthPath} from './tenant-identity-auth-route.js'
import type {OrganizationPurgeReceipt} from 'sos-data-utils-ts/organization-lifecycle-contract'
import type {OrganizationWorkflowFlatEntry} from 'sos-data-utils-ts/organization-workflow-access'
import {buildResearchStudyReviewTeamGroupSearch} from 'sos-data-utils-ts/research-review-team-identity'
import {normalizeDirectoryFlatClaimsResource,type DirectoryResource,type DirectoryResourceType} from 'sos-data-utils-ts/place-service-directory'
import {ClaimsHealthDcatCatalogRecord,normalizeHealthDcatResource,updateHealthDcatCatalogRecordStatus} from 'sos-data-utils-ts/health-dcat'
import {planOfferingReference,planResearchStudyDatasetPublication,planReviewedOfferingBatch,
 readOfferingHistoryReceipt,readOfferingPublicationReceipt,
 type OfferingReferenceInput,type ResearchStudyDatasetPublicationInput} from 'sos-sdk-core-ts/catalogue-publication'
import {readTenantPublicOfferingCatalog} from './public-offering-catalog-client.js'
import {ClaimConsent} from 'fhir-data-utils-ts'
import {GroupFlatClaimCatalog} from 'fhir-data-utils-ts/group-r5'
import {projectResearchAssignmentRoster,projectWorkforceAdministration,readOrganizationLifecycleSnapshot,readOrganizationPurgeReceipt,requireOrganizationTransition} from './workforce-administration.js'

type Row=Record<string,unknown>
type CatalogFormat='org.schema'|'org.hl7.fhir.r5'|'org.w3.dcat'
type CatalogSearchType=DirectoryResourceType|'HealthcareService'|'Dataset'|'CatalogRecord'
type CatalogWriteType='HealthcareService'|'Place'|'Organization'|'Service'|'Provenance'|'Dataset'|'CatalogRecord'|'Distribution'|'DataService'
const validCatalogWriteId=(format:CatalogFormat,id:unknown):boolean=>typeof id==='string'
 &&(format==='org.w3.dcat'?/^[A-Za-z0-9._:-]{1,256}$/u:/^[A-Za-z0-9.-]{1,64}$/u).test(id)
const record=(value:unknown):Row|undefined=>value!==null&&typeof value==='object'&&!Array.isArray(value)?value as Row:undefined
const text=(value:unknown):string=>typeof value==='string'?value.trim():''
function claims(row:Row):Row{return record(record(record(row.resource)?.meta)?.claims)??{}}
function requireText(value:unknown,error:string):string{const result=text(value);if(!result)throw new TypeError(error);return result}
function normalizedEmployeeAlternateName(value: unknown): string | undefined {
 if (typeof value !== 'string') return undefined
 const normalized = value.normalize('NFC').trim()
 return normalized.length > 80 || /[\p{Cc}\p{Bidi_Control}]/u.test(normalized) ? undefined : normalized
}
const workflowInvalid=()=>new TypeError('workforce_workflow_input_invalid')
function workflowArray(value:unknown):asserts value is unknown[]{
 if(!Array.isArray(value)||Object.getPrototypeOf(value)!==Array.prototype)throw workflowInvalid()
 const descriptors=Object.getOwnPropertyDescriptors(value)
 for(const name of Reflect.ownKeys(descriptors)){
  if(typeof name!=='string'||(name!=='length'&&!/^(?:0|[1-9][0-9]*)$/u.test(name))||!('value'in descriptors[name]!))throw workflowInvalid()
 }
 for(let index=0;index<value.length;index++)if(!descriptors[String(index)])throw workflowInvalid()
}
function workflowObject(value:unknown,keys?:readonly string[]):Row{
 if(!value||typeof value!=='object'||Array.isArray(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value)))throw workflowInvalid()
 const output:Row=Object.create(null),descriptors=Object.getOwnPropertyDescriptors(value)
 for(const name of Reflect.ownKeys(descriptors)){
  if(typeof name!=='string'||(keys&&!keys.includes(name)))throw workflowInvalid()
  const descriptor=descriptors[name]!
  if(!('value'in descriptor))throw workflowInvalid()
  output[name]=descriptor.value
 }
 return output
}
function workflowEntries(resourceType:'Group'|'Consent',input:readonly OrganizationWorkflowFlatEntry[]):OrganizationWorkflowFlatEntry[]{
 workflowArray(input)
 if(!input.length)throw workflowInvalid()
 for(const value of input){
  const entry=workflowObject(value,['type','request','resource']),request=workflowObject(entry.request,['method','url']),resource=workflowObject(entry.resource,['resourceType','id','meta'])
  if(entry.type!==`${resourceType}-v5.0.0`||resource.resourceType!==resourceType||typeof resource.id!=='string'||!/^[A-Za-z0-9.-]{1,64}$/u.test(resource.id))throw workflowInvalid()
  const updates=resourceType==='Group'?['PATCH']:['PATCH','PUT']
  if((request.method==='POST'&&request.url!==resourceType)||(updates.includes(String(request.method))&&request.url!==`${resourceType}/${resource.id}`)||(request.method!=='POST'&&!updates.includes(String(request.method))))throw workflowInvalid()
  const metadata=workflowObject(resource.meta,['claims']),values=workflowObject(metadata.claims)
  if(!Object.keys(values).length)throw workflowInvalid()
  for(const [name,value] of Object.entries(values)){
   if(!name||/[\u0000-\u001f]/u.test(name))throw workflowInvalid()
   if(resourceType==='Consent'){if(typeof value!=='string')throw workflowInvalid()}
   else{
    workflowArray(value)
    const items=Object.getOwnPropertyDescriptors(value)
    for(let index=0;index<value.length;index++)if(!items[String(index)]||!('value'in items[String(index)]!)||typeof items[String(index)]!.value!=='string')throw workflowInvalid()
   }
  }
 }
 return input.map(entry=>structuredClone(entry))
}
/** Vocabulary validation only; current controller, sector, licence and access authority remain server-owned. */
function governedWorkforceRole(role:string):boolean{
 return !!getHealthcareRoleByClaim(role)||!!findIsco08Occupation(readIsco08Code(role))
}
function canonicalContact(contact:ActorContactInput):ActorContactInput{return {contactKind:contact.contactKind,contact:normalizeActorContact(contact)}}
function contactClaims(contact:ActorContactInput):Row{return {[contact.contactKind==='phone'?Person.Telephone:Person.Email]:contact.contact}}
function sameContact(row:Row,contact:ActorContactInput):boolean{
 const value=claims(row)[contact.contactKind==='phone'?Person.Telephone:Person.Email]
 try{return typeof value==='string'&&buildStableActorIdentifier({...contact,contact:value})===buildStableActorIdentifier(contact)}catch{return false}
}
function confirmedTarget(value:unknown,id:string,error:string):Row{
 const entries=gatewayResponseEntries(value)
 const entry=entries[0],resource=record(entry?.resource)
 if(entries.length!==1||!resource||resource.id!==id||!['200','201','204'].includes(String(record(entry?.response)?.status)))throw new Error(error)
 return resource
}
export class WorkforceSubmitError extends Error{
 constructor(readonly status:number,readonly body:unknown){super(`workforce_gateway_failed:${status}`)}
}
/** An actual commercial Offer is not a created employee or an issued seat. Payment/Order stays explicit. */
export class WorkforceSeatOfferRequiredError extends Error{
 constructor(readonly offerId:string,readonly receipt:unknown){super('workforce_employee_seat_order_required')}
}
type WorkforceClientBaseOptions=Readonly<{
 baseUrl:string;ctx:RouteContext;providerDid:string;gatewayDid:string;dcrResponseIssuer:string;issuerDid:string
 bearerToken:string;secureTransportAdapter:VerifiedGatewaySecureAdapter
 appInfo?:AppInfo;requestTimeoutMs?:number;fetchImpl?:typeof fetch;allowLoopbackRedirectUris?:boolean
}>
export type WorkforceHostRegistryOptions=Readonly<{
 hostDid:string;jurisdiction:string;hostNetwork:'test'|'local-network'|'test-network'|'network'
 responseIssuer:string;secureTransportAdapter:VerifiedGatewaySecureAdapter
}>
export type EmployeeDirectoryFilters = Readonly<{ email?: string; occupation?: string }>
export type OrganizationGroupSearchClaims = Readonly<Partial<Record<
 (typeof GroupFlatClaimCatalog.standardSearch)[number], readonly string[]
>>>
const groupSearchClaims = new Set<string>(GroupFlatClaimCatalog.standardSearch)

export type WorkforceClientOptions=WorkforceClientBaseOptions&(
 Readonly<{transportProfile:'registered-didcomm-encrypted';clientId:string;tenantIssuer:string;hostRegistry?:WorkforceHostRegistryOptions}>
 |Readonly<{transportProfile:'pre-dcr-didcomm-encrypted';clientId?:never;tenantIssuer?:never}>
)

type RegisteredWorkforceProfile = Pick<RegisteredProfileRecord,
 'ownerId' | 'profileId' | 'actorDid' | 'actorKind' | 'actorMode' | 'providerDid' | 'routeContext'
 | 'clientId' | 'tenantIssuer' | 'walletKeyDerivationId' | 'publicJwks'>

export type RegisteredWorkforceControllerOptions = Readonly<{
 gatewayBaseUrl: string
 appInfo?: AppInfo
 readUnlockedProfile(binding: Readonly<{ownerId: string; profileId: string}>): Promise<Readonly<{
  profile: RegisteredWorkforceProfile; unlockedWalletSeed: string
 }>>
 hostRegistry?: Pick<WorkforceHostRegistryOptions, 'jurisdiction' | 'hostNetwork'>
 allowLoopbackHttp?: boolean
 fetchImpl?: typeof fetch
}>

/** Opens the same enrolled controller custody for each independent workforce operation. */
export async function openRegisteredWorkforceController(
 options: RegisteredWorkforceControllerOptions,
 session: Readonly<{ownerId: string; profileId: string; verifiedContact: ActorContactInput; bearerToken: string}>,
): Promise<WorkforceClient> {
 const denied = () => new Error('workforce_controller_binding_invalid')
 const { ownerId, profileId, verifiedContact, bearerToken } = session
 if (!text(ownerId) || !text(profileId) || /[\/\\]/u.test(profileId) || !text(bearerToken)) throw denied()
 const base = new URL(options.gatewayBaseUrl)
 const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(base.hostname) && options.allowLoopbackHttp === true
 if (base.username || base.password || base.pathname !== '/' || base.search || base.hash
  || (base.protocol !== 'https:' && !(base.protocol === 'http:' && loopback))) throw denied()

 const { profile, unlockedWalletSeed } = await options.readUnlockedProfile({ownerId,profileId})
 const tenantIssuer = profile.tenantIssuer
 if (profile.ownerId !== ownerId || profile.profileId !== profileId
  || profile.actorKind !== ActorKinds.OrganizationController || profile.actorMode !== 'controller'
  || !text(profile.clientId) || !tenantIssuer || tenantIssuer !== tenantIssuer.trim()) throw denied()
 const { tenantId, jurisdiction, sector } = profile.routeContext
 const hostDid = buildAuthorityDidWeb({authority:base.origin})
 const { providerDid } = profile
 const prefix = `${hostDid}:${tenantId}:cds-`
 const [scope, version, routeSector, extra] = providerDid.slice(prefix.length).split(':')
 if (!/^[-a-zA-Z0-9]+$/u.test(tenantId) || tenantId === 'host' || !/^\p{L}{2}(?:-[A-Za-z0-9]{1,3})?$/u.test(jurisdiction)
  || !/^[-a-z0-9]+$/u.test(sector) || !providerDid.startsWith(prefix)
  || scope?.toLowerCase() !== jurisdiction.toLowerCase() || version !== 'v1' || routeSector !== sector || extra !== undefined
  || (options.appInfo && options.appInfo.sector !== sector)
  || profile.actorDid !== buildOrganizationEmployeeDidWeb({...verifiedContact,organizationDidWeb:providerDid,role:'RESPRSN'})) throw denied()

 const registry = options.hostRegistry
 const hostDocumentUrl = registry && buildHostScopedDidDocumentUrl({
  gatewayBaseUrl:base.origin,hostCoverageScope:registry.jurisdiction,hostNetwork:registry.hostNetwork,version:'v1',
 })
 const resolved = new Map<string,ReturnType<typeof resolveRegisteredDidWebKeys>>()
 function keys(did: string) {
  if (did !== providerDid && !(did === hostDid && hostDocumentUrl)) throw denied()
  let value = resolved.get(did)
  if (!value) {
   value = resolveRegisteredDidWebKeys(did, {
    allowLoopbackHttp:base.protocol === 'http:', fetchImpl:options.fetchImpl,
    ...(did === hostDid ? { didDocumentUrl:hostDocumentUrl } : {}),
   })
   resolved.set(did,value)
  }
  return value
 }
 const { wallet, context } = await openRegisteredCommunicationWallet({
  walletKeyDerivationId:profile.walletKeyDerivationId ?? profileId, unlockedWalletSeed, registeredPublicJwks:profile.publicJwks,
  resolveRecipientJwk:async did => ({...(await keys(did)).keyAgreementJwk}),
 })
 const adapter = (did: string) => createVerifiedGatewaySecureAdapter({
  gatewayDid:did,
  pack:message => wallet.packForRecipientWithContext(message,did,{context}),
  decrypt:packed => wallet.unpackWithContext(packed,{context}),
  resolveGatewaySigningJwk:async target => {
   if (target !== did) throw denied()
   return (await keys(did)).signingJwk
  },
  errorPrefix:'workforce_controller',
 })
 return new WorkforceClient({
  baseUrl:base.origin,ctx:profile.routeContext,providerDid,gatewayDid:providerDid,dcrResponseIssuer:hostDid,
  issuerDid:profile.actorDid,bearerToken,clientId:profile.clientId,tenantIssuer,
  secureTransportAdapter:adapter(providerDid),transportProfile:'registered-didcomm-encrypted',
  appInfo:options.appInfo,fetchImpl:options.fetchImpl,
  ...(registry ? { hostRegistry:{...registry,hostDid,responseIssuer:hostDid,secureTransportAdapter:adapter(hostDid)} } : {}),
 })
}

/** Resolve invoice originals from an Order already authenticated by the controller transport. */
export function readConfirmedSandboxLicenseOrder(
 confirmed:Awaited<ReturnType<WorkforceClient['confirmLicenseOrder']>>,
 {offerId,tenantId,issuerReference}:Readonly<{offerId:string;tenantId:string;issuerReference:string}>,
){
 const recipientReference=`urn:tenant:${tenantId}`
 const value=confirmed.receipt.claims
 const invoiceIdentifier=text(value[Order.PartOfInvoice])
 const acceptedOffer=value[Order.AcceptedOfferIdentifier]??value[Order.AcceptedOfferIdentifier.slice('org.schema.'.length)]
 const entries=gatewayResponseEntries(confirmed.result.poll.body)
  .filter(row=>row.type===GatewayResponseEntryTypes.OrganizationOrder)
 const entry=entries[0]
 const payload=record(entry?.resource)
 if(confirmed.offerId!==offerId||acceptedOffer!==offerId||entries.length!==1
  ||!/^[A-Za-z0-9.-]{1,64}$/u.test(invoiceIdentifier)||value[Order.PaymentMethod]!=='Stripe'
  ||value[Organization.AlternateName]!==tenantId||String(record(entry?.response)?.status)!=='201'
  ||payload?.resourceType!=='Bundle'||payload.type!=='collection'||!Array.isArray(payload.entry)){
  throw new Error('workforce_sandbox_license_invoice_invalid')
 }
 const invoices=payload.entry.map(row=>record(record(row)?.resource)).filter(row=>row?.resourceType==='Invoice')
 const invoice=invoices[0]
 if(invoices.length!==1||invoice?.status!=='issued'||record(invoice.issuer)?.reference!==issuerReference
  ||record(invoice.recipient)?.reference!==recipientReference||record(invoice.subject)?.reference!==recipientReference
  ||!Array.isArray(invoice.identifier)||!invoice.identifier.some(identifier=>record(identifier)?.value===invoiceIdentifier)){
  throw new Error('workforce_sandbox_license_invoice_invalid')
 }
 const {meta,...collection}=payload
 return {offerId:confirmed.offerId,receipt:confirmed.receipt,issuedInvoice:{
  invoiceIdentifier,issuerReference,recipientReference,collection:structuredClone(collection),
 }}
}

/**
 * Independent staff/licence and recipient device transport. The BFF supplies
 * already opened wallet custody and server-verified contacts; GW alone checks
 * current controller authority, seat ownership, role/sector and device bounds.
 * This client neither rotates keys nor treats a local grant as employment.
 */
export class WorkforceClient{
 private readonly transport:RegisteredGatewayTransport
 private readonly prefix:string
 private readonly administrationIdentity?:Readonly<{issuerDid:string;providerDid:string;tenantIssuer:string;clientId:string;dcrResponseIssuer:string;ctx:RouteContext}>
 private readonly hostRegistry?:WorkforceHostRegistryOptions
 private readonly hostTransport?:RegisteredGatewayTransport
 constructor(private readonly options:WorkforceClientOptions){
  const url=new URL(options.baseUrl)
  if(url.username||url.password||url.search||url.hash||(url.protocol!=='https:'&&!(url.protocol==='http:'&&['127.0.0.1','localhost','[::1]'].includes(url.hostname))))throw new TypeError('workforce_gateway_https_required')
  const {tenantId,jurisdiction,sector}=options.ctx
  if(options.transportProfile!=='registered-didcomm-encrypted'&&options.transportProfile!=='pre-dcr-didcomm-encrypted')throw new TypeError('workforce_transport_profile_required')
  if(options.transportProfile==='registered-didcomm-encrypted'&&!text(options.clientId))throw new TypeError('workforce_registered_controller_client_required')
  if(options.transportProfile==='registered-didcomm-encrypted'&&!text(options.tenantIssuer))throw new TypeError('workforce_tenant_issuer_required')
  if(!/^[-a-zA-Z0-9]+$/u.test(tenantId)||tenantId==='host'||!/^\p{L}{2}(?:-[A-Za-z0-9]{1,3})?$/u.test(jurisdiction)||!/^[-a-z0-9]+$/u.test(sector))throw new TypeError('workforce_route_invalid')
  if(!text(options.bearerToken)||!text(options.issuerDid).startsWith('did:')||!text(options.providerDid).startsWith('did:')
   ||!text(options.gatewayDid).startsWith('did:')||!text(options.dcrResponseIssuer).startsWith('did:')
   ||options.secureTransportAdapter?.gatewayDid!==options.gatewayDid)throw new TypeError('workforce_trusted_context_required')
  this.prefix=`/${encodeURIComponent(tenantId)}/cds-${encodeURIComponent(jurisdiction)}/v1/${encodeURIComponent(sector)}`
  this.transport=new RegisteredGatewayTransport({...options,baseUrl:url.href.replace(/\/+$/u,''),errorPrefix:'workforce',submitError:(status,body)=>new WorkforceSubmitError(status,body)})
  if(options.transportProfile==='registered-didcomm-encrypted'){
   this.administrationIdentity=Object.freeze({issuerDid:options.issuerDid,providerDid:options.providerDid,tenantIssuer:options.tenantIssuer,clientId:options.clientId,dcrResponseIssuer:options.dcrResponseIssuer,ctx:Object.freeze({...options.ctx})})
   if(options.hostRegistry){
    const host=options.hostRegistry
    if(!text(host.hostDid).startsWith('did:web:')||!isHostCoverageScope(host.jurisdiction)
     ||!['test','local-network','test-network','network'].includes(host.hostNetwork)||!text(host.responseIssuer)
     ||host.secureTransportAdapter?.gatewayDid!==host.hostDid)throw new TypeError('workforce_host_registry_context_invalid')
    this.hostRegistry=Object.freeze({...host,secureTransportAdapter:Object.freeze({...host.secureTransportAdapter})})
    this.hostTransport=new RegisteredGatewayTransport({...options,secureTransportAdapter:this.hostRegistry.secureTransportAdapter,baseUrl:url.href.replace(/\/+$/u,''),errorPrefix:'workforce',submitError:(status,body)=>new WorkforceSubmitError(status,body)})
   }
  }
 }
 private message(body:unknown,thread:string,registered:boolean,type='application/didcomm-plain+json'):Row{
  return {jti:randomUUID(),thid:thread,iss:this.options.issuerDid,aud:this.options.providerDid,type,body,
   ...(registered?{client_id:requireText(this.options.clientId,'workforce_registered_controller_client_required')}:{})}
 }
 private controller(){
  if(!this.administrationIdentity)throw new Error('workforce_registered_controller_transport_required')
  return this.administrationIdentity
 }
 private administrationMessage(body:unknown,thread:string,audience?:string):Row{
  const identity=this.controller()
  return {jti:randomUUID(),thid:thread,iss:identity.issuerDid,aud:audience??identity.providerDid,client_id:identity.clientId,type:'application/didcomm-plain+json',body}
 }
 private registry(){
  this.controller()
  if(!this.hostRegistry||!this.hostTransport)throw new Error('workforce_host_registry_context_required')
  const prefix='/host/cds-'+encodeURIComponent(this.hostRegistry.jurisdiction)+'/v1/'+encodeURIComponent(this.hostRegistry.hostNetwork)+'/registry/org.schema'
  return {configuration:this.hostRegistry,transport:this.hostTransport,prefix}
 }
 /** Reads the presentation name resolved from the signed employee actor. */
 async readOwnEmployeeAlternateName(pollOptions?: PollOptions) {
  return this.ownEmployeeAlternateName('GET', undefined, pollOptions)
 }

 /** Writes only the presentation name and independently confirms the stored value. */
 async updateOwnEmployeeAlternateName(alternateName: string, pollOptions?: PollOptions) {
  const normalized = normalizedEmployeeAlternateName(alternateName)
  if (normalized === undefined) throw new TypeError('workforce_employee_alternate_name_invalid')

  const written = await this.ownEmployeeAlternateName('PATCH', normalized, pollOptions)
  if (written.alternateName !== normalized) throw new Error('workforce_employee_alternate_name_receipt_invalid')
  const confirmed = await this.readOwnEmployeeAlternateName(pollOptions)
  if (confirmed.employeeResourceId !== written.employeeResourceId || confirmed.alternateName !== normalized) {
   throw new Error('workforce_employee_alternate_name_readback_invalid')
  }
  return confirmed
 }

 private async ownEmployeeAlternateName(method: 'GET' | 'PATCH', alternateName?: string, pollOptions?: PollOptions) {
  if (this.options.transportProfile !== 'registered-didcomm-encrypted') {
   throw new Error('workforce_registered_employee_transport_required')
  }
  const tenantIssuer = requireText(this.options.tenantIssuer, 'workforce_tenant_issuer_required')
  const thread = randomUUID()
  const entry = {
   type: GatewayRequestEntryTypes.EmployeeForm,
   request: { method },
   resource: {
    resourceType: 'Employee',
    ...(method === 'PATCH' ? { meta: { claims: { [Person.AlternateName]: alternateName } } } : {}),
   },
  }
  const message = this.message({ resourceType: 'Bundle', type: 'batch', data: [entry] }, thread, true)
  const result = await this.transport.exchange(this.prefix + '/entity/org.schema/Employee/_batch', message, tenantIssuer, pollOptions)
  const bundle = record(record(result.poll.body)?.body)
  const rows = bundle?.data
  const row = Array.isArray(rows) && rows.length === 1 ? record(rows[0]) : undefined
  const resource = record(row?.resource)
  const metadata = record(resource?.meta)
  const storedClaims = record(metadata?.claims)
  const storedName = storedClaims?.[Person.AlternateName]
  const employeeResourceId = resource?.id
  if (bundle?.resourceType !== 'Bundle' || bundle.type !== 'batch-response'
   || row?.type !== GatewayRequestEntryTypes.EmployeeForm || record(row.response)?.status !== '200'
   || resource?.type !== 'Person' || typeof employeeResourceId !== 'string' || !normalizeUuid(employeeResourceId)
   || Object.keys(resource).length !== 3 || !metadata || Object.keys(metadata).length !== 1
   || !storedClaims || Object.keys(storedClaims).length !== 1 || typeof storedName !== 'string'
   || normalizedEmployeeAlternateName(storedName) !== storedName) {
   throw new Error('workforce_employee_alternate_name_receipt_invalid')
  }
  return { employeeResourceId, alternateName: storedName }
 }

 /** Fixed workflow Group/Consent routes; host and GW retain all assignment/admission policy. */
 async submitWorkflowAccess(input:Readonly<{resourceType:'Group'|'Consent';entries:readonly OrganizationWorkflowFlatEntry[];operationId:string}>,pollOptions?:PollOptions){
  const identity=this.controller(),resourceType=input.resourceType,operationId=input.operationId
  if((resourceType!=='Group'&&resourceType!=='Consent')||typeof operationId!=='string'||!/^[A-Za-z0-9:_.-]{1,200}$/u.test(operationId))throw workflowInvalid()
  const entries=workflowEntries(resourceType,input.entries)
  const result=await this.transport.exchange(`${this.prefix}/organization/org.hl7.fhir.r5/${resourceType}/_batch`,this.administrationMessage({data:entries},operationId),identity.providerDid,pollOptions)
  const envelope=record(result.poll.body),body=record(envelope?.body)??envelope,rows=gatewayResponseEntries(result.poll.body)
  if(!body||body.resourceType!=='Bundle'||body.type!=='batch-response'||rows.length!==entries.length)throw new Error('workforce_workflow_receipt_invalid')
  for(let index=0;index<rows.length;index++){
   const row=rows[index]!,response=record(row.response),resource=record(row.resource)
   if(!/^(?:2[0-9]{2})(?: [A-Za-z][A-Za-z -]*)?$/u.test(String(response?.status))||row.type!==`${resourceType}-v5.0.0`||resource?.resourceType!==resourceType||resource.id!==entries[index]!.resource.id)throw new Error('workforce_workflow_receipt_invalid')
   const returned=record(record(resource.meta)?.claims),requested=entries[index]!.resource.meta.claims
   if(!returned)throw new Error('workforce_workflow_receipt_invalid')
   for(const [name,value] of Object.entries(requested)){
    const expected=typeof value==='string'?[value]:value,actual=returned[name]
    if(!Array.isArray(actual)||actual.length!==expected.length||actual.some((item,position)=>item!==expected[position]))throw new Error('workforce_workflow_receipt_invalid')
   }
  }
  return {resourceType,operationId,result}
 }
 /** Lists the registered controller's ResearchStudies using the tenant-scoped FHIR search. */
 searchResearchStudies(input:Readonly<{
  operationId:string
  claims:Readonly<Record<string,readonly string[]>>
 }>,pollOptions?:PollOptions){
  return this.searchResearchResource('ResearchStudy',input.operationId,input.claims,pollOptions)
 }

 /** Runs the existing tenant-scoped Group search independently of workforce reads. */
 searchOrganizationGroups(
  input: Readonly<{ operationId: string; claims?: OrganizationGroupSearchClaims }>,
  pollOptions?: PollOptions,
 ){
  const filters = input.claims === undefined ? {} : record(input.claims)
  if (!filters) throw new TypeError('workforce_group_search_filter_invalid')

  const claims: Record<string, readonly string[]> = {}
  for (const [name, values] of Object.entries(filters)) {
   if (
    !groupSearchClaims.has(name)
    || !Array.isArray(values)
    || !values.length
    || values.some(value => typeof value !== 'string' || !value.trim())
   ) {
    throw new TypeError('workforce_group_search_filter_invalid')
   }
   claims[name] = values
  }
  return this.searchResearchResource('Group', input.operationId, claims, pollOptions)
 }

 /** Finds the Group defined by the persisted study-to-team identifier. */
 searchResearchReviewTeam(input:Readonly<{studyId:string;operationId:string}>,pollOptions?:PollOptions){
  const {identifier}=buildResearchStudyReviewTeamGroupSearch(input.studyId)
  return this.searchOrganizationGroups({operationId:input.operationId,claims:{'Group.identifier':[identifier]}},pollOptions)
 }

 /** Lists study-bound Consent records, optionally restricted to one PractitionerRole. */
 searchResearchStudyConsents(input:Readonly<{studyId:string;partyReference?:string;operationId:string}>,pollOptions?:PollOptions){
  const {studyId,partyReference,operationId}=input
  if(typeof studyId!=='string'||!/^[-A-Za-z0-9.]{1,64}$/u.test(studyId))throw new TypeError('workforce_research_study_id_invalid')
  if(partyReference!==undefined&&(typeof partyReference!=='string'||!/^PractitionerRole\/[-A-Za-z0-9.]{1,64}$/u.test(partyReference)))throw new TypeError('workforce_research_study_party_invalid')
  return this.searchResearchResource('Consent',operationId,{
   [ClaimConsent.sourceReference]:[`ResearchStudy/${studyId}`],
   ...(partyReference===undefined?{}:{[ClaimConsent.actorIdentifier]:[partyReference]}),
  },pollOptions)
 }

 private searchResearchResource(resourceType:'ResearchStudy'|'Group'|'Consent',operationId:string,
  claims:Readonly<Record<string,readonly string[]>>,pollOptions?:PollOptions){
  return this.submitResearchAdministration({
   resourceType,action:'_search',operationId,
   body:{resourceType:'Bundle',type:'batch',data:[{resource:{resourceType:'Parameters',meta:{claims}}}]},
  },pollOptions)
 }

 /** Submits a server-built research administration Bundle through registered controller custody. */
 async submitResearchAdministration(input:Readonly<{
  resourceType:'ResearchStudy'|'Group'|'Consent'|'Communication'|'SubscriptionTopic'|'Subscription'
  action:'_search'|'_batch';operationId:string;body:Readonly<Row>
 }>,pollOptions?:PollOptions){
  const identity=this.controller(),{resourceType,action,operationId,body}=input
  const researchResource=resourceType==='ResearchStudy'||resourceType==='Group'||resourceType==='Consent'
  const batchOnly=resourceType==='Communication'||resourceType==='SubscriptionTopic'||resourceType==='Subscription'
  if(!(researchResource&&(action==='_search'||action==='_batch'))&&!(batchOnly&&action==='_batch'))throw new TypeError('workforce_research_route_invalid')
  if(typeof operationId!=='string'||!/^[A-Za-z0-9:_.-]{1,200}$/u.test(operationId)||!record(body))throw new TypeError('workforce_research_input_invalid')
  const directory=resourceType==='Communication'?'individual/org.hl7.fhir.api'
   :resourceType==='SubscriptionTopic'||resourceType==='Subscription'?'entity/org.hl7.fhir.r5':'organization/org.hl7.fhir.r5'
  return this.transport.exchange(`${this.prefix}/${directory}/${resourceType}/${action}`,this.administrationMessage(body,operationId),identity.providerDid,pollOptions)
 }
 /** Replaces the catalogue for the registered controller's tenant. GW authorizes the publisher and validates the document. */
 publishOfferingCatalogue(input:Readonly<{document:Readonly<Row>;operationId:string}>,pollOptions?:PollOptions){
  return this.publishCatalogueDocument('_publish',input,pollOptions)
 }
 /** Writes one offering without replacing the tenant's imported catalogue. */
 async publishIndividualOffering(input:Readonly<{document:Readonly<Row>;operationId:string}>,pollOptions?:PollOptions){
  const data=input.document?.data
  const entry=Array.isArray(data)&&data.length===1?data[0]:data
  if(!record(entry))throw new TypeError('catalog_offering_document_invalid')
  return this.publishCatalogueDocument('_upsert',input,pollOptions,1)
 }

 /** Publishes one reviewed product or service batch without replacing unrelated entries. */
 async publishOfferingBatch(input:Readonly<{document:Readonly<Row>;operationId:string}>,pollOptions?:PollOptions){
  const plan=planReviewedOfferingBatch(input)
  return this.publishCatalogueDocument('_upsert',plan,pollOptions,plan.expectedTotal)
 }

 /** Withdraws one published listing while preserving its versions. */
 async unpublishOffering(input:OfferingReferenceInput,pollOptions?:PollOptions){
  return this.publishCatalogueDocument('_unpublish',planOfferingReference(input),pollOptions,1)
 }

 /** Reads the authenticated history of the specified product or service. */
 async getOfferingHistory(input:OfferingReferenceInput,pollOptions?:PollOptions){
  const receipt=await this.exchangeCatalogueDocument('_history',planOfferingReference(input),pollOptions)
  const history=readOfferingHistoryReceipt(receipt,input)
  if(!history)throw new WorkforceSubmitError(502,{error:'catalog_offering_history_receipt_invalid'})
  return history
 }

 /** Reads the offerings currently published by the selected tenant, without forwarding wallet or bearer credentials. */
 getPublishedOfferings(){
  const {ctx,providerDid}=this.controller()
  const {tenantId,jurisdiction,sector}=ctx
  return readTenantPublicOfferingCatalog({gatewayOrigin:new URL(this.options.baseUrl).origin,tenantId,jurisdiction,sector,publisherId:providerDid},this.options.fetchImpl)
 }

 /** Reads the selected controller's internal catalogue and its directory and DCAT projections. */
 async getOrganizationCatalog(input:Readonly<{operationId:string}>,pollOptions?:PollOptions){
  const search=<T>(format:CatalogFormat,resourceType:CatalogSearchType,parse:(resource:Row)=>T)=>
   this.searchCatalogResources(format,resourceType,{},input.operationId,parse,pollOptions)
  const [organizations,places,healthcareServices,services,products,datasets,records]=await Promise.all([
   search('org.schema','Organization',normalizeDirectoryFlatClaimsResource),
   search('org.schema','Place',normalizeDirectoryFlatClaimsResource),
   search('org.hl7.fhir.r5','HealthcareService',resource=>resource),
   search('org.schema','Service',normalizeDirectoryFlatClaimsResource),
   search('org.schema','Product',normalizeDirectoryFlatClaimsResource),
   search('org.w3.dcat','Dataset',normalizeHealthDcatResource),
   search('org.w3.dcat','CatalogRecord',normalizeHealthDcatResource),
  ])
  return {organizations,places,healthcareServices,services,products,datasets,records}
 }

 /** Writes a study dataset and publishes its discoverable record only after its referenced resources succeed. */
 async publishResearchStudyDataset(input:ResearchStudyDatasetPublicationInput,pollOptions?:PollOptions){
  const plan=planResearchStudyDatasetPublication(input,this.catalogAuthority())
  for(const write of plan.writes){
   await this.writeCatalogResource(write.format,write.resourceType,write.method,write.resource,write.operationId,pollOptions)
  }
  return plan.publication
 }

 /** Changes only the exact persisted CatalogRecord's editorial status. */
 async archiveResearchStudyDataset(input:Readonly<{recordId:string;modifiedAt:string;operationId:string}>,pollOptions?:PollOptions){
  const authority=this.catalogAuthority(),{recordId,operationId}=input
  if(!validCatalogWriteId('org.w3.dcat',recordId))throw new TypeError('workforce_dataset_binding_invalid')
  const records=await this.searchCatalogResources('org.w3.dcat','CatalogRecord',{[ClaimsHealthDcatCatalogRecord.identifier]:recordId},
   operationId,normalizeHealthDcatResource,pollOptions)
  const matching=records.filter(resource=>resource.id===recordId&&resource.meta.claims[ClaimsHealthDcatCatalogRecord.identifier]===recordId)
  if(matching.length>1)throw new Error('workforce_catalog_resource_invalid')
  const [record]=matching
  if(!record)throw new WorkforceSubmitError(404,{error:'catalog_record_not_found'})
  const archived=updateHealthDcatCatalogRecordStatus({...authority,record,status:'archived',modifiedAt:input.modifiedAt})
  await this.writeCatalogResource('org.w3.dcat','CatalogRecord','PUT',archived,`${operationId}-archive`,pollOptions)
  return archived
 }

 private catalogAuthority(){
  const {issuerDid,providerDid}=this.controller()
  return {organizationIdentifier:providerDid,controllerIdentifier:issuerDid,actingControllerIdentifier:issuerDid}
 }

 private async searchCatalogResources<T>(format:CatalogFormat,resourceType:CatalogSearchType,claims:Readonly<Row>,
  operationId:string,parse:(resource:Row)=>T,pollOptions?:PollOptions){
  const identity=this.controller()
  if(typeof operationId!=='string'||!/^[A-Za-z0-9:_.-]{1,180}$/u.test(operationId))throw new TypeError('workforce_catalog_operation_invalid')
  const body={resourceType:'Bundle',type:'batch',data:[{resource:{resourceType,id:'search',meta:{claims}}}]}
  const result=await this.transport.exchange(`${this.prefix}/organization/${format}/${resourceType}/_search`,
   this.administrationMessage(body,`${operationId}-${resourceType}`),identity.providerDid,pollOptions)
  const envelope=record(result.poll.body)
  const response=record(envelope?.body)??envelope
  if(!Array.isArray(response?.data))throw new Error('workforce_catalog_response_invalid')
  return response.data.map((entry:unknown)=>{
   const row=record(entry),status=Number(record(row?.response)?.status),resource=record(row?.resource)
   if(Number.isInteger(status)&&status>=400&&status<=599)throw new WorkforceSubmitError(status,result.poll.body)
   if(status!==200||resource?.resourceType!==resourceType||typeof resource.id!=='string'||!resource.id
    ||!record(record(resource.meta)?.claims))throw new Error('workforce_catalog_resource_invalid')
   return parse(resource)
  })
 }

 /** Creates the internal HealthcareService used for scheduling and clinical routing. */
 async createHealthcareService(input:Readonly<{
  resource:Readonly<{resourceType:'HealthcareService';id:string;meta:Readonly<{claims:Readonly<Row>}>}>
  operationId:string
 }>,pollOptions?:PollOptions){
  if(input.resource?.resourceType!=='HealthcareService'||!record(input.resource.meta?.claims))throw new TypeError('workforce_service_resource_invalid')
  return this.writeCatalogResource('org.hl7.fhir.r5','HealthcareService','POST',input.resource,input.operationId,pollOptions)
 }

 /** Upserts a public Place in the controller's organization directory. */
 async publishDirectoryLocation(input:Readonly<{resource:DirectoryResource;operationId:string}>,pollOptions?:PollOptions){
  const resource=normalizeDirectoryFlatClaimsResource(input.resource)
  if(resource.resourceType!=='Place')throw new TypeError('workforce_directory_location_invalid')
  return this.writeCatalogResource('org.schema','Place','PUT',resource,input.operationId,pollOptions)
 }

 /** Upserts the department that provides clinical services at a published Place. */
 async publishDirectoryDepartment(input:Readonly<{resource:DirectoryResource;operationId:string}>,pollOptions?:PollOptions){
  const resource=normalizeDirectoryFlatClaimsResource(input.resource)
  if(resource.resourceType!=='Organization')throw new TypeError('workforce_directory_department_invalid')
  return this.writeCatalogResource('org.schema','Organization','PUT',resource,input.operationId,pollOptions)
 }

 /** Upserts the public Schema.org directory projection. Commercial media and prices use the offering catalogue. */
 async publishDirectoryService(input:Readonly<{resource:DirectoryResource;operationId:string}>,pollOptions?:PollOptions){
  const resource=normalizeDirectoryFlatClaimsResource(input.resource)
  if(resource.resourceType!=='Service')throw new TypeError('workforce_service_resource_invalid')
  return this.writeCatalogResource('org.schema','Service','PUT',resource,input.operationId,pollOptions)
 }

 private async writeCatalogResource(format:CatalogFormat,resourceType:CatalogWriteType,
  method:'POST'|'PUT',resource:Readonly<{id:string}>,operationId:string,pollOptions?:PollOptions){
  const identity=this.controller()
  if(!validCatalogWriteId(format,resource.id))throw new TypeError(format==='org.w3.dcat'?'workforce_dataset_binding_invalid':'workforce_service_resource_invalid')
  if(typeof operationId!=='string'||!/^[A-Za-z0-9:_.-]{1,200}$/u.test(operationId))throw new TypeError('workforce_service_operation_invalid')
  const type=format==='org.w3.dcat'?`${resourceType}-health-dcat`:resourceType==='Service'?'Service-schema.org':undefined
  const entry={...(type?{type}:{}),request:{method,url:`${resourceType}/${resource.id}`},resource}
  const body={resourceType:'Bundle',type:'batch',data:[entry]}
  const result=await this.transport.exchange(`${this.prefix}/organization/${format}/${resourceType}/_batch`,
   this.administrationMessage(body,operationId),identity.providerDid,pollOptions)
  const [receipt]=gatewayResponseEntries(result.poll.body)
  const status=Number(record(receipt?.response)?.status)
  if(Number.isInteger(status)&&status>=400&&status<=599)throw new WorkforceSubmitError(status,result.poll.body)
  const error=format==='org.w3.dcat'||resourceType==='Provenance'?'workforce_dataset_receipt_invalid':'workforce_service_receipt_invalid'
  const confirmed=confirmedTarget(result.poll.body,resource.id,error)
  if(confirmed.resourceType!==resourceType)throw new Error(error)
  return {resourceId:resource.id}
 }
 private async exchangeCatalogueDocument(action:'_publish'|'_upsert'|'_unpublish'|'_history',input:Readonly<{document:Readonly<Row>;operationId:string}>,pollOptions?:PollOptions){
  const identity=this.controller(),{document,operationId}=input
  if(!record(document)||!Object.hasOwn(document,'data')||typeof operationId!=='string'||!/^[A-Za-z0-9:_.-]{1,200}$/u.test(operationId)){
   throw new TypeError('catalog_offering_document_invalid')
  }
  const path=`${this.prefix}/organization/org.schema/Catalog/${action}`
  const result=await this.transport.exchange(path,this.administrationMessage(document,operationId),identity.providerDid,pollOptions)
  return result.poll.body
 }
 private async publishCatalogueDocument(action:'_publish'|'_upsert'|'_unpublish',input:Readonly<{document:Readonly<Row>;operationId:string}>,pollOptions?:PollOptions,expectedTotal?:number){
  const receipt=await this.exchangeCatalogueDocument(action,input,pollOptions)
  const confirmation=readOfferingPublicationReceipt(receipt,expectedTotal)
  if(!confirmation)throw new WorkforceSubmitError(502,{error:'catalog_offering_publication_receipt_invalid'})
  return confirmation
 }
 /** Reads the signed roster without querying or requiring a licence. */
 getEmployeeDirectory(pollOptions?:PollOptions){
  return this.searchEmployees({},pollOptions)
 }

 /** Runs a tenant employee search with optional exact email and occupation filters. */
 async searchEmployees(filters: EmployeeDirectoryFilters = {}, pollOptions?: PollOptions) {
  const identity = this.controller()
  if (!record(filters) || Object.keys(filters).some(name => name !== 'email' && name !== 'occupation')) {
   throw new TypeError('workforce_employee_search_filter_invalid')
  }

  const parameter: { name: string; valueString: string }[] = []
  if (Object.hasOwn(filters, 'email')) {
   const contact = requireText(filters.email, 'workforce_employee_search_filter_invalid')
   const email = normalizeActorContact({ contactKind: 'email', contact })
   if (email.includes(',')) throw new TypeError('workforce_employee_search_filter_invalid')
   parameter.push({ name: Person.Email, valueString: email })
  }
  if (Object.hasOwn(filters, 'occupation')) {
   const occupation = requireText(filters.occupation, 'workforce_employee_search_filter_invalid')
   if (occupation.includes(',')) throw new TypeError('workforce_employee_search_filter_invalid')
   parameter.push({ name: Person.OccupationIdentifierValue, valueString: occupation })
  }

  const body = {
   resourceType: 'Bundle',
   type: 'batch',
   entry: [{
    request: { method: 'POST', url: 'Employee/_search' },
    resource: { resourceType: 'Parameters', parameter },
   }],
  }
  return this.transport.exchange(
   this.prefix + '/entity/org.schema/Employee/_search',
   this.administrationMessage(body, 'workforce-employees-' + randomUUID()),
   identity.tenantIssuer,
   pollOptions,
  )
 }
 /** Lists active and invited employees available for descriptive study assignment. */
 async getResearchAssignmentRoster(pollOptions?: PollOptions) {
  const result = await this.getEmployeeDirectory(pollOptions)
  return projectResearchAssignmentRoster(result.poll.body)
 }
 /** Reads professional seats and their device bindings without querying employees. */
 async getLicenseDirectory(pollOptions?:PollOptions){
  const identity=this.controller()
  return this.transport.exchange(this.prefix+'/entity/org.schema/License/_search',this.administrationMessage({resourceType:'Bundle',type:'batch',entry:[{
   type:'License-search-request-v1.0',request:{method:'POST'},meta:{},resource:{meta:{claims:{'@context':'org.schema','@type':'IndividualProduct:Search',[Product.Category]:LicenseCategories.Professional}}},
  }]},'workforce-licenses-'+randomUUID()),identity.providerDid,pollOptions)
 }

 /** Authenticated directory envelopes become typed contacts and exact seat/device projections. */
 async getAdministration(pollOptions?:PollOptions){
  const identity=this.controller()
  const employees=await this.getEmployeeDirectory(pollOptions)
  const licenses=await this.getLicenseDirectory(pollOptions)
  return {...projectWorkforceAdministration(employees.poll.body,licenses.poll.body,identity.providerDid),evidence:{employees,licenses}}
 }
 async changeEmployee(input:Readonly<{action:'disable'|'reactivate'|'purge';resourceId:string;employeeClaims:Readonly<Row>}>,pollOptions?:PollOptions){
  const identity=this.controller(),resourceId=requireText(input.resourceId,'workforce_employee_resource_required')
  if(resourceId==='*'||/[\s/?#*]/u.test(resourceId)||!['disable','reactivate','purge'].includes(input.action))throw new TypeError('workforce_employee_selector_invalid')
  const employeeClaims=record(input.employeeClaims)
  if(!employeeClaims||(employeeClaims[Person.MemberOfTaxId]!==undefined&&employeeClaims[Person.MemberOfTaxId]!==identity.ctx.tenantId))throw new TypeError('workforce_employee_tenant_binding_invalid')
  const type=input.action==='disable'?'Employee-disable-request-v1.0':input.action==='reactivate'?'Employee-create-request-v1.0':'Employee-purge-request-v1.0'
  const result=await this.transport.exchange(this.prefix+'/entity/org.schema/Employee/'+(input.action==='purge'?'_purge':'_batch'),this.administrationMessage({data:[{
   type,request:{method:input.action==='disable'?'DELETE':'POST'},resource:{id:resourceId,type:'Person',meta:{claims:structuredClone(employeeClaims)}},
  }]},'workforce-employee-'+input.action+'-'+randomUUID()),identity.tenantIssuer,pollOptions)
  confirmedTarget(result.poll.body,resourceId,'workforce_employee_receipt_binding_invalid')
  return {action:input.action,resourceId,result}
 }
 async revokeDevice(input:Readonly<{licenseId:string;clientId:string}>,pollOptions?:PollOptions){
  const identity=this.controller(),licenseId=requireText(input.licenseId,'workforce_license_selector_required'),clientId=requireText(input.clientId,'workforce_device_selector_required')
  if([licenseId,clientId].some(value=>value==='*'||/[\s/?#*]/u.test(value)))throw new TypeError('workforce_device_selector_invalid')
  const result=await this.transport.exchange(buildTenantIdentityAuthPath(identity.ctx,IdentityAuthActions.Revoke),this.administrationMessage({
   [IdentityAuthRequestFields.LicenseId]:licenseId,[IdentityAuthRequestFields.ClientId]:clientId,
  },'workforce-device-revoke-'+randomUUID()),identity.dcrResponseIssuer,pollOptions)
  const resource=confirmedTarget(result.poll.body,clientId,'workforce_device_receipt_binding_invalid')
  if(resource.resourceType!=='Device'||resource.status!=='revoked')throw new Error('workforce_device_receipt_binding_invalid')
  return {clientId,status:'revoked' as const,result}
 }
 /** Request only: a commercial Offer never materializes seats until a separate confirmed Order. */
 async requestEmployeeLicenseOffer(input:Readonly<{quantity:number}>,pollOptions?:PollOptions){
  this.controller()
  const host=this.registry()
  if(!Number.isInteger(input.quantity)||input.quantity<1||input.quantity>100)throw new TypeError('workforce_license_quantity_invalid')
  const result=await this.transport.exchange(this.prefix+'/entity/org.schema/Offer/_create',this.administrationMessage({resourceType:'Bundle',type:'batch',data:[{
   type:'License-purchase-request-v1.0',request:{method:'POST'},meta:{},resource:{meta:{claims:{'@context':'org.schema','@type':'IndividualProduct:Purchase',
    [Product.Category]:'professional',[Product.AdditionalType]:'web',[Offer.EligibleQuantityValue]:input.quantity,
   }}},
  }]},'workforce-license-offer-'+randomUUID()),host.configuration.responseIssuer,pollOptions)
  const offers=gatewayResponseEntries(result.poll.body).flatMap(entry=>{
   if(entry.type!==GatewayResponseEntryTypes.OrganizationLicenseOffer)return []
   const resource=record(entry.resource),value=record(record(resource?.meta)?.claims)
   return resource&&value&&text(value[Offer.Identifier])?[{resource,value}]:[]
  })
  if(offers.length!==1)throw new Error('workforce_license_offer_invalid')
  const {resource,value}=offers[0]!,offerId=requireText(value[Offer.Identifier],'workforce_license_offer_invalid')
  if(resource.id!==undefined&&resource.id!==offerId)throw new Error('workforce_license_offer_invalid')
  const price=value[Offer.Price],priceCurrency=value[Offer.PriceCurrency],quantity=value[Offer.EligibleQuantityValue]
  if(price!==undefined&&!((typeof price==='number'&&Number.isFinite(price)&&price>=0)||(typeof price==='string'&&/^[0-9]+(?:\.[0-9]{1,18})?$/u.test(price))))throw new Error('workforce_license_offer_invalid')
  if(price===undefined||typeof priceCurrency!=='string'||!/^[A-Z][A-Z0-9]{2,11}$/u.test(priceCurrency)
   ||typeof quantity!=='number'||!Number.isSafeInteger(quantity)||quantity!==input.quantity)throw new Error('workforce_license_offer_invalid')
  return {offerId,offer:{id:offerId,price,priceCurrency,quantity,claims:Object.freeze(structuredClone(value))},result}
 }
 /** Domain caller supplies verified payment evidence; GW validates it. No _add or automatic payment exists here. */
 async confirmLicenseOrder(input:Readonly<{offerId:string;additionalClaims:Readonly<Row>}>,pollOptions?:PollOptions){
  const identity=this.controller(),host=this.registry(),offerId=requireText(input.offerId,'workforce_license_offer_required')
  const additional=record(input.additionalClaims)
  if(!additional)throw new TypeError('workforce_license_order_claims_invalid')
  const contextualKey=Order.AcceptedOfferIdentifier.slice('org.schema.'.length)
  if((additional[contextualKey]!==undefined&&additional[contextualKey]!==offerId)||(additional[Order.AcceptedOfferIdentifier]!==undefined&&additional[Order.AcceptedOfferIdentifier]!==offerId)
   ||(additional['@context']!==undefined&&additional['@context']!=='org.schema'))throw new TypeError('workforce_license_order_offer_binding_invalid')
  const result=await host.transport.exchange(host.prefix+'/Order/_batch',this.administrationMessage({data:[{type:'Organization-order-request-v1.0',resource:{meta:{claims:{
   ...structuredClone(additional),'@context':'org.schema',[contextualKey]:offerId,
  }}}}]},'workforce-license-order-'+randomUUID(),host.configuration.hostDid),host.configuration.responseIssuer,pollOptions)
  const entries=gatewayResponseEntries(result.poll.body).filter(entry=>entry.type===GatewayResponseEntryTypes.OrganizationOrder)
  if(entries.length!==1)throw new Error('workforce_license_order_receipt_invalid')
  const value=claims(entries[0]!)
  if(value[Order.AcceptedOfferIdentifier]!==offerId&&value[contextualKey]!==offerId)throw new Error('workforce_license_order_receipt_invalid')
  return {offerId,receipt:{type:GatewayResponseEntryTypes.OrganizationOrder,claims:Object.freeze(structuredClone(value))},result}
 }
 /** Recover the host-issued FHIR collection for a server-side sandbox invoice delivery. */
 async confirmSandboxLicenseOrder(
  input:Readonly<{offerId:string;checkoutSessionId:string}>,
  pollOptions?:PollOptions,
 ){
  const {offerId,checkoutSessionId}=input
  if(typeof checkoutSessionId!=='string'||!/^cs_test_[A-Za-z0-9_]{1,200}$/u.test(checkoutSessionId)){
   throw new TypeError('workforce_sandbox_checkout_session_invalid')
  }
  const {ctx}=this.controller()
  const issuerReference=this.registry().configuration.hostDid
  const confirmed=await this.confirmLicenseOrder({offerId,additionalClaims:{
   [Order.PaymentMethod.slice('org.schema.'.length)]:'Stripe',
   [Order.PartOfInvoice.slice('org.schema.'.length)]:checkoutSessionId,
  }},pollOptions)
  return readConfirmedSandboxLicenseOrder(confirmed,{offerId,tenantId:ctx.tenantId,issuerReference})
 }
 /** Host registry target is explicit and separate from the immutable tenant provider. */
 async organizationLifecycle(input:Readonly<{action:'status'|'disable'|'enable'|'purge'}>,pollOptions?:PollOptions){
  const identity=this.controller(),host=this.registry()
  if(!['status','disable','enable','purge'].includes(input.action))throw new TypeError('workforce_organization_action_invalid')
  const action=input.action,requestType=action==='status'?'Organization-lifecycle-status-request-v1.0':action==='disable'?'Organization-disable-request-v1.0':action==='enable'?'Organization-enable-request-v1.0':'Organization-purge-request-v1.0'
  const thread='workforce-organization-'+action+'-'+randomUUID()
  const result=await host.transport.exchange(host.prefix+'/Organization/_'+action,this.administrationMessage({data:[{type:requestType,request:{method:'POST'},resource:{type:'Organization',meta:{claims:{
   [Organization.IdentifierValue]:identity.ctx.tenantId,[Organization.SameAs]:identity.providerDid,
  }}}}]},thread,host.configuration.hostDid),host.configuration.responseIssuer,pollOptions)
  if(action==='purge'){
   const purgeReceipt:OrganizationPurgeReceipt=readOrganizationPurgeReceipt(result.poll.body,{organizationIdentifier:identity.ctx.tenantId,providerDid:identity.providerDid,actorDid:identity.issuerDid,operationReference:thread})
   return {action:'purge' as const,purgeReceipt,result}
  }
  if(action!=='status')requireOrganizationTransition(result.poll.body,{organizationIdentifier:identity.ctx.tenantId,providerDid:identity.providerDid,actorDid:identity.issuerDid,status:action==='disable'?'suspended':'active'})
  const confirmed=action==='status'?result:await host.transport.exchange(host.prefix+'/Organization/_status',this.administrationMessage({data:[{type:'Organization-lifecycle-status-request-v1.0',request:{method:'POST'},resource:{type:'Organization',meta:{claims:{
   [Organization.IdentifierValue]:identity.ctx.tenantId,[Organization.SameAs]:identity.providerDid,
  }}}}]},'workforce-organization-status-'+randomUUID(),host.configuration.hostDid),host.configuration.responseIssuer,pollOptions)
  const snapshot=readOrganizationLifecycleSnapshot(confirmed.poll.body,identity.ctx.tenantId)
  if(action!=='status'&&snapshot.status!==(action==='disable'?'suspended':'active'))throw new Error('workforce_organization_readback_invalid')
  return {action,snapshot,result,confirmed,operationReference:action==='status'?undefined:thread}
 }
 async provisionEmployee(input:Readonly<{operationId:string;contact:ActorContactInput;role:string}>,pollOptions?:PollOptions){
  if(this.options.transportProfile!=='registered-didcomm-encrypted')throw new Error('workforce_registered_controller_transport_required')
  const identity=this.controller()
  const operationId=requireText(input.operationId,'workforce_operation_id_required')
  if(!normalizeUuid(operationId))throw new TypeError('workforce_operation_uuid_required')
  const contact=canonicalContact(input.contact),role=requireText(input.role,'workforce_role_required')
  if(!governedWorkforceRole(role))throw new TypeError('workforce_role_invalid')
  const employeeDid=buildOrganizationEmployeeDidWeb({...contact,organizationDidWeb:this.options.providerDid,role})
  const requestedClaims={...contactClaims(contact),[Person.Identifier]:employeeDid,[Person.SameAs]:employeeDid,[Person.HasOccupation]:role}
  const employee=await this.transport.exchange(`${this.prefix}/entity/org.schema/Employee/_batch`,this.message({resourceType:'Bundle',type:'batch',data:[{
   type:'Employee-form-v1.0',request:{method:'POST'},resource:{resourceType:'Employee',id:operationId,meta:{claims:requestedClaims}},
  }]},`workforce-employee-${operationId}`,true),this.options.tenantIssuer,pollOptions)
  const rows=gatewayResponseEntries(employee.poll.body)
  const offers=rows.filter(row=>row.type===GatewayResponseEntryTypes.EmployeeLicenseOffer)
  if(offers.length){
   const offerId=text(claims(offers[0]!)[Offer.Identifier])
   if(offers.length!==1||!offerId)throw new Error('workforce_employee_offer_binding_invalid')
   throw new WorkforceSeatOfferRequiredError(offerId,employee)
  }
  const created=rows.filter(row=>row.type==='Employee-form-v1.0'&&['200','201'].includes(String(record(row.response)?.status)))
  const row=created[0],resource=record(row?.resource),returnedClaims=row?claims(row):undefined
  const employeeResourceId=text(resource?.id)
  if(created.length!==1||!row||!normalizeUuid(employeeResourceId)||!sameContact(row,contact)||returnedClaims?.[Person.HasOccupation]!==role
   ||!(returnedClaims?.[Person.Identifier]===employeeDid||String(returnedClaims?.[Person.SameAs]??'').split(',').map(value=>value.trim()).includes(employeeDid)))throw new Error('workforce_employee_receipt_binding_invalid')
  const license=await this.transport.exchange(buildTenantIdentityAuthPath(identity.ctx,IdentityAuthActions.Issue),this.message({resourceType:'Bundle',type:'batch',data:[{
   type:'License-issue-request-v1.0',request:{method:'POST'},meta:{subjectId:employeeResourceId,subjectDid:employeeDid},resource:{resourceType:'License',meta:{claims:{
    ...contactClaims(contact),[Person.HasOccupation]:role,[Product.Category]:'professional',[Product.AdditionalType]:'web',
   }}},
  }]},`workforce-license-${operationId}`,true),this.options.providerDid,pollOptions)
  const issued=gatewayResponseEntries(license.poll.body).filter(entry=>entry.type===GatewayResponseEntryTypes.LicenseIssued&&['200','201'].includes(String(record(entry.response)?.status)))
  const seat=issued[0],metadata=record(seat?.meta),activationCode=seat?text(claims(seat)[Product.SerialNumber]):''
  if(issued.length!==1||!seat||!activationCode||metadata?.subjectId!==employeeResourceId||metadata?.subjectDid!==employeeDid||!sameContact(seat,contact)
   ||claims(seat)[Person.HasOccupation]!==role||!text(metadata.licenseId)||!Number.isInteger(metadata.maxDevices)||Number(metadata.maxDevices)<1)throw new Error('workforce_license_receipt_binding_invalid')
  return {employee,license,employeeResourceId,employeeDid,role,contact,activationCode,licenseId:text(metadata.licenseId),maxDevices:Number(metadata.maxDevices)}
 }
 async enrollEmployeeDevice(input:Readonly<{
  grant:EmployeeActivationGrant;verifiedContact:ActorContactInput;activationCode:string;clientInstanceId:string
  publicJwks:readonly Readonly<Record<string,unknown>>[];redirectUris:readonly string[]
  enrollmentKeyDescriptors?:readonly ServerProfileKeyDescriptor[]
 }>,pollOptions?:PollOptions){
  if(this.options.transportProfile!=='pre-dcr-didcomm-encrypted')throw new Error('workforce_explicit_pre_dcr_transport_required')
  const grant=input.grant
  if(!employeeActivationGrantMatchesContact(grant,input.verifiedContact))throw new Error('workforce_recipient_contact_binding_invalid')
  if(grant.providerDid!==this.options.providerDid||grant.employeeDid!==this.options.issuerDid
   ||(['tenantId','jurisdiction','sector'] as const).some(key=>grant.routeContext[key]!==this.options.ctx[key]))throw new Error('workforce_recipient_route_binding_invalid')
  if(!governedWorkforceRole(grant.employeeRoleCode)||!Number.isFinite(Date.parse(grant.expiresAt))||Date.parse(grant.expiresAt)<=Date.now())throw new Error('workforce_recipient_grant_invalid')
  if(buildOrganizationEmployeeDidWeb({...input.verifiedContact,organizationDidWeb:grant.providerDid,role:grant.employeeRoleCode})!==grant.employeeDid)throw new Error('workforce_recipient_role_binding_invalid')
  try{
   const result=await new DeviceEnrollmentClient({...this.options,transportProfile:'pre-dcr-didcomm-encrypted',
    expectedProfile:{actorDid:grant.employeeDid,profileDid:grant.employeeDid,contact:input.verifiedContact},errorPrefix:'workforce',
   }).enroll(input,pollOptions)
   return {...result,employeeDid:grant.employeeDid,role:grant.employeeRoleCode,routeContext:grant.routeContext}
  }catch(error){if(error instanceof DeviceEnrollmentSubmitError)throw new WorkforceSubmitError(error.status,error.body);throw error}
 }
}
