import type {PortalEmergencyConditionCode} from './portal-clinical-document-vault.js'
import {
  humanDonationNotificationTopics, normalizeNotificationComposerDraft,
  type NotificationComposerDraft, type PublicNotificationRecord,
} from 'sos-data-utils-ts/public-notifications'
import {emergencyActiveDiagnosesPanel,encodeEmergencySupportAnswers} from 'sos-data-utils-ts/emergency-questionnaire'
import type {PortalDemoClinicalAuthorContext} from './portal-demo-clinical-author-context.js'
import {SOSCHAIN_DEMO_ORGANIZATIONS,SOSCHAIN_PROFESSIONAL_DEMO_PROFILES} from 'sos-data-utils-ts/portal-access-profiles'
import {normalizeConsentTarget} from 'sos-data-utils-ts/consent-coverage'
import {normalizeProfileIndexContact,ProfileIndexContactKind} from 'sos-data-utils-ts/confidential-profile-index'
import type {PortalConsentVaultProvider} from './portal-consent-vault.js'
import type {ConsentActorDescriptor,EffectiveAccessEvaluation} from 'sos-data-utils-ts/consent-access'
import {ClaimConsent} from 'fhir-data-utils-ts'
import {createHash} from 'node:crypto'
import {createBffServiceBearerVerifier} from './bff-service-bearer.js'
import {createCommMsgExtendedDraft} from 'sos-sdk-core-ts/communication-message-draft'
import {CommunicationClaim} from 'fhir-data-utils-ts'
import {CommunicationCategoryCodes} from 'fhir-data-utils-ts'
import {HttpMediaTypes} from 'sos-data-utils-ts/bff-wire-contract'
import {buildDemoWorkspaceScope, demoWorkspaceStorageNamespace, type DemoWorkspaceScope} from 'sos-data-utils-ts/demo-workspace-scope'
import {normalizePortalRtcCallEvent, PORTAL_RTC_CALL_CONTENT_TYPE, type PortalRtcCallEvent} from 'sos-data-utils-ts/portal-rtc-call'
import {buildSubjectCommunicationGroupReference} from 'sos-data-utils-ts/subject-communication-group'
import type {TransactionalVaultRepository} from './transactional-vault.js'
import type {IVaultRepository} from 'sos-sdk-core-ts/vault-repository'
import type {SoschainDemoContact,SoschainDemoSubject} from 'sos-data-utils-ts/portal-demo-fixtures'
import type {PortalCareVaultProvider,PortalCareOperation,PortalCareOperationResult} from './portal-care-vault.js'
import {normalizeSubjectRegistrationCommand,assertProvisionalSubjectRegistrationReceipt,type SubjectRegistrationCommand,type ProvisionalSubjectRegistrationReceipt} from 'sos-data-utils-ts/provisional-subject-registration'
import type {OrganizationSubjectRegisterCapability} from 'sos-data-utils-ts/organization-workflow-access'
import {normalizePendingSubjectEvidenceCommand,assertPendingSubjectEvidenceReceipt,PendingSubjectEvidencePolicy,type PendingSubjectEvidenceCommand,type PendingSubjectEvidenceReceipt} from 'sos-data-utils-ts/provisional-subject-evidence'
import {buildDidCommInlineBinaryAttachment,buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts/identity-assurance'
import type {PortalClinicalDocumentVaultProvider,PortalClinicalDocumentOperation,PortalClinicalDocumentResult,PortalClinicalSummaryOperation,PortalClinicalSummaryResult} from './portal-clinical-document-vault.js'
import type {PendingSubjectEvidenceUploadDocument} from './provisional-subject-evidence-vault.js'
import {ManagerError} from 'sos-sdk-core-ts/manager-error'
import type {PortalPatientDeviceCommand,PortalPatientDeviceResult} from './portal-patient-device-vault.js'
import {isPatientDeviceAssociationId,isPatientDeviceReference} from 'sos-sdk-core-ts/patient-device-association-directory'
import type {BreakGlassReasonCode} from 'sos-data-utils-ts/emergency-clinical-access'
import type {PatientDeviceObservationWithdrawalRequest} from 'sos-sdk-core-ts/patient-device-observation-withdrawal'

/** Minimal synthetic directory projection; it does not convey real subject authority. */
export type PortalDemoCard = Partial<Pick<SoschainDemoSubject,'cardDid'|'ncbiTaxonomyId'|'providerCode9'|'relationship'>> & Readonly<{
  cardNumber:string; generationId:string; subjectIdentifier:string; displayName:string
  controllerActorIdentifier:string; subjectKind:'person'|'animal'; sourceSector:string; expiresAt:number
  emergencyContacts?:readonly SoschainDemoContact<string>[]
}>
export type PortalDemoParticipant = Readonly<{actorIdentifier:string; professionalGroupReference?:string;deviceKeyId?:string;profileId?:string;organizationReference?:string}>
type CardRecord = PortalDemoCard & {id:string}
type CommunicationRecord = {id:string;callId:string;subjectIdentifier:string;recipientActorHash?:string;occurredAt:string;communication:ReturnType<typeof createCommMsgExtendedDraft>['message']}
export type PortalPermissionRequestContext = Readonly<{consentIdentifier:string;organizationLabel:string;organizationDid:string;roleLabel:string;requestedAt:string}>
type PermissionRequestRecord = {requester?:PortalPermissionRequestContext;id:string;subjectIdentifier:string;generationId:string;senderIdentifier:string;occurredAt:string;communication:ReturnType<typeof createCommMsgExtendedDraft>['message']}

/** One BFF owns the injected vault; peer BFFs use its authenticated service port. No GW, Chat or second store is involved. */
export class PortalDemoExchange {
  constructor(private readonly options:Readonly<{store:TransactionalVaultRepository;now?:()=>number;delivery?:Readonly<{
    enqueue:(scope:DemoWorkspaceScope,event:PortalRtcCallEvent,transaction:IVaultRepository)=>Promise<void>
    dispatch:(scope:DemoWorkspaceScope,event:PortalRtcCallEvent)=>Promise<unknown>
  }> }>) {}
  private now() {return (this.options.now??Date.now)()}
  /** One auditable Communication carries the requested Consent Bundle; this never activates its draft rules. */
  async recordPermissionRequest(scope:DemoWorkspaceScope,subjectIdentifier:string,participant:PortalDemoParticipant,claims:Readonly<Record<string,unknown>>,transaction:IVaultRepository,replay:boolean,requestContext?:Omit<PortalPermissionRequestContext,'consentIdentifier'|'requestedAt'>):Promise<void>{
    const names=collections(scope)
    const cards=await transaction.query<CardRecord>(names.cards,{where:[{attribute:'subjectIdentifier',equals:subjectIdentifier}]})
    const active=cards.filter(card=>card.expiresAt>this.now())
    if(active.length!==1)throw new Error('demo_card_not_found')
    const card=active[0]!,id=hash([scope.key,card.generationId,String(claims[ClaimConsent.identifier])].join('\0'))
    const previous=await transaction.get<PermissionRequestRecord>(names.communications,id)
    if(replay){
      if(!previous||previous.subjectIdentifier!==subjectIdentifier||previous.generationId!==card.generationId||previous.senderIdentifier!==participant.actorIdentifier)throw new Error('consent_request_conflict')
      return
    }
    if(previous)throw new Error('consent_request_conflict')
    const occurredAt=new Date(this.now()).toISOString()
    const organization=SOSCHAIN_DEMO_ORGANIZATIONS.find(item=>item.organizationUrn.replace('urn:uuid:','Organization/')===participant.organizationReference)
    const profile=SOSCHAIN_PROFESSIONAL_DEMO_PROFILES.find(item=>item.enabled&&item.id===participant.profileId&&item.sector===organization?.sector)
    if(requestContext&&[requestContext.organizationLabel,requestContext.organizationDid,requestContext.roleLabel].some(value=>typeof value!=='string'||!value.trim()||value.length>2048))throw new Error('consent_request_context_forbidden')
    if(!requestContext&&(participant.organizationReference||participant.profileId)&&(!organization||!profile))throw new Error('consent_request_context_forbidden')
    const context=requestContext??(organization&&profile?{organizationLabel:organization.titleEn,organizationDid:organization.organizationDid,roleLabel:profile.titleEn}:undefined)
    const requester=context?{consentIdentifier:String(claims[ClaimConsent.identifier]),...context,requestedAt:occurredAt}:undefined
    const bundle={resourceType:'Bundle',type:'collection',data:[{resource:{resourceType:'Consent',meta:{claims}}}]}
    const draft=createCommMsgExtendedDraft({messageId:id,thid:`${id}-request`,subject:subjectIdentifier,sender:participant.actorIdentifier,sent:occurredAt,status:'completed',category:CommunicationCategoryCodes.Notification.claim,
      claims:{[CommunicationClaim.Identifier]:id,[CommunicationClaim.Recipient]:card.controllerActorIdentifier,[CommunicationClaim.ContentAttachmentType]:HttpMediaTypes.FhirJson,[CommunicationClaim.ContentAttachmentTitle]:'permission-request.json',[CommunicationClaim.ContentAttachmentData]:Buffer.from(JSON.stringify(bundle)).toString('base64')}})
    await transaction.put(names.communications,{id,subjectIdentifier,generationId:card.generationId,senderIdentifier:participant.actorIdentifier,occurredAt,...(requester?{requester}:{}),communication:draft.message})
  }
  /** Controller-only audit projection. Requester identity never changes the requested audience or grants access. */
  async listPermissionRequests(scope:DemoWorkspaceScope,subjectIdentifier:string,controllerActorIdentifier:string):Promise<readonly PortalPermissionRequestContext[]>{
    return this.options.store.runTransaction(async transaction=>{
      const names=collections(scope)
      const cards=(await transaction.query<CardRecord>(names.cards,{where:[{attribute:'subjectIdentifier',equals:subjectIdentifier}]})).filter(card=>card.expiresAt>this.now())
      if(cards.length!==1||cards[0]!.controllerActorIdentifier!==controllerActorIdentifier)throw new Error('consent_requests_controller_forbidden')
      const rows=await transaction.query<PermissionRequestRecord>(names.communications,{where:[{attribute:'subjectIdentifier',equals:subjectIdentifier}]})
      return rows.filter(row=>row.generationId===cards[0]!.generationId&&row.requester).map(row=>row.requester!)
    })
  }
  /** A trusted BFF may supply its current transaction to commit workspace and directory together. */
  async registerCard(scope:DemoWorkspaceScope,card:PortalDemoCard,transaction?:IVaultRepository):Promise<void> {
    const collection=collections(scope).cards
    if (!/^\d{21}$/u.test(card.cardNumber)||!card.subjectIdentifier||!card.controllerActorIdentifier||!card.generationId
      ||!['animal','person'].includes(card.subjectKind)||!Number.isFinite(card.expiresAt)||card.expiresAt<=this.now()) throw new Error('demo_card_invalid')
    if(card.emergencyContacts!==undefined){
      const contacts=card.emergencyContacts
      if(!Array.isArray(contacts)||contacts.length>20
        ||contacts.some(contact=>!contact||[contact.contactId,contact.subjectId,contact.actorIdentifier,contact.label].some(value=>typeof value!=='string'||!value.trim()||value.length>256))
        ||new Set(contacts.map(contact=>contact.contactId)).size!==contacts.length
        ||new Set(contacts.map(contact=>contact.actorIdentifier)).size!==contacts.length
        ||contacts.filter(contact=>contact.primary).length>1)throw new Error('demo_card_contact_invalid')
    }
    const register=async(store:IVaultRepository)=>{
      const id=hash(card.cardNumber);const existing=await store.get<CardRecord>(collection,id)
      if (existing&&existing.expiresAt>this.now()&&(existing.generationId!==card.generationId||existing.subjectIdentifier!==card.subjectIdentifier)) throw new Error('demo_card_collision')
      await store.put(collection,{...card,id})
    }
    if(transaction) await register(transaction)
    else await this.options.store.runTransaction(register)
  }
  async resolveCard(scope:DemoWorkspaceScope,cardNumber:string,transaction?:IVaultRepository):Promise<PortalDemoCard> {
    const collection=collections(scope).cards,store=transaction??this.options.store
    const locator=typeof cardNumber==='string'?cardNumber.trim():''
    if(!locator||locator.length>2048)throw new Error('demo_card_not_found')
    const numeric=locator.replace(/[\s-]/gu,'')
    let card:CardRecord|undefined
    if(/^\d{21}$/u.test(numeric))card=await store.get<CardRecord>(collection,hash(numeric))
    else {
      // Match registered aliases exactly. Never derive a number from an arbitrary
      // DID host/path, fetch a supplied URL or search another Demo scope.
      const attribute=locator.startsWith('did:web:')?'cardDid':locator.startsWith('urn:uuid:')?'subjectIdentifier':undefined
      if(attribute){
        const matches=(await store.query<CardRecord>(collection,{where:[{attribute,equals:locator}]})).filter(record=>record.expiresAt>this.now())
        if(matches.length===1)card=matches[0]
      }
    }
    if (!card||card.expiresAt<=this.now()) throw new Error('demo_card_not_found')
    const {id:_id,...view}=card;return view
  }
  async revokeGeneration(scope:DemoWorkspaceScope,generationId:string,transaction?:IVaultRepository):Promise<void> {
    const collection=collections(scope).cards
    const revoke=async(store:IVaultRepository)=>{
      const records=await store.query<CardRecord>(collection,{where:[{attribute:'generationId',equals:generationId}]})
      for (const record of records) await store.delete(collection,record.id)
    }
    if(transaction) await revoke(transaction)
    else await this.options.store.runTransaction(revoke)
  }
  async listEvents(scope:DemoWorkspaceScope,subjectIdentifier:string,participant:PortalDemoParticipant):Promise<PortalRtcCallEvent[]> {
    const names=collections(scope)
    const cards=await this.options.store.query<CardRecord>(names.cards,{where:[{attribute:'subjectIdentifier',equals:subjectIdentifier}]})
    if (!cards.some(card=>card.expiresAt>this.now())) throw new Error('demo_card_not_found')
    const rows=await this.options.store.query<CommunicationRecord>(names.communications,{where:[{attribute:'subjectIdentifier',equals:subjectIdentifier}]})
    return rows.filter(isCallRecord).map(eventFromCommunication).filter(event=>isParticipant(event,participant)).sort((a,b)=>Date.parse(a.occurredAt)-Date.parse(b.occurredAt))
  }
  /** Recipient notifications do not require ownership or selection of the attended card. */
  async listRecipientEvents(scope:DemoWorkspaceScope,participant:PortalDemoParticipant):Promise<PortalRtcCallEvent[]> {
    const actor=String(participant.actorIdentifier||'').trim()
    if(!actor)throw new Error('demo_call_recipient_required')
    const names=collections(scope)
    const rows=await this.options.store.query<CommunicationRecord>(names.communications,{where:[{attribute:'recipientActorHash',equals:hash(`${scope.key}\0${actor}`)}]})
    const activeSubjects=new Map<string,boolean>()
    const events:PortalRtcCallEvent[]=[]
    for(const row of rows){
      const event=eventFromCommunication(row)
      if(event.recipientActorIdentifier!==actor)continue
      if(!activeSubjects.has(event.subjectIdentifier)){
        const cards=await this.options.store.query<CardRecord>(names.cards,{where:[{attribute:'subjectIdentifier',equals:event.subjectIdentifier}]})
        activeSubjects.set(event.subjectIdentifier,cards.some(card=>card.expiresAt>this.now()))
      }
      if(activeSubjects.get(event.subjectIdentifier))events.push(event)
    }
    return events.sort((a,b)=>Date.parse(a.occurredAt)-Date.parse(b.occurredAt))
  }
  async submitEvent(scope:DemoWorkspaceScope,raw:PortalRtcCallEvent,participant:PortalDemoParticipant):Promise<void> {
    let event=normalizePortalRtcCallEvent(raw);const names=collections(scope)
    await this.options.store.runTransaction(async store=>{
      const cards=await store.query<CardRecord>(names.cards,{where:[{attribute:'subjectIdentifier',equals:event.subjectIdentifier}]})
      const card=cards.find(card=>card.expiresAt>this.now())
      if (!card) throw new Error('demo_card_not_found')
      const rows=await store.query<CommunicationRecord>(names.communications,{where:[{attribute:'callId',equals:event.callId}]})
      const prior=rows.map(eventFromCommunication).filter(item=>item.callId===event.callId).sort((a,b)=>Date.parse(b.occurredAt)-Date.parse(a.occurredAt))[0]
      const claim=await store.get<{id:string;deviceKeyId:string}>(names.answers,hash(event.callId))
      const authorizedRecipient=card.emergencyContacts===undefined
        ?event.recipientActorIdentifier===card.controllerActorIdentifier
        :card.emergencyContacts.some(contact=>contact.actorIdentifier===event.recipientActorIdentifier)
      if ((!prior&&!authorizedRecipient)||(prior&&!sameCall(prior,event))) throw new Error('demo_call_identity_mismatch')
      if (!isParticipant(event,participant)) throw new Error('demo_call_participant_forbidden')
      if(claim&&participant.actorIdentifier===event.recipientActorIdentifier&&claim.deviceKeyId!==participant.deviceKeyId)throw new Error('demo_call_answered_on_another_device')
      if (!prior) {
        if (event.state!=='ringing'||participant.actorIdentifier!==event.callerActorIdentifier) throw new Error('demo_call_caller_required')
      } else {
        if (prior.state===event.state){event=prior;return}
        if (prior.state==='ringing'&&['received','declined'].includes(event.state)) {
          if (participant.actorIdentifier!==event.recipientActorIdentifier) throw new Error('demo_call_recipient_required')
        } else if (prior.state==='ringing'&&['cancelled','missed'].includes(event.state)) {
          if (participant.actorIdentifier!==event.callerActorIdentifier) throw new Error('demo_call_caller_required')
        } else if (!(prior.state==='received'&&event.state==='completed')) throw new Error('demo_call_transition_invalid')
      }
      event=normalizePortalRtcCallEvent({...event,occurredAt:new Date(Math.max(this.now(),Date.parse(event.occurredAt),prior?Date.parse(prior.occurredAt)+1:0)).toISOString()})
      const id=`${event.callId}-${event.state}`
      const draft=createCommMsgExtendedDraft({messageId:id,thid:`${id}-request`,subject:event.subjectIdentifier,sender:event.callerActorIdentifier,sent:event.occurredAt,status:'completed',category:CommunicationCategoryCodes.Notification.claim,
        claims:{[CommunicationClaim.Identifier]:id,[CommunicationClaim.Recipient]:[buildSubjectCommunicationGroupReference(event.subjectIdentifier),event.professionalGroupReference,event.recipientActorIdentifier].join(','),[CommunicationClaim.PartOf]:event.threadId,[CommunicationClaim.ContentAttachmentType]:PORTAL_RTC_CALL_CONTENT_TYPE,[CommunicationClaim.ContentAttachmentTitle]:'portal-rtc-call.json',[CommunicationClaim.ContentAttachmentData]:Buffer.from(JSON.stringify(event)).toString('base64')}})
      await this.options.delivery?.enqueue(scope,event,store)
      if(event.state==='received'&&participant.deviceKeyId&&!claim)await store.put(names.answers,{id:hash(event.callId),deviceKeyId:participant.deviceKeyId})
      await store.put(names.communications,{id,callId:event.callId,subjectIdentifier:event.subjectIdentifier,recipientActorHash:hash(`${scope.key}\0${event.recipientActorIdentifier}`),occurredAt:event.occurredAt,communication:{...draft.message,pthid:event.threadId}})
    })
    await this.options.delivery?.dispatch(scope,event)
  }
}

/** These fields are supplied only by the authenticated peer BFF after resolving its protected profile. */
export type PortalDemoCareParticipant=PortalDemoParticipant & Readonly<{profileId?:string;profileExpiresAt?:number;organizationReference?:string;organizationSpaceKey?:string;sector?:string;departmentId?:string;encounterWrite?:boolean;schedulingWrite?:boolean;emergencyPanelDraftWrite?:boolean;publicDonationNoticeWrite?:boolean;subjectRegistrationCapability?:OrganizationSubjectRegisterCapability;verifiedEmail?:string;verifiedPhone?:string;roleClaim?:string;installationRegistrationId?:string;installationGeneration?:number;clinicalAuthorization?:PortalDemoClinicalAuthorContext;patientDeviceAuthorization?:PortalDemoClinicalAuthorContext;threadAuthorReference?:string}>

/** BFF-only input: callers derive the account identifier from verified authentication, never a form field. */
export function derivePortalDemoOrganizationIdentity(scopeKey:string,accountIdentifier:string,sector:string){
  if(typeof accountIdentifier!=='string'||!accountIdentifier.trim())throw new TypeError('demo_organization_account_required')
  const spaceKey=createHash('sha256').update(`private-demo-account-v1\0${scopeKey}\0${accountIdentifier.trim().toLowerCase()}`).digest('hex')
  return derivePortalDemoOrganizationIdentityFromSpace(scopeKey,spaceKey,sector)
}
export function derivePortalDemoOrganizationIdentityFromSpace(scopeKey:string,spaceKey:string,sector:string){
  if(typeof scopeKey!=='string'||!scopeKey||!(/^[a-f0-9]{64}$/u.test(spaceKey))||typeof sector!=='string'||!sector)throw new TypeError('demo_organization_scope_invalid')
  const uuid=(value:string)=>{
    const bytes=createHash('sha256').update(value).digest().subarray(0,16)
    bytes[6]=(bytes[6]&0x0f)|0x80;bytes[8]=(bytes[8]&0x3f)|0x80
    const hex=bytes.toString('hex');return `${hex.slice(0,8)}-${hex.slice(8,12)}-${hex.slice(12,16)}-${hex.slice(16,20)}-${hex.slice(20)}`
  }
  const organizationUuid=uuid(`private-demo-organization-v1\0${scopeKey}\0${spaceKey}\0${sector}`)
  return Object.freeze({spaceKey,organizationUuid,controllerActorIdentifier:`urn:uuid:${uuid(`private-demo-controller-v1\0${organizationUuid}`)}`})
}
export type PortalDemoConsentOperation=Readonly<{kind:'inspect';purpose:string;sections:string[];resourceTypes?:string[]}>|Readonly<{kind:'request';claims:Readonly<Record<string,unknown>>}>
export type PortalDemoConsentEvaluation=Pick<EffectiveAccessEvaluation,'allowed'|'denied'|'partial'|'allowedSections'|'deniedSections'|'allowedResourceTypes'|'deniedResourceTypes'|'missing'>
export type PortalDemoConsentResult=Readonly<{kind:'evaluation';evaluation:PortalDemoConsentEvaluation}>|Readonly<{kind:'request';claims:Readonly<Record<string,unknown>>}>
export type PortalDemoConsentProviderFactory=(input:Readonly<{scope:DemoWorkspaceScope;subjectIdentifier:string;participant:PortalDemoCareParticipant}>)=>Promise<Readonly<{provider:PortalConsentVaultProvider;actor:ConsentActorDescriptor;actorRole:string;requestContext?:Omit<PortalPermissionRequestContext,'consentIdentifier'|'requestedAt'>}>>
export type PortalDemoClinicalDocumentProviderFactory=(input:Readonly<{scope:DemoWorkspaceScope;subjectIdentifier:string;participant:PortalDemoCareParticipant}>)=>Promise<PortalClinicalDocumentVaultProvider>
export type PortalDemoPatientDeviceProviderFactory=(input:Readonly<{scope:DemoWorkspaceScope;subjectIdentifier:string;participant:PortalDemoCareParticipant}>)=>Promise<Readonly<{execute(command:unknown):Promise<PortalPatientDeviceResult>}>>
export type PortalDemoPatientDeviceObservationCommand = Readonly<{kind:'list';emergencyGrantId?:string}> |
  (Omit<PatientDeviceObservationWithdrawalRequest, 'subjectReference' | 'reason'> & Readonly<{kind:'withdraw'}>)
export type PortalDemoPatientDeviceObservationResult = Readonly<{
  bundle: Readonly<{resourceType:'Bundle';type:'collection';entry:readonly unknown[]}>;
  mayWithdraw: boolean;
  withdrawableDeviceReference?: string;
}>
export type PortalDemoPatientDeviceEmergencyRequest = Readonly<{
  incidentId: string; justification: string; reasonCode?: Exclude<BreakGlassReasonCode, 'animal-emergency'>;
}>
export type PortalDemoPatientDeviceEmergencyGrant = Readonly<{id:string;expiresAt:number}>
export type PortalDemoPatientDeviceEmergencyProvider = (input: Readonly<{
  scope:DemoWorkspaceScope;subjectIdentifier:string;participant:PortalDemoCareParticipant;command:unknown;
}>) => Promise<PortalDemoPatientDeviceEmergencyGrant & Readonly<{subjectIdentifier:string}>>
export type PortalDemoPatientDeviceObservationProvider = (input: Readonly<{
  scope:DemoWorkspaceScope;subjectIdentifier:string;participant:PortalDemoCareParticipant;command:unknown;
}>) => Promise<PortalDemoPatientDeviceObservationResult>
export type PortalDemoCareProviderFactory=(input:Readonly<{scope:DemoWorkspaceScope;subjectIdentifier:string;participant:PortalDemoCareParticipant}>)=>Promise<PortalCareVaultProvider>
export type PortalDemoCareInboxProvider=(input:Readonly<{scope:DemoWorkspaceScope;participant:PortalDemoCareParticipant}>)=>Promise<readonly string[]>
export type PortalDemoCatalogSnapshot=OrganizationCatalogVaultSnapshot&Readonly<{
 directory?:readonly import('sos-data-utils-ts/portal-demo-service-directory').PortalDemoServiceDirectoryEntry[]
 offerings?:readonly import('antifraud-data-utils-ts/public-offering-catalog').PublicOffering[]
}>
export type PortalDemoCatalogProvider=(input:Readonly<{scope:DemoWorkspaceScope;participant:PortalDemoCareParticipant;catalog:OrganizationCatalogVaultOperation}>)=>Promise<PortalDemoCatalogSnapshot>
export type PortalDemoDonationNoticeCommand =
  | Readonly<{kind:'list';datasetName:string}>
  | Readonly<{kind:'publish';operationId:string;draft:NotificationComposerDraft}>
  | Readonly<{kind:'withdraw';datasetName:string;notificationId:string}>

export type PortalDemoDonationNoticeResult =
  | Readonly<{kind:'list';notices:readonly PublicNotificationRecord[]}>
  | Readonly<{kind:'publish'|'withdraw';notificationId:string}>

export type PortalDemoDonationNoticeProvider = (input:Readonly<{
  scope:DemoWorkspaceScope
  participant:PortalDemoCareParticipant
  command:PortalDemoDonationNoticeCommand
}>)=>Promise<PortalDemoDonationNoticeResult>

export type PortalDemoRegistrationProvider=(input:Readonly<{scope:DemoWorkspaceScope;participant:PortalDemoCareParticipant;command:SubjectRegistrationCommand}>)=>Promise<ProvisionalSubjectRegistrationReceipt>
export type PortalDemoRegistrationReadProvider=(input:Readonly<{scope:DemoWorkspaceScope;participant:PortalDemoCareParticipant;registrationId:string}>)=>Promise<ProvisionalSubjectRegistrationReceipt>
export type PortalDemoSubjectEvidenceProvider=Readonly<{
 submit(input:Readonly<{scope:DemoWorkspaceScope;participant:PortalDemoCareParticipant;command:PendingSubjectEvidenceCommand;documents:readonly PendingSubjectEvidenceUploadDocument[]}>):Promise<PendingSubjectEvidenceReceipt>
 read(input:Readonly<{scope:DemoWorkspaceScope;participant:PortalDemoCareParticipant;registrationId:string}>):Promise<PendingSubjectEvidenceReceipt>
}>
export type PortalDemoSubjectAgeReview=Readonly<{
 registrationId:string
 reviewId:string
 over18:boolean
 target?:'controller'|'subject'
 additionalThresholds?:readonly Readonly<{threshold:number;result:boolean}>[]
}>
export type PortalDemoSubjectAgeReviewProvider=(input:Readonly<{
 scope:DemoWorkspaceScope;participant:PortalDemoCareParticipant;review:PortalDemoSubjectAgeReview
}>)=>Promise<Readonly<{reviewId:string}>>
const EVIDENCE_TRANSFER_HEADER='x-portal-evidence-transfer'
// Each file rounds independently; reserve separate bounded JSON/metadata overhead.
const EVIDENCE_TRANSFER_LIMIT=PendingSubjectEvidencePolicy.maxFiles*4*Math.ceil(PendingSubjectEvidencePolicy.maxFileBytes/3)+64*1024
export type PortalDemoSharedEmergencyPanel =
  | Readonly<{code:string;answers:Readonly<Record<string,string>>;diagnoses?:never}>
  | Readonly<{code:string;diagnoses:readonly PortalEmergencyConditionCode[];answers?:never}>
type PortalDemoEmergencyPanelReadProvider=(input:Readonly<{
  scope:DemoWorkspaceScope; subjectIdentifier:string; participant:PortalDemoCareParticipant; taskReference:string
}>)=>Promise<readonly PortalDemoSharedEmergencyPanel[]>

export type PortalDemoEmergencyPanelDraft = Readonly<{revision:number;responseId:string;answers:Readonly<Record<string,string>>}>
export type PortalDemoEmergencyPanelDraftCommand = Readonly<{
  panelCode:string; update?:Readonly<{revision:number;responseId:string;answers:Readonly<Record<string,string>>}>
}>
type PortalDemoEmergencyPanelDraftProvider=(input:Readonly<{
  scope:DemoWorkspaceScope; subjectIdentifier:string; participant:PortalDemoCareParticipant; command:unknown
}>)=>Promise<PortalDemoEmergencyPanelDraft>

export function createPortalDemoExchangeHandler(options:Readonly<{exchange:PortalDemoExchange;scope:DemoWorkspaceScope;bearer:string;careProviderFactory?:PortalDemoCareProviderFactory;clinicalDocumentProviderFactory?:PortalDemoClinicalDocumentProviderFactory;careInboxProvider?:PortalDemoCareInboxProvider;consentProviderFactory?:PortalDemoConsentProviderFactory;catalogProvider?:PortalDemoCatalogProvider;donationNoticeProvider?:PortalDemoDonationNoticeProvider;registrationProvider?:PortalDemoRegistrationProvider;registrationReadProvider?:PortalDemoRegistrationReadProvider;subjectEvidenceProvider?:PortalDemoSubjectEvidenceProvider;subjectAgeReviewProvider?:PortalDemoSubjectAgeReviewProvider;patientDeviceProviderFactory?:PortalDemoPatientDeviceProviderFactory;patientDeviceObservationProvider?:PortalDemoPatientDeviceObservationProvider;patientDeviceEmergencyProvider?:PortalDemoPatientDeviceEmergencyProvider;emergencyPanelReadProvider?:PortalDemoEmergencyPanelReadProvider;emergencyPanelDraftProvider?:PortalDemoEmergencyPanelDraftProvider}>) {
  const authorized=serviceCredential(options.bearer)
  collections(options.scope)
  return async(request:Request):Promise<Response>=>{
    if (!authorized(request.headers.get('authorization'))) return Response.json({error:'demo_exchange_unauthorized'},{status:401})
    if (request.method!=='POST') return Response.json({error:'method_not_allowed'},{status:405})
    try {
      const evidenceTransfer=request.headers.get(EVIDENCE_TRANSFER_HEADER)==='1'
      const declaredLength=request.headers.get('content-length')
      if(evidenceTransfer&&declaredLength!==null&&(!/^\d+$/u.test(declaredLength)||Number(declaredLength)>EVIDENCE_TRANSFER_LIMIT))return Response.json({error:'subject_registration_evidence_too_large'},{status:413})
      const text=evidenceTransfer?await boundedEvidenceText(request):await request.text();if(!evidenceTransfer&&Buffer.byteLength(text)>32_768) return Response.json({error:'demo_exchange_request_too_large'},{status:413})
      const body=JSON.parse(text) as {operation:string;scope:DemoWorkspaceScope;cardNumber:string;subjectIdentifier:string;taskReference?:unknown;event:PortalRtcCallEvent;participant:PortalDemoCareParticipant;care:PortalCareOperation;clinicalDocument:PortalClinicalDocumentOperation|PortalClinicalSummaryOperation;consent:PortalDemoConsentOperation;catalog:OrganizationCatalogVaultOperation;command:unknown;registrationId:string;documents:unknown;review:unknown;patientDevice:unknown}
      if(evidenceTransfer&&body.operation!=='submitSubjectEvidence')throw new TypeError('subject_registration_evidence_transfer_invalid')
      collections(body.scope)
      if(body.scope.key!==options.scope.key) return Response.json({error:'demo_exchange_scope_forbidden'},{status:403})
      if(body.operation==='recordSubjectAgeReview'){
        if(!options.subjectAgeReviewProvider)return Response.json({error:'subject_registration_age_review_unavailable'},{status:503})
        validateVerifiedPhone(body.participant?.verifiedPhone)
        const review=normalizePortalDemoSubjectAgeReview(body.review)
        const result=await options.subjectAgeReviewProvider({scope:body.scope,participant:body.participant,review})
        return Response.json({result:{reviewId:result.reviewId}},{headers:{'cache-control':'no-store'}})
      }
      if(body.operation==='submitSubjectEvidence'||body.operation==='readSubjectEvidence'){
        if(!options.subjectEvidenceProvider)throw new Error('subject_registration_evidence_provider_unavailable')
        validateVerifiedPhone(body.participant?.verifiedPhone)
        const result=body.operation==='submitSubjectEvidence'
          ?await options.subjectEvidenceProvider.submit({scope:body.scope,participant:body.participant,command:normalizePendingSubjectEvidenceCommand(body.command),documents:decodeEvidenceDocuments(body.documents)})
          :await options.subjectEvidenceProvider.read({scope:body.scope,participant:body.participant,registrationId:registrationIdentifier(body.registrationId)})
        assertPendingSubjectEvidenceReceipt(result)
        return Response.json({result})
      }
      if(body.operation==='registerSubject'){
        if(!options.registrationProvider)throw new Error('subject_registration_provider_unavailable')
        validateVerifiedPhone(body.participant?.verifiedPhone)
        const result=await options.registrationProvider({scope:body.scope,participant:body.participant,command:normalizeSubjectRegistrationCommand(body.command)})
        assertProvisionalSubjectRegistrationReceipt(result)
        return Response.json({result})
      }
      if(body.operation==='readSubjectRegistration'){
        if(!options.registrationReadProvider)throw new Error('subject_registration_provider_unavailable')
        if(typeof body.registrationId!=='string'||!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu.test(body.registrationId))throw new TypeError('subject_registration_identifier_invalid')
        validateVerifiedPhone(body.participant?.verifiedPhone)
        const result=await options.registrationReadProvider({scope:body.scope,participant:body.participant,registrationId:body.registrationId})
        assertProvisionalSubjectRegistrationReceipt(result)
        return Response.json({result})
      }
      if(['consent','care','catalog','careInboxSubjects','clinicalDocument'].includes(body.operation))validateVerifiedPhone(body.participant?.verifiedPhone)
      if(body.operation==='donationNotice'){
        const headers={'cache-control':'no-store'}
        if(!options.donationNoticeProvider)return Response.json({error:'demo_donation_notice_provider_unavailable'},{status:503,headers})
        if(!hasOnlyKeys(body,['operation','scope','participant','command'])
          ||!hasOnlyKeys(body.participant,['actorIdentifier','professionalGroupReference','profileId','profileExpiresAt',
            'organizationReference','organizationSpaceKey','sector','departmentId','roleClaim','encounterWrite','schedulingWrite','publicDonationNoticeWrite'])
          ||typeof body.participant.actorIdentifier!=='string'||!body.participant.actorIdentifier.trim()){
          throw new TypeError('demo_donation_notice_request_invalid')
        }
        const result=await options.donationNoticeProvider({
          scope:options.scope,participant:body.participant,command:normalizeDonationNoticeCommand(body.command),
        })
        return Response.json({result},{headers})
      }
      if(body.operation==='catalog'){
        if(!options.catalogProvider)throw new Error('demo_catalog_provider_unavailable')
        if(typeof body.participant?.actorIdentifier!=='string'||!body.participant.actorIdentifier)throw new TypeError('catalog_request_invalid')
        return Response.json({result:await options.catalogProvider({scope:body.scope,participant:body.participant,catalog:body.catalog})})
      }
      if(body.operation==='careInboxSubjects'){
        if(!options.careInboxProvider)throw new Error('demo_care_provider_unavailable')
        if(typeof body.participant?.actorIdentifier!=='string'||!body.participant.actorIdentifier)throw new TypeError('care_request_invalid')
        return Response.json({result:await options.careInboxProvider({scope:body.scope,participant:body.participant})})
      }
      if(body.operation==='consent'){
        if(!options.consentProviderFactory)throw new Error('demo_consent_provider_unavailable')
        if(typeof body.subjectIdentifier!=='string'||!body.subjectIdentifier||typeof body.participant?.actorIdentifier!=='string'||!body.participant.actorIdentifier)throw new TypeError('consent_request_invalid')
        const {provider,actor,actorRole,requestContext}=await options.consentProviderFactory({scope:body.scope,subjectIdentifier:body.subjectIdentifier,participant:body.participant})
        const operation=body.consent
        if(operation?.kind==='inspect'){
          if(Object.keys(operation).some(key=>!['kind','purpose','sections','resourceTypes'].includes(key))||!Array.isArray(operation.sections)||operation.sections.length>100||operation.sections.some(value=>typeof value!=='string')||typeof operation.purpose!=='string')throw new TypeError('consent_request_invalid')
          const {allowed,denied,partial,allowedSections,deniedSections,allowedResourceTypes,deniedResourceTypes,missing}=await provider.evaluate({actor,actorRole,purpose:operation.purpose,sections:operation.sections,resourceTypes:operation.resourceTypes})
          // A matching multi-recipient rule must not disclose its other actors or private attachments to this peer.
          return Response.json({result:{kind:'evaluation',evaluation:{allowed,denied,partial,allowedSections,deniedSections,allowedResourceTypes,deniedResourceTypes,missing}}})
        }
        if(operation?.kind==='request'){
          if(Object.keys(operation).some(key=>!['kind','claims'].includes(key)))throw new TypeError('consent_request_invalid')
          const telephoneTarget=actor.phone?`tel:${normalizeProfileIndexContact(ProfileIndexContactKind.Telephone,actor.phone)}`:undefined
          const allowedTargets=[actor.email,actor.did,...(actor.aliases??[]),actor.organizationDid,actor.organizationUrl,actor.jurisdiction,telephoneTarget].filter((value):value is string=>typeof value==='string').map(value=>normalizeConsentTarget(value)).filter(target=>target.kind!=='unknown').map(target=>target.canonicalValue)
          const targets=String(operation.claims?.[ClaimConsent.actorIdentifier]||'').split(',').filter(Boolean).map(value=>normalizeConsentTarget(value))
          if(operation.claims?.[ClaimConsent.actorRole]!==actorRole||!targets.length||targets.some(target=>target.kind==='unknown'||!allowedTargets.includes(target.canonicalValue)))throw new Error('consent_request_actor_forbidden')
          const result=await provider.requestDraft(operation.claims,(transaction,claims,replay)=>options.exchange.recordPermissionRequest(body.scope,body.subjectIdentifier,body.participant,claims,transaction,replay,requestContext))
          return Response.json({result:{kind:'request',claims:result.claims.find(claims=>claims[ClaimConsent.identifier]===operation.claims[ClaimConsent.identifier])}})
        }
        throw new TypeError('consent_request_invalid')
      }
      if(body.operation==='editEmergencyPanelDraft'){
        const headers={'cache-control':'private, no-store'}
        if(!options.emergencyPanelDraftProvider)return Response.json({error:'demo_emergency_panel_unavailable'},{status:503,headers})
        const {subjectIdentifier,participant,command}=body
        if(typeof subjectIdentifier!=='string'||!subjectIdentifier||typeof participant?.actorIdentifier!=='string'||!participant.actorIdentifier) {
          throw new TypeError('demo_emergency_panel_request_invalid')
        }
        validateVerifiedPhone(participant.verifiedPhone)
        const result=await options.emergencyPanelDraftProvider({scope:options.scope,subjectIdentifier,participant,command})
        return Response.json({result},{headers})
      }
      if(body.operation==='readEmergencyPanels'){
        const headers={'cache-control':'private, no-store'}
        if(!options.emergencyPanelReadProvider)return Response.json({error:'demo_emergency_panel_unavailable'},{status:503,headers})
        const {subjectIdentifier,participant,taskReference}=body
        if(typeof subjectIdentifier!=='string'||!subjectIdentifier||typeof participant?.actorIdentifier!=='string'||!participant.actorIdentifier
          ||typeof taskReference!=='string'||!/^Task\/[A-Za-z0-9._-]{1,128}$/u.test(taskReference))throw new TypeError('demo_emergency_panel_request_invalid')
        validateVerifiedPhone(participant.verifiedPhone)
        const result=await options.emergencyPanelReadProvider({scope:options.scope,subjectIdentifier,participant,taskReference})
        return Response.json({result},{headers})
      }
      if(body.operation==='clinicalDocument'){
        if(!options.clinicalDocumentProviderFactory)throw new Error('care_document_provider_unavailable')
        if(typeof body.subjectIdentifier!=='string'||!body.subjectIdentifier||typeof body.participant?.actorIdentifier!=='string'||!body.participant.actorIdentifier)throw new TypeError('care_document_request_invalid')
        const provider=await options.clinicalDocumentProviderFactory({scope:body.scope,subjectIdentifier:body.subjectIdentifier,participant:body.participant})
        const {executePortalClinicalDocumentOperation}=await import('./portal-clinical-document-vault.js')
        return Response.json({result:await executePortalClinicalDocumentOperation(provider,body.clinicalDocument)})
      }
      if(body.operation==='patientDevices'||body.operation==='patientDeviceObservations'||body.operation==='patientDeviceEmergency'){
        const headers={'cache-control':'no-store'}
        const deviceProvider = options.patientDeviceProviderFactory
        const observationProvider = options.patientDeviceObservationProvider
        if(typeof body.subjectIdentifier!=='string'||!body.subjectIdentifier.trim()
          ||typeof body.participant?.actorIdentifier!=='string'||!body.participant.actorIdentifier.trim()){
          return Response.json({error:'demo_exchange_request_invalid'},{status:400,headers})
        }
        validateVerifiedPhone(body.participant.verifiedPhone)
        try {
          const context = { scope:options.scope, subjectIdentifier:body.subjectIdentifier, participant:body.participant }
          if(body.operation==='patientDeviceEmergency' && options.patientDeviceEmergencyProvider){
            return Response.json({result:await options.patientDeviceEmergencyProvider({...context,command:body.command})},{headers})
          }
          if(body.operation==='patientDeviceObservations' && observationProvider){
            return Response.json({result:await observationProvider({...context,command:body.command})},{headers})
          }
          if(body.operation!=='patientDevices'||!deviceProvider){
            return Response.json({error:'demo_patient_device_unavailable'},{status:503,headers})
          }
          const provider=await deviceProvider(context)
          return Response.json({result:await provider.execute(body.patientDevice)},{headers})
        } catch(error) {
          if(error instanceof ManagerError){
            const status=Number(error.status)
            if([400,401,403,404,409,503].includes(status)) return Response.json({error:'demo_patient_device_request_failed'},{status,headers})
          }
          throw error
        }
      }
      if(body.operation==='care'){
        if(!options.careProviderFactory)throw new Error('demo_care_provider_unavailable')
        if(typeof body.subjectIdentifier!=='string'||!body.subjectIdentifier||typeof body.participant?.actorIdentifier!=='string'||!body.participant.actorIdentifier)throw new TypeError('care_request_invalid')
        const provider=await options.careProviderFactory({scope:body.scope,subjectIdentifier:body.subjectIdentifier,participant:body.participant})
        const {executePortalCareOperation}=await import('./portal-care-vault.js')
        return Response.json({result:await executePortalCareOperation(provider,body.care)})
      }
      const result=body.operation==='resolveCard'?await options.exchange.resolveCard(body.scope,body.cardNumber)
        :body.operation==='listEvents'?await options.exchange.listEvents(body.scope,body.subjectIdentifier,body.participant)
          :body.operation==='submitEvent'?await options.exchange.submitEvent(body.scope,body.event,body.participant)
            :(()=>{throw new Error('demo_exchange_operation_invalid')})()
      return Response.json({result:result??null})
    } catch(error) {
      const message=error instanceof Error?error.message:''
      const code=/^(?:demo_|portal_rtc_|care_|encounter_|consent_|catalog_|subject_registration_)[a-z0-9_]+$/u.test(message)?message
        :error instanceof SyntaxError||error instanceof TypeError?'demo_exchange_request_invalid':'demo_exchange_failed'
      const status=code==='demo_exchange_failed'?502:code==='subject_registration_evidence_too_large'?413:code==='subject_registration_evidence_expired'?410:code==='subject_registration_evidence_integrity'?409:['demo_care_provider_unavailable','care_document_provider_unavailable','demo_consent_provider_unavailable','demo_catalog_provider_unavailable','subject_registration_provider_unavailable','subject_registration_evidence_provider_unavailable'].includes(code)?503:['care_context_expired','care_document_context_expired'].includes(code)?401
        :code==='demo_card_not_found'||code==='demo_donation_notice_not_found'||code.startsWith('care_')&&code.endsWith('_not_found')||code.startsWith('subject_registration_')&&code.endsWith('_not_found')?404
          :/forbidden|required|identity_mismatch/u.test(code)?403:/transition_invalid|revision_conflict|resource_conflict|idempotency_conflict|request_conflict|^care_thread_message_conflict$/u.test(code)?409:400
      return Response.json({error:code},{status})
    }
  }
}

export class PortalDemoExchangeClient {
  private readonly url:string
  constructor(private readonly options:Readonly<{baseUrl:string;bearer:string;fetchImpl?:typeof fetch}>) {
    const url=new URL(options.baseUrl)
    if (url.username||url.password||url.search||url.hash||!(url.protocol==='https:'||(url.protocol==='http:'&&['localhost','127.0.0.1','[::1]'].includes(url.hostname)))) throw new Error('demo_exchange_url_invalid')
    serviceCredential(options.bearer);this.url=`${url.origin}/api/internal/demo/exchange`
  }
  resolveCard(scope:DemoWorkspaceScope,cardNumber:string):Promise<PortalDemoCard> {return this.call({operation:'resolveCard',scope,cardNumber})}
  async registerSubject(scope:DemoWorkspaceScope,participant:PortalDemoCareParticipant,command:SubjectRegistrationCommand):Promise<ProvisionalSubjectRegistrationReceipt>{
    const result=await this.call<ProvisionalSubjectRegistrationReceipt>({operation:'registerSubject',scope,participant,command:normalizeSubjectRegistrationCommand(command)})
    assertProvisionalSubjectRegistrationReceipt(result)
    return result
  }
  async readSubjectRegistration(scope:DemoWorkspaceScope,participant:PortalDemoCareParticipant,registrationId:string):Promise<ProvisionalSubjectRegistrationReceipt>{
    const result=await this.call<ProvisionalSubjectRegistrationReceipt>({operation:'readSubjectRegistration',scope,participant,registrationId})
    assertProvisionalSubjectRegistrationReceipt(result)
    return result
  }
  async submitSubjectEvidence(scope:DemoWorkspaceScope,participant:PortalDemoCareParticipant,input:PendingSubjectEvidenceCommand,documents:readonly PendingSubjectEvidenceUploadDocument[]):Promise<PendingSubjectEvidenceReceipt>{
    const command=normalizePendingSubjectEvidenceCommand(input)
    if(!Array.isArray(documents)||documents.length<1||documents.length>PendingSubjectEvidencePolicy.maxFiles)throw new TypeError('subject_registration_evidence_documents_invalid')
    const copies=documents.map(document=>{
      if(!(document.bytes instanceof Uint8Array)||document.bytes.length<1||document.bytes.length>PendingSubjectEvidencePolicy.maxFileBytes)throw new TypeError('subject_registration_evidence_document_invalid')
      return {...document,bytes:Uint8Array.from(document.bytes)}
    })
    const wire=copies.map(document=>({slot:document.slot,fileName:document.fileName,attachment:buildDidCommInlineBinaryAttachment({id:document.slot,mediaType:document.mediaType,bytes:document.bytes})}))
    const result=await this.call<PendingSubjectEvidenceReceipt>({operation:'submitSubjectEvidence',scope,participant,command,documents:wire},true)
    assertPendingSubjectEvidenceReceipt(result)
    if(result.registrationId!==command.registrationId||result.documents.length!==copies.length||copies.some(document=>!result.documents.some(received=>received.slot===document.slot&&received.fileName===document.fileName&&received.mediaType===document.mediaType&&received.size===document.bytes.length&&received.contentId===buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(document.bytes).digest()))))throw new TypeError('subject_registration_evidence_receipt_invalid')
    return result
  }
  async readSubjectEvidence(scope:DemoWorkspaceScope,participant:PortalDemoCareParticipant,registrationId:string):Promise<PendingSubjectEvidenceReceipt>{
    const result=await this.call<PendingSubjectEvidenceReceipt>({operation:'readSubjectEvidence',scope,participant,registrationId:registrationIdentifier(registrationId)})
    assertPendingSubjectEvidenceReceipt(result)
    if(result.registrationId!==registrationId)throw new TypeError('subject_registration_evidence_receipt_invalid')
    return result
  }
  async recordSubjectAgeReview(scope:DemoWorkspaceScope,participant:PortalDemoCareParticipant,input:PortalDemoSubjectAgeReview){
    const review=normalizePortalDemoSubjectAgeReview(input)
    const result=await this.call<{reviewId:string}>({operation:'recordSubjectAgeReview',scope,participant,review})
    if(result?.reviewId!==review.reviewId)throw new TypeError('subject_registration_age_review_receipt_invalid')
    return {reviewId:result.reviewId}
  }
  listEvents(scope:DemoWorkspaceScope,subjectIdentifier:string,participant:PortalDemoParticipant):Promise<PortalRtcCallEvent[]> {return this.call({operation:'listEvents',scope,subjectIdentifier,participant})}
  async submitEvent(scope:DemoWorkspaceScope,event:PortalRtcCallEvent,participant:PortalDemoParticipant):Promise<void> {await this.call({operation:'submitEvent',scope,event,participant})}
  async editEmergencyPanelDraft(scope:DemoWorkspaceScope,subjectIdentifier:string,participant:PortalDemoCareParticipant,command:PortalDemoEmergencyPanelDraftCommand){
    const result=await this.call<PortalDemoEmergencyPanelDraft>({operation:'editEmergencyPanelDraft',scope,subjectIdentifier,participant,command})
    if(!result||typeof result.responseId!=='string'||!Number.isSafeInteger(result.revision)||result.revision<0
      ||!result.answers||typeof result.answers!=='object'||Array.isArray(result.answers)
      ||command.update&&(result.responseId!==command.update.responseId||result.revision!==command.update.revision+1)){
      throw new TypeError('demo_emergency_panel_response_invalid')
    }
    encodeEmergencySupportAnswers(command.panelCode,subjectIdentifier,result.answers)
    return result
  }
  async readEmergencyPanels(scope:DemoWorkspaceScope,subjectIdentifier:string,participant:PortalDemoCareParticipant,taskReference:string){
    const result=await this.call<readonly PortalDemoSharedEmergencyPanel[]>({operation:'readEmergencyPanels',scope,subjectIdentifier,participant,taskReference})
    if(!Array.isArray(result)||new Set(result.map(panel=>panel?.code)).size!==result.length)throw new TypeError('demo_emergency_panel_response_invalid')
    for(const panel of result){
      if(!panel||Object.keys(panel).length!==2)throw new TypeError('demo_emergency_panel_response_invalid')
      if(panel.code===emergencyActiveDiagnosesPanel.code){
        if(!Array.isArray(panel.diagnoses)||!panel.diagnoses.every((diagnosis:PortalEmergencyConditionCode)=>diagnosis&&Object.keys(diagnosis).length===2
          &&typeof diagnosis.reference==='string'&&/^Condition\/[a-f0-9]{64}$/u.test(diagnosis.reference)
          &&typeof diagnosis.code==='string'&&/^[^|,\s]+\|[^|,\s]+(?:,[^|,\s]+\|[^|,\s]+)*$/u.test(diagnosis.code))
          ||new Set(panel.diagnoses.map((diagnosis:PortalEmergencyConditionCode)=>diagnosis.reference)).size!==panel.diagnoses.length)throw new TypeError('demo_emergency_panel_response_invalid')
        continue
      }
      if(!panel.answers||typeof panel.answers!=='object'||Array.isArray(panel.answers))throw new TypeError('demo_emergency_panel_response_invalid')
      encodeEmergencySupportAnswers(panel.code,subjectIdentifier,panel.answers)
    }
    return result
  }
  care(scope:DemoWorkspaceScope,subjectIdentifier:string,participant:PortalDemoCareParticipant,care:PortalCareOperation):Promise<PortalCareOperationResult>{return this.call({operation:'care',scope,subjectIdentifier,participant,care})}
  clinicalDocument(scope:DemoWorkspaceScope,subjectIdentifier:string,participant:PortalDemoCareParticipant,clinicalDocument:PortalClinicalDocumentOperation):Promise<PortalClinicalDocumentResult>
  clinicalDocument(scope:DemoWorkspaceScope,subjectIdentifier:string,participant:PortalDemoCareParticipant,clinicalDocument:PortalClinicalSummaryOperation):Promise<PortalClinicalSummaryResult>
  clinicalDocument(scope:DemoWorkspaceScope,subjectIdentifier:string,participant:PortalDemoCareParticipant,clinicalDocument:PortalClinicalDocumentOperation|PortalClinicalSummaryOperation):Promise<PortalClinicalDocumentResult|PortalClinicalSummaryResult>{return this.call({operation:'clinicalDocument',scope,subjectIdentifier,participant,clinicalDocument})}
  async patientDevices(scope:DemoWorkspaceScope,subjectIdentifier:string,participant:PortalDemoCareParticipant,patientDevice:PortalPatientDeviceCommand):Promise<PortalPatientDeviceResult>{
    const result=await this.call<PortalPatientDeviceResult>({operation:'patientDevices',scope,subjectIdentifier,participant,patientDevice})
    if(!result||typeof result!=='object')throw new TypeError('demo_patient_device_response_invalid')
    if(patientDevice.kind==='list'&&'associated' in result&&Array.isArray(result.associated)
      &&result.associated.every(link=>link?.subjectDid===subjectIdentifier&&link.status==='active'))return result
    if(patientDevice.kind==='available'&&'available' in result&&Array.isArray(result.available))return result
    if(patientDevice.kind==='can-disassociate'&&'permitted' in result&&result.permitted===true)return result
    if('associationId' in patientDevice&&'association' in result
      &&result.association?.subjectDid===subjectIdentifier&&result.association.associationId===patientDevice.associationId
      &&result.association.deviceReference===patientDevice.deviceReference
      &&(patientDevice.kind==='associate'||result.association.status==='stopped'))return result
    throw new TypeError('demo_patient_device_response_invalid')
  }
  async requestPatientDeviceEmergency(scope:DemoWorkspaceScope,subjectIdentifier:string,participant:PortalDemoCareParticipant,
    command:PortalDemoPatientDeviceEmergencyRequest):Promise<PortalDemoPatientDeviceEmergencyGrant>{
    const result = await this.call<PortalDemoPatientDeviceEmergencyGrant & {subjectIdentifier:string}>({
      operation:'patientDeviceEmergency',scope,subjectIdentifier,participant,command,
    })
    if(result?.subjectIdentifier!==subjectIdentifier||!isPatientDeviceAssociationId(result.id)
      ||!Number.isSafeInteger(result.expiresAt)||result.expiresAt*1000<=Date.now()){
      throw new TypeError('demo_patient_device_emergency_response_invalid')
    }
    return {id:result.id,expiresAt:result.expiresAt}
  }
  async patientDeviceObservations(scope:DemoWorkspaceScope,subjectIdentifier:string,participant:PortalDemoCareParticipant,
    command:PortalDemoPatientDeviceObservationCommand):Promise<PortalDemoPatientDeviceObservationResult>{
    const result = await this.call<PortalDemoPatientDeviceObservationResult>({operation:'patientDeviceObservations',scope,subjectIdentifier,participant,command})
    if(result?.bundle?.resourceType!=='Bundle'||result.bundle.type!=='collection'||!Array.isArray(result.bundle.entry)
      ||typeof result.mayWithdraw!=='boolean'||(command.kind==='list'&&command.emergencyGrantId!==undefined&&result.mayWithdraw)
      ||(result.withdrawableDeviceReference!==undefined&&(!result.mayWithdraw||!isPatientDeviceReference(result.withdrawableDeviceReference)))
      ||!result.bundle.entry.every(entry=>{
        const resource=(entry as {resource?: {resourceType?:string;subject?:{identifier?:{value?:string}};patient?:{identifier?:{value?:string}}}})?.resource
        return resource?.resourceType==='DeviceMetric'
          ||resource?.resourceType==='Observation'&&resource.subject?.identifier?.value===subjectIdentifier
          ||resource?.resourceType==='Device'&&resource.patient?.identifier?.value===subjectIdentifier
      }))throw new TypeError('demo_patient_device_observation_response_invalid')
    return result
  }
  careInboxSubjects(scope:DemoWorkspaceScope,participant:PortalDemoCareParticipant):Promise<readonly string[]>{return this.call({operation:'careInboxSubjects',scope,participant})}
  donationNotice(scope:DemoWorkspaceScope,participant:PortalDemoCareParticipant,command:PortalDemoDonationNoticeCommand):Promise<PortalDemoDonationNoticeResult>{
    return this.call({operation:'donationNotice',scope,participant,command})
  }
  catalog(scope:DemoWorkspaceScope,participant:PortalDemoCareParticipant,catalog:OrganizationCatalogVaultOperation):Promise<PortalDemoCatalogSnapshot>{return this.call({operation:'catalog',scope,participant,catalog})}
  consent(scope:DemoWorkspaceScope,subjectIdentifier:string,participant:PortalDemoCareParticipant,consent:PortalDemoConsentOperation):Promise<PortalDemoConsentResult>{return this.call({operation:'consent',scope,subjectIdentifier,participant,consent})}
  private async call<T>(body:object,evidenceTransfer=false):Promise<T> {
    const response=await (this.options.fetchImpl??fetch)(this.url,{method:'POST',headers:{authorization:`Bearer ${this.options.bearer}`,'content-type':'application/json',...(evidenceTransfer?{[EVIDENCE_TRANSFER_HEADER]:'1'}:{})},body:JSON.stringify(body),cache:'no-store',signal:AbortSignal.timeout(evidenceTransfer?60_000:15_000)})
    const payload=await response.json() as {result:T;error?:string}
    if(!response.ok) throw Object.assign(new Error(payload.error||'demo_exchange_failed'),{status:response.status})
    return payload.result
  }
}

function hasOnlyKeys(value:unknown, keys:readonly string[]):value is Record<string,unknown>{
  return Boolean(value&&typeof value==='object'&&!Array.isArray(value)&&Object.keys(value).every(key=>keys.includes(key)))
}

function donationDataset(value:unknown):string{
  if(typeof value==='string'){
    const region=value.split('_',1)[0]!
    try {
      if(humanDonationNotificationTopics(region).some(topic=>topic.datasetName===value))return value
    } catch {
      // Invalid regions and non-donation channels are outside this operation.
    }
  }
  throw new TypeError('demo_donation_notice_topic_invalid')
}

function normalizeDonationNoticeCommand(value:unknown):PortalDemoDonationNoticeCommand{
  const invalid=()=>new TypeError('demo_donation_notice_request_invalid')
  const identifier=(id:unknown)=>{
    if(typeof id!=='string'||!/^[a-zA-Z0-9._-]{1,96}$/u.test(id))throw invalid()
    return id
  }
  if(hasOnlyKeys(value,['kind','datasetName'])&&value.kind==='list'){
    return {kind:'list',datasetName:donationDataset(value.datasetName)}
  }
  if(hasOnlyKeys(value,['kind','datasetName','notificationId'])&&value.kind==='withdraw'){
    return {kind:'withdraw',datasetName:donationDataset(value.datasetName),notificationId:identifier(value.notificationId)}
  }
  if(hasOnlyKeys(value,['kind','operationId','draft'])&&value.kind==='publish'){
    const draft=value.draft
    if(!hasOnlyKeys(draft,['audience','subject','bodyMarkdown','priority','validUntil','attachments'])
      ||!hasOnlyKeys(draft.audience,['mode','datasetName'])||draft.audience.mode!=='public-dataset'
      ||!Array.isArray(draft.attachments)||draft.attachments.length||typeof draft.subject!=='string'
      ||typeof draft.bodyMarkdown!=='string'||typeof draft.priority!=='string'||typeof draft.validUntil!=='string')throw invalid()
    donationDataset(draft.audience.datasetName)
    return {kind:'publish',operationId:identifier(value.operationId),draft:normalizeNotificationComposerDraft(draft as NotificationComposerDraft)}
  }
  throw invalid()
}

function registrationIdentifier(input:unknown):string{
 if(typeof input!=='string'||!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu.test(input))throw new TypeError('subject_registration_evidence_identifier_invalid')
 return input
}
export function normalizePortalDemoSubjectAgeReview(input:unknown):PortalDemoSubjectAgeReview{
 const invalid=()=>new TypeError('subject_registration_age_review_invalid')
 if(!input||typeof input!=='object'||Array.isArray(input)||
   Object.keys(input).some(key=>!['registrationId','reviewId','over18','target','additionalThresholds'].includes(key))||
   !('registrationId' in input)||!('reviewId' in input)||!('over18' in input)||typeof input.over18!=='boolean'){
  throw invalid()
 }
 const target='target' in input?input.target:undefined
 if(target!==undefined&&target!=='controller'&&target!=='subject')throw invalid()
 const base:PortalDemoSubjectAgeReview={registrationId:registrationIdentifier(input.registrationId),reviewId:registrationIdentifier(input.reviewId),over18:input.over18,...(target===undefined?{}:{target})}
 if(!('additionalThresholds' in input))return base
 const thresholds=input.additionalThresholds
 if(!Array.isArray(thresholds)||thresholds.length>98)throw invalid()
 const seen=new Set([18])
 const additionalThresholds=thresholds.map(entry=>{
  if(!entry||typeof entry!=='object'||Object.keys(entry).length!==2||
    !Number.isSafeInteger(entry.threshold)||entry.threshold<1||entry.threshold>99||
    seen.has(entry.threshold)||typeof entry.result!=='boolean')throw invalid()
  seen.add(entry.threshold)
  return {threshold:entry.threshold as number,result:entry.result as boolean}
 })
 return {...base,additionalThresholds}
}
async function boundedEvidenceText(request:Request):Promise<string>{
 const reader=request.body?.getReader(),chunks:Uint8Array[]=[]
 if(!reader)throw new TypeError('subject_registration_evidence_transfer_invalid')
 let size=0
 try{
  while(true){const next=await reader.read();if(next.done)break;size+=next.value.byteLength;if(size>EVIDENCE_TRANSFER_LIMIT){await reader.cancel();throw new Error('subject_registration_evidence_too_large')}chunks.push(Uint8Array.from(next.value))}
 }finally{reader.releaseLock()}
 return Buffer.concat(chunks).toString('utf8')
}
function evidenceWireRecord(input:unknown,keys:readonly string[]):Record<string,unknown>{
 if(!input||typeof input!=='object'||Array.isArray(input))throw new TypeError('subject_registration_evidence_transfer_invalid')
 const descriptors=Object.getOwnPropertyDescriptors(input),record:Record<string,unknown>=Object.create(null)
 for(const key of Reflect.ownKeys(descriptors)){if(typeof key!=='string'||!keys.includes(key)||!('value' in descriptors[key]!))throw new TypeError('subject_registration_evidence_transfer_invalid');record[key]=descriptors[key]!.value}
 return record
}
function decodeEvidenceDocuments(input:unknown):PendingSubjectEvidenceUploadDocument[]{
 if(!Array.isArray(input)||input.length<1||input.length>PendingSubjectEvidencePolicy.maxFiles)throw new TypeError('subject_registration_evidence_documents_invalid')
 return input.map(value=>{
  const document=evidenceWireRecord(value,['slot','fileName','attachment']),attachment=evidenceWireRecord(document.attachment,['id','media_type','byte_count','data'])
  const data=evidenceWireRecord(attachment.data,['base64'])
  if(typeof document.slot!=='string'||!['subject','controller','relationship'].includes(document.slot)||attachment.id!==document.slot||typeof document.fileName!=='string'||!document.fileName.trim()||document.fileName.length>180||typeof attachment.media_type!=='string'||!PendingSubjectEvidencePolicy.mediaTypes.some(type=>type===attachment.media_type)||typeof attachment.byte_count!=='number'||!Number.isSafeInteger(attachment.byte_count)||attachment.byte_count<1||attachment.byte_count>PendingSubjectEvidencePolicy.maxFileBytes||typeof data.base64!=='string'||data.base64.length>Math.ceil(PendingSubjectEvidencePolicy.maxFileBytes*4/3)+4)throw new TypeError('subject_registration_evidence_document_invalid')
  const bytes=Buffer.from(data.base64,'base64url')
  if(bytes.toString('base64url')!==data.base64||bytes.length!==attachment.byte_count)throw new TypeError('subject_registration_evidence_document_invalid')
  return {slot:document.slot as PendingSubjectEvidenceUploadDocument['slot'],fileName:document.fileName,mediaType:attachment.media_type,bytes:Uint8Array.from(bytes)}
 })
}

function collections(scope:DemoWorkspaceScope) {
  const validated=buildDemoWorkspaceScope(scope)
  if (validated.network!=='demo'||scope.key!==validated.key) throw new Error('demo_exchange_scope_invalid')
  const namespace=demoWorkspaceStorageNamespace(validated)
  return {cards:`${namespace}__demo-cards`,communications:`${namespace}__demo-communications`,answers:`${namespace}__demo-call-answers`}
}
function hash(value:string) {return createHash('sha256').update(value).digest('hex')}
function serviceCredential(value:string) {try{return createBffServiceBearerVerifier(value)}catch{throw new Error('demo_exchange_service_credential_required')}}
function isParticipant(event:PortalRtcCallEvent,participant:PortalDemoParticipant) {return participant.actorIdentifier===event.recipientActorIdentifier||(participant.actorIdentifier===event.callerActorIdentifier&&participant.professionalGroupReference===event.professionalGroupReference)}
function validateVerifiedPhone(value:unknown):void{
  if(value===undefined)return
  try{
    if(typeof value!=='string'||normalizeProfileIndexContact(ProfileIndexContactKind.Telephone,value)!==value)throw new TypeError('demo_exchange_request_invalid')
  }catch{throw new TypeError('demo_exchange_request_invalid')}
}
function sameCall(a:PortalRtcCallEvent,b:PortalRtcCallEvent) {return ['threadId','subjectIdentifier','professionalGroupReference','callerActorIdentifier','recipientActorIdentifier'].every(key=>a[key as keyof PortalRtcCallEvent]===b[key as keyof PortalRtcCallEvent])&&a.media.join(',')===b.media.join(',')&&JSON.stringify(a.context)===JSON.stringify(b.context)}
function eventFromCommunication(record:CommunicationRecord):PortalRtcCallEvent {
  const message=record.communication as unknown as {body:{data:Array<{resource:{meta:{claims:Record<string,unknown>}}}>}}
  return normalizePortalRtcCallEvent(JSON.parse(Buffer.from(String(message.body.data[0].resource.meta.claims[CommunicationClaim.ContentAttachmentData]),'base64').toString('utf8')))
}
function isCallRecord(record:CommunicationRecord){return typeof record.callId==='string'&&record.callId.length>0}
import type {OrganizationCatalogVaultOperation,OrganizationCatalogVaultSnapshot} from './organization-catalog-vault.js'
