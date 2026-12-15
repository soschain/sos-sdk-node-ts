import type {ServerProfileSealer} from 'sos-sdk-core-ts/profile-sealer'
import {createHash} from 'node:crypto'
import {TaskService,type TaskRecord,type TaskRepository,type ListTasksQuery} from 'tasks-core-node-ts'
import type {IVaultRepository} from 'sos-sdk-core-ts/vault-repository'
import {CommunicationClaim,canonicalClinicalSubjectReference} from 'fhir-data-utils-ts'
import {ServiceRequestClaim} from 'fhir-data-utils-ts/claims'
import {orchestrateEmergencyRequest,readEmergencyTriageTask,transitionEmergencyTriageTask,type EmergencyRequestInput,type EmergencyTriageAction} from 'sos-sdk-core-ts/care-emergency-alert-orchestration'
import {CommunicationCategoryCodes} from 'fhir-data-utils-ts'
import {createCommMsgExtendedDraft} from 'sos-sdk-core-ts/communication-message-draft'
import {buildSubjectCommunicationGroupReference} from 'sos-data-utils-ts/subject-communication-group'
import {AppointmentClaim,AppointmentStatus,EncounterClaim,EncounterHistoryClaim,EncounterStatusR5} from 'fhir-data-utils-ts/claims'
import {AppointmentResponseStatuses,buildAppointmentResponseResource} from 'sos-data-utils-ts/scheduling'
import {planPortalEncounterChange,type PortalEncounterSourceOutcome} from 'sos-data-utils-ts/portal-encounter-journey'
import {buildFlatClaimResourceEntry,type FlatClaimResourceEntry} from 'fhir-data-utils-ts/flat-claim-resource-graph'
import {TaskClaim} from 'sos-data-utils-ts/task-artifact-schema'
import type {TransactionalVaultRepository} from './transactional-vault.js'

export type PortalCareResourceType='Appointment'|'Encounter'|'EncounterHistory'|'Task'|'ServiceRequest'|'Communication'
/** Trusted adapter input. Public portals send intent; their BFF resolves flat entries and authority. */
export type PortalEncounterMutation=Readonly<{
  operationId:string;encounterReference:string;expectedRevision?:number;create?:FlatClaimResourceEntry
  relatedTask?:Readonly<{entry:FlatClaimResourceEntry;expectedRevision?:number}>
  status?:EncounterStatusR5;destination?:FlatClaimResourceEntry;sourceOutcome?:PortalEncounterSourceOutcome;destinationExpectedRevision?:number
}>
/** Existing appointment reminder windows used by the care and telephone workflows. */
export const defaultAppointmentReminderOffsetsMinutes = Object.freeze([43200, 10080, 1440, 60])

export type PortalCareStoredResource=Readonly<{
  id:string;scopeKey:string;subjectIdentifier:string;generationId:string;expiresAt:number
  entry:FlatClaimResourceEntry;revision:number;remindAt:string|null
  automaticReminderTimes?:readonly string[]
}>
export type PortalAppointmentNoticeEvent = 'offered' | 'time-changed'
export type PortalCareNotification=Readonly<{
  id:string;scopeKey:string;subjectIdentifier:string;generationId:string;expiresAt:number
  kind:'care';resourceReference:string;occurredAt:string;readAt?:string
  threadRecipient?:string;appointmentEvent?:PortalAppointmentNoticeEvent
  communication:ReturnType<typeof createCommMsgExtendedDraft>['message']
}>
export type PortalAppointmentAttendance=Readonly<{
  appointment:PortalCareStoredResource;confirmation?:FlatClaimResourceEntry;canConfirm?:true
  offerResponse?:FlatClaimResourceEntry;canRespondToOffer?:true;awaitingOfferResponse?:true
}>
type StoredAppointmentConfirmation=Pick<PortalCareStoredResource,'id'|'scopeKey'|'subjectIdentifier'|'generationId'|'expiresAt'>&Readonly<{
  appointmentRevision:number;recordedBy:string;entry:FlatClaimResourceEntry
}>
export type PortalAppointmentOfferDecision=Readonly<{
  appointmentReference:string;expectedRevision:number;decision:'accept'|'decline'
}>
type StoredAppointmentOfferResponse=StoredAppointmentConfirmation & Pick<PortalAppointmentOfferDecision,'decision'>

export type PortalCareSaveOptions=Readonly<{expectedRevision?:number;remindAt?:string|null}>
/** Trusted host intent; the optional planned Encounter is committed with the emergency graph. */
export type PortalEmergencyRequestInput=EmergencyRequestInput&Readonly<{plannedEncounter?:FlatClaimResourceEntry}>
/** The host resolves the current responder and optional escalation destination from its verified context. */
export type PortalEmergencyTriageMutation=Readonly<{
  operationId:string;taskReference:string;expectedRevision:number;action:EmergencyTriageAction;responderReference:string
  escalationOwnerReference?:string;encounterExpectedRevision?:number
}>
export type PortalCareThreadMessage=Readonly<{
  id:string;encounterReference:string;createdAt:string;text:string;direction:'incoming'|'outgoing';senderName:string
}>
export type PortalCareThread=Readonly<{canSend:boolean;messages:readonly PortalCareThreadMessage[]}>
type ThreadAccess=Readonly<{
  sealer():Promise<ServerProfileSealer>
  authorize(transaction:IVaultRepository,encounter:FlatClaimResourceEntry):Promise<Readonly<{
    author:string;recipient:string;senderName:string;canSend:boolean
  }>>
}>
type SealedThreadMessage=Readonly<{id:string;threadKey:string;createdAt:string;expiresAt:number;sealed:string}>
type OpenThreadMessage=Readonly<{communication:ReturnType<typeof createCommMsgExtendedDraft>['message'];senderName:string}>

export type PortalAppointmentOfferSelection=Readonly<{serviceReference:string;locationReference:string}>
export type PortalAppointmentOfferReplacement=Readonly<{appointmentReference:string;expectedRevision:number}>
export type PortalAppointmentOfferRequest=PortalAppointmentOfferSelection & Readonly<{
  slotReference:string;operationId:string;replacement?:PortalAppointmentOfferReplacement
}>
export type PortalAppointmentOfferSlot=Readonly<{reference:string;start:string;end:string}>
export type PortalAppointmentOffer=Readonly<{id:string;status:string}>
type AppointmentOfferPort=Readonly<{
  slots(selection:PortalAppointmentOfferSelection):Promise<readonly PortalAppointmentOfferSlot[]>
  propose(request:PortalAppointmentOfferRequest):Promise<PortalAppointmentOffer>
}>

export type PortalCareOperation=
  | Readonly<{kind:'search';resourceType:PortalCareResourceType}>
  | Readonly<{kind:'appointment-attendance'}>
  | Readonly<{kind:'appointment-offer-slots';selection:PortalAppointmentOfferSelection}>
  | Readonly<{kind:'propose-appointment-offer';request:PortalAppointmentOfferRequest}>
  | Readonly<{kind:'thread-messages';encounterReference:string}>
  | Readonly<{kind:'send-thread-message';encounterReference:string;operationId:string;text:string}>
  | Readonly<{kind:'save';entry:FlatClaimResourceEntry;mode:'create'|'update';options?:PortalCareSaveOptions}>
  | Readonly<{kind:'encounter';mutation:PortalEncounterMutation}>
  | Readonly<{kind:'emergency';request:PortalEmergencyRequestInput}>
  | Readonly<{kind:'emergency-triage';mutation:PortalEmergencyTriageMutation}>
  | Readonly<{kind:'notifications'}>
  | Readonly<{kind:'acknowledge';id:string}>
  | Readonly<{kind:'tick'}>
export type PortalCareOperationResult=
  | Readonly<{kind:'resources';resources:readonly PortalCareStoredResource[]}>
  | Readonly<{kind:'appointment-attendance';appointments:readonly PortalAppointmentAttendance[]}>
  | Readonly<{kind:'appointment-offer-slots';slots:readonly PortalAppointmentOfferSlot[]}>
  | Readonly<{kind:'appointment-offer';appointment:PortalAppointmentOffer}>
  | Readonly<{kind:'thread-messages';thread:PortalCareThread}>
  | Readonly<{kind:'thread-message';message:PortalCareThreadMessage}>
  | Readonly<{kind:'notifications';notifications:readonly PortalCareNotification[]}>
  | Readonly<{kind:'acknowledged'}>
  | Readonly<{kind:'tick';dispatched:number}>
export type PortalCareVaultOptions=Readonly<{
  store:TransactionalVaultRepository;scopeKey:string;subjectIdentifier:string;generationId:string
  actorIdentifier:string;recipientActorIdentifier:string;expiresAt:number;communicationsCollection:string
  appointmentReminderOffsetsMinutes?:readonly number[]
  /** The owning host authorizes the scheduling actor and resolves canonical slot capacity. */
  appointmentOffers?:AppointmentOfferPort
  /** Verified issuer for a server-side reservation transaction. */
  appointmentOfferIssuer?:string
  authorizeAppointmentConfirmation?:(transaction:IVaultRepository,appointment:FlatClaimResourceEntry)=>Promise<boolean>
  authorizeAppointmentOfferResponse?:(transaction:IVaultRepository,appointment:FlatClaimResourceEntry)=>Promise<boolean>
  readPendingAppointmentOffer?:(transaction:IVaultRepository,appointment:FlatClaimResourceEntry)=>Promise<boolean>
  /** The BFF derives authority from its verified session, selected subject and professional capabilities. */
  assertAccess:(transaction:IVaultRepository,action:'read'|'write',resourceType?:PortalCareResourceType)=>Promise<void>
  /** Optional provider/section boundary within an already authorized subject. */
  assertResourceAccess?:(transaction:IVaultRepository,action:'read'|'write',entry:FlatClaimResourceEntry)=>Promise<void>
  threadInboxRecipient?:string
  threadAccess?:ThreadAccess
  now?:()=>number
  /** Called before care writes, inside their transaction; the owning delivery port may enqueue one wake-up. */
  enqueueNotice?:(transaction:IVaultRepository,notice:PortalCareNotification)=>Promise<void>
}>

/**
 * Synthetic provider over the existing Confidential Storage port. It owns no database,
 * process-local authority, telephone channel or replacement task engine. TaskService is
 * the same task lifecycle implementation used by Chat/GW; its repository is adapted here.
 */
export function portalCareResourcesCollection(scopeKey:string):string{
  if(typeof scopeKey!=='string'||!scopeKey.trim())throw new TypeError('care_context_invalid')
  return `portal_care_${hash(scopeKey)}_resources`
}

export class PortalCareVaultProvider {
  readonly collectionNames:Readonly<{resources:string;tasks:string;communications:string}>
  private readonly options:PortalCareVaultOptions
  private readonly now:()=>number
  constructor(options:PortalCareVaultOptions){
    for(const value of [options.scopeKey,options.subjectIdentifier,options.generationId,options.actorIdentifier,options.recipientActorIdentifier,options.communicationsCollection])
      if(typeof value!=='string'||!value.trim())throw new TypeError('care_context_invalid')
    if(!Number.isFinite(options.expiresAt)||typeof options.assertAccess!=='function')throw new TypeError('care_context_invalid')
    if(options.appointmentReminderOffsetsMinutes?.some(offset=>!Number.isSafeInteger(offset)||offset<=0||offset>525600))
      throw new TypeError('care_appointment_reminder_offsets_invalid')
    this.options=options;this.now=options.now??Date.now
    const prefix=`portal_care_${hash(options.scopeKey)}`
    this.collectionNames=Object.freeze({resources:portalCareResourcesCollection(options.scopeKey),tasks:`${prefix}_tasks`,communications:options.communicationsCollection})
  }

  async search(resourceType:PortalCareResourceType):Promise<readonly PortalCareStoredResource[]>{
    assertResourceType(resourceType)
    return this.options.store.runTransaction(async transaction=>{
      await this.authorize(transaction,'read',resourceType)
      return (await this.resources(transaction)).filter(row=>row.entry.resourceType===resourceType)
    })
  }

  async readAppointmentOfferSlots(selection:PortalAppointmentOfferSelection){
    validateAppointmentOfferSelection(selection,false)
    if(!this.options.appointmentOffers)throw appointmentOfferForbidden()
    return this.options.appointmentOffers.slots(selection)
  }

  async proposeAppointmentOffer(request:PortalAppointmentOfferRequest){
    validateAppointmentOfferSelection(request,true)
    if(!this.options.appointmentOffers)throw appointmentOfferForbidden()
    return this.options.appointmentOffers.propose(request)
  }

  async appointmentsWithAttendance():Promise<readonly PortalAppointmentAttendance[]>{
    return this.options.store.runTransaction(async transaction=>{
      await this.authorize(transaction,'read','Appointment')
      const appointments=(await this.resources(transaction)).filter(row=>row.entry.resourceType==='Appointment')
      return Promise.all(appointments.map(async appointment=>{
        const reservation=attendanceReservation(appointment)
        if(!reservation)return {appointment}
        const record=await transaction.get<StoredAppointmentConfirmation>(this.appointmentConfirmationsCollection,reservation.id)
        const offer=await transaction.get<StoredAppointmentOfferResponse>(this.appointmentOfferResponsesCollection,offerResponseId(reservation.id))
        const offerResponse=appointment.entry.claims[AppointmentClaim.Status]!==AppointmentStatus.Pending&&offer&&this.owns(offer)?offer.entry:undefined
        const confirmation=record&&this.owns(record)?record.entry:undefined
        const canConfirm=!confirmation&&this.canConfirmAttendance(appointment)&&await this.options.authorizeAppointmentConfirmation?.(transaction,appointment.entry)===true
        const pending=this.isPendingOffer(appointment)
        const canRespondToOffer=pending&&await this.options.authorizeAppointmentOfferResponse?.(transaction,appointment.entry)===true
        const awaitingOfferResponse=pending&&(canRespondToOffer||await this.options.readPendingAppointmentOffer?.(transaction,appointment.entry)===true)
        return {appointment,...(confirmation?{confirmation}:{}),...(canConfirm?{canConfirm:true as const}:{}),
          ...(offerResponse?{offerResponse}:{}),...(canRespondToOffer?{canRespondToOffer:true as const}:{}),
          ...(awaitingOfferResponse?{awaitingOfferResponse:true as const}:{})}
      }))
    })
  }

  /** A controller records the selected subject's response for the booked slot. */
  async confirmAppointmentAttendance(input:Readonly<{appointmentReference:string;expectedRevision:number}>):Promise<FlatClaimResourceEntry>{
    const authorizeConfirmation=this.options.authorizeAppointmentConfirmation
    if(!authorizeConfirmation)throw appointmentConfirmationForbidden()
    if(!/^Appointment\/[a-zA-Z0-9._-]{1,128}$/u.test(input.appointmentReference)||!Number.isSafeInteger(input.expectedRevision)||input.expectedRevision<1)
      throw new TypeError('care_appointment_confirmation_invalid')
    return this.options.store.runTransaction(async transaction=>{
      await this.authorize(transaction,'write','Appointment')
      await this.authorize(transaction,'read','Appointment')
      const appointment=(await this.resources(transaction)).find(row=>row.entry.reference===input.appointmentReference)
      if(!appointment)throw new Error('care_resource_not_found')
      await this.options.assertResourceAccess?.(transaction,'write',appointment.entry)
      const reservation=attendanceReservation(appointment)
      if(!reservation)throw new Error('care_appointment_state_conflict')
      if(!await authorizeConfirmation(transaction,appointment.entry))throw appointmentConfirmationForbidden()
      const existing=await transaction.get<StoredAppointmentConfirmation>(this.appointmentConfirmationsCollection,reservation.id)
      if(existing&&this.owns(existing)&&(existing.appointmentRevision===input.expectedRevision||appointment.revision===input.expectedRevision))return existing.entry
      if(appointment.revision!==input.expectedRevision)throw new Error('care_revision_conflict')
      if(!this.canConfirmAttendance(appointment))throw new Error('care_appointment_state_conflict')
      const {scopeKey,subjectIdentifier,generationId,expiresAt,actorIdentifier}=this.options
      const response=buildAppointmentResponseResource({id:reservation.id,appointmentReference:appointment.entry.reference,
        actorReference:canonicalClinicalSubjectReference(subjectIdentifier).replace(/^urn:uuid:/u,'Patient/'),participantStatus:AppointmentResponseStatuses.Accepted,respondedAt:new Date(this.now()).toISOString()})
      const entry=buildFlatClaimResourceEntry({entryId:response.id,resourceType:response.resourceType,claims:response.meta.claims as Record<string,string>})
      const saved:StoredAppointmentConfirmation={id:entry.entryId,scopeKey,subjectIdentifier,generationId,expiresAt,
        appointmentRevision:appointment.revision,recordedBy:actorIdentifier,entry}
      const notice={...this.notice(appointment,entry.entryId,'Attendance confirmed',reservation.organization),threadRecipient:reservation.organization}
      await this.options.enqueueNotice?.(transaction,notice)
      await transaction.put(this.appointmentConfirmationsCollection,saved)
      await transaction.put(this.collectionNames.communications,notice)
      return entry
    })
  }

  /** Records the donor's decision alongside, and independently from, later attendance. */
  async respondToAppointmentOffer(input:PortalAppointmentOfferDecision){
    const authorizeResponse=this.options.authorizeAppointmentOfferResponse
    if(!authorizeResponse)throw appointmentOfferForbidden()
    if(!input||!/^Appointment\/[a-zA-Z0-9._-]{1,128}$/u.test(input.appointmentReference)
      ||!Number.isSafeInteger(input.expectedRevision)||input.expectedRevision<1
      ||(input.decision!=='accept'&&input.decision!=='decline'))throw new TypeError('care_appointment_offer_invalid')
    return this.options.store.runTransaction(async transaction=>{
      await this.authorize(transaction,'write','Appointment')
      await this.authorize(transaction,'read','Appointment')
      const appointment=(await this.resources(transaction)).find(row=>row.entry.reference===input.appointmentReference)
      if(!appointment)throw new Error('care_resource_not_found')
      await this.options.assertResourceAccess?.(transaction,'write',appointment.entry)
      const reservation=attendanceReservation(appointment)
      if(!reservation)throw new Error('care_appointment_state_conflict')
      const latestId=offerResponseId(reservation.id)
      const existing=await transaction.get<StoredAppointmentOfferResponse>(this.appointmentOfferResponsesCollection,latestId)
      // The same place and time can be proposed again on a later revision.
      if(appointment.entry.claims[AppointmentClaim.Status]!==AppointmentStatus.Pending&&existing&&this.owns(existing)){
        if(existing.decision!==input.decision)throw new Error('care_appointment_state_conflict')
        if(existing.appointmentRevision!==input.expectedRevision&&appointment.revision!==input.expectedRevision)throw new Error('care_revision_conflict')
        return {appointment,response:existing.entry}
      }
      if(appointment.revision!==input.expectedRevision)throw new Error('care_revision_conflict')
      if(!this.isPendingOffer(appointment))throw new Error('care_appointment_state_conflict')
      if(!await authorizeResponse(transaction,appointment.entry))throw appointmentOfferForbidden()
      const id=offerResponseRevisionId(latestId,appointment.revision)
      const accepted=input.decision==='accept'
      const entry=this.normalize({...appointment.entry,claims:{...appointment.entry.claims,
        [AppointmentClaim.Status]:accepted?AppointmentStatus.Booked:AppointmentStatus.Cancelled}})
      await this.options.assertResourceAccess?.(transaction,'write',entry)
      const {scopeKey,subjectIdentifier,generationId,expiresAt,actorIdentifier}=this.options
      const response=buildAppointmentResponseResource({id,appointmentReference:entry.reference,
        actorReference:canonicalClinicalSubjectReference(subjectIdentifier).replace(/^urn:uuid:/u,'Patient/'),
        participantStatus:accepted?AppointmentResponseStatuses.Accepted:AppointmentResponseStatuses.Declined,
        respondedAt:new Date(this.now()).toISOString()})
      const responseEntry=buildFlatClaimResourceEntry({entryId:response.id,resourceType:response.resourceType,claims:response.meta.claims as Record<string,string>})
      const saved:StoredAppointmentOfferResponse={id,scopeKey,subjectIdentifier,generationId,expiresAt,decision:input.decision,
        appointmentRevision:appointment.revision,recordedBy:actorIdentifier,entry:responseEntry}
      const record={...this.record(entry,appointment.revision+1,null),automaticReminderTimes:this.appointmentReminderTimes(entry,{})}
      const notice={...this.notice(record,id,accepted?'Appointment offer accepted':'Appointment offer declined',reservation.organization),
        threadRecipient:reservation.organization}
      await this.persistChange(transaction,record,notice)
      if(existing?.entry.entryId===latestId&&this.owns(existing)){
        await transaction.put(this.appointmentOfferResponsesCollection,{...existing,id:offerResponseRevisionId(latestId,existing.appointmentRevision)})
      }
      await transaction.put(this.appointmentOfferResponsesCollection,[saved,{...saved,id:latestId}])
      return {appointment:record,response:responseEntry}
    })
  }

  private isPendingOffer(appointment:PortalCareStoredResource){
    return appointment.entry.claims[AppointmentClaim.Status]===AppointmentStatus.Pending
      &&Date.parse(appointment.entry.claims[AppointmentClaim.Start])>this.now()
  }

  private get appointmentOfferResponsesCollection(){return `${this.collectionNames.resources}_appointment_offer_responses`}

  private get appointmentConfirmationsCollection(){return `${this.collectionNames.resources}_appointment_responses`}
  private canConfirmAttendance(appointment:PortalCareStoredResource){
    return appointment.entry.claims[AppointmentClaim.Status]===AppointmentStatus.Booked
      &&Date.parse(appointment.entry.claims[AppointmentClaim.Start])>this.now()
  }

  /** Trusted BFF fixtures are atomic and never overwrite later user edits or emit delivery claims. */
  async seed(entries:readonly FlatClaimResourceEntry[]):Promise<void>{
    const normalized=entries.map(entry=>this.normalize(entry))
    if(normalized.some(entry=>entry.resourceType==='ServiceRequest'||entry.resourceType==='Communication'))throw new TypeError('care_emergency_write_requires_transaction')
    await this.options.store.runTransaction(async transaction=>{
      await this.authorize(transaction,'read')
      const existing=await this.resources(transaction),jobs=await this.taskRepository(transaction)
      const engine=this.taskService(jobs),created:PortalCareStoredResource[]=[]
      for(const entry of normalized){
        if(existing.some(row=>row.entry.reference===entry.reference))continue
        const record=this.record(entry,1,this.reminderDate(entry,{}))
        await this.replaceReminder(engine,jobs,record)
        created.push(record)
      }
      for(const record of created)await transaction.put(this.collectionNames.resources,record)
      await jobs.flush()
    })
  }

  async save(raw:FlatClaimResourceEntry,mode:'create'|'update',options:PortalCareSaveOptions={}):Promise<PortalCareStoredResource>{
    const entry=this.normalize(raw)
    if(entry.resourceType==='EncounterHistory')throw new TypeError('care_history_write_requires_encounter_transaction')
    if(entry.resourceType==='ServiceRequest'||entry.resourceType==='Communication'||isEmergencyTriage(entry))throw new TypeError('care_emergency_write_requires_transaction')
    if(mode!=='create'&&mode!=='update')throw new TypeError('care_mutation_invalid')
    const remindAt=this.reminderDate(entry,options)
    const automaticReminderTimes=this.appointmentReminderTimes(entry,options)
    return this.options.store.runTransaction(async transaction=>{
      await this.authorize(transaction,'write',entry.resourceType as PortalCareResourceType)
      await this.options.assertResourceAccess?.(transaction,'write',entry)
      const id=this.resourceId(entry),previous=await transaction.get<PortalCareStoredResource>(this.collectionNames.resources,id)
      if(previous&&this.owns(previous))await this.options.assertResourceAccess?.(transaction,'write',previous.entry)
      if(previous&&this.owns(previous)&&isEmergencyTriage(previous.entry))throw new TypeError('care_emergency_write_requires_transaction')
      if(previous&&this.owns(previous)&&equal(previous.entry,entry)&&previous.remindAt===remindAt
        &&(previous.automaticReminderTimes??[]).join()===automaticReminderTimes.join())return previous
      if(mode==='create'&&previous)throw new Error('care_resource_conflict')
      if(mode==='update'&&(!previous||!this.owns(previous)))throw new Error('care_resource_not_found')
      if(options.expectedRevision!==undefined&&previous?.revision!==options.expectedRevision)throw new Error('care_revision_conflict')
      const record={...this.record(entry,(previous?.revision??0)+1,remindAt),
        ...(automaticReminderTimes.length?{automaticReminderTimes}:{})}
      const appointmentEvent=this.appointmentNoticeEvent(record,previous)
      const text=appointmentEvent==='offered'?'Appointment offered':appointmentEvent==='time-changed'?'New appointment time proposed'
        :`${entry.resourceType} ${mode==='create'?'created':'updated'}`
      const notice=this.notice(record,`${record.id}-${record.revision}`,text)
      await this.persistChange(transaction,record,appointmentEvent?{...notice,appointmentEvent}:notice)
      return record
    })
  }

  /** One transaction owns the request, triage, optional message/planned Encounter and retry receipt. */
  async requestEmergency(input:PortalEmergencyRequestInput):Promise<readonly PortalCareStoredResource[]>{
    const planned=input.plannedEncounter===undefined?undefined:this.normalizePlannedEncounter(input.plannedEncounter,input.plannedEncounter.reference)
    if(planned&&(planned.claims[EncounterClaim.ServiceType]!==input.intake.targetServiceReference
      ||input.encounterReference!==undefined&&input.encounterReference!==planned.reference))throw new TypeError('care_emergency_encounter_mismatch')
    const plan=orchestrateEmergencyRequest({...input,...(planned?{encounterReference:planned.reference}:{})})
    const entries=[plan.serviceRequestEntry,plan.triageTaskEntry,...(plan.communicationEntry?[plan.communicationEntry]:[]),...(planned?[planned]:[])].map(entry=>this.normalize(entry))
    // These four coordinates are generated from the host's retry clock. All clinical
    // intent, including caller-owned Encounter periods, remains in the fingerprint.
    const semanticPlan={...plan,intake:{...plan.intake,receivedAt:undefined},
      serviceRequestEntry:withoutClockClaim(plan.serviceRequestEntry,ServiceRequestClaim.AuthoredOn),
      triageTaskEntry:withoutClockClaim(plan.triageTaskEntry,TaskClaim.AuthoredOn),
      ...(plan.communicationEntry?{communicationEntry:withoutClockClaim(plan.communicationEntry,CommunicationClaim.Sent)}:{})}
    const fingerprint=hash(JSON.stringify({actor:this.options.actorIdentifier,plan:semanticPlan,plannedEncounter:planned}))
    const receipts=`${this.collectionNames.resources}_operations`
    const id=hash([this.options.scopeKey,this.options.generationId,this.options.subjectIdentifier,'emergency',plan.intake.idempotencyKey].join('\0'))
    return this.options.store.runTransaction(async transaction=>{
      for(const entry of entries){
        await this.authorize(transaction,'write',resourceTypeOf(entry.reference))
        await this.options.assertResourceAccess?.(transaction,'write',entry)
        await this.authorize(transaction,'read',resourceTypeOf(entry.reference))
        await this.options.assertResourceAccess?.(transaction,'read',entry)
      }
      const receipt=await transaction.get<{id:string;fingerprint:string}>(receipts,id)
      if(receipt){
        if(receipt.fingerprint!==fingerprint)throw new Error('care_emergency_idempotency_conflict')
        const records:PortalCareStoredResource[]=[]
        for(const entry of entries){
          const record=await transaction.get<PortalCareStoredResource>(this.collectionNames.resources,this.resourceId(entry))
          if(!record||!this.owns(record)||record.entry.reference!==entry.reference)throw new Error('care_emergency_receipt_incomplete')
          this.normalize(record.entry)
          await this.options.assertResourceAccess?.(transaction,'read',record.entry)
          records.push(record)
        }
        return records
      }
      const encounterReference=plan.serviceRequestEntry.claims[ServiceRequestClaim.Encounter]
      if(encounterReference&&!planned){
        await this.authorize(transaction,'read','Encounter')
        const encounter=(await this.resources(transaction)).find(row=>row.entry.reference===encounterReference&&row.entry.resourceType==='Encounter')
        if(!encounter)throw new Error('care_emergency_encounter_not_found')
      }
      for(const entry of entries)if(await transaction.get(this.collectionNames.resources,this.resourceId(entry)))throw new Error('care_resource_conflict')
      const records=entries.map(entry=>this.record(entry,1,null))
      const notice=this.notice(records[0],hash(`emergency-notice\0${id}`),'Emergency assistance requested')
      await this.options.enqueueNotice?.(transaction,notice)
      for(const record of records)await transaction.put(this.collectionNames.resources,record)
      await transaction.put(this.collectionNames.communications,notice)
      await transaction.put(receipts,{id,fingerprint,scopeKey:this.options.scopeKey,generationId:this.options.generationId,
        subjectIdentifier:this.options.subjectIdentifier,expiresAt:this.options.expiresAt})
      return records
    })
  }

  /** Core triage and an existing linked Encounter share one atomic operation and retry receipt. */
  async transitionEmergencyTriage(mutation:PortalEmergencyTriageMutation):Promise<readonly PortalCareStoredResource[]>{
    const keys=['operationId','taskReference','expectedRevision','action','responderReference','escalationOwnerReference','encounterExpectedRevision']
    if(!mutation||typeof mutation!=='object'||Array.isArray(mutation)||Object.keys(mutation).some(key=>!keys.includes(key))
      ||typeof mutation.operationId!=='string'||!/^[A-Za-z0-9._-]{1,96}$/u.test(mutation.operationId)
      ||typeof mutation.taskReference!=='string'||!/^Task\/[A-Za-z0-9._-]{1,128}$/u.test(mutation.taskReference)
      ||!Number.isInteger(mutation.expectedRevision)||mutation.expectedRevision<1)throw new TypeError('care_emergency_triage_mutation_invalid')
    const fingerprint=hash(JSON.stringify({actor:this.options.actorIdentifier,mutation}))
    const receipts=`${this.collectionNames.resources}_operations`
    const id=hash([this.options.scopeKey,this.options.generationId,this.options.subjectIdentifier,'emergency-triage',mutation.operationId].join('\0'))
    await this.options.store.runTransaction(async transaction=>{
      await this.authorize(transaction,'write','Task')
      const rows=await this.resources(transaction),previous=rows.find(row=>row.entry.reference===mutation.taskReference)
      if(!previous||!isEmergencyTriage(previous.entry))throw new Error('care_emergency_triage_not_found')
      await this.options.assertResourceAccess?.(transaction,'write',previous.entry)
      const current=readEmergencyTriageTask(this.normalize(previous.entry))
      await this.authorize(transaction,'read','ServiceRequest')
      const request=rows.find(row=>row.entry.reference===current.focusReference&&row.entry.resourceType==='ServiceRequest')
      if(!request)throw new Error('care_emergency_request_not_found')
      this.normalize(request.entry)
      if(mutation.action!=='acknowledge'&&current.ownerReference!==mutation.responderReference
        ||mutation.action==='acknowledge'&&!current.ownerReference.startsWith('Group/')&&current.ownerReference!==mutation.responderReference)throw new Error('care_emergency_responder_owner_required')
      const receipt=await transaction.get<{id:string;fingerprint:string}>(receipts,id)
      if(receipt){if(receipt.fingerprint!==fingerprint)throw new Error('care_emergency_idempotency_conflict');return}
      if(previous.revision!==mutation.expectedRevision)throw new Error('care_revision_conflict')
      if(mutation.action==='acknowledge'&&!current.ownerReference.startsWith('Group/'))throw new Error('care_emergency_triage_group_owner_required')
      const at=new Date(this.now()).toISOString()
      const entries:FlatClaimResourceEntry[]=[this.normalize(transitionEmergencyTriageTask({taskEntry:previous.entry,action:mutation.action,
        responderReference:mutation.responderReference,escalationOwnerReference:mutation.escalationOwnerReference,occurredAt:at}))]
      const encounterReference=request.entry.claims[ServiceRequestClaim.Encounter]
      if(encounterReference&&(mutation.action==='start'||mutation.action==='complete')){
        const encounter=rows.find(row=>row.entry.reference===encounterReference&&row.entry.resourceType==='Encounter')
        if(!encounter)throw new Error('care_emergency_encounter_not_found')
        if(!Number.isInteger(mutation.encounterExpectedRevision)||encounter.revision!==mutation.encounterExpectedRevision)throw new Error('care_revision_conflict')
        await this.authorize(transaction,'write','Encounter')
        await this.options.assertResourceAccess?.(transaction,'write',encounter.entry)
        const status=mutation.action==='start'?EncounterStatusR5.InProgress:EncounterStatusR5.Completed
        if(encounter.entry.claims[EncounterClaim.Status]!==status)entries.push(...planPortalEncounterChange({
          subjectIdentifier:this.options.subjectIdentifier,source:encounter.entry,occurredAt:at,historyId:`${mutation.operationId}-triage`,status,
        }))
      }
      for(const entry of entries){await this.authorize(transaction,'write',resourceTypeOf(entry.reference));await this.options.assertResourceAccess?.(transaction,'write',entry)}
      const jobs=await this.taskRepository(transaction),engine=this.taskService(jobs),records:PortalCareStoredResource[]=[]
      for(const raw of entries){
        const entry=this.normalize(raw),old=rows.find(row=>row.entry.reference===entry.reference)
        if(entry.resourceType==='EncounterHistory'&&(old||await transaction.get(this.collectionNames.resources,this.resourceId(entry))))throw new Error('encounter_history_immutable')
        const record=this.record(entry,(old?.revision??0)+1,this.reminderDate(entry,{remindAt:old?.remindAt??null}))
        if(entry.resourceType==='Task'||entry.resourceType==='Encounter')await this.replaceReminder(engine,jobs,record)
        records.push(record)
      }
      const notice=this.notice(records[0],hash(`emergency-triage-notice\0${id}`),'Emergency triage updated')
      await this.options.enqueueNotice?.(transaction,notice)
      for(const record of records)await transaction.put(this.collectionNames.resources,record)
      await transaction.put(this.collectionNames.communications,notice)
      await jobs.flush()
      await transaction.put(receipts,{id,fingerprint,scopeKey:this.options.scopeKey,generationId:this.options.generationId,
        subjectIdentifier:this.options.subjectIdentifier,expiresAt:this.options.expiresAt})
    })
    return this.search('Task')
  }

  /** One transaction owns the stages, immutable milestones, notification and retry receipt. */
  async mutateEncounter(mutation:PortalEncounterMutation):Promise<readonly PortalCareStoredResource[]>{
    const keys=['operationId','encounterReference','expectedRevision','create','status','destination','sourceOutcome','destinationExpectedRevision','relatedTask']
    if(!mutation||Object.keys(mutation).some(key=>!keys.includes(key))
      ||typeof mutation.operationId!=='string'||typeof mutation.encounterReference!=='string'
      ||!/^[A-Za-z0-9._-]{1,96}$/u.test(mutation.operationId||'')
      ||!/^Encounter\/[A-Za-z0-9._-]{1,128}$/u.test(mutation.encounterReference||''))throw new TypeError('encounter_mutation_invalid')
    const fingerprint=hash(JSON.stringify({actor:this.options.actorIdentifier,mutation}))
    const receipts=`${this.collectionNames.resources}_operations`
    const id=hash([this.options.scopeKey,this.options.generationId,this.options.subjectIdentifier,mutation.operationId].join('\0'))
    await this.options.store.runTransaction(async transaction=>{
      await this.authorize(transaction,'write','Encounter')
      const receipt=await transaction.get<{id:string;fingerprint:string}>(receipts,id)
      if(receipt){if(receipt.fingerprint!==fingerprint)throw new Error('encounter_idempotency_conflict');return}
      const rows=await this.resources(transaction)
      const previous=rows.find(row=>row.entry.reference===mutation.encounterReference)
      let entries:readonly FlatClaimResourceEntry[]
      const at=new Date(this.now()).toISOString()
      if(mutation.create){
        const created=this.normalizePlannedEncounter(mutation.create,mutation.encounterReference)
        if(mutation.expectedRevision!==undefined||mutation.destination||mutation.status||mutation.sourceOutcome)throw new TypeError('encounter_mutation_invalid')
        if(previous||await transaction.get(this.collectionNames.resources,this.resourceId(created)))throw new Error('care_resource_conflict')
        entries=[created]
      }else{
        if(!previous)throw new Error('care_resource_not_found')
        if(!Number.isInteger(mutation.expectedRevision)||mutation.expectedRevision!==previous.revision)throw new Error('care_revision_conflict')
        let destination:FlatClaimResourceEntry|undefined
        if(mutation.destination){
          destination=this.normalize(mutation.destination)
          const existing=rows.find(row=>row.entry.reference===destination!.reference)
          if(existing){
            if(existing.revision!==mutation.destinationExpectedRevision)throw new Error('care_revision_conflict')
            destination=existing.entry
          }else{
            if(await transaction.get(this.collectionNames.resources,this.resourceId(destination)))throw new Error('care_resource_conflict')
            if(destination.claims[EncounterClaim.Status]!==EncounterStatusR5.Planned)throw new TypeError('encounter_destination_invalid')
          }
        }
        entries=planPortalEncounterChange({subjectIdentifier:this.options.subjectIdentifier,source:previous.entry,occurredAt:at,
          historyId:`${mutation.operationId}-source`,status:mutation.status,destination,sourceOutcome:mutation.sourceOutcome,
          destinationHistoryId:`${mutation.operationId}-destination`,
        })
      }
      if(mutation.relatedTask){
        const companion=mutation.relatedTask
        if(typeof companion!=='object'||Object.keys(companion).some(key=>!['entry','expectedRevision'].includes(key)))throw new TypeError('encounter_task_invalid')
        await this.authorize(transaction,'write','Task')
        const task=this.normalize(companion.entry)
        const source=entries.find(entry=>entry.reference===mutation.encounterReference)!
        if(task.resourceType!=='Task'||task.claims[TaskClaim.BasedOn]!==mutation.encounterReference||task.claims[TaskClaim.Focus]!==source.claims[EncounterClaim.ServiceType])throw new TypeError('encounter_task_invalid')
        const previousTask=rows.find(row=>row.entry.reference===task.reference)
        if(companion.expectedRevision===undefined){if(previousTask||await transaction.get(this.collectionNames.resources,this.resourceId(task)))throw new Error('care_resource_conflict')}
        else if(!Number.isInteger(companion.expectedRevision)||companion.expectedRevision<1||previousTask?.revision!==companion.expectedRevision)throw new Error('care_revision_conflict')
        entries=[...entries,task]
      }
      for(const entry of entries)await this.options.assertResourceAccess?.(transaction,'write',entry)
      const jobs=await this.taskRepository(transaction),engine=this.taskService(jobs)
      const records:PortalCareStoredResource[]=[]
      for(const raw of entries){
        const entry=this.normalize(raw),old=rows.find(row=>row.entry.reference===entry.reference)
        if(entry.resourceType==='EncounterHistory'&&(old||await transaction.get(this.collectionNames.resources,this.resourceId(entry))))throw new Error('encounter_history_immutable')
        const record=this.record(entry,(old?.revision??0)+1,this.reminderDate(entry,{remindAt:old?.remindAt??null}))
        if(entry.resourceType==='Encounter'||entry.resourceType==='Task')await this.replaceReminder(engine,jobs,record)
        records.push(record)
      }
      const changed=records.find(record=>record.entry.reference===mutation.encounterReference)!
      const notice=this.notice(changed,hash(`encounter-notice\0${id}`),'Encounter journey updated')
      const taskRecord=records.find(record=>record.entry.resourceType==='Task')
      const taskNotice=taskRecord?this.notice(taskRecord,hash(`encounter-task-notice\0${id}`),'Assistance task updated'):undefined
      await this.options.enqueueNotice?.(transaction,notice)
      for(const record of records)await transaction.put(this.collectionNames.resources,record)
      await transaction.put(this.collectionNames.communications,notice)
      if(taskNotice)await transaction.put(this.collectionNames.communications,taskNotice)
      await jobs.flush()
      await transaction.put(receipts,{id,fingerprint,scopeKey:this.options.scopeKey,generationId:this.options.generationId,
        subjectIdentifier:this.options.subjectIdentifier,expiresAt:this.options.expiresAt})
    })
    return [...await this.search('Encounter'),...await this.search('EncounterHistory')]
  }

  /** Read the encounter only through its recognized assignment and scope. */
  async readThreadMessages(encounterReference:string):Promise<PortalCareThread>{
    return this.options.store.runTransaction(async transaction=>{
      const context=await this.threadContext(transaction,encounterReference)
      const rows=await transaction.query<SealedThreadMessage>(this.threadCollection,{where:[{attribute:'threadKey',equals:context.threadKey}]})
      const messages=await Promise.all(rows.filter(row=>row.threadKey===context.threadKey&&row.expiresAt>this.now())
        .sort((a,b)=>b.createdAt.localeCompare(a.createdAt)||b.id.localeCompare(a.id)).slice(0,100)
        .map(async row=>this.threadMessage(row,context,await this.openThreadMessage(row,context))))
      return {canSend:context.canSend,messages}
    })
  }

  async sendThreadMessage(input:Readonly<{encounterReference:string;operationId:string;text:string}>):Promise<PortalCareThreadMessage>{
    const text=typeof input.text==='string'?input.text.trim():''
    if(!text||text.length>2000||typeof input.operationId!=='string'||!/^[a-zA-Z0-9_-]{16,128}$/u.test(input.operationId))
      throw new TypeError('care_thread_message_invalid')
    return this.options.store.runTransaction(async transaction=>{
      const context=await this.threadContext(transaction,input.encounterReference)
      if(!context.canSend)throw Object.assign(new Error('care_thread_send_forbidden'),{status:403})
      const id=hash(JSON.stringify([context.threadKey,context.author,input.operationId]))
      const prior=await transaction.get<SealedThreadMessage>(this.threadCollection,id)
      if(prior){
        const message=this.threadMessage(prior,context,await this.openThreadMessage(prior,context))
        if(message.text!==text)throw Object.assign(new Error('care_thread_message_conflict'),{status:409})
        return message
      }
      const createdAt=new Date(this.now()).toISOString()
      const {message:communication}=createCommMsgExtendedDraft({
        messageId:id,thid:context.threadKey,subject:canonicalClinicalSubjectReference(this.options.subjectIdentifier),
        sender:context.author,recipient:context.recipient,createdAt,sent:createdAt,
        claims:{[CommunicationClaim.About]:input.encounterReference,[CommunicationClaim.ContentString]:text},
      })
      const value={communication,senderName:context.senderName}
      const row={id,threadKey:context.threadKey,createdAt,expiresAt:context.expiresAt,
        sealed:await context.sealer.seal(JSON.stringify(value),JSON.stringify([context.threadKey,id]))}
      const notice:PortalCareNotification={
        id,kind:'care',scopeKey:this.options.scopeKey,subjectIdentifier:this.options.subjectIdentifier,generationId:this.options.generationId,
        expiresAt:row.expiresAt,resourceReference:input.encounterReference,occurredAt:createdAt,threadRecipient:context.recipient,
        communication:createCommMsgExtendedDraft({messageId:id,thid:context.threadKey,subject:this.options.subjectIdentifier,
          createdAt,sent:createdAt,claims:{[CommunicationClaim.About]:input.encounterReference}}).message,
      }
      await this.options.enqueueNotice?.(transaction,notice)
      await transaction.put(this.threadCollection,row)
      await transaction.put(this.collectionNames.communications,notice)
      return this.threadMessage(row,context,value)
    })
  }

  private get threadCollection(){return `${this.collectionNames.communications}_threads`}

  private async threadContext(transaction:IVaultRepository,encounterReference:string){
    if(typeof encounterReference!=='string'||!/^Encounter\/[a-zA-Z0-9._-]{1,128}$/u.test(encounterReference))
      throw new TypeError('care_thread_reference_invalid')
    await this.authorize(transaction,'read','Encounter')
    const access=this.options.threadAccess
    if(!access)throw Object.assign(new Error('care_thread_forbidden'),{status:403})
    const id=hash([this.options.scopeKey,this.options.generationId,this.options.subjectIdentifier,encounterReference].join('\0'))
    const row=await transaction.get<PortalCareStoredResource>(this.collectionNames.resources,id)
    if(!row||!this.owns(row)||row.expiresAt<=this.now()||row.entry.reference!==encounterReference
      ||row.entry.resourceType!=='Encounter'||!row.entry.claims[EncounterClaim.ActualPeriodStart])
      throw new Error('care_thread_not_found')
    await this.options.assertResourceAccess?.(transaction,'read',row.entry)
    const authorized=await access.authorize(transaction,row.entry)
    return {...authorized,encounterReference,expiresAt:row.expiresAt,threadKey:id,sealer:await access.sealer(),
      canSend:authorized.canSend&&!terminal(row.entry)&&row.entry.claims[EncounterClaim.Status]!==EncounterStatusR5.Discharged}
  }

  private async openThreadMessage(row:SealedThreadMessage,context:{threadKey:string;sealer:ServerProfileSealer}):Promise<OpenThreadMessage>{
    return JSON.parse(await context.sealer.unseal(row.sealed,JSON.stringify([context.threadKey,row.id]))) as OpenThreadMessage
  }

  private threadMessage(row:SealedThreadMessage,context:{encounterReference:string;author:string},value:OpenThreadMessage):PortalCareThreadMessage{
    const claims=value.communication.body.data[0]?.resource.meta.claims
    const text=claims?.[CommunicationClaim.ContentString]
    if(typeof text!=='string'||claims?.[CommunicationClaim.About]!==context.encounterReference)
      throw new Error('care_thread_integrity_error')
    return {id:row.id,encounterReference:context.encounterReference,createdAt:row.createdAt,text,
      direction:claims[CommunicationClaim.Sender]===context.author?'outgoing':'incoming',senderName:value.senderName}
  }

  async notifications():Promise<readonly PortalCareNotification[]>{
    return this.options.store.runTransaction(async transaction=>{
      await this.authorize(transaction,'read')
      const rows=await transaction.query<PortalCareNotification>(this.collectionNames.communications,{where:[{attribute:'subjectIdentifier',equals:this.options.subjectIdentifier},{attribute:'kind',equals:'care'}]})
      const references=new Set((await this.resources(transaction)).map(row=>row.entry.reference))
      const visible:PortalCareNotification[]=[]
      for(const row of rows){
        if(this.owns(row)&&(!row.threadRecipient||row.threadRecipient===this.options.threadInboxRecipient)
          &&references.has(row.resourceReference)&&await this.canRead(transaction,resourceTypeOf(row.resourceReference)))visible.push(row)
      }
      return visible.sort((a,b)=>a.occurredAt.localeCompare(b.occurredAt))
    })
  }

  async acknowledge(id:string):Promise<void>{
    if(typeof id!=='string'||!/^[a-zA-Z0-9_-]{1,160}$/u.test(id))throw new TypeError('care_notification_id_invalid')
    await this.options.store.runTransaction(async transaction=>{
      await this.authorize(transaction,'read')
      const notice=await transaction.get<PortalCareNotification>(this.collectionNames.communications,id)
      if(!notice||!this.owns(notice)||notice.threadRecipient&&notice.threadRecipient!==this.options.threadInboxRecipient)throw new Error('care_notification_not_found')
      await this.authorize(transaction,'read',resourceTypeOf(notice.resourceReference))
      if(!notice.readAt)await transaction.put(this.collectionNames.communications,{...notice,readAt:new Date(this.now()).toISOString()})
    })
  }

  /** Request polling and an external worker may both tick; each claim is committed once. No in-process timers. */
  async dispatchDue():Promise<number>{
    const candidates=await this.options.store.runTransaction(async transaction=>{
      await this.authorize(transaction,'read')
      return (await this.taskRepository(transaction)).list({status:'scheduled'})
    })
    let delivered=0
    for(const candidate of candidates){
      if(Date.parse(candidate.scheduledFor??'')>this.now())continue
      delivered+=await this.options.store.runTransaction(async transaction=>{
        await this.authorize(transaction,'read')
        const rows=await this.resources(transaction),jobs=await this.taskRepository(transaction),engine=this.taskService(jobs)
        const task=await engine.getTask(candidate.id)
        if(!task||task.status!=='scheduled'||Date.parse(task.scheduledFor??'')>this.now())return 0
        const record=rows.find(row=>row.entry.reference===task.metadata.focus)
        if(record&&!await this.canRead(transaction,record.entry.resourceType as PortalCareResourceType))return 0
        if(!record||String(record.revision)!==task.metadata['resource-revision']||terminal(record.entry)
          ||!Number.isFinite(Date.parse(task.scheduledFor??''))||(task.dueAt!==undefined&&Date.parse(task.dueAt)<this.now())){
          await engine.closeTask({taskId:task.id,status:'cancelled',reason:'care-reminder-obsolete'})
          await jobs.flush();return 0
        }
        const notice=this.notice(record,`${task.id}-due`,`${record.entry.resourceType} reminder`)
        await engine.closeTask({taskId:task.id,status:'completed',reason:'care-reminder-recorded'})
        await this.options.enqueueNotice?.(transaction,notice)
        await transaction.put(this.collectionNames.communications,notice)
        await jobs.flush()
        return 1
      })
    }
    return delivered
  }

  private async authorize(transaction:IVaultRepository,action:'read'|'write',resourceType?:PortalCareResourceType){
    if(this.now()>=this.options.expiresAt)throw new Error('care_context_expired')
    await this.options.assertAccess(transaction,action,resourceType)
  }
  private async canRead(transaction:IVaultRepository,resourceType:PortalCareResourceType){
    try{await this.authorize(transaction,'read',resourceType);return true}
    catch(error){if(error&&typeof error==='object'&&'status' in error&&error.status===403)return false;throw error}
  }
  private owns(record:Pick<PortalCareStoredResource,'scopeKey'|'subjectIdentifier'|'generationId'>){
    return record.scopeKey===this.options.scopeKey&&record.subjectIdentifier===this.options.subjectIdentifier&&record.generationId===this.options.generationId
  }
  private async resources(transaction:IVaultRepository){
    const rows=await transaction.query<PortalCareStoredResource>(this.collectionNames.resources,{where:[{attribute:'subjectIdentifier',equals:this.options.subjectIdentifier}]})
    const visible:PortalCareStoredResource[]=[]
    for(const row of rows){
      if(!this.owns(row))continue
      try{await this.options.assertResourceAccess?.(transaction,'read',row.entry);visible.push(row)}
      catch(error){if(!(error&&typeof error==='object'&&'status' in error&&error.status===403))throw error}
    }
    return visible
  }
  private resourceId(entry:FlatClaimResourceEntry){return hash([this.options.scopeKey,this.options.generationId,this.options.subjectIdentifier,entry.reference].join('\0'))}
  private normalizePlannedEncounter(raw:FlatClaimResourceEntry,reference:string):FlatClaimResourceEntry{
    const entry=this.normalize(raw)
    if(entry.resourceType!=='Encounter'||entry.reference!==reference||entry.claims[EncounterClaim.Status]!==EncounterStatusR5.Planned)throw new TypeError('encounter_mutation_invalid')
    return entry
  }
  private record(entry:FlatClaimResourceEntry,revision:number,remindAt:string|null):PortalCareStoredResource{
    const {scopeKey,subjectIdentifier,generationId,expiresAt}=this.options
    return {id:this.resourceId(entry),scopeKey,subjectIdentifier,generationId,expiresAt,entry,revision,remindAt}
  }
  private normalize(entry:FlatClaimResourceEntry):FlatClaimResourceEntry{
    if(!entry||Object.keys(entry).some(key=>!['entryId','reference','resourceType','claims'].includes(key)))throw new TypeError('care_resource_invalid')
    assertResourceType(entry.resourceType)
    if(!/^[a-zA-Z0-9._-]{1,128}$/u.test(entry.entryId)||entry.reference!==`${entry.resourceType}/${entry.entryId}`
      ||!entry.claims||typeof entry.claims!=='object'||JSON.stringify(entry.claims).length>64_000)throw new TypeError('care_resource_invalid')
    let normalized:FlatClaimResourceEntry
    try{normalized=buildFlatClaimResourceEntry(entry)}catch{throw new TypeError('care_resource_invalid')}
    const claims=normalized.claims
    const subject=entry.resourceType==='Task'?(claims[TaskClaim.For]||claims[TaskClaim.Subject])
      :entry.resourceType==='Encounter'?(claims[EncounterClaim.Subject]||claims[EncounterClaim.Patient])
        :entry.resourceType==='EncounterHistory'?claims[EncounterHistoryClaim.Subject]
          :entry.resourceType==='ServiceRequest'?claims[ServiceRequestClaim.Subject]
            :entry.resourceType==='Communication'?claims[CommunicationClaim.Subject]
              :claims[AppointmentClaim.Patient]||claims['Appointment.subject']
    const emergencySubject=entry.resourceType==='ServiceRequest'||entry.resourceType==='Communication'
      ||entry.resourceType==='Task'&&claims[TaskClaim.Focus]?.startsWith('ServiceRequest/')
    const subjectMatch=subject?(emergencySubject
      ?canonicalClinicalSubjectReference(subject)===canonicalClinicalSubjectReference(this.options.subjectIdentifier)
      :referenceIdentity(subject)===referenceIdentity(this.options.subjectIdentifier))
      :entry.resourceType==='Appointment'&&String(claims[AppointmentClaim.ParticipantActor]||'').split(',').some(value=>referenceIdentity(value)===referenceIdentity(this.options.subjectIdentifier))
    if(!subjectMatch)throw new TypeError('care_resource_subject_mismatch')
    for(const key of [AppointmentClaim.Start,AppointmentClaim.End,AppointmentClaim.Date,EncounterClaim.PeriodStart,EncounterClaim.PeriodEnd,EncounterClaim.ActualPeriodStart,EncounterClaim.ActualPeriodEnd,EncounterHistoryClaim.ActualPeriodStart,EncounterHistoryClaim.ActualPeriodEnd,TaskClaim.ScheduledAt,TaskClaim.AutoCloseAt,TaskClaim.WindowStart,TaskClaim.WindowEnd]){
      if(key in claims&&!Number.isFinite(Date.parse(claims[key])))throw new TypeError('care_resource_date_invalid')
    }
    return normalized
  }
  private reminderDate(entry:FlatClaimResourceEntry,options:PortalCareSaveOptions){
    if(terminal(entry))return null
    const value=options.remindAt===undefined?(entry.resourceType==='Task'?entry.claims[TaskClaim.ScheduledAt]:undefined):options.remindAt
    if(value===undefined||value===null)return null
    if(typeof value!=='string'||!Number.isFinite(Date.parse(value)))throw new TypeError('care_reminder_date_invalid')
    return new Date(value).toISOString()
  }
  private appointmentReminderTimes(entry:FlatClaimResourceEntry,options:PortalCareSaveOptions):readonly string[]{
    if(options.remindAt!==undefined||entry.resourceType!=='Appointment'||entry.claims[AppointmentClaim.Status]!=='booked')return []
    const start=Date.parse(entry.claims[AppointmentClaim.Start]??'')
    if(!Number.isFinite(start))return []
    return [...new Set(this.options.appointmentReminderOffsetsMinutes??[])]
      .map(offset=>start-offset*60_000).filter(time=>Number.isFinite(new Date(time).getTime()))
      .map(time=>new Date(time).toISOString()).sort()
  }
  private taskService(repository:TaskRepository){return new TaskService({repository,now:()=>new Date(this.now())})}
  private async taskRepository(transaction:IVaultRepository){
    const rows=await transaction.query<TaskRecord>(this.collectionNames.tasks,{where:[{attribute:'subjectId',equals:this.options.subjectIdentifier}]})
    const own=rows.filter(row=>row.metadata['scope-key']===this.options.scopeKey&&row.metadata['generation-id']===this.options.generationId)
    return new BufferedVaultTaskRepository(own,transaction,this.collectionNames.tasks)
  }
  private appointmentNoticeEvent(record:PortalCareStoredResource,previous?:PortalCareStoredResource):PortalAppointmentNoticeEvent|undefined{
    const issuer=this.options.appointmentOfferIssuer
    if(!issuer||record.entry.resourceType!=='Appointment'||!this.isPendingOffer(record))return
    const reservation=attendanceReservation(record)
    if(reservation?.organization!==issuer)return
    if(!previous)return 'offered'
    if(attendanceReservation(previous)?.id!==reservation.id)return 'time-changed'
  }

  private async persistChange(transaction:IVaultRepository,record:PortalCareStoredResource,notice:PortalCareNotification){
    const jobs=await this.taskRepository(transaction)
    await this.replaceReminder(this.taskService(jobs),jobs,record)
    await this.options.enqueueNotice?.(transaction,notice)
    await transaction.put(this.collectionNames.resources,record)
    await transaction.put(this.collectionNames.communications,notice)
    await jobs.flush()
  }

  private async replaceReminder(engine:TaskService,repository:TaskRepository,record:PortalCareStoredResource){
    for(const job of await repository.list({subjectId:this.options.subjectIdentifier})){
      if(job.metadata.focus===record.entry.reference&&!['completed','cancelled'].includes(job.status))
        await engine.closeTask({taskId:job.id,status:'cancelled',reason:'care-resource-changed'})
    }
    const times=record.remindAt?[record.remindAt]:(record.automaticReminderTimes??[]).filter(time=>Date.parse(time)>this.now())
    const dueAt=record.entry.resourceType==='Task'?(record.entry.claims[TaskClaim.AutoCloseAt]||record.entry.claims[TaskClaim.WindowEnd]):record.entry.claims[AppointmentClaim.End]
    for(const time of times){
      const id=hash(`${record.id}\0${record.revision}\0${time}`)
      await engine.createTask({id,subjectId:this.options.subjectIdentifier,title:`${record.entry.resourceType} reminder`,channels:['push'],status:'active',...(dueAt?{dueAt}:{}),metadata:{
        focus:record.entry.reference,'scope-key':this.options.scopeKey,'generation-id':this.options.generationId,'resource-revision':String(record.revision),owner:this.options.recipientActorIdentifier,
      }})
      await engine.scheduleTask({taskId:id,scheduledFor:time})
    }
  }
  private notice(record:PortalCareStoredResource,id:string,text:string,recipient=this.options.recipientActorIdentifier):PortalCareNotification{
    const {scopeKey,subjectIdentifier,generationId,expiresAt}=this.options,occurredAt=new Date(this.now()).toISOString()
    const parent=buildSubjectCommunicationGroupReference(subjectIdentifier)
    const draft=createCommMsgExtendedDraft({messageId:id,thid:`${id}-request`,subject:subjectIdentifier,sender:this.options.actorIdentifier,sent:occurredAt,status:'completed',category:CommunicationCategoryCodes.Notification.claim,claims:{
      [CommunicationClaim.Identifier]:id,[CommunicationClaim.Subject]:subjectIdentifier,[CommunicationClaim.Recipient]:recipient,
      [CommunicationClaim.ContentReference]:record.entry.reference,[CommunicationClaim.Text]:text,[CommunicationClaim.PartOf]:parent,
    }})
    return {id,scopeKey,subjectIdentifier,generationId,expiresAt,kind:'care',resourceReference:record.entry.reference,occurredAt,communication:{...draft.message,pthid:parent}}
  }
}

/** Shared operation boundary; callers supply the already authorized provider, never browser authority flags. */
export async function executePortalCareOperation(provider:PortalCareVaultProvider,input:PortalCareOperation):Promise<PortalCareOperationResult>{
  if(!input||typeof input!=='object'||Array.isArray(input))throw new TypeError('care_operation_invalid')
  const allowed:Record<string,readonly string[]>={search:['kind','resourceType'],'appointment-attendance':['kind'],'appointment-offer-slots':['kind','selection'],'propose-appointment-offer':['kind','request'],'thread-messages':['kind','encounterReference'],'send-thread-message':['kind','encounterReference','operationId','text'],save:['kind','entry','mode','options'],encounter:['kind','mutation'],emergency:['kind','request'],'emergency-triage':['kind','mutation'],notifications:['kind'],acknowledge:['kind','id'],tick:['kind']}
  if(!allowed[input.kind]||Object.keys(input).some(key=>!allowed[input.kind].includes(key)))throw new TypeError('care_operation_invalid')
  if(input.kind==='thread-messages')return {kind:'thread-messages',thread:await provider.readThreadMessages(input.encounterReference)}
  if(input.kind==='send-thread-message')return {kind:'thread-message',message:await provider.sendThreadMessage(input)}
  if(input.kind==='appointment-offer-slots')return {kind:input.kind,slots:await provider.readAppointmentOfferSlots(input.selection)}
  if(input.kind==='propose-appointment-offer')return {kind:'appointment-offer',appointment:await provider.proposeAppointmentOffer(input.request)}
  if(input.kind==='appointment-attendance')return {kind:'appointment-attendance',appointments:await provider.appointmentsWithAttendance()}
  if(input.kind==='search')return {kind:'resources',resources:await provider.search(input.resourceType)}
  if(input.kind==='encounter')return {kind:'resources',resources:await provider.mutateEncounter(input.mutation)}
  if(input.kind==='emergency')return {kind:'resources',resources:await provider.requestEmergency(input.request)}
  if(input.kind==='emergency-triage')return {kind:'resources',resources:await provider.transitionEmergencyTriage(input.mutation)}
  if(input.kind==='save'){
    if(input.options&&(Object.keys(input.options).some(key=>!['expectedRevision','remindAt'].includes(key))
      ||(input.options.expectedRevision!==undefined&&(!Number.isInteger(input.options.expectedRevision)||input.options.expectedRevision<1))))throw new TypeError('care_mutation_invalid')
    const record=await provider.save(input.entry,input.mode,input.options)
    return {kind:'resources',resources:await provider.search(record.entry.resourceType as PortalCareResourceType)}
  }
  if(input.kind==='notifications'){await provider.dispatchDue();return {kind:'notifications',notifications:await provider.notifications()}}
  if(input.kind==='acknowledge'){await provider.acknowledge(input.id);return {kind:'acknowledged'}}
  if(input.kind==='tick')return {kind:'tick',dispatched:await provider.dispatchDue()}
  throw new TypeError('care_operation_invalid')
}

function validateAppointmentOfferSelection(input:unknown,propose:boolean){
  if(!input||typeof input!=='object'||Array.isArray(input))throw new TypeError('care_appointment_offer_invalid')
  const selection=input as Partial<PortalAppointmentOfferRequest>
  const allowed=propose?['serviceReference','locationReference','slotReference','operationId','replacement']:['serviceReference','locationReference']
  const validReference=(value:unknown,pattern:RegExp)=>typeof value==='string'&&pattern.test(value)
  if(Object.keys(selection).some(key=>!allowed.includes(key))
    ||!validReference(selection.serviceReference,/^HealthcareService\/[a-zA-Z0-9.-]{1,64}$/u)
    ||!validReference(selection.locationReference,/^Location\/[a-zA-Z0-9.-]{1,64}$/u)
    ||propose&&(!validReference(selection.slotReference,/^Slot\/[a-zA-Z0-9.-]{1,64}$/u)
      ||!validReference(selection.operationId,/^[a-zA-Z0-9._-]{1,96}$/u)))throw new TypeError('care_appointment_offer_invalid')
  if(selection.replacement!==undefined){
    const replacement=selection.replacement
    if(!replacement||typeof replacement!=='object'||Array.isArray(replacement)
      ||Object.keys(replacement).some(key=>!['appointmentReference','expectedRevision'].includes(key))
      ||!validReference(replacement.appointmentReference,/^Appointment\/[a-zA-Z0-9._-]{1,128}$/u)
      ||!Number.isSafeInteger(replacement.expectedRevision)||replacement.expectedRevision<1)throw new TypeError('care_appointment_offer_invalid')
  }
}

function appointmentOfferForbidden(){return Object.assign(new Error('care_appointment_offer_forbidden'),{status:403})}

/** Transaction-local unit of work, not a second backing store. All vault reads precede flush. */
class BufferedVaultTaskRepository implements TaskRepository {
  private readonly rows:Map<string,TaskRecord>
  private readonly pending=new Set<string>()
  constructor(rows:readonly TaskRecord[],private readonly vault:IVaultRepository,private readonly collection:string){this.rows=new Map(rows.map(row=>[row.id,structuredClone(row)]))}
  async save(task:TaskRecord){this.rows.set(task.id,structuredClone(task));this.pending.add(task.id);return structuredClone(task)}
  async getById(id:string){const row=this.rows.get(id);return row?structuredClone(row):undefined}
  async list(query:ListTasksQuery={}){return [...this.rows.values()].filter(row=>(!query.subjectId||row.subjectId===query.subjectId)&&(!query.status||row.status===query.status)).map(row=>structuredClone(row))}
  async delete(id:string){this.rows.delete(id);this.pending.add(id)}
  async flush(){for(const id of this.pending){const row=this.rows.get(id);if(row)await this.vault.put(this.collection,row);else await this.vault.delete(this.collection,id)}}
}
function appointmentConfirmationForbidden(){return Object.assign(new Error('care_appointment_confirmation_forbidden'),{status:403})}
function attendanceReservation(appointment:PortalCareStoredResource){
  const claims=appointment.entry.claims,actors=claims[AppointmentClaim.ParticipantActor]?.split(',')??[]
  const organizations=actors.filter(actor=>/^Organization\/[a-zA-Z0-9.-]{1,64}$/u.test(actor))
  const services=actors.filter(actor=>/^HealthcareService\/[a-zA-Z0-9.-]{1,64}$/u.test(actor))
  const slot=claims[AppointmentClaim.Slot],start=claims[AppointmentClaim.Start],end=claims[AppointmentClaim.End]
  if(organizations.length!==1||services.length!==1||!/^Slot\/[a-zA-Z0-9.-]{1,64}$/u.test(slot??'')||!start||!end)return undefined
  return {organization:organizations[0],id:hash([appointment.id,organizations[0],services[0],slot,start,end].join('\0'))}
}
function offerResponseId(reservationId:string){return hash(`appointment-offer-response\0${reservationId}`)}
function offerResponseRevisionId(latestId:string,revision:number){return hash([latestId,revision].join('\0'))}
function hash(value:string){return createHash('sha256').update(value).digest('hex')}
function withoutClockClaim(entry:FlatClaimResourceEntry,key:string):FlatClaimResourceEntry{
  return {...entry,claims:Object.fromEntries(Object.entries(entry.claims).filter(([name])=>name!==key))}
}
function referenceIdentity(value:string){return value.trim().replace(/^(?:Patient|Organization)\//u,'')}
function resourceTypeOf(reference:string){const type=reference.split('/')[0];assertResourceType(type);return type}
function isEmergencyTriage(entry:FlatClaimResourceEntry){return entry.resourceType==='Task'&&entry.claims[TaskClaim.Code]==='triage'&&entry.claims[TaskClaim.Focus]?.startsWith('ServiceRequest/')}
function assertResourceType(value:unknown):asserts value is PortalCareResourceType{if(!['Appointment','Encounter','EncounterHistory','Task','ServiceRequest','Communication'].includes(String(value)))throw new TypeError('care_resource_type_invalid')}
function terminal(entry:FlatClaimResourceEntry){return ['cancelled','completed','fulfilled','finished','entered-in-error'].includes(entry.claims[`${entry.resourceType}.status`]||'')}
function equal(a:FlatClaimResourceEntry,b:FlatClaimResourceEntry){return a.reference===b.reference&&JSON.stringify(Object.entries(a.claims).sort())===JSON.stringify(Object.entries(b.claims).sort())}
