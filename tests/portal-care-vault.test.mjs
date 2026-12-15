// Flow contract: the existing task engine and transactional vault persist subject-scoped care resources, reminder jobs and Communications atomically; retries, reset, role denial and concurrent ticks cannot duplicate or leak work. Donor confirmations are separate from booking and arrival, scoped to one reservation and visible only to authorized participants. A response to an offered time persists separately, changes the held Appointment and notifies the issuing centre. Only an authorized issuing context marks a pending appointment notice as an offer or a changed time.
import assert from 'node:assert/strict'
import test from 'node:test'
import {PortalCareVaultProvider} from '../dist/portal-care-vault.js'
import {TransactionalMemoryVaultRepository} from '../dist/transactional-vault.js'
import {createPortalDemoCareEntries} from 'sos-data-utils-ts/portal-demo-care-fixtures'
import {REPOSITORY_SAFE_EXAMPLES as examples} from 'sos-data-utils-ts/repository-privacy'
import {AppointmentClaim,AppointmentStatus,EncounterClaim,EncounterStatusR5} from 'fhir-data-utils-ts/claims'
import {TaskClaim,TaskStatus} from 'sos-data-utils-ts/task-artifact-schema'

function fixture(overrides={}){
  // A fixed clock allows assertions on due, rescheduled and expired work.
  let now=Date.UTC(2030,0,1)
  const store=overrides.store??new TransactionalMemoryVaultRepository()
  const context={scopeKey:examples.tenantId,subjectIdentifier:examples.didWeb,generationId:examples.resourceUuid,
    actorIdentifier:examples.didWeb,recipientActorIdentifier:examples.didWeb,expiresAt:now+7*86_400_000,
    communicationsCollection:'care-contract-communications',assertAccess:async()=>{},now:()=>now,...overrides,store}
  const provider=new PortalCareVaultProvider(context)
  return {store,context,provider,entries:createPortalDemoCareEntries({subjectReference:context.subjectIdentifier,idPrefix:examples.resourceUuid,now}),
    advance:ms=>{now+=ms},current:()=>now}
}

test('seed, restart and search return persisted independent resources and a task-engine reminder',async()=>{
  const f=fixture()
  await f.provider.seed(f.entries)
  await f.provider.seed(f.entries)
  const reopened=new PortalCareVaultProvider(f.context)
  for(const entry of f.entries)assert.deepEqual((await reopened.search(entry.resourceType)).map(row=>row.entry),[entry])
  const jobs=await f.store.query(f.provider.collectionNames.tasks,{})
  assert.equal(jobs.length,1)
  assert.equal(jobs[0].status,'scheduled')
  assert.equal(jobs[0].metadata.focus,f.entries[2].reference)
  assert.deepEqual(jobs[0].channels,['push'])
})

test('due reminders become durable Communications once across concurrent processors and acknowledgement',async()=>{
  const f=fixture();await f.provider.seed(f.entries)
  assert.equal(await f.provider.dispatchDue(),0)
  f.advance(60_001)
  const counts=await Promise.all([f.provider.dispatchDue(),f.provider.dispatchDue()])
  assert.equal(counts.reduce((a,b)=>a+b,0),1)
  const notices=await f.provider.notifications()
  assert.equal(notices.length,1)
  assert.equal(notices[0].resourceReference,f.entries[2].reference)
  assert.ok(notices[0].communication.body.data.length)
  await f.provider.acknowledge(notices[0].id)
  assert.ok((await new PortalCareVaultProvider(f.context).notifications())[0].readAt)
  assert.equal((await f.store.query(f.provider.collectionNames.tasks,{}))[0].status,'completed')
})

test('create retries and identical edits do not duplicate resources or notifications',async()=>{
  const f=fixture(),entry=f.entries[0]
  await f.provider.save(entry,'create');await f.provider.save(entry,'create')
  assert.equal((await f.provider.search('Appointment')).length,1)
  assert.equal((await f.provider.notifications()).length,1)
  const edited={...entry,claims:{...entry.claims,[AppointmentClaim.Description]:'Changed appointment'}}
  await assert.rejects(f.provider.save(edited,'create'),/conflict/)
  await f.provider.save(edited,'update',{expectedRevision:1})
  await f.provider.save(edited,'update',{expectedRevision:1})
  assert.equal((await f.provider.notifications()).length,2)
  await assert.rejects(f.provider.save(entry,'update',{expectedRevision:1}),/revision/)
})

test('rescheduling and cancellation close old engine jobs before they can notify',async()=>{
  const f=fixture();await f.provider.seed(f.entries)
  const task=f.entries[2]
  const updated={...task,claims:{...task.claims,[TaskClaim.ScheduledAt]:new Date(f.current()+120_000).toISOString()}}
  await f.provider.save(updated,'update')
  f.advance(60_001);assert.equal(await f.provider.dispatchDue(),0)
  await f.provider.save({...updated,claims:{...updated.claims,[TaskClaim.Status]:TaskStatus.Cancelled}},'update')
  f.advance(120_000);assert.equal(await f.provider.dispatchDue(),0)
  const jobs=await f.store.query(f.provider.collectionNames.tasks,{})
  assert.ok(jobs.every(job=>job.status==='cancelled'))
})

test('a configured appointment schedules each future reminder once and cancels superseded jobs', async () => {
  const day = 86_400_000
  const offsets = [43200, 10080, 1440, 60]
  const f = fixture({expiresAt: Date.UTC(2030, 0, 1) + 60 * day, appointmentReminderOffsetsMinutes: offsets})
  const firstStart = f.current() + 40 * day
  const proposed = {...f.entries[0], claims: {...f.entries[0].claims,
    [AppointmentClaim.Start]: new Date(firstStart).toISOString(),
    [AppointmentClaim.End]: new Date(firstStart + 1800_000).toISOString(),
    [AppointmentClaim.Status]: AppointmentStatus.Proposed,
  }}
  const readJobs = () => f.store.query(f.provider.collectionNames.tasks, {})
  await f.provider.save(proposed, 'create')
  assert.deepEqual(await readJobs(), [])
  const booked = {...proposed, claims: {...proposed.claims, [AppointmentClaim.Status]: AppointmentStatus.Booked}}
  const first = await f.provider.save(booked, 'update', {expectedRevision: 1})
  assert.deepEqual(await f.provider.save(booked, 'update', {expectedRevision: 1}), first)
  const initialJobs = await readJobs()
  assert.deepEqual(initialJobs.map(job => job.scheduledFor).sort(), offsets.map(offset => new Date(firstStart - offset * 60_000).toISOString()))
  assert.ok(initialJobs.every(job => job.status === 'scheduled' && job.metadata.focus === booked.reference))
  f.advance(10 * day)
  const delivery = await Promise.all([f.provider.dispatchDue(), f.provider.dispatchDue()])
  assert.equal(delivery.reduce((total, count) => total + count, 0), 1)

  const nextStart = firstStart + day
  const replacement = {...booked, claims: {...booked.claims,
    [AppointmentClaim.Start]: new Date(nextStart).toISOString(),
    [AppointmentClaim.End]: new Date(nextStart + 1800_000).toISOString(),
  }}
  await f.provider.save(replacement, 'update', {expectedRevision: first.revision})
  assert.deepEqual((await readJobs()).filter(job => job.status === 'scheduled').map(job => job.scheduledFor).sort(),
    offsets.map(offset => new Date(nextStart - offset * 60_000).toISOString()))
  await f.provider.save({...replacement, claims: {...replacement.claims, [AppointmentClaim.Status]: AppointmentStatus.Cancelled}}, 'update')
  f.advance(7 * day)
  assert.equal(await f.provider.dispatchDue(), 0)
  assert.equal((await readJobs()).filter(job => job.status === 'scheduled').length, 0)
})

test('an Encounter update keeps Appointment and Encounter identities and references distinct',async()=>{
  const f=fixture();await f.provider.seed(f.entries)
  const appointment={...f.entries[0],claims:{...f.entries[0].claims,[AppointmentClaim.Status]:AppointmentStatus.Fulfilled}}
  await f.provider.save(appointment,'update')
  const encounter={...f.entries[1],claims:{...f.entries[1].claims,[EncounterClaim.Status]:EncounterStatusR5.InProgress}}
  await f.provider.save(encounter,'update')
  assert.equal((await f.provider.search('Encounter'))[0].entry.claims[EncounterClaim.Appointment],appointment.reference)
  assert.equal((await f.provider.search('Appointment'))[0].entry.claims[AppointmentClaim.Status],AppointmentStatus.Fulfilled)
})

test('another subject, generation or deployment cannot see resources, jobs or notices',async()=>{
  const f=fixture();await f.provider.seed(f.entries);f.advance(60_001);await f.provider.dispatchDue()
  for(const change of [{subjectIdentifier:examples.didWeb+':other'},{generationId:examples.resourceUuid+'-reset'},{scopeKey:examples.tenantId+'-other'}]){
    const other=new PortalCareVaultProvider({...f.context,...change})
    assert.deepEqual(await other.search('Task'),[])
    assert.deepEqual(await other.notifications(),[])
    assert.equal(await other.dispatchDue(),0)
    await assert.rejects(other.acknowledge((await f.provider.notifications())[0].id),/not_found/)
  }
})

test('expired contexts and rejected BFF permissions fail before reads or mutations',async()=>{
  const f=fixture();await f.provider.seed(f.entries)
  const denied=new PortalCareVaultProvider({...f.context,assertAccess:async(_vault,action)=>{if(action==='write')throw new Error('care_write_forbidden')}})
  assert.equal((await denied.search('Task')).length,1)
  await assert.rejects(denied.save(f.entries[0],'update'),/forbidden/)
  f.advance(8*86_400_000)
  await assert.rejects(f.provider.search('Task'),/expired/)
  await assert.rejects(f.provider.dispatchDue(),/expired/)
})

test('foreign subject claims, nested native FHIR, invalid dates and unsupported resources are rejected',async()=>{
  const f=fixture(),entry=f.entries[0]
  const invalid=[{...entry,claims:{...entry.claims,[AppointmentClaim.Patient]:examples.didWeb+':other'}},
    {...entry,resource:{resourceType:'Appointment'}},
    {...entry,claims:{...entry.claims,[AppointmentClaim.Start]:'invalid-date'}},
    {...entry,resourceType:'Patient'}]
  for(const item of invalid)await assert.rejects(f.provider.save(item,'create'),/care_/)
  assert.deepEqual(await f.provider.search('Appointment'),[])
})

test('failure after the first write rolls back resources, tasks and Communications; retry succeeds',async()=>{
  const f=fixture(),original=f.store.runTransaction.bind(f.store)
  let fail=true
  f.store.runTransaction=operation=>original(transaction=>operation({...transaction,put:async(...args)=>{
    const result=await transaction.put(...args);if(fail){fail=false;throw new Error('injected_after_write')}return result
  }}))
  await assert.rejects(f.provider.save(f.entries[2],'create'),/injected_after_write/)
  assert.deepEqual(await f.provider.search('Task'),[])
  assert.deepEqual(await f.provider.notifications(),[])
  assert.deepEqual(await f.store.query(f.provider.collectionNames.tasks,{}),[])
  await f.provider.save(f.entries[2],'create')
  assert.equal((await f.provider.search('Task')).length,1)
  assert.equal((await f.provider.notifications()).length,1)
})

test('very late reminders are cancelled rather than delivered or reported completed',async()=>{
  const f=fixture();await f.provider.seed(f.entries);f.advance(2*86_400_000)
  assert.equal(await f.provider.dispatchDue(),0)
  assert.deepEqual(await f.provider.notifications(),[])
  assert.equal((await f.store.query(f.provider.collectionNames.tasks,{}))[0].status,'cancelled')
})

test('section-scoped viewers share authorized Encounter data but cannot mutate or read hidden notices',async()=>{
  const f=fixture();await f.provider.seed(f.entries)
  await f.provider.save({...f.entries[1],claims:{...f.entries[1].claims,[EncounterClaim.Status]:EncounterStatusR5.InProgress}},'update')
  await f.provider.save({...f.entries[2],claims:{...f.entries[2].claims,[TaskClaim.Description]:'Updated task'}},'update')
  const readOnly=new PortalCareVaultProvider({...f.context,assertAccess:async(_tx,action)=>{
    if(action==='write')throw Object.assign(new Error('care_write_forbidden'),{status:403})
  }})
  assert.deepEqual(await readOnly.search('Encounter'),await f.provider.search('Encounter'))
  await assert.rejects(readOnly.save(f.entries[1],'update'),/forbidden/)
  const tasksOnly=new PortalCareVaultProvider({...f.context,assertAccess:async(_tx,action,type)=>{
    if(action==='write'||type==='Encounter')throw Object.assign(new Error('care_section_forbidden'),{status:403})
  }})
  assert.equal((await tasksOnly.notifications()).length,1)
  assert.equal((await tasksOnly.notifications())[0].resourceReference,f.entries[2].reference)
  await assert.rejects(tasksOnly.acknowledge((await f.provider.notifications()).find(n=>n.resourceReference===f.entries[1].reference).id),/forbidden/)
})

test('opened encounter text is exchanged by authorized parties, sealed, and idempotent', async () => {
  const {createAesGcmProfileSealer}=await import('../dist/profile-sealer.js')
  const sealer=createAesGcmProfileSealer(new Uint8Array(32).fill(42))
  const controller=`RelatedPerson/${examples.resourceUuid}`
  const clinician=`PractitionerRole/${examples.organizationScopedResources.serviceUuid}`
  const organization=`Organization/${examples.organizationScopedResources.placeUuid}`
  function threadAccess(author,recipient) {
    return {sealer:async()=>sealer,authorize:async()=>({author,recipient,senderName:author,canSend:true})}
  }
  const f=fixture({threadAccess:threadAccess(controller,organization),threadInboxRecipient:controller})
  const encounter=f.entries.find(entry=>entry.resourceType==='Encounter')
  assert.ok(encounter)
  const open={...encounter,claims:{...encounter.claims,[EncounterClaim.Status]:EncounterStatusR5.InProgress,
    [EncounterClaim.ActualPeriodStart]:new Date(f.current()).toISOString(),[EncounterClaim.ServiceProvider]:organization}}
  await f.provider.seed([open])
  const peer=new PortalCareVaultProvider({...f.context,threadAccess:threadAccess(clinician,controller),threadInboxRecipient:organization})
  const input={encounterReference:open.reference,operationId:examples.resourceUuid,text:'I have arrived.'}
  const first=await f.provider.sendThreadMessage(input)
  assert.deepEqual(await f.provider.sendThreadMessage(input),first)
  await assert.rejects(f.provider.sendThreadMessage({...input,text:'Different message'}),/conflict/)
  const reply=await peer.sendThreadMessage({...input,text:'We will see you soon.'})
  const controllerNotices=await f.provider.notifications()
  const peerNotices=await peer.notifications()
  assert.deepEqual(controllerNotices.map(notice=>notice.id),[reply.id])
  assert.deepEqual(peerNotices.map(notice=>notice.id),[first.id])
  assert.doesNotMatch(JSON.stringify([...controllerNotices,...peerNotices]),/I have arrived|We will see you soon/)
  await assert.rejects(f.provider.acknowledge(first.id),/care_notification_not_found/)
  await f.provider.acknowledge(reply.id)
  assert.ok((await f.provider.notifications())[0].readAt)
  const controllerView=await f.provider.readThreadMessages(open.reference)
  const peerView=await peer.readThreadMessages(open.reference)
  assert.equal(controllerView.messages.find(message=>message.id===first.id).direction,'outgoing')
  assert.equal(peerView.messages.find(message=>message.id===first.id).direction,'incoming')
  assert.equal(controllerView.messages.length,2)
  assert.equal(controllerView.messages.find(message=>message.direction==='incoming').text,'We will see you soon.')
  const rows=await f.store.query(`${f.provider.collectionNames.communications}_threads`,{})
  assert.equal(rows.length,2)
  assert.doesNotMatch(JSON.stringify(rows),/I have arrived|We will see you soon/)
  const denied=new PortalCareVaultProvider({...f.context,threadAccess:{sealer,authorize:async()=>{throw new Error('care_thread_forbidden')}}})
  await assert.rejects(denied.readThreadMessages(open.reference),/care_thread_forbidden/)
  await assert.rejects(denied.sendThreadMessage(input),/care_thread_forbidden/)
})

test('a card controller confirms the current booking once without changing appointment or reminders', async () => {
  const subjectIdentifier = `urn:uuid:${examples.resourceUuid}`
  const f = fixture({subjectIdentifier,authorizeAppointmentConfirmation:async()=>true,appointmentReminderOffsetsMinutes:[60]})
  const organizationReference = `Organization/${examples.demoOrganizationUuids.healthCare}`
  const base = f.entries[0]
  const appointment = {...base,claims:{...base.claims,
    [AppointmentClaim.Start]:new Date(f.current()+86_400_000).toISOString(),
    [AppointmentClaim.End]:new Date(f.current()+86_400_000+1800_000).toISOString(),
    [AppointmentClaim.Slot]:'Slot/donation-one',
    [AppointmentClaim.ParticipantActor]:`${organizationReference},HealthcareService/plasma,${subjectIdentifier}`,
    [AppointmentClaim.Status]:AppointmentStatus.Proposed,
  }}
  const expectedRevision = (await f.provider.save(appointment,'create')).revision
  const request = {appointmentReference:appointment.reference,expectedRevision}
  await assert.rejects(f.provider.confirmAppointmentAttendance(request),/care_appointment_state_conflict/)
  const booked = await f.provider.save({...appointment,claims:{...appointment.claims,[AppointmentClaim.Status]:AppointmentStatus.Booked}},'update',request)
  const current = {...request,expectedRevision:booked.revision}
  const scheduler = new PortalCareVaultProvider({...f.context,authorizeAppointmentConfirmation:undefined,threadInboxRecipient:organizationReference})
  await assert.rejects(scheduler.confirmAppointmentAttendance(current),{status:403})
  const unverifiedReservation=new PortalCareVaultProvider({...f.context,authorizeAppointmentConfirmation:async()=>false})
  await assert.rejects(unverifiedReservation.confirmAppointmentAttendance(current),{status:403})
  assert.equal((await unverifiedReservation.appointmentsWithAttendance())[0].canConfirm,undefined)
  const before = await f.store.query(f.provider.collectionNames.tasks,{})
  const confirmations = await Promise.all([f.provider.confirmAppointmentAttendance(current),f.provider.confirmAppointmentAttendance(current)])
  assert.deepEqual(confirmations[0],confirmations[1])
  assert.equal(confirmations[0].claims['AppointmentResponse.actor'],`Patient/${examples.resourceUuid}`)
  assert.equal(confirmations[0].claims['AppointmentResponse.part-status'],'accepted')
  const [present] = await scheduler.appointmentsWithAttendance()
  assert.deepEqual(present,{appointment:booked,confirmation:confirmations[0]})
  assert.deepEqual(await f.store.query(f.provider.collectionNames.tasks,{}),before)
  assert.equal((await scheduler.notifications()).filter(notice=>notice.threadRecipient===organizationReference).length,1)
  assert.equal((await f.provider.notifications()).filter(notice=>notice.threadRecipient===organizationReference).length,0)

  const unrelated = new PortalCareVaultProvider({...f.context,authorizeAppointmentConfirmation:undefined,
    threadInboxRecipient:`Organization/${examples.demoOrganizationUuids.animalCare}`,
    assertResourceAccess:async()=>{throw Object.assign(new Error('foreign appointment'),{status:403})},
  })
  assert.deepEqual(await unrelated.appointmentsWithAttendance(),[])
  assert.deepEqual(await unrelated.notifications(),[])

  const moved = {...booked.entry,claims:{...booked.entry.claims,[AppointmentClaim.Slot]:'Slot/donation-two'}}
  await f.provider.save(moved,'update',{expectedRevision:booked.revision})
  assert.equal((await scheduler.appointmentsWithAttendance())[0].confirmation,undefined)
  await assert.rejects(f.provider.confirmAppointmentAttendance(current),/care_revision_conflict/u)
})

test('the card controller accepts or declines an offer once and the centre receives the canonical response',async()=>{
  for(const [decision,status,participation] of [['accept','booked','accepted'],['decline','cancelled','declined']]){
    const subjectIdentifier=`urn:uuid:${examples.resourceUuid}`
    const f=fixture({subjectIdentifier,authorizeAppointmentOfferResponse:async()=>true,appointmentReminderOffsetsMinutes:[60]})
    const organization=`Organization/${examples.demoOrganizationUuids.healthCare}`
    const base=f.entries[0]
    const pending={...base,claims:{...base.claims,[AppointmentClaim.Status]:AppointmentStatus.Pending,
      [AppointmentClaim.Start]:new Date(f.current()+86_400_000).toISOString(),
      [AppointmentClaim.End]:new Date(f.current()+86_400_000+1800_000).toISOString(),
      [AppointmentClaim.Slot]:'Slot/donation-offer',
      [AppointmentClaim.ParticipantActor]:`${organization},HealthcareService/plasma,${subjectIdentifier}`,
    }}
    const initial=await f.provider.save(pending,'create')
    const request={appointmentReference:pending.reference,expectedRevision:initial.revision,decision}
    const centre=new PortalCareVaultProvider({...f.context,authorizeAppointmentOfferResponse:undefined,
      readPendingAppointmentOffer:async()=>true,threadInboxRecipient:organization})
    assert.equal((await centre.appointmentsWithAttendance())[0].awaitingOfferResponse,true)
    assert.equal((await centre.appointmentsWithAttendance())[0].canRespondToOffer,undefined)
    await assert.rejects(centre.respondToAppointmentOffer(request),{status:403})
    const [first,again]=await Promise.all([f.provider.respondToAppointmentOffer(request),f.provider.respondToAppointmentOffer(request)])
    assert.deepEqual(first,again)
    assert.equal(first.appointment.entry.claims[AppointmentClaim.Status],status)
    assert.equal(first.appointment.entry.reference,pending.reference)
    assert.equal(first.response.claims['AppointmentResponse.part-status'],participation)
    assert.equal(first.response.claims['AppointmentResponse.actor'],`Patient/${examples.resourceUuid}`)
    assert.equal((await centre.notifications()).filter(row=>row.threadRecipient===organization).length,1)
    assert.equal((await f.store.query(f.provider.collectionNames.tasks,{})).length,decision==='accept'?1:0)
    assert.equal((await f.provider.appointmentsWithAttendance())[0].confirmation,undefined)
    assert.deepEqual((await centre.appointmentsWithAttendance())[0].offerResponse,first.response)
    await assert.rejects(f.provider.respondToAppointmentOffer({...request,decision:decision==='accept'?'decline':'accept'}),/care_appointment_state_conflict/u)
  }
})


test('marks only the issuing centre’s pending time in the donor inbox and deduplicates retries',async()=>{
  const subjectIdentifier=`urn:uuid:${examples.resourceUuid}`
  const f=fixture({subjectIdentifier})
  const organization=`Organization/${examples.demoOrganizationUuids.healthCare}`
  const issuer=new PortalCareVaultProvider({...f.context,appointmentOfferIssuer:organization})
  const base=f.entries[0]
  const pending={...base,claims:{...base.claims,[AppointmentClaim.Status]:AppointmentStatus.Pending,
    [AppointmentClaim.Start]:new Date(f.current()+86_400_000).toISOString(),
    [AppointmentClaim.End]:new Date(f.current()+86_400_000+1800_000).toISOString(),[AppointmentClaim.Slot]:'Slot/plasma-first',
    [AppointmentClaim.ParticipantActor]:`${organization},HealthcareService/plasma,${subjectIdentifier}`,
  }}
  const ordinary={...pending,entryId:'ordinary-pending',reference:'Appointment/ordinary-pending',
    claims:{...pending.claims,[AppointmentClaim.Identifier]:'ordinary-pending'}}
  await f.provider.save(ordinary,'create')
  await issuer.save(pending,'create')
  await issuer.save(pending,'create')
  const revised={...pending,claims:{...pending.claims,[AppointmentClaim.Slot]:'Slot/plasma-second',
    [AppointmentClaim.Start]:new Date(f.current()+2*86_400_000).toISOString(),
    [AppointmentClaim.End]:new Date(f.current()+2*86_400_000+1800_000).toISOString()}}
  await issuer.save(revised,'update',{expectedRevision:1})
  const notices=await f.provider.notifications()
  assert.deepEqual(notices.filter(row=>row.resourceReference===pending.reference).map(row=>row.appointmentEvent).sort(),
    ['offered','time-changed'])
  assert.equal(notices.find(row=>row.resourceReference===ordinary.reference).appointmentEvent,undefined)
  assert.equal((await f.store.query(f.provider.collectionNames.tasks,{})).length,0)
})

test('a re-offer of an earlier slot requires a fresh response and retains decision history',async()=>{
  const subjectIdentifier=`urn:uuid:${examples.resourceUuid}`
  const f=fixture({subjectIdentifier,authorizeAppointmentOfferResponse:async()=>true})
  const base=f.entries[0]
  const appointment={...base,claims:{...base.claims,[AppointmentClaim.Status]:AppointmentStatus.Pending,
    [AppointmentClaim.Start]:new Date(f.current()+86_400_000).toISOString(),
    [AppointmentClaim.End]:new Date(f.current()+86_400_000+1800_000).toISOString(),
    [AppointmentClaim.Slot]:'Slot/plasma-first',
    [AppointmentClaim.ParticipantActor]:`Organization/${examples.demoOrganizationUuids.healthCare},HealthcareService/plasma,${subjectIdentifier}`,
  }}
  const first=await f.provider.save(appointment,'create')
  const oldDecision={appointmentReference:appointment.reference,expectedRevision:first.revision,decision:'accept'}
  const accepted=await f.provider.respondToAppointmentOffer(oldDecision)
  const later=await f.provider.save({...appointment,claims:{...appointment.claims,[AppointmentClaim.Slot]:'Slot/plasma-second'}},'update',{expectedRevision:accepted.appointment.revision})
  const reopened=await f.provider.save(appointment,'update',{expectedRevision:later.revision})
  const [pending]=await f.provider.appointmentsWithAttendance()
  assert.equal(pending.canRespondToOffer,true)
  assert.equal(pending.offerResponse,undefined)
  await assert.rejects(f.provider.respondToAppointmentOffer(oldDecision),/care_revision_conflict/u)
  const decision={...oldDecision,expectedRevision:reopened.revision,decision:'decline'}
  const declined=await f.provider.respondToAppointmentOffer(decision)
  assert.equal(declined.appointment.entry.claims[AppointmentClaim.Status],AppointmentStatus.Cancelled)
  assert.notEqual(declined.response.reference,accepted.response.reference)
  assert.deepEqual(await f.provider.respondToAppointmentOffer(decision),declined)
  assert.deepEqual((await f.provider.appointmentsWithAttendance())[0].offerResponse,declined.response)
  const rows=await f.store.query(`${f.provider.collectionNames.resources}_appointment_offer_responses`,{})
  assert.equal(rows.filter(row=>row.id===accepted.response.entryId).length,1)
})
