// Flow contract: registered employee custody signs a scope-pinned SMART request and accepts only the verified grant for that employee, device and target.
import assert from 'node:assert/strict'
import {createPublicKey,generateKeyPairSync,randomBytes,sign,verify} from 'node:crypto'
import test from 'node:test'
import {REPOSITORY_SAFE_EXAMPLES as safe} from 'sos-data-utils-ts/repository-privacy'
import {SOSCHAIN_PERSONAL_DEMO_HOUSEHOLD} from 'sos-data-utils-ts/portal-demo-fixtures'
import {HealthcareActorRoles} from 'sos-data-utils-ts/healthcare-roles'
import {HealthcareCoreSections} from 'sos-data-utils-ts/healthcare-sections'
import {buildScopeSmartCompositionAccess} from 'sos-data-utils-ts/consent-smart-scopes'
import {GatewayResponseEntryTypes} from 'sos-data-utils-ts/gateway-response-contract'
import {CommunicationCategoryCodes,CommunicationClaim,DocumentReferenceClaim,FhirCodeSystems,HealthcareConsentPurposes,ResourceTypesFhirR4} from 'fhir-data-utils-ts'
import {OrganizationRegistrationWallet} from '../dist/organization-registration-wallet.js'
import {createVerifiedGatewaySecureAdapter} from '../dist/registered-gateway-transport.js'
import {openServerProfileCustodyKeys} from '../dist/server-profile-custody-keys.js'
import * as sdk from '../dist/index.js'

test('signs a registered employee presentation and rejects a token for another study',async()=>{
 const providerDid=safe.didWeb,actorDid=`${providerDid}:employee:researcher`,clientId='registered-research-client'
 const ctx={tenantId:safe.tenantId,jurisdiction:'ES-MD',sector:'health-research'}
 const incidentContext={...ctx,sector:'health-care'}
 const studyId=safe.resourceUuid,reference=`ResearchStudy/${studyId}`,scope=`organization/ResearchSubject.crus?study=${reference}`
 const now=1794614400,packets=[],directoryRequests=[]
 const memberContext={profile:{profileId:'research-member'},runtime:{runtimeId:'research-member-runtime',runtimeType:'backend-service'}}
 const gatewayContext={profile:{profileId:'research-gateway'},runtime:{runtimeId:'research-gateway-runtime',runtimeType:'backend-service'}}
 let memberPublicKeys
 const gateway=new OrganizationRegistrationWallet({resolveRecipientJwk:async()=>memberPublicKeys.encryption})
 await gateway.provisionCommunicationKeys(gatewayContext,randomBytes(32).toString('base64url'))
 const gatewayPublicKeys=gateway.getPublicJwks(gatewayContext)
 const member=new OrganizationRegistrationWallet({resolveRecipientJwk:async()=>gatewayPublicKeys.encryption})
 await member.provisionCommunicationKeys(memberContext,randomBytes(32).toString('base64url'))
 memberPublicKeys=member.getPublicJwks(memberContext)
 const secureTransportAdapter=createVerifiedGatewaySecureAdapter({gatewayDid:providerDid,
  pack:body=>member.packForRecipientWithContext(body,providerDid,{context:memberContext}),
  decrypt:packed=>member.unpackWithContext(packed,{context:memberContext}),
  resolveGatewaySigningJwk:async()=>gatewayPublicKeys.signing})
 const unlockedWalletSeed=randomBytes(32).toString('base64url'),walletKeyDerivationId='study-member'
 const enrolled=await openServerProfileCustodyKeys({unlockedWalletSeed,walletKeyDerivationId,binding:{kind:'enrollment'}})
 const memberCustody=await openServerProfileCustodyKeys({unlockedWalletSeed,walletKeyDerivationId,
  binding:{kind:'registered',publicJwks:enrolled.publicJwks,storagePublicJwk:enrolled.storagePublicJwk}})
 const keys=generateKeyPairSync('ec',{namedCurve:'P-384'})
 const signingJwk={...keys.publicKey.export({format:'jwk'}),kid:'gateway-signing',alg:'ES384',use:'sig'}
 const encode=value=>Buffer.from(JSON.stringify(value)).toString('base64url')
 const signed=claims=>{
  const input=`${encode({alg:'ES384',kid:signingJwk.kid})}.${encode(claims)}`
  return `${input}.${sign('sha384',Buffer.from(input),{key:keys.privateKey,dsaEncoding:'ieee-p1363'}).toString('base64url')}`
 }
 let foreign=false
 let permitIncidentToken=true
 let deviceEmergency=false
 let emergencyIncidentOverride
 let unexpectedAssignmentConsent=false
 const cardDid=SOSCHAIN_PERSONAL_DEMO_HOUSEHOLD.find(card=>card.subjectKind==='human').uhcId
 const patientDid=`${providerDid}:individual:multibase:example-device-patient`
 let returnedCardSubject=patientDid
 let returnedDevice
 const subjectDid=`${providerDid}:individual:sample-patient`
 const incidentId='synthetic-incident'
 const incidentScope=buildScopeSmartCompositionAccess({subjectDid,sections:[HealthcareCoreSections.VitalSigns.attributeValue],accessVerb:'r'})
 const incidentReads=[]
 const monitoringRequests=[]
 let revokedMonitoring=false
 const includedReference={
  resourceType:'DocumentReference',id:safe.resourceUuid,meta:{claims:{
   [DocumentReferenceClaim.Subject]:patientDid,[DocumentReferenceClaim.Status]:'current',
   [DocumentReferenceClaim.ContentType]:'application/fhir+json',[DocumentReferenceClaim.Location]:safe.httpsBaseUrl,
  }},
 }

 const options={
  baseUrl:'https://example.invalid',ctx,actorDid,clientId,providerDid,role:HealthcareActorRoles.Dentist,bearerToken:'verified-oidc-token',
  signClientAssertion:memberCustody.signClientAssertion,signIdentityPresentationJws:memberCustody.signIdentityPresentationJws,
  secureTransportAdapter,
  smartTokenVerification:{algorithm:'ES384',resolveSigningJwk:async did=>{assert.equal(did,providerDid);return signingJwk}},now:()=>new Date(now*1000),
  fetchImpl:async (url,init)=>{
   const path=new URL(url).pathname
   if(path.endsWith('/Observation/_incident-latest')){
    incidentReads.push({path,authorization:new Headers(init.headers).get('authorization'),body:JSON.parse(init.body)})
    return new Response(null,{status:204})
   }
   const message=(await gateway.unpackWithContext(new URLSearchParams(init.body).get('request'),{context:gatewayContext})).content
   if(path.endsWith('/Communication/_batch')||path.endsWith('/Communication/_batch-response')){
    monitoringRequests.push({path,authorization:new Headers(init.headers).get('authorization'),message})
    if(revokedMonitoring)return new Response('revoked',{status:403})
    if(message.body)return new Response('{}',{status:202})
    const unlinked={...includedReference,id:safe.wearableUuid}
    const summary={resourceType:'Bundle',type:'document',entry:[
     {resource:{resourceType:'Composition',subject:{reference:patientDid},section:[{
      code:{coding:[{system:FhirCodeSystems.Loinc,code:HealthcareCoreSections.MedicalDevices.code}]},
      entry:[{reference:`DocumentReference/${includedReference.id}`}],
     }]}},
     {resource:includedReference},{resource:unlinked},
    ]}
    const response=await gateway.packForRecipientWithContext({
     thid:message.thid,iss:providerDid,aud:actorDid,
     body:{data:[{type:GatewayResponseEntryTypes.BundleSummary,resource:summary}]},
    },actorDid,{context:gatewayContext})
    return Response.json({response})
   }
   if(path.includes('/_search')){
    if(message.body){directoryRequests.push({path,body:message.body});return new Response('{}',{status:202})}
    const response=await gateway.packForRecipientWithContext({thid:message.thid,iss:providerDid,aud:actorDid,body:{data:[]}},actorDid,{context:gatewayContext})
    return Response.json({response})
   }
   const clinicalSector=['health-care','animal-care','animal-tech'].find(sector=>path.includes(`/${sector}/`))
   const clinical=Boolean(clinicalSector)
   const requestedRoute=clinical?{...incidentContext,sector:clinicalSector}:ctx
   assert.equal(path,`/${requestedRoute.tenantId}/cds-${requestedRoute.jurisdiction}/v1/${requestedRoute.sector}/identity/openid/smart/${message.body?'token':'token-response'}`)
   if(message.body){packets.push(message);return new Response('{}',{status:202})}
   const requested=packets.find(packet=>packet.thid===message.thid).body
   const device=requested.scope.includes(encodeURIComponent(HealthcareCoreSections.MedicalDevices.attributeValue))
   const assignment=requested.scope.startsWith(`organization/${ResourceTypesFhirR4.DeviceUseStatement}.`)
   const [, requestedQuery]=requested.scope.split(/\s+/u)[0].split('?')
   const parameters=new URLSearchParams(requestedQuery)
   const requestedSubject=parameters.get('subject')
   const target=clinical ? requestedSubject===cardDid ? returnedCardSubject : requestedSubject : reference
   const targetScope=clinical ? requestedSubject===cardDid
    ? requested.scope.split(/\s+/u).map(item=>{
      const [head,query]=item.split('?')
      const filters=new URLSearchParams(query)
      filters.set('subject',target)
      if(returnedDevice&&filters.has('device'))filters.set('device',returnedDevice)
      return `${head}?${filters}`
     }).join(' ') : requested.scope : scope
   const emergency=requested.break_glass
   const access_token=signed({iss:providerDid,aud:providerDid,sub:actorDid,client_id:clientId,scope:targetScope,
    ...(clinical?{ledger_verified:permitIncidentToken,...(!assignment||unexpectedAssignmentConsent?{consent_ids:[safe.resourceUuid]}:{}),
     acr:requested.acr_values,vp_token:requested.vp_token,...(device&&deviceEmergency?{emergency:true}:{})}
     :{study:foreign?'ResearchStudy/other':reference}),
    ...(emergency?{emergency:true,break_glass_incident_id:emergencyIncidentOverride??emergency.incidentId,
     break_glass_authorization_id:safe.resourceUuid,emergency_consent_id:safe.wearableUuid,
     emergency_consent_expires_at:new Date((now+3_600)*1000).toISOString()}:{}),
    purpose:clinical?requested.purpose:HealthcareConsentPurposes.Research,iat:now,nbf:now,exp:now+300,jti:'synthetic-smart-token'})
   const response=await gateway.packForRecipientWithContext({jti:message.thid,thid:message.thid,iss:providerDid,aud:actorDid,body:{
    access_token,token_type:'Bearer',subject:target,scope:targetScope,
   }},actorDid,{context:gatewayContext})
   return Response.json({response})
  },
 }
 const client=new sdk.RegisteredResearchStudyClient(options)
 const result=await client.requestStudyAccess(studyId)
 assert.equal(result.status,'fetched')
 assert.equal(packets[0].body.scope,scope)
 const [header,payload,signature]=packets[0].body.vp_token.split('.')
 const kid=JSON.parse(Buffer.from(header,'base64url')).kid
 const vpKey=createPublicKey({key:memberCustody.publicJwks.find(key=>key.kid===kid),format:'jwk'})
 assert.ok(verify('sha384',Buffer.from(`${header}.${payload}`),{key:vpKey,dsaEncoding:'ieee-p1363'},Buffer.from(signature,'base64url')))
 assert.equal(JSON.parse(Buffer.from(payload,'base64url')).vp.holder,clientId)
 foreign=true
 await assert.rejects(client.requestStudyAccess(studyId),/registered_research_study_grant_invalid/u)
 await assert.rejects(client.requestStudyAccess('other?study=foreign'),/research_study_resource_id_invalid/u)
 assert.equal(packets.length,2)
 const party=`PractitionerRole/${safe.resourceUuid}`
 await client.readStudyInvitationCommunications(party)
 await client.readInvitedResearchStudies(party)
 await assert.rejects(client.readInvitedResearchStudies('PractitionerRole/*'),/registered_research_party_invalid/u)
 assert.deepEqual(directoryRequests.map(request=>request.path.split('/').slice(-4).join('/')), [
  'individual/org.hl7.fhir.r4/Communication/_search','organization/org.hl7.fhir.r5/ResearchStudy/_search',
 ])
 assert.deepEqual(directoryRequests[0].body.entry[0].resource.parameter,[
  {name:CommunicationClaim.Category,valueString:CommunicationCategoryCodes.Notification.attributeValue},
  {name:CommunicationClaim.Topic,valueString:`${FhirCodeSystems.ActReason}|${HealthcareConsentPurposes.Research}`},
  {name:'recipient',valueString:party},
 ])
 assert.deepEqual(directoryRequests[1].body.data[0].resource.meta.claims,{'ResearchStudy.party':[party]})

 const responder=new sdk.RegisteredResearchStudyClient({...options,ctx:incidentContext})
 assert.equal(await responder.readIncidentHeartRate({subjectDid,incidentId}),undefined)
 assert.equal(packets.at(-1).body.scope,incidentScope)
 assert.equal(packets.at(-1).body.purpose,HealthcareConsentPurposes.Treatment)
 assert.equal(incidentReads.length,1)
 assert.match(incidentReads[0].authorization,/^Bearer [^\s]+$/u)
 assert.deepEqual(incidentReads[0].body,{subjectDid,incidentId})
 permitIncidentToken=false
 await assert.rejects(responder.readIncidentHeartRate({subjectDid,incidentId}),/registered_incident_device_grant_invalid/u)
 assert.equal(incidentReads.length,1)

 permitIncidentToken=true
 const cardGrant=await responder.requestClinicalPatientDeviceAccess(cardDid,'list')
 const assignmentPrefix=`organization/${ResourceTypesFhirR4.DeviceUseStatement}.r?`
 assert.equal(packets.at(-1).body.scope,assignmentPrefix+new URLSearchParams({subject:cardDid}))
 assert.equal(cardGrant.subjectDid,patientDid)
 assert.equal(cardGrant.scope,assignmentPrefix+new URLSearchParams({subject:patientDid}))
 const forDevice=(subject)=>`${buildScopeSmartCompositionAccess({subjectDid:subject,sections:[HealthcareCoreSections.MedicalDevices.attributeValue],accessVerb:'r'})} organization/Observation.r?${new URLSearchParams({subject,device:`Device/${safe.wearableUuid}`})}`
 const cardReading=await responder.requestPatientDeviceObservationAccess(cardDid,`urn:uuid:${safe.wearableUuid}`)
 assert.equal(packets.at(-1).body.scope,forDevice(cardDid))
 assert.equal(cardReading.subjectDid,patientDid)
 assert.equal(cardReading.scope,forDevice(patientDid))
 returnedDevice=`Device/${safe.resourceUuid}`
 await assert.rejects(responder.requestPatientDeviceObservationAccess(cardDid,`urn:uuid:${safe.wearableUuid}`),/registered_patient_device_grant_invalid/u)
 returnedDevice=undefined
 const previousRequests=packets.length
 await assert.rejects(responder.requestPatientDeviceAccess(cardDid,'list'),/registered_patient_device_grant_invalid/u)
 await assert.rejects(responder.requestPatientDeviceObservationWithdrawal(cardDid,`urn:uuid:${safe.wearableUuid}`),/registered_patient_device_grant_invalid/u)
 assert.equal(packets.length,previousRequests)
 returnedCardSubject=`${safe.subjectCardProviders.humanIndexDid}:individual:multibase:foreign-device-patient`
 await assert.rejects(responder.requestClinicalPatientDeviceAccess(cardDid,'list'),/registered_patient_device_grant_invalid/u)
 await assert.rejects(responder.requestPatientDeviceObservationAccess(cardDid,`urn:uuid:${safe.wearableUuid}`),/registered_patient_device_grant_invalid/u)
 returnedCardSubject=patientDid
 const emergency={subjectKind:'human',reasonCode:'life-threatening',incidentId,justification:'Immediate assistance for a life-threatening incident.'}
 const emergencyGrant=await responder.requestPatientDeviceEmergencyAccess(patientDid,emergency)
 assert.equal(emergencyGrant.subjectDid,patientDid)
 assert.equal(emergencyGrant.emergencyConsentId,safe.wearableUuid)
 assert.equal(packets.at(-1).body.scope,`organization/Composition.rs?${new URLSearchParams({subject:patientDid,section:'*'})}`)
 assert.equal(packets.at(-1).body.purpose,HealthcareConsentPurposes.EmergencyTreatment)
 assert.deepEqual(packets.at(-1).body.break_glass,emergency)

 const monitoring=await responder.readPatientEmergencyMonitoringReferences(emergencyGrant)
 assert.deepEqual(monitoring.map(({id,subject,content})=>[id,subject.reference,content[0].attachment.url]),
  [[includedReference.id,patientDid,safe.httpsBaseUrl]])
 assert.equal(monitoringRequests.length,2)
 assert.equal(monitoringRequests[0].path,`/${incidentContext.tenantId}/cds-${incidentContext.jurisdiction}/v1/health-care/individual/org.hl7.fhir.api/Communication/_batch`)
 assert.ok(monitoringRequests.every(({authorization})=>authorization===`Bearer ${emergencyGrant.accessToken}`))
 const summaryClaims=monitoringRequests[0].message.body.data[0].resource.meta.claims
 const filters=JSON.parse(Buffer.from(summaryClaims[CommunicationClaim.ContentAttachmentData],'base64').toString('utf8'))
 assert.ok(filters.parameter.some(parameter=>parameter.name==='section'
  && JSON.stringify(parameter).includes(HealthcareCoreSections.MedicalDevices.code)))
 revokedMonitoring=true
 await assert.rejects(responder.readPatientEmergencyMonitoringReferences(emergencyGrant),/403/u)
 revokedMonitoring=false
 const attemptedMonitoringRequests=monitoringRequests.length
 await assert.rejects(responder.readPatientEmergencyMonitoringReferences({...emergencyGrant,subjectDid:patientDid+'-other'}))
 assert.equal(monitoringRequests.length,attemptedMonitoringRequests)

 const printedEmergency=await responder.requestPatientDeviceEmergencyAccess(cardDid,emergency)
 assert.equal(printedEmergency.subjectDid,patientDid)
 assert.equal(printedEmergency.scope,emergencyGrant.scope)
 assert.equal(packets.at(-1).body.scope,buildScopeSmartCompositionAccess({subjectDid:cardDid,sections:['*']}))
 returnedCardSubject=`${safe.subjectCardProviders.humanIndexDid}:individual:multibase:foreign-device-patient`
 await assert.rejects(responder.requestPatientDeviceEmergencyAccess(cardDid,emergency),/registered_patient_device_grant_invalid/u)
 returnedCardSubject=patientDid
 emergencyIncidentOverride='another-incident'
 await assert.rejects(responder.requestPatientDeviceEmergencyAccess(patientDid,emergency),/registered_patient_device_grant_invalid/u)
 emergencyIncidentOverride=undefined
 const section=HealthcareCoreSections.MedicalDevices.attributeValue
 for(const sector of ['health-care','animal-care','animal-tech']){
  const clinicalClient=new sdk.RegisteredResearchStudyClient({...options,ctx:{...ctx,sector}})
  for(const [operation,verb] of [['list','r'],['associate','c'],['disassociate','u']]){
   const result=await clinicalClient.requestPatientDeviceAccess(patientDid,operation)
   const expected=`organization/Composition.${verb}?${new URLSearchParams({subject:patientDid,section})}`
   assert.equal(packets.at(-1).body.scope,expected)
   assert.equal(result.scope,expected)
   assert.equal(result.subjectDid,patientDid)
   assert.match(result.accessToken,/^[^\s]+\.[^\s]+\.[^\s]+$/u)
   const assignment=await clinicalClient.requestClinicalPatientDeviceAccess(patientDid,operation)
   const clinicalScope=`organization/${ResourceTypesFhirR4.DeviceUseStatement}.${verb}?${new URLSearchParams({subject:patientDid})}`
   assert.equal(packets.at(-1).body.scope,clinicalScope)
   assert.equal(assignment.scope,clinicalScope)
   assert.equal(assignment.subjectDid,patientDid)
  }
  const device=`Device/${safe.wearableUuid}`
  const scope=`organization/Composition.r?${new URLSearchParams({subject:patientDid,section})} organization/Observation.r?${new URLSearchParams({subject:patientDid,device})}`
  const grant=await clinicalClient.requestPatientDeviceObservationAccess(patientDid,`urn:uuid:${safe.wearableUuid}`)
  assert.equal(grant.scope,scope)
  assert.equal(packets.at(-1).body.scope,scope)
  const withdrawalScope=scope.replace('organization/Observation.r?', 'organization/Observation.u?')
  const withdrawal=await clinicalClient.requestPatientDeviceObservationWithdrawal(patientDid,`urn:uuid:${safe.wearableUuid}`)
  assert.equal(withdrawal.scope,withdrawalScope)
  assert.equal(packets.at(-1).body.scope,withdrawalScope)
 }
 const requests=packets.length
 await assert.rejects(responder.requestPatientDeviceObservationAccess(patientDid,'Device/*'),/patient_device/u)
 await assert.rejects(responder.requestPatientDeviceAccess(`did:web:foreign.example:individual:multibase:example-patient`,'list'),/patient_device/u)
 assert.equal(packets.length,requests)
 deviceEmergency=true
 await assert.rejects(responder.requestPatientDeviceAccess(patientDid,'associate'),/patient_device/u)
 unexpectedAssignmentConsent=true
 await assert.rejects(responder.requestClinicalPatientDeviceAccess(patientDid,'associate'),/patient_device/u)
})
